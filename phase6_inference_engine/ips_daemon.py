#!/usr/bin/env python3
"""
Real-time IPS Daemon — polls InfluxDB for Falco alerts, runs the ESN model
on sliding windows of events per container, and quarantines anomalous pods.
"""

import sys
import types
import pickle
import time
import os
import warnings

# ---------------------------------------------------------------------------
# Torch device patch (pkl saved on Kaggle's PrivateUse1 device)
# ---------------------------------------------------------------------------
if 'torch.privateuseone' not in sys.modules:
    sys.modules['torch.privateuseone'] = types.ModuleType('torch.privateuseone')

import torch
import torch._utils
import torch.nn as nn
import numpy as np
import pandas as pd
import influxdb_client

_orig_rebuild = torch._utils._rebuild_device_tensor_from_numpy
def _cpu_rebuild(data, dtype, device, requires_grad):
    return _orig_rebuild(data, dtype, torch.device('cpu'), requires_grad)
torch._utils._rebuild_device_tensor_from_numpy = _cpu_rebuild

warnings.filterwarnings("ignore", category=UserWarning)


# ==========================================
# 1. ESN CLASS SHELL (required for pickle deserialization)
# ==========================================

class EchoStateNetwork:
    pass


# ==========================================
# 2. CONFIGURATION
# ==========================================

MODEL_FILENAME = "esn_model.pkl"
POLL_INTERVAL_SECONDS = 5
SYNTHETIC_INTERVAL = 0.01          # 10 ms — matches training

# InfluxDB
INFLUX_URL   = os.environ.get("INFLUX_URL", "http://localhost:8086")
INFLUX_TOKEN = os.environ.get("INFLUX_TOKEN", "super-secret-token")
INFLUX_ORG   = os.environ.get("INFLUX_ORG", "ips-project")
INFLUX_BUCKET = os.environ.get("INFLUX_BUCKET", "falco")

# Falco column names (as they appear after the pivot query)
COL_TIME      = '_time'
COL_RULE      = 'rule'
COL_PRIORITY  = 'priority'
COL_CONTAINER = 'container.id'
COL_POD       = 'k8s.pod.name'    # may or may not exist
COL_NAMESPACE = 'k8s.ns.name'     # may or may not exist

# Infrastructure safelist — never quarantine these (would break the cluster)
SAFE_NAMESPACES = {
    'kube-system', 'kube-public', 'kube-node-lease',
    'calico-system', 'calico-apiserver', 'tigera-operator',
    'ips-security',
}
SAFE_POD_PREFIXES = (
    'falco', 'calico', 'coredns', 'etcd', 'kube-proxy',
    'kube-apiserver', 'kube-controller', 'kube-scheduler',
    'influxdb', 'my-influxdb', 'tigera',
)


# ==========================================
# CONTAINER-ID → POD NAME RESOLVER (K8s API)
# ==========================================

_container_pod_cache = {}     # { container_id_hex: (pod_name, namespace) }
_cache_ts = 0
_CACHE_TTL = 30               # refresh every 30 s

def _refresh_pod_cache():
    """List all pods from K8s API and build container_id → (pod, ns) map."""
    global _container_pod_cache, _cache_ts
    k8s_client = None
    if quarantine_manager is not None and hasattr(quarantine_manager, 'v1'):
        k8s_client = quarantine_manager.v1
    else:
        try:
            from kubernetes import client as k8s_cli, config as k8s_cfg
            try:
                k8s_cfg.load_incluster_config()
            except Exception:
                k8s_cfg.load_kube_config()
            k8s_client = k8s_cli.CoreV1Api()
        except Exception:
            return

    try:
        pods = k8s_client.list_pod_for_all_namespaces(watch=False)
        new_map = {}
        for pod in pods.items:
            if pod.status and pod.status.container_statuses:
                for cs in pod.status.container_statuses:
                    if cs.container_id:
                        raw = cs.container_id.split("//", 1)[-1]
                        new_map[raw] = (pod.metadata.name, pod.metadata.namespace)
        _container_pod_cache = new_map
        _cache_ts = time.time()
    except Exception as e:
        print(f"[WARN] Could not refresh pod cache: {e}")


def resolve_pod_from_container(container_id):
    """Return (pod_name, namespace) for a container ID, refreshing cache if stale."""
    if time.time() - _cache_ts > _CACHE_TTL:
        _refresh_pod_cache()

    if container_id in _container_pod_cache:
        return _container_pod_cache[container_id]

    for cached_id, info in _container_pod_cache.items():
        if cached_id.startswith(container_id) or container_id.startswith(cached_id):
            return info

    return None, None


# ==========================================
# 3. QUARANTINE MANAGER (optional)
# ==========================================

quarantine_manager = None
try:
    from decider import KubernetesQuarantineManager
    quarantine_manager = KubernetesQuarantineManager()
    print("Kubernetes Quarantine Manager loaded.")
except ImportError as e:
    msg = str(e)
    if 'kubernetes' in msg:
        print("Note: 'kubernetes' pip package not installed. Quarantine will be simulated.")
        print("      Install with:  pip install kubernetes")
    elif 'decider' in msg:
        print("Note: decider.py not found. Quarantine will be simulated.")
    else:
        print(f"Note: Missing dependency ({msg}). Quarantine will be simulated.")
except Exception as e:
    print(f"Warning: Quarantine manager failed to initialize: {e}")
    print("         Quarantine will be simulated.")


# ==========================================
# 4. LOAD MODEL + METADATA
# ==========================================

if not os.path.exists(MODEL_FILENAME):
    print(f"ERROR: {MODEL_FILENAME} not found.")
    sys.exit(1)

print(f"\nLoading AI Brain ({MODEL_FILENAME})...")
try:
    with open(MODEL_FILENAME, 'rb') as f:
        pickle_data = pickle.load(f)

    if isinstance(pickle_data, dict) and 'model' in pickle_data:
        model = pickle_data['model']
        feature_cols = pickle_data.get('feature_cols', [])
        seq_params = pickle_data.get('sequence_params', {})
        optimal_threshold = pickle_data.get('optimal_threshold', 0.5)
        train_metrics = pickle_data.get('metrics', {})
        dataset_type = pickle_data.get('dataset_type', 'unknown')
        SEQUENCE_LENGTH = seq_params.get('sequence_length', 10)
    else:
        model = pickle_data
        feature_cols = []
        optimal_threshold = 0.5
        SEQUENCE_LENGTH = 10
        train_metrics = {}
        dataset_type = 'unknown'

    # Move everything to CPU
    model.device = torch.device('cpu')
    for attr_name in list(vars(model)):
        v = getattr(model, attr_name)
        if isinstance(v, torch.Tensor):
            setattr(model, attr_name, v.detach().cpu())
        elif isinstance(v, nn.Module):
            setattr(model, attr_name, v.cpu().eval())

    model._cached_states = None
    model._cached_X_id = None

    n_features  = model.n_input
    n_reservoir = model.n_reservoir
    W_in        = model.W_in
    W_res       = model.W_res
    leak        = model.leak_rate
    mean_vec    = model.mean
    std_vec     = model.std
    output_net  = model.output_layer

    std_safe = std_vec.clone()
    std_safe[std_safe < 1e-8] = 1.0

    print("Model loaded successfully!")
    print(f"  Dataset type      : {dataset_type.upper()}")
    print(f"  Sequence length   : {SEQUENCE_LENGTH}")
    print(f"  Features/timestep : {n_features}  {feature_cols}")
    print(f"  Reservoir neurons : {n_reservoir}")
    print(f"  Threshold         : {optimal_threshold}")
    if train_metrics:
        print(f"  Training accuracy : {train_metrics.get('accuracy', 0)*100:.2f}%")
        print(f"  Training F1-score : {train_metrics.get('f1', 0):.4f}")

except Exception as e:
    print(f"ERROR loading model: {e}")
    import traceback; traceback.print_exc()
    sys.exit(1)


# ==========================================
# 5. CONNECT TO INFLUXDB
# ==========================================

print(f"\nConnecting to InfluxDB at {INFLUX_URL}...")
try:
    influx_client = influxdb_client.InfluxDBClient(
        url=INFLUX_URL, token=INFLUX_TOKEN, org=INFLUX_ORG
    )
    query_api = influx_client.query_api()
    print("InfluxDB connected.")
except Exception as e:
    print(f"ERROR connecting to InfluxDB: {e}")
    sys.exit(1)


# ==========================================
# 6. HELPER — feature engineering for one window
# ==========================================

def engineer_sequence(syscall_ids):
    """Build (SEQUENCE_LENGTH, n_features) feature matrix from a list of
    integer syscall / rule IDs, matching the 5 training features:
        SysCall_encoded, time_since_start, time_diff,
        syscall_freq, event_window_count
    """
    features = np.zeros((SEQUENCE_LENGTH, n_features), dtype=np.float32)
    seen = {}
    for pos, sc_id in enumerate(syscall_ids[:SEQUENCE_LENGTH]):
        sc_id = int(sc_id)
        seen[sc_id] = seen.get(sc_id, 0) + 1
        features[pos, 0] = float(sc_id)
        features[pos, 1] = pos * SYNTHETIC_INTERVAL
        features[pos, 2] = SYNTHETIC_INTERVAL if pos > 0 else 0.0
        features[pos, 3] = float(seen[sc_id])
        features[pos, 4] = float(pos + 1)
    return features


# ==========================================
# 7. HELPER — run inference on one sequence
# ==========================================

def infer_single(feature_matrix):
    """Run the ESN reservoir + output network on a (SEQUENCE_LENGTH, n_features)
    matrix.  Returns (is_anomaly: bool, anomaly_prob: float)."""
    x = torch.tensor(feature_matrix, dtype=torch.float32)
    with torch.no_grad():
        r = torch.zeros(n_reservoir)
        for x_t in x:
            pre = W_in @ x_t + W_res @ r
            r = (1 - leak) * r + leak * torch.tanh(pre)

        state = (r.unsqueeze(0) - mean_vec) / std_safe
        logits = output_net(state)
        probs = torch.softmax(logits, dim=1)

    anomaly_prob = probs[0, 1].item()
    return anomaly_prob >= optimal_threshold, anomaly_prob


# ==========================================
# 8. CONSISTENT RULE → INTEGER ENCODING
# ==========================================

rule_to_id_map = {}
_next_rule_id = [1]

def rule_to_id(rule_name):
    """Assign a stable integer to each Falco rule name (consistent within
    a daemon session, matching esn_formatter.py's sequential scheme)."""
    if rule_name not in rule_to_id_map:
        rule_to_id_map[rule_name] = _next_rule_id[0]
        _next_rule_id[0] += 1
    return rule_to_id_map[rule_name]


# ==========================================
# 9. PRIORITY → GROUND-TRUTH LABEL (for logging only)
# ==========================================

ANOMALY_PRIORITIES = {'emergency', 'alert', 'critical', 'error', 'warning'}

def priority_is_anomaly(priority):
    return str(priority).strip().lower() in ANOMALY_PRIORITIES


# ==========================================
# 10. THE REAL-TIME MONITORING LOOP
# ==========================================

# Per-container sliding buffer:  { container_id: { 'events': [int, ...],
#                                                   'namespace': str,
#                                                   'pod_name': str } }
container_buffers = {}

print("\n" + "=" * 62)
print("  REAL-TIME IPS DAEMON IS NOW ONLINE AND MONITORING")
print("=" * 62)
print(f"  Polling InfluxDB every {POLL_INTERVAL_SECONDS}s for new Falco alerts")
print(f"  Sequence window   : {SEQUENCE_LENGTH} events")
print(f"  Anomaly threshold : {optimal_threshold}\n")

while True:
    try:
        # ---- 1. Query the latest window of Falco events ----
        query = f'''
            from(bucket:"{INFLUX_BUCKET}")
            |> range(start: -{POLL_INTERVAL_SECONDS * 2}s)
            |> pivot(rowKey:["_time"], columnKey:["_field"], valueColumn:"_value")
        '''
        result = query_api.query_data_frame(query, org=INFLUX_ORG)

        if isinstance(result, list):
            df = pd.concat(result, ignore_index=True) if result else pd.DataFrame()
        else:
            df = result

        if df.empty or COL_RULE not in df.columns:
            time.sleep(POLL_INTERVAL_SECONDS)
            continue

        # Identify available columns
        has_container = COL_CONTAINER in df.columns
        has_pod       = COL_POD in df.columns
        has_ns        = COL_NAMESPACE in df.columns

        if not has_container and not has_pod:
            time.sleep(POLL_INTERVAL_SECONDS)
            continue

        # ---- 2. Buffer events per container / pod ----
        for _, row in df.iterrows():
            rule_name = str(row.get(COL_RULE, 'Unknown'))

            raw_cid = str(row.get(COL_CONTAINER, '')) if has_container else ''
            raw_pod = str(row.get(COL_POD, ''))       if has_pod       else ''
            raw_ns  = str(row.get(COL_NAMESPACE, 'default')) if has_ns else 'default'

            _invalid = ('nan', '', 'None')
            cid_ok = raw_cid not in _invalid
            pod_ok = raw_pod not in _invalid

            # Grouping key — prefer container.id (always present in InfluxDB)
            container_key = raw_cid if cid_ok else (raw_pod if pod_ok else None)
            if container_key is None:
                continue

            # Resolve pod name: use k8s.pod.name if valid, else K8s API lookup
            if pod_ok:
                pod_name  = raw_pod
                namespace = raw_ns
            elif cid_ok:
                resolved_pod, resolved_ns = resolve_pod_from_container(raw_cid)
                if resolved_pod:
                    pod_name  = resolved_pod
                    namespace = resolved_ns
                else:
                    pod_name  = raw_cid
                    namespace = raw_ns
            else:
                continue

            sc_id = rule_to_id(rule_name)

            if container_key not in container_buffers:
                container_buffers[container_key] = {
                    'events': [],
                    'namespace': namespace,
                    'pod_name': pod_name,
                    'last_seen': time.time()
                }
            else:
                # Update pod_name if we now have a better (non-container-ID) value
                buf_ref = container_buffers[container_key]
                buf_ref['last_seen'] = time.time()
                if pod_name != container_key and buf_ref['pod_name'] == container_key:
                    buf_ref['pod_name'] = pod_name
                    buf_ref['namespace'] = namespace

            container_buffers[container_key]['events'].append(sc_id)

            # ---- 3. When buffer reaches a full window, run inference ----
            buf = container_buffers[container_key]
            if len(buf['events']) >= SEQUENCE_LENGTH:
                window = buf['events'][:SEQUENCE_LENGTH]
                buf['events'] = buf['events'][SEQUENCE_LENGTH:]

                feat = engineer_sequence(window)
                is_anomaly, prob = infer_single(feat)

                ts = time.strftime('%H:%M:%S')

                if is_anomaly:
                    pname = buf['pod_name']
                    pns   = buf['namespace']
                    print(f"\n[{ts}] THREAT DETECTED  pod={pname}  "
                          f"ns={pns}  confidence={prob:.4f}")

                    # Skip infrastructure pods — quarantining these would break the cluster
                    is_safe = (pns in SAFE_NAMESPACES
                               or any(pname.startswith(pfx) for pfx in SAFE_POD_PREFIXES))

                    if is_safe:
                        print(f"       [SAFE-LISTED] Pod '{pname}' in ns '{pns}' is infrastructure. "
                              f"Logged but NOT quarantined.")
                    elif quarantine_manager is not None:
                        qr = quarantine_manager.quarantine_pod(
                            pod_name=pname,
                            namespace=pns,
                            model_prediction=1,
                            anomaly_score=prob,
                        )
                        if qr.get('quarantined'):
                            print(f"       DEFENSE SUCCESS : Pod '{pname}' isolated.")
                            print(f"       Actions Taken   : {qr.get('actions_taken')}")
                            print(f"       Policy Created  : {qr.get('policy_name')}")
                        else:
                            print(f"       DEFENSE FAILED  : "
                                  f"{qr.get('error', qr.get('message'))}")
                    else:
                        print(f"       [Simulated] Would quarantine {pname} "
                              f"(score={prob:.4f})")
                else:
                    print(f"[{ts}] Checked {buf['pod_name']}: NORMAL  (confidence={prob:.4f})")
                    
        # ---- 4. Cleanup stale buffers (Memory Leak Fix) ----
        current_time = time.time()
        stale_keys = []
        for cid, buf in container_buffers.items():
            if current_time - buf.get('last_seen', current_time) > 300: # 5 minutes TTL
                stale_keys.append(cid)
                
        for cid in stale_keys:
            del container_buffers[cid]

    except KeyboardInterrupt:
        print("\nDaemon stopped by user.")
        break
    except Exception as e:
        import traceback
        print(f"[{time.strftime('%H:%M:%S')}] Daemon error: {e}")
        traceback.print_exc()

    time.sleep(POLL_INTERVAL_SECONDS)
