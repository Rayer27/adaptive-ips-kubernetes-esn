import sys
import types
import pickle
import warnings
import os

# ---------------------------------------------------------------------------
# Patch: The pkl was saved on Kaggle with a 'privateuseone' device backend.
# Register the missing submodule so pickle can resolve it, then monkey-patch
# the tensor rebuild function to force everything onto CPU.
# ---------------------------------------------------------------------------
if 'torch.privateuseone' not in sys.modules:
    sys.modules['torch.privateuseone'] = types.ModuleType('torch.privateuseone')

import torch
import torch._utils
import torch.nn as nn
import numpy as np
import pandas as pd

_orig_rebuild = torch._utils._rebuild_device_tensor_from_numpy
def _cpu_rebuild(data, dtype, device, requires_grad):
    return _orig_rebuild(data, dtype, torch.device('cpu'), requires_grad)
torch._utils._rebuild_device_tensor_from_numpy = _cpu_rebuild

warnings.filterwarnings("ignore", category=UserWarning)

# --- IMPORT QUARANTINE MANAGER (Optional) ---
quarantine_manager = None
try:
    from decider import KubernetesQuarantineManager
    quarantine_manager = KubernetesQuarantineManager()
    print("Kubernetes Quarantine Manager loaded.\n")
except ImportError as e:
    msg = str(e)
    if 'kubernetes' in msg:
        print("Note: 'kubernetes' pip package not installed. Quarantine actions will be simulated.")
        print("      Install with:  pip install kubernetes\n")
    elif 'decider' in msg:
        print("Note: decider.py not found. Quarantine actions will be simulated.\n")
    else:
        print(f"Note: Missing dependency ({msg}). Quarantine actions will be simulated.\n")
except Exception as e:
    print(f"Warning: Quarantine manager failed to initialize: {e}")
    print("         (Is your kubeconfig / cluster reachable?) Quarantine will be simulated.\n")


# ==========================================
# 1. ESN CLASS SHELL (pickle restores trained weights into this)
# ==========================================

class EchoStateNetwork:
    """Torch-based ESN.  Only needs the class name to exist at module level
    so pickle can deserialize the trained object."""
    pass


# ==========================================
# 2. CONFIGURATION
# ==========================================

DATA_FILENAME = "kubernetes_esn_training_data.csv"
MODEL_CANDIDATES = [
    "esn_model.pkl",
    "output/esn_unified_model_awsctd.pkl",
    "output/esn_unified_model_adfa.pkl",
    "../output/esn_unified_model_awsctd.pkl",
    "../output/esn_unified_model_adfa.pkl",
]


# ==========================================
# 3. LOAD MODEL + METADATA
# ==========================================

def find_model():
    for path in MODEL_CANDIDATES:
        if os.path.exists(path):
            return path
    return None

model_path = find_model()
if model_path is None:
    print("ERROR: No model .pkl file found. Searched:")
    for p in MODEL_CANDIDATES:
        print(f"  - {p}")
    print("\nPlace your trained .pkl file in this directory (or ./output/).")
    sys.exit(1)

print(f"Loading pre-trained ESN model: {model_path}...")
try:
    with open(model_path, 'rb') as f:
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

    # ---- Move every tensor / submodule to CPU ----
    model.device = torch.device('cpu')
    for attr_name in list(vars(model)):
        v = getattr(model, attr_name)
        if isinstance(v, torch.Tensor):
            setattr(model, attr_name, v.detach().cpu())
        elif isinstance(v, nn.Module):
            setattr(model, attr_name, v.cpu().eval())

    # Drop the huge cached reservoir states from training (~700 MB)
    model._cached_states = None
    model._cached_X_id = None

    n_features = model.n_input
    n_reservoir = model.n_reservoir

    print("Model loaded successfully!")
    print(f"  Dataset type       : {dataset_type.upper()}")
    print(f"  Sequence length    : {SEQUENCE_LENGTH}")
    print(f"  Features/timestep  : {n_features}  {feature_cols}")
    print(f"  Reservoir neurons  : {n_reservoir}")
    print(f"  Output network     : {model.output_layer}")
    print(f"  Threshold          : {optimal_threshold}")
    if train_metrics:
        print(f"  Training accuracy  : {train_metrics.get('accuracy', 0)*100:.2f}%")
        print(f"  Training F1-score  : {train_metrics.get('f1', 0):.4f}")

except Exception as e:
    print(f"ERROR loading model: {e}")
    import traceback; traceback.print_exc()
    sys.exit(1)


# ==========================================
# 4. LOAD LIVE DATA
# ==========================================

print(f"\nLoading live Kubernetes activity: {DATA_FILENAME}...")
try:
    df_live = pd.read_csv(DATA_FILENAME, header=None)
except FileNotFoundError:
    print(f"ERROR: {DATA_FILENAME} not found.")
    print("Run the data pipeline first:  build_dataset.py  ->  esn_formatter.py")
    sys.exit(1)

raw_syscall_ids = df_live.iloc[:, :-1].values.astype(int)
labels_raw = df_live.iloc[:, -1].values
csv_seq_len = raw_syscall_ids.shape[1]

print(f"  Loaded {len(df_live)} sequences  ({csv_seq_len} events each)")


# ==========================================
# 5. FEATURE ENGINEERING
#    Matches the 5 features the model was trained on:
#      SysCall_encoded     – raw integer syscall / rule ID
#      time_since_start    – cumulative synthetic time from start of window
#      time_diff           – time gap between consecutive events
#      syscall_freq        – cumulative count of this syscall within the window
#      event_window_count  – ordinal position within the window (1-based)
# ==========================================

SYNTHETIC_INTERVAL = 0.01   # 10 ms between events (matches training)

def engineer_one_sequence(syscall_row):
    """Build (SEQUENCE_LENGTH, 5) feature matrix from raw IDs."""
    n = len(syscall_row)
    features = np.zeros((SEQUENCE_LENGTH, n_features), dtype=np.float32)
    seen_counts = {}

    for pos in range(min(n, SEQUENCE_LENGTH)):
        sc_id = int(syscall_row[pos])
        seen_counts[sc_id] = seen_counts.get(sc_id, 0) + 1

        features[pos, 0] = float(sc_id)                            # SysCall_encoded
        features[pos, 1] = pos * SYNTHETIC_INTERVAL                 # time_since_start
        features[pos, 2] = SYNTHETIC_INTERVAL if pos > 0 else 0.0   # time_diff
        features[pos, 3] = float(seen_counts[sc_id])                # syscall_freq
        features[pos, 4] = float(pos + 1)                           # event_window_count

    return features


print("\nEngineering features (matching training pipeline)...")
X_live = np.array(
    [engineer_one_sequence(row) for row in raw_syscall_ids],
    dtype=np.float32,
)
print(f"  Engineered shape : {X_live.shape}  (sequences, timesteps, features)")
print(f"  Model expects    : (*, {SEQUENCE_LENGTH}, {n_features})")


# ==========================================
# 6. INFERENCE — run sequences through the ESN reservoir + output NN
# ==========================================

print(f"\nAnalyzing {len(X_live)} event sequences from the cluster...\n")
print("=" * 62)
print("            IPS VERDICTS & ACTIONS")
print("=" * 62)

try:
    W_in = model.W_in          # (n_reservoir, n_input)
    W_res = model.W_res        # (n_reservoir, n_reservoir)
    leak = model.leak_rate
    mean = model.mean           # (1, n_reservoir)
    std = model.std             # (1, n_reservoir)
    output_net = model.output_layer  # Sequential NN

    X_tensor = torch.tensor(X_live, dtype=torch.float32)

    # --- Reservoir pass ---
    all_states = []
    with torch.no_grad():
        for seq in X_tensor:                          # seq: (SEQUENCE_LENGTH, n_features)
            r = torch.zeros(n_reservoir)
            for x_t in seq:                           # x_t: (n_features,)
                pre = W_in @ x_t + W_res @ r
                r = (1 - leak) * r + leak * torch.tanh(pre)
            all_states.append(r)

    states = torch.stack(all_states)                  # (N, n_reservoir)

    # --- Scale using training mean / std ---
    std_safe = std.clone()
    std_safe[std_safe < 1e-8] = 1.0
    states = (states - mean) / std_safe

    # --- Output network ---
    with torch.no_grad():
        logits = output_net(states)                   # (N, 2)
        probs = torch.softmax(logits, dim=1)          # (N, 2)

    y_proba = probs.numpy()
    predictions = (y_proba[:, 1] >= optimal_threshold).astype(int)

    anomaly_count = 0
    normal_count  = 0

    for i, (pred, actual_label) in enumerate(zip(predictions, labels_raw)):
        is_anomaly = pred == 1
        anomaly_prob = y_proba[i, 1]
        raw_seq = raw_syscall_ids[i]

        print(f"\nSequence {i+1}: {raw_seq}")
        print(f"   Ground Truth : {actual_label}  |  "
              f"AI Confidence : {anomaly_prob:.4f}  (threshold: {optimal_threshold})")

        if is_anomaly:
            anomaly_count += 1
            print("   --> AI Verdict: ANOMALY DETECTED!  Initiating Active Defense...")

            if quarantine_manager is not None:
                test_pod = "suspicious-pod-123"
                test_ns  = "default"
                result = quarantine_manager.quarantine_pod(
                    pod_name=test_pod,
                    namespace=test_ns,
                    model_prediction=1,
                    anomaly_score=float(anomaly_prob),
                )
                if result.get('quarantined'):
                    print(f"       DEFENSE SUCCESS : Pod '{test_pod}' isolated.")
                    print(f"       Actions Taken   : {result.get('actions_taken')}")
                    print(f"       Policy Created  : {result.get('policy_name')}")
                else:
                    print(f"       DEFENSE FAILED  : "
                          f"{result.get('error', result.get('message'))}")
            else:
                print(f"       [Simulated] Would quarantine pod "
                      f"(anomaly_score={anomaly_prob:.4f})")
        else:
            normal_count += 1
            print("   --> AI Verdict: NORMAL BEHAVIOR.  No action required.")

    # ---- Summary ----
    print("\n" + "=" * 62)
    print("            SUMMARY")
    print("=" * 62)
    print(f"  Total sequences : {len(predictions)}")
    print(f"  Normal          : {normal_count}")
    print(f"  Anomaly         : {anomaly_count}")

    actual_binary = np.array([
        1 if str(l).strip().lower() in ['anomaly', '1'] else 0
        for l in labels_raw
    ])
    correct = (predictions == actual_binary).sum()
    print(f"\n  Accuracy vs ground truth: "
          f"{correct}/{len(predictions)} ({correct / len(predictions) * 100:.1f}%)")

except Exception as e:
    print(f"\nPrediction failed.  Error: {e}")
    import traceback
    traceback.print_exc()
