# Adaptive Intrusion Prevention System for Kubernetes

An AI-powered real-time Intrusion Prevention System (IPS) that monitors Kubernetes clusters using **Falco** runtime security alerts, classifies threat sequences with an **Echo State Network (ESN)** neural network, and **automatically quarantines compromised pods** via Kubernetes NetworkPolicies.

## Architecture

```
┌─────────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐
│  Kubernetes      │───>│   Falco      │───>│  InfluxDB    │───>│  IPS Daemon       │
│  Cluster         │    │  (eBPF)      │    │  (TimeSeries)│    │  (ESN Model)      │
│  (Kind + Calico) │    │              │    │              │    │                   │
└─────────────────┘    └──────────────┘    └──────────────┘    │  Threat? ──> YES  │
                                                                │    │              │
                                                                │    v              │
                                                                │  Quarantine Pod   │
                                                                │  + NetworkPolicy  │
                                                                │  + IP Blacklist   │
                                                                └──────────────────┘
```

## Pipeline Overview

| Phase | Component | Description |
|-------|-----------|-------------|
| **1** | Environment Setup | Kind cluster, Calico CNI, Metrics Server, Namespace |
| **2** | Monitoring | Falco with eBPF driver + Falcosidekick forwarding to InfluxDB |
| **3** | Database | InfluxDB time-series database for alert storage |
| **4** | Data Extraction | Pull raw Falco alerts from InfluxDB into Pandas DataFrames |
| **5** | Feature Engineering | Convert alerts into integer-encoded sliding windows for ESN training |
| **6** | Inference Engine | Real-time daemon: ESN inference + automated pod quarantine |

## Known issues, read first

The pipeline (alerts, database, daemon, quarantine, dashboard) works, but **the released model does not
separate attacks from normal activity on live alerts.**

- **Every live window is scored as an anomaly.** In 800 random 10-event windows built the way the daemon
  builds them, the lowest score was 0.41, above the 0.25 threshold. In practice, any container that is not
  safe-listed is quarantined after 10 Falco alerts.
- **Cause.** The model was trained on system-call IDs from the AWSCTD dataset, with time and frequency
  features counted across the *whole* dataset. The daemon feeds it Falco *rule* IDs, with those features
  counted inside one window. Its reported test scores (accuracy 89.7%, F1 0.937, false-positive rate 33%)
  therefore do not describe live behaviour.
- **The training script in this repository does not produce a model the daemon can load.** It trains a
  scikit-learn output layer on one-hot features with 20-event sequences. The released model is a PyTorch
  version with 5 features and 10-event sequences, and its training code is not in the repository.
- **Alerts can be counted twice.** The daemon polls every 5 seconds but reads the last 10 seconds.

To fix detection: retrain on Falco alerts with the same feature code the daemon uses, include normal
workloads in the data, and publish that script with the model.

Use a throwaway local cluster only. The default password and token are public.

---

# Recreate the project

Everything runs on one computer: a local Kubernetes cluster inside Docker, with the daemon and dashboard
running next to it in Python.

| Install | Check |
|---|---|
| [Docker Desktop](https://www.docker.com/products/docker-desktop/), running | `docker ps` |
| [Kind](https://kind.sigs.k8s.io/) | `kind version` |
| [kubectl](https://kubernetes.io/docs/tasks/tools/) | `kubectl version --client` |
| [Helm](https://helm.sh/) | `helm version` |
| Python 3.10+ | `python --version` |

The scripts are for **Windows** (Command Prompt). For Linux and macOS, see
[the same steps without the .bat files](#linux-and-macos).

## Step 1. Get the code

```bat
git clone https://github.com/Meru143/adaptive-ips-kubernetes-esn.git
cd adaptive-ips-kubernetes-esn
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Step 2. Create the cluster and deploy the services

Run these from the project folder, one after the other:

```bat
phase1_env_setup\01_setup_namespace.bat
phase2_monitoring\02_deploy_falco.bat
phase3_database\03_deploy_influxdb.bat
```

Phases 2 and 3 ask for an InfluxDB token. **Give the same token both times**, or press Enter for the default.

**Expect:** every pod `Running` in this list, after a few minutes:

```bat
kubectl get pods -n ips-security
```

## Step 3. Open the database port

In a **second** Command Prompt, and leave it running:

```bat
kubectl port-forward svc/my-influxdb-influxdb2 8086:80 -n ips-security
```

If you chose your own token, run `set INFLUX_TOKEN=your-token` in every window where you start a Python
script from this project.

## Step 4. Download the model (747 MB)

```bat
cd phase6_inference_engine
curl -L -o esn_model.pkl https://github.com/Meru143/adaptive-ips-kubernetes-esn/releases/download/v1.0.0/esn_model.pkl
```

Its SHA-256 is `b94a0770106976c6d5f48e52b704d2534507a6a7244892eadd8afa6919ecb22b`
(`certutil -hashfile esn_model.pkl SHA256`). A `.pkl` file can run code when loaded, so use only a copy
that matches.

## Step 5. Start the daemon

Still in `phase6_inference_engine`:

```bat
python ips_daemon.py
```

**Expect:** `Kubernetes Quarantine Manager loaded.`, `Model loaded successfully!`, then
`REAL-TIME IPS DAEMON IS NOW ONLINE AND MONITORING`.

It reads new Falco alerts every 5 seconds, groups them by container, scores every 10 alerts, and
quarantines the pod when the score passes the threshold. Infrastructure pods are never quarantined.

## Step 6. Attack a test pod

In a third Command Prompt, from the project folder:

```bat
test_environment\setup_victim.bat
FOR /L %i IN (1,1,30) DO kubectl exec -n test-workload victim-app -- cat /etc/shadow
```

**Expect:** the daemon prints `THREAT DETECTED` and `DEFENSE SUCCESS`. Then check the isolation:

```bat
kubectl get pod victim-app -n test-workload --show-labels
kubectl get networkpolicies -n test-workload
kubectl exec -n test-workload victim-app -- ping -c 1 -W 3 8.8.8.8
```

The pod has the label `security-status=compromised`, there is a policy named
`ips-quarantine-block-victim-app`, and the ping shows 100% packet loss.

## Step 7. Open the dashboard

```bat
phase6_inference_engine\run_admin_ui.bat
```

Open <http://localhost:8501>. It is view-only and shows every pod with its security status, the
quarantine events and the recent log.

## Try again, or clean up

To release the test pod and start over:

```bat
kubectl delete namespace test-workload
test_environment\setup_victim.bat
```

To remove everything: `kind delete cluster --name ips-cluster`

## Troubleshooting

| Problem | Fix |
|---|---|
| Phase 1 fails at once | Start Docker Desktop and wait until `docker ps` works. |
| Nodes stay `NotReady` | Calico is still starting: `kubectl get pods -n calico-system`. |
| Falco pods crash | Falco needs a kernel with BTF: `kubectl logs -n ips-security -l app.kubernetes.io/name=falco --all-containers`. |
| Daemon runs but never prints a verdict | Check for alerts: `python phase4_extraction\fetch_alerts.py`. If there are none, the tokens in phases 2 and 3 probably differ, or the port-forward stopped. |
| `unauthorized access` from InfluxDB | Set `INFLUX_TOKEN` to the token from phase 3. |
| `cannot re-use a name that is still in use` | Already installed. To reinstall: `helm uninstall falco -n ips-security` (or `my-influxdb`). |
| "Quarantine will be simulated" | The daemon cannot reach the cluster: check `kubectl get nodes`. |

## Linux and macOS

<details>
<summary>The same steps without the .bat files</summary>

```bash
CALICO=https://raw.githubusercontent.com/projectcalico/calico/v3.32.2/manifests
export INFLUX_TOKEN=super-secret-token

# Phase 1
kind create cluster --name ips-cluster --config phase1_env_setup/kind-config.yaml
kubectl apply --server-side -f $CALICO/operator-crds.yaml
kubectl apply --server-side -f $CALICO/tigera-operator.yaml
kubectl wait --for=condition=Established crd/installations.operator.tigera.io --timeout=60s
kubectl apply -f phase1_env_setup/custom-resources.yaml
kubectl wait --for=condition=Ready nodes --all --timeout=600s
kubectl apply -f phase1_env_setup/metrics-server.yaml
kubectl create namespace ips-security

# Phase 2
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo add influxdata https://helm.influxdata.com/
helm repo update
helm install falco falcosecurity/falco --namespace ips-security \
  --set driver.kind=modern_ebpf \
  --set falcosidekick.enabled=true \
  --set falcosidekick.config.influxdb.hostport=http://my-influxdb-influxdb2.ips-security.svc.cluster.local:80 \
  --set falcosidekick.config.influxdb.database=falco \
  --set falcosidekick.config.influxdb.organization=ips-project \
  --set falcosidekick.config.influxdb.token=$INFLUX_TOKEN
kubectl apply -f phase2_monitoring/falco-rbac.yaml

# Phase 3
helm install my-influxdb influxdata/influxdb2 --namespace ips-security \
  --set adminUser.organization=ips-project \
  --set adminUser.bucket=falco \
  --set adminUser.password=adminpassword123 \
  --set adminUser.token=$INFLUX_TOKEN

# Test pod and attack
kubectl apply -f test_environment/victim.yaml
for i in $(seq 30); do kubectl exec -n test-workload victim-app -- cat /etc/shadow; done

# Dashboard (from phase6_inference_engine)
streamlit run admin_ui.py
```

</details>

## Collect your own training data

With the port-forward running, this saves the last hour of alerts and turns them into 10-event sequences:

```bat
python phase4_extraction\build_dataset.py
python phase5_engineering\esn_formatter.py
copy phase5_engineering\kubernetes_esn_training_data.csv phase6_inference_engine\
cd phase6_inference_engine
python run_ips_engine.py
```

The last command scores those sequences offline and quarantines nothing.

`phase5_engineering/esn_unified_system_call_training.py` trains on the AWSCTD or ADFA-LD system-call
datasets, placed under `phase5_engineering/dataset/` (run it from `phase5_engineering`; it also needs
`pip install optuna`). See [Known issues](#known-issues-read-first): the daemon cannot load its output yet.

---

## Project Structure

```
adaptive-ips-kubernetes-esn/
├── phase1_env_setup/
│   ├── 01_setup_namespace.bat       # Cluster + namespace creation
│   ├── kind-config.yaml             # Kind cluster configuration
│   ├── custom-resources.yaml        # Calico CNI resources
│   └── metrics-server.yaml          # Kubernetes Metrics Server
│
├── phase2_monitoring/
│   ├── 02_deploy_falco.bat          # Falco + Falcosidekick deployment
│   └── falco-rbac.yaml              # RBAC for quarantine permissions
│
├── phase3_database/
│   └── 03_deploy_influxdb.bat       # InfluxDB deployment
│
├── phase4_extraction/
│   ├── build_dataset.py             # InfluxDB → raw_features.csv
│   └── fetch_alerts.py              # Alert fetching utility
│
├── phase5_engineering/
│   ├── esn_formatter.py             # raw_features.csv → ESN training data
│   └── esn_unified_system_call_training.py  # ESN model training
│
├── phase6_inference_engine/
│   ├── ips_daemon.py                # Real-time IPS daemon (main entry point)
│   ├── run_ips_engine.py            # Batch/offline inference tester
│   ├── decider.py                   # Pod quarantine + NetworkPolicy manager
│   ├── ip_blacklist_manager.py      # IP blacklisting engine
│   ├── policy_generator.py          # NetworkPolicy YAML generator
│   ├── admin_ui.py                  # Streamlit dashboard (view-only)
│   ├── run_admin_ui.bat             # Starts the dashboard
│   └── network_policies/            # Generated quarantine policies
│
├── test_environment/
│   ├── setup_victim.bat             # Deploy a test victim pod
│   └── victim.yaml                  # The victim pod
│
├── requirements.txt
├── .gitignore
└── README.md
```

## Key Technologies

- **Echo State Network (ESN)** — Recurrent neural network with a fixed random reservoir, trained on system-call sequences (AWSCTD) to classify normal vs. anomalous behavior
- **PyTorch** — ESN model implementation (reservoir + trainable output layer)
- **Falco** — eBPF-based runtime security monitor that detects syscall-level threats
- **Calico** — CNI plugin that enforces Kubernetes NetworkPolicies for pod isolation
- **InfluxDB** — Time-series database storing Falco alerts with nanosecond precision
- **Kubernetes Python Client** — Programmatic pod labeling, NetworkPolicy creation, and container-to-pod resolution

## How the Quarantine Works

1. **Falco** detects suspicious syscalls (e.g., reading `/etc/shadow`) and sends alerts to **InfluxDB** via Falcosidekick
2. The **IPS Daemon** polls InfluxDB, groups events by `container.id`, and resolves the owning pod via the Kubernetes API
3. When 10 events accumulate for a container, they are fed through the **ESN model** as a feature sequence
4. If the model's anomaly confidence exceeds the threshold, the **Decider** triggers:
   - Pod labeled `security-status=compromised`
   - A deny-all **NetworkPolicy** applied (blocks ingress + egress)
   - Pod IP added to the **blacklist** file, with matching firewall rules written to disk (not applied)
5. Infrastructure pods (Falco, Calico, CoreDNS, etc.) are **safe-listed** and never quarantined

## Model Details

| Parameter | Value |
|-----------|-------|
| Architecture | Echo State Network (Reservoir Computing) |
| Input Features | 5 per timestep (rule_id, time_since_start, time_diff, syscall_freq, event_count) |
| Sequence Length | 10 events |
| Reservoir Size | 300 neurons |
| Output | Binary classification (Normal / Anomaly) |
| Threshold | 0.25 (saved in model metadata) |

## License

This project was developed as a cybersecurity research project demonstrating AI-driven intrusion prevention in Kubernetes environments.
