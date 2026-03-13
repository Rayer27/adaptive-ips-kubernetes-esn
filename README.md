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

## Quick Start

### Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/)
- [Kind](https://kind.sigs.k8s.io/) (Kubernetes in Docker)
- [Helm](https://helm.sh/)
- [kubectl](https://kubernetes.io/docs/tasks/tools/)
- Python 3.10+

### 1. Deploy the Infrastructure

Run each script in order from the project root:

```bash
# Phase 1: Create cluster and namespace
cd phase1_env_setup && 01_setup_namespace.bat

# Phase 2: Deploy Falco monitoring
cd phase2_monitoring && 02_deploy_falco.bat

# Phase 3: Deploy InfluxDB
cd phase3_database && 03_deploy_influxdb.bat
```

### 2. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 3. Collect Training Data

```bash
# Start InfluxDB port-forward (separate terminal)
kubectl port-forward svc/my-influxdb-influxdb2 8086:80 -n ips-security

# Extract raw alerts from InfluxDB
cd phase4_extraction
python build_dataset.py

# Convert to ESN training format
cd ../phase5_engineering
python esn_formatter.py
```

### 4. Train the Model (Optional)

The pre-trained `esn_model.pkl` is available in [GitHub Releases](../../releases). To train from scratch:

```bash
cd phase5_engineering
python esn_unified_system_call_training.py
```

### 5. Download the Pre-Trained Model

Download `esn_model.pkl` from the [Releases page](https://github.com/Meru143/adaptive-ips-kubernetes-esn/releases) and place it in the `phase6_inference_engine/` directory:

```
phase6_inference_engine/
├── esn_model.pkl    <-- place here
├── ips_daemon.py
├── decider.py
└── ...
```

### 6. Run the IPS Daemon

```bash
cd phase6_inference_engine
python ips_daemon.py
```

The daemon will:
- Poll InfluxDB every 5 seconds for new Falco alerts
- Buffer events per container and resolve pod names via the Kubernetes API
- Run ESN inference on sliding windows of 10 events
- Automatically quarantine anomalous pods (NetworkPolicy + IP blacklist)
- Skip infrastructure pods (Falco, Calico, CoreDNS, etc.)

### 7. Test with a Victim Pod

```bash
cd test_environment
setup_victim.bat
```

Then launch attacks:

```bash
# Read sensitive files (triggers Falco alerts)
FOR /L %i IN (1,1,30) DO kubectl exec -n test-workload victim-app -- sh -c "cat /etc/shadow"
```

Verify quarantine:

```bash
kubectl get networkpolicies -n test-workload
kubectl get pod victim-app -n test-workload --show-labels
kubectl exec -n test-workload victim-app -- ping -c 1 8.8.8.8
# Expected: 100% packet loss (pod is isolated)
```

## Project Structure

```
adaptive_ips_kubernetes_esn/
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
│   └── network_policies/            # Generated quarantine policies
│
├── test_environment/
│   └── setup_victim.bat             # Deploy a test victim pod
│
├── documentation_and_training/      # Training notebooks and docs
├── requirements.txt
├── .gitignore
└── README.md
```

## Key Technologies

- **Echo State Network (ESN)** — Recurrent neural network with a fixed random reservoir, trained on sequences of Falco alert IDs to classify normal vs. anomalous behavior
- **PyTorch** — ESN model implementation (reservoir + trainable output layer)
- **Falco** — eBPF-based runtime security monitor that detects syscall-level threats
- **Calico** — CNI plugin that enforces Kubernetes NetworkPolicies for pod isolation
- **InfluxDB** — Time-series database storing Falco alerts with nanosecond precision
- **Kubernetes Python Client** — Programmatic pod labeling, NetworkPolicy creation, and container-to-pod resolution

## How the ESN Quarantine Works

1. **Falco** detects suspicious syscalls (e.g., reading `/etc/shadow`) and sends alerts to **InfluxDB** via Falcosidekick
2. The **IPS Daemon** polls InfluxDB, groups events by `container.id`, and resolves the owning pod via the Kubernetes API
3. When 10 events accumulate for a container, they are fed through the **ESN model** as a feature sequence
4. If the model's anomaly confidence exceeds the threshold, the **Decider** triggers:
   - Pod labeled `security-status=compromised`
   - A deny-all **NetworkPolicy** applied (blocks ingress + egress)
   - Source IP added to the **blacklist**
5. Infrastructure pods (Falco, Calico, CoreDNS, etc.) are **safe-listed** and never quarantined

## Model Details

| Parameter | Value |
|-----------|-------|
| Architecture | Echo State Network (Reservoir Computing) |
| Input Features | 5 per timestep (rule_id, time_since_start, time_diff, syscall_freq, event_count) |
| Sequence Length | 10 events |
| Reservoir Size | Configurable (saved in model metadata) |
| Output | Binary classification (Normal / Anomaly) |
| Threshold | Optimized during training (saved in model metadata) |

## License

This project was developed as a cybersecurity research project demonstrating AI-driven intrusion prevention in Kubernetes environments.
