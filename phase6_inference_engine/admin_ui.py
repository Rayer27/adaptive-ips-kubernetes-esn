#!/usr/bin/env python3
"""
View-only Admin UI for Adaptive IPS.

Shows:
- Kubernetes pod status table
- Quarantine summary from runtime JSON
- Recent IPS logs from pod_quarantine.log

security_status column merges:
- Live Kubernetes label security-status
- Latest matching entry from quarantine_status.json (IPS daemon / decider)
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import streamlit as st
from kubernetes import client, config


BASE_DIR = Path(__file__).resolve().parent
LOG_PATH = BASE_DIR / "pod_quarantine.log"
STATUS_PATH = BASE_DIR / "quarantine_status.json"


def _load_kube_client() -> client.CoreV1Api | None:
    """Create a CoreV1Api client from in-cluster or local kubeconfig."""
    try:
        try:
            config.load_incluster_config()
        except Exception:
            config.load_kube_config()
        return client.CoreV1Api()
    except Exception:
        return None


def _pod_age(created_at) -> str:
    if created_at is None:
        return "unknown"
    now = datetime.now(timezone.utc)
    delta = now - created_at
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def normalize_quarantine_entries(raw: Any) -> List[Dict[str, Any]]:
    """quarantine_status.json is a list of events; support list/dict for robustness."""
    if raw is None:
        return []
    if isinstance(raw, list):
        return [x for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict):
        if "pod_name" in raw or "namespace" in raw:
            return [raw]
        return [v for v in raw.values() if isinstance(v, dict)]
    return []


def latest_entry_per_pod(entries: List[Dict[str, Any]]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Keep newest record per (namespace, pod_name) by ISO timestamp string."""
    latest: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for e in entries:
        ns = str(e.get("namespace") or "").strip()
        pn = str(e.get("pod_name") or "").strip()
        if not ns or not pn:
            continue
        key = (ns, pn)
        ts = str(e.get("timestamp") or "")
        prev = latest.get(key)
        if prev is None or ts >= str(prev.get("timestamp") or ""):
            latest[key] = e
    return latest


def effective_security_status(k8s_label: str, ips_entry: Optional[Dict[str, Any]]) -> str:
    """Merge K8s label with IPS file so UI matches reality even if API lags."""
    kl = (k8s_label or "normal").strip().lower()
    if kl == "compromised":
        return "compromised"
    if not ips_entry:
        return kl if kl else "normal"
    actions = set(ips_entry.get("actions_taken") or [])
    st = str(ips_entry.get("status", "")).lower()
    if "pod_labeled" in actions:
        return "compromised"
    if st == "blocked" and "network_policy_created" in actions:
        return "isolated (IPS policy)"
    if st == "blocked":
        return "blocked (IPS)"
    return kl if kl else "normal"


def fetch_pods() -> Tuple[pd.DataFrame, str | None]:
    api = _load_kube_client()
    if api is None:
        return pd.DataFrame(), "Could not load Kubernetes config."

    try:
        pods = api.list_pod_for_all_namespaces(watch=False).items
    except Exception as exc:
        return pd.DataFrame(), f"Kubernetes API error: {exc}"

    rows: List[Dict[str, str]] = []
    for pod in pods:
        labels = pod.metadata.labels or {}
        rows.append(
            {
                "namespace": pod.metadata.namespace,
                "pod_name": pod.metadata.name,
                "phase": pod.status.phase or "Unknown",
                "pod_ip": pod.status.pod_ip or "-",
                "k8s_security_status": labels.get("security-status", "normal"),
                "node_name": pod.spec.node_name or "-",
                "age": _pod_age(pod.metadata.creation_timestamp),
            }
        )

    df = pd.DataFrame(rows)
    if not df.empty:
        df = df.sort_values(by=["namespace", "pod_name"]).reset_index(drop=True)
    return df, None


def read_status_json() -> Tuple[Any, str | None]:
    if not STATUS_PATH.exists():
        return None, f"Status file not found: {STATUS_PATH.name}"
    try:
        return json.loads(STATUS_PATH.read_text(encoding="utf-8")), None
    except Exception as exc:
        return None, f"Could not parse {STATUS_PATH.name}: {exc}"


def read_log_tail(lines: int) -> Tuple[List[str], str | None]:
    if not LOG_PATH.exists():
        return [], f"Log file not found: {LOG_PATH.name}"
    try:
        content = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
        return content[-lines:], None
    except Exception as exc:
        return [], f"Could not read {LOG_PATH.name}: {exc}"


def classify_level(line: str) -> str:
    u = line.upper()
    if "ERROR" in u or "FAILED" in u:
        return "ERROR"
    if "WARNING" in u:
        return "WARNING"
    return "INFO"


def render_log_line(line: str) -> None:
    level = classify_level(line)
    if level == "ERROR":
        st.error(line, icon=":material/error:")
    elif level == "WARNING":
        st.warning(line, icon=":material/warning:")
    else:
        st.text(line)


def main() -> None:
    st.set_page_config(page_title="Adaptive IPS Admin UI", layout="wide")
    st.title("Adaptive IPS Admin Dashboard")
    st.caption("View-only dashboard for pod status and IPS logs")

    with st.sidebar:
        st.header("Controls")
        auto_refresh = st.toggle("Auto refresh", value=True)
        refresh_seconds = st.select_slider(
            "Refresh interval (seconds)", options=[5, 10, 15, 30], value=10
        )
        log_lines = st.slider("Log lines to show", min_value=20, max_value=300, value=80, step=20)
        if st.button("Refresh now"):
            st.rerun()

    pods_df, pod_err = fetch_pods()
    status_obj, status_err = read_status_json()
    log_tail, log_err = read_log_tail(log_lines)

    entries = normalize_quarantine_entries(status_obj)
    latest_ips = latest_entry_per_pod(entries)

    if not pods_df.empty:
        def _eff(row: pd.Series) -> str:
            key = (str(row["namespace"]), str(row["pod_name"]))
            return effective_security_status(str(row["k8s_security_status"]), latest_ips.get(key))

        pods_df["security_status"] = pods_df.apply(_eff, axis=1)

    if pod_err:
        st.warning(pod_err)
    if status_err:
        st.info(status_err)
    if log_err:
        st.info(log_err)

    compromised = 0
    if not pods_df.empty and "security_status" in pods_df.columns:
        compromised = int((pods_df["security_status"] == "compromised").sum())

    blocked_count = sum(
        1
        for e in entries
        if str(e.get("status", "")).lower() in {"blocked", "quarantined"}
    )

    c1, c2, c3 = st.columns(3)
    c1.metric("Total Pods", 0 if pods_df.empty else len(pods_df))
    c2.metric("Compromised (K8s label or IPS)", compromised)
    c3.metric("Blocked/Quarantined events (IPS log)", blocked_count)

    st.subheader("Pod Status")
    st.caption(
        "Columns **k8s_security_status** = live cluster label; **security_status** = merged with "
        "latest `quarantine_status.json` for that pod (so victims show as compromised even if the UI "
        "kubeconfig differed earlier or labels lagged)."
    )
    if pods_df.empty:
        st.write("No pod data available.")
    else:
        namespaces = sorted(pods_df["namespace"].dropna().unique().tolist())
        namespace_filter = st.multiselect("Filter namespaces", options=namespaces, default=namespaces)

        statuses = sorted(pods_df["security_status"].dropna().unique().tolist())
        status_filter = st.multiselect("Filter security_status (merged)", options=statuses, default=statuses)

        display_cols = [
            "namespace",
            "pod_name",
            "security_status",
            "k8s_security_status",
            "phase",
            "pod_ip",
            "node_name",
            "age",
        ]
        filtered = pods_df[pods_df["namespace"].isin(namespace_filter)]
        filtered = filtered[filtered["security_status"].isin(status_filter)]
        st.dataframe(
            filtered[display_cols],
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Recent Security Events")
    if not log_tail:
        st.write("No log lines available.")
    else:
        for line in log_tail:
            render_log_line(line)

    st.subheader("Quarantine Status Snapshot")
    if status_obj is not None and status_obj != []:
        st.json(status_obj, expanded=False)
    else:
        st.write("No quarantine status data available.")

    if auto_refresh:
        time.sleep(refresh_seconds)
        st.rerun()


if __name__ == "__main__":
    main()
