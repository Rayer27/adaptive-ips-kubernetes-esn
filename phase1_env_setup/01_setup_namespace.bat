@echo off
echo ===================================================
echo   [Phase 1] Kubernetes Cluster and Namespace Setup
echo ===================================================
echo.

echo [1/4] Creating Kind cluster (skip if already running)...
kind create cluster --name ips-cluster --config kind-config.yaml 2>nul || echo        Cluster already exists, skipping.

echo.
echo [2/4] Applying Calico CNI (NetworkPolicy enforcement)...
kubectl apply -f custom-resources.yaml

echo.
echo [3/4] Installing Metrics Server...
kubectl apply -f metrics-server.yaml

echo.
echo [4/4] Creating IPS Security namespace...
kubectl create namespace ips-security 2>nul || echo        Namespace already exists, skipping.

echo.
echo ===================================================
echo   Phase 1 Complete! Cluster is ready.
echo ===================================================
pause
