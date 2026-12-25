@echo off
setlocal
cd /d "%~dp0"
set CALICO_VERSION=v3.32.2
set CALICO_URL=https://raw.githubusercontent.com/projectcalico/calico/%CALICO_VERSION%/manifests

echo ===================================================
echo   [Phase 1] Kubernetes Cluster and Namespace Setup
echo ===================================================
echo.

echo [1/5] Creating Kind cluster (skip if already running)...
kind get clusters 2>nul | findstr /b "ips-cluster" >nul
if not errorlevel 1 (
    echo        Cluster already exists, skipping.
) else (
    kind create cluster --name ips-cluster --config kind-config.yaml
    if errorlevel 1 goto :failed
)

echo.
echo [2/5] Installing the Calico operator (%CALICO_VERSION%)...
kubectl apply --server-side -f %CALICO_URL%/operator-crds.yaml
if errorlevel 1 goto :failed
kubectl apply --server-side -f %CALICO_URL%/tigera-operator.yaml
if errorlevel 1 goto :failed
kubectl wait --for=condition=Established crd/installations.operator.tigera.io --timeout=60s
if errorlevel 1 goto :failed

echo.
echo [3/5] Applying Calico CNI (NetworkPolicy enforcement)...
kubectl apply -f custom-resources.yaml
if errorlevel 1 goto :failed
echo        Waiting for the nodes to become Ready (a few minutes the first time)...
kubectl wait --for=condition=Ready nodes --all --timeout=600s
if errorlevel 1 goto :failed

echo.
echo [4/5] Installing Metrics Server...
kubectl apply -f metrics-server.yaml

echo.
echo [5/5] Creating IPS Security namespace...
kubectl create namespace ips-security 2>nul || echo        Namespace already exists, skipping.

echo.
echo ===================================================
echo   Phase 1 Complete! Cluster is ready.
echo ===================================================
pause
exit /b 0

:failed
echo.
echo   Phase 1 FAILED. See the error above. Is Docker Desktop running?
pause
exit /b 1
