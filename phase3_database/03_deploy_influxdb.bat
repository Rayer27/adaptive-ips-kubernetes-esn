@echo off
echo ===================================================
echo   [Phase 3] Deploy InfluxDB Time-Series Database
echo ===================================================
echo.

echo [1/3] Adding InfluxData Helm repository...
helm repo add influxdata https://helm.influxdata.com/
helm repo update

echo.
echo [2/3] Deploying InfluxDB to ips-security namespace...
helm install my-influxdb influxdata/influxdb2 --namespace ips-security

echo.
echo [3/3] Waiting for InfluxDB pod to be ready...
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=influxdb2 -n ips-security --timeout=120s

echo.
echo ===================================================
echo   Phase 3 Complete! InfluxDB is running.
echo.
echo   To access the InfluxDB UI, run in a separate terminal:
echo     kubectl port-forward svc/my-influxdb-influxdb2 8086:80 -n ips-security
echo   Then open: http://localhost:8086
echo ===================================================
pause
