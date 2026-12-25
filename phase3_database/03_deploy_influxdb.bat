@echo off
echo ===================================================
echo   [Phase 3] Deploy InfluxDB Time-Series Database
echo ===================================================
echo.

echo [1/3] Adding InfluxData Helm repository...
helm repo add influxdata https://helm.influxdata.com/
helm repo update

echo.
set /p ADMIN_PASSWORD="Enter the Admin Password (or press enter for default 'adminpassword123'): "
if "%ADMIN_PASSWORD%"=="" set ADMIN_PASSWORD=adminpassword123

set /p INFLUX_TOKEN="Enter the InfluxDB Token (or press enter for default 'super-secret-token'): "
if "%INFLUX_TOKEN%"=="" set INFLUX_TOKEN=super-secret-token

echo.
echo [2/3] Deploying InfluxDB to ips-security namespace...
helm install my-influxdb influxdata/influxdb2 --namespace ips-security ^
  --set adminUser.organization=ips-project ^
  --set adminUser.bucket=falco ^
  --set "adminUser.password=%ADMIN_PASSWORD%" ^
  --set "adminUser.token=%INFLUX_TOKEN%"

echo.
echo [3/3] Waiting for InfluxDB pod to be ready...
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=influxdb2 -n ips-security --timeout=300s

echo.
echo ===================================================
echo   Phase 3 Complete! InfluxDB is running and provisioned.
echo.
echo   To access the InfluxDB UI, run in a separate terminal:
echo     kubectl port-forward svc/my-influxdb-influxdb2 8086:80 -n ips-security
echo   Then open: http://localhost:8086
echo   (Login: admin / %ADMIN_PASSWORD%)
echo ===================================================
pause
