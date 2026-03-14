@echo off
echo ===================================================
echo   [Phase 3] Deploy InfluxDB Time-Series Database
echo ===================================================
echo.

echo [1/4] Adding InfluxData Helm repository...
helm repo add influxdata https://helm.influxdata.com/
helm repo update

echo.
set /p ADMIN_PASSWORD="Enter the Admin Password (or press enter for default 'adminpassword123'): "
if "%ADMIN_PASSWORD%"=="" set ADMIN_PASSWORD=adminpassword123

set /p INFLUX_TOKEN="Enter the InfluxDB Token (or press enter for default 'super-secret-token'): "
if "%INFLUX_TOKEN%"=="" set INFLUX_TOKEN=super-secret-token

echo.
echo [2/4] Deploying InfluxDB to ips-security namespace...
helm install my-influxdb influxdata/influxdb2 --namespace ips-security ^
  --set adminUser.password="%ADMIN_PASSWORD%"

echo.
echo [3/4] Waiting for InfluxDB pod to be ready...
kubectl wait --for=condition=Ready pod -l app.kubernetes.io/name=influxdb2 -n ips-security --timeout=120s

echo.
echo [4/4] Provisioning InfluxDB automatically...
for /f "tokens=*" %%i in ('kubectl get pod -l app.kubernetes.io/name=influxdb2 -n ips-security -o jsonpath^="{.items[0].metadata.name}"') do set INFLUX_POD=%%i
kubectl exec -it %INFLUX_POD% -n ips-security -- influx setup --bucket falco --org ips-project --username admin --password "%ADMIN_PASSWORD%" --token "%INFLUX_TOKEN%" --force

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
