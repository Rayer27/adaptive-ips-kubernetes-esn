@echo off
cd /d "%~dp0"
echo ===================================================
echo   [Phase 2] Deploy Falco Runtime Security Monitor
echo ===================================================
echo.

echo [1/3] Adding Falco Helm repository...
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update

echo.
set /p INFLUX_TOKEN="Enter the InfluxDB Token (or press enter for default 'super-secret-token'): "
if "%INFLUX_TOKEN%"=="" set INFLUX_TOKEN=super-secret-token

echo.
echo [2/3] Deploying Falco with eBPF driver + Falcosidekick...
helm install falco falcosecurity/falco --namespace ips-security ^
  --set driver.kind=modern_ebpf ^
  --set falcosidekick.enabled=true ^
  --set "falcosidekick.config.influxdb.hostport=http://my-influxdb-influxdb2.ips-security.svc.cluster.local:80" ^
  --set falcosidekick.config.influxdb.database=falco ^
  --set falcosidekick.config.influxdb.organization=ips-project ^
  --set "falcosidekick.config.influxdb.token=%INFLUX_TOKEN%"

echo.
echo [3/3] Applying RBAC permissions for quarantine actions...
kubectl apply -f falco-rbac.yaml

echo.
echo ===================================================
echo   Phase 2 Complete! Falco is monitoring your cluster.
echo   Verify with: kubectl get pods -n ips-security
echo ===================================================
pause
