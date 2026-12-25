@echo off
cd /d "%~dp0"
echo Deploying the test victim pod...
kubectl apply -f victim.yaml
kubectl wait --for=condition=Ready pod/victim-app -n test-workload --timeout=120s
echo.
echo   Attack it from a Command Prompt with:
echo     FOR /L %%i IN (1,1,30) DO kubectl exec -n test-workload victim-app -- cat /etc/shadow
pause
