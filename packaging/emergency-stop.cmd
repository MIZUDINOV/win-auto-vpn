@echo off
chcp 65001 >nul
set "SELF=%~f0"
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
echo Останавливаю службу. Адаптер, маршруты и блокировка исчезнут вместе с ней.
taskkill /f /im vpn-service.exe
netsh advfirewall firewall delete rule name="VPN Service: direct TCP"
netsh advfirewall firewall delete rule name="VPN Service: direct UDP"
echo.
echo Готово. Если интернета нет, перезагрузите компьютер.
pause
