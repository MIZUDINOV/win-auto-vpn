@echo off
chcp 65001 >nul
set "SELF=%~f0"
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title VPN service
echo Перед запуском выключите другие VPN.
echo Пока вы не нажмёте «Подключить» в окне программы, сеть не меняется.
echo.
pause
echo.
echo Служба работает. Откройте vpn-ui.exe, это окно не закрывайте.
echo Чтобы остановить: отключите VPN в программе, затем нажмите здесь Ctrl+C.
echo Журнал: service.log
set NO_COLOR=1
vpn-service.exe --allow-network-changes > service.log 2>&1
echo.
echo Служба остановлена. Последние строки журнала:
powershell -NoProfile -Command "Get-Content service.log -Tail 5 -Encoding UTF8"
pause
