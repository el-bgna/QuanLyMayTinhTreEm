@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop_server.ps1"
timeout /t 4 >nul
