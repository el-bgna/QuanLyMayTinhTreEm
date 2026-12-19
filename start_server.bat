@echo off
chcp 65001 >nul
cd /d "%~dp0"

set OGK_SERVER_URL=http://127.0.0.1:8000

start "OGK-Server (8000)" cmd /k "cd /d ""%~dp0"" && uvicorn server.main:app --host 0.0.0.0 --port 8000"
timeout /t 2 /nobreak >nul
start "OGK-Dashboard (8001)" cmd /k "cd /d ""%~dp0"" && uvicorn dashboard.dashboard_app:app --host 0.0.0.0 --port 8001"
timeout /t 2 /nobreak >nul

start "" "http://127.0.0.1:8001/dashboard"
