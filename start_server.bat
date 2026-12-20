@echo off
chcp 65001 >nul
cd /d "%~dp0"

set "OGK_SERVER_URL=http://0.0.0.0:8000"

where uvicorn >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Khong tim thay uvicorn trong PATH.
    pause
    exit /b 1
)

start "OGK-Server (8000)" cmd /k "cd /d ""%~dp0"" && uvicorn server.main:app --host 0.0.0.0 --port 8000 --reload"
timeout /t 2 /nobreak >nul
start "OGK-Dashboard (8001)" cmd /k "cd /d ""%~dp0"" && uvicorn dashboard.dashboard_app:app --host 127.0.0.1 --port 8001 --reload"
timeout /t 2 /nobreak >nul

start "" "http://127.0.0.1:8001/dashboard"
exit /b 0
