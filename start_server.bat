@echo off
chcp 65001 >nul
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" py -3 -m venv .venv
if not exist ".venv\Scripts\python.exe" (
    echo Khong tao duoc moi truong. Hay cai Python 3.11+ tu python.org
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r server\requirements.txt
if errorlevel 1 (
    echo Cai thu vien that bai. Kiem tra ket noi mang roi chay lai.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m server.tls_setup
if errorlevel 1 (
    echo Khong tao duoc chung chi TLS.
    pause
    exit /b 1
)

set OGK_SERVER_URL=https://127.0.0.1:8000
set "TLS=--ssl-keyfile server\certs\server_key.pem --ssl-certfile server\certs\server_cert.pem"

start "OGK-Server (8000)" cmd /k ".venv\Scripts\python.exe -m uvicorn server.main:app --host 0.0.0.0 --port 8000 --reload %TLS%"
timeout /t 2 /nobreak >nul
start "OGK-Dashboard (8001)" cmd /k ".venv\Scripts\python.exe -m uvicorn dashboard.dashboard_app:app --host 0.0.0.0 --port 8001 --reload %TLS%"
timeout /t 2 /nobreak >nul

start "" "https://127.0.0.1:8001/dashboard"
