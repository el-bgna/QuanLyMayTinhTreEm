@echo off
chcp 65001 >nul
set "AGENT_DIR=C:\Users\Liberious_virtual\Documents\QuanLyMayTinhTreEm-main\agent"
set "SERVER_URL=http://192.168.1.28:8000"

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%AGENT_DIR%"

if not exist "%AGENT_DIR%\config.json" (
    set /p ENROLL_CODE="Nhap ma ghep doi 8 ky tu: "
    start "OGK-Agent" cmd /k "python agent.py --server %SERVER_URL% --enroll-code %ENROLL_CODE% --interval 3"
) else (
    start "OGK-Agent" cmd /k "python agent.py --server %SERVER_URL% --interval 3"
)

timeout /t 2 /nobreak >nul
start "" pythonw.exe "%AGENT_DIR%\tray_ui.py"
