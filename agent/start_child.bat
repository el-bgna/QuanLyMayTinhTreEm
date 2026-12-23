@echo off
chcp 65001 >nul
set "AGENT_DIR=%~dp0"
if "%AGENT_DIR:~-1%"=="\" set "AGENT_DIR=%AGENT_DIR:~0,-1%"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%AGENT_DIR%"

if exist "%AGENT_DIR%\config.json" goto :run_existing

:enroll
set "SERVER_URL=%OGK_SERVER_URL%"
if "%SERVER_URL%"=="" set /p "SERVER_URL=Dia chi server (Enter = http://127.0.0.1:8000): "
if "%SERVER_URL%"=="" set "SERVER_URL=http://127.0.0.1:8000"
set "ENROLL_CODE="
set /p "ENROLL_CODE=Nhap ma ghep doi 8 ky tu: "
for /f "tokens=* delims= " %%A in ("%ENROLL_CODE%") do set "ENROLL_CODE=%%A"
if "%ENROLL_CODE%"=="" (
    echo [!] Chua nhap ma ghep doi.
    pause
    exit /b 1
)
start "OGK-Agent" cmd /k "cd /d ""%AGENT_DIR%"" && python agent.py --server %SERVER_URL% --enroll-code %ENROLL_CODE% --interval 3"
goto :start_tray

:run_existing
start "OGK-Agent" cmd /k "cd /d ""%AGENT_DIR%"" && python agent.py --interval 3"

:start_tray
timeout /t 2 /nobreak >nul
start "" pythonw.exe "%AGENT_DIR%\tray_ui.py"
