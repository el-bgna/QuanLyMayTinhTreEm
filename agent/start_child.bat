@echo off
chcp 65001 >nul
set "AGENT_DIR=%~dp0"
if "%AGENT_DIR:~-1%"=="\" set "AGENT_DIR=%AGENT_DIR:~0,-1%"
if "%OGK_SERVER_URL%"=="" (set "SERVER_URL=http://192.168.2.10:8000") else (set "SERVER_URL=%OGK_SERVER_URL%")

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%AGENT_DIR%"

if exist "%AGENT_DIR%\config.json" goto :run_existing

:enroll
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
start "OGK-Agent" cmd /k "cd /d ""%AGENT_DIR%"" && python agent.py --server %SERVER_URL% --interval 3"

:start_tray
timeout /t 2 /nobreak >nul
start "" pythonw.exe "%AGENT_DIR%\tray_ui.py"
