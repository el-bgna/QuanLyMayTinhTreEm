@echo off
chcp 65001 >nul
setlocal EnableExtensions

set "AGENT_DIR=%~dp0"
if "%AGENT_DIR:~-1%"=="\" set "AGENT_DIR=%AGENT_DIR:~0,-1%"

if "%~1"=="" (
    set "SERVER_URL=%OGK_SERVER_URL%"
) else (
    set "SERVER_URL=%~1"
)
if "%SERVER_URL%"=="" set "SERVER_URL=http://192.168.1.146:8000"

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '\"%SERVER_URL%\"' -Verb RunAs"
    exit /b
)

cd /d "%AGENT_DIR%"

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Khong tim thay python trong PATH.
    pause
    exit /b 1
)

set "HAS_TOKEN=0"
if exist "%AGENT_DIR%\config.json" (
    findstr /C:"device_token" "%AGENT_DIR%\config.json" >nul 2>&1
    if %errorlevel% equ 0 set "HAS_TOKEN=1"
)

if "%HAS_TOKEN%"=="1" goto :run_existing

:enroll
set "ENROLL_CODE="
set /p "ENROLL_CODE=Nhap ma ghep doi 8 ky tu: "
for /f "tokens=* delims= " %%A in ("%ENROLL_CODE%") do set "ENROLL_CODE=%%A"
if "%ENROLL_CODE%"=="" (
    echo [!] Chua nhap ma ghep doi.
    pause
    exit /b 1
)
start "OGK-Agent" cmd /k "cd /d ""%AGENT_DIR%"" && python agent.py --server ""%SERVER_URL%"" --enroll-code ""%ENROLL_CODE%"" --interval 3"
goto :start_tray

:run_existing
start "OGK-Agent" cmd /k "cd /d ""%AGENT_DIR%"" && python agent.py --server ""%SERVER_URL%"" --interval 3"

:start_tray
timeout /t 2 /nobreak >nul
where pythonw.exe >nul 2>&1
if %errorlevel% equ 0 (
    start "" pythonw.exe "%AGENT_DIR%\tray_ui.py"
) else (
    start "" python "%AGENT_DIR%\tray_ui.py"
)
exit /b 0
