@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "SRC=%~dp0"
set "DST=%ProgramFiles%\OGK\agent"

sc query OGKAgent >nul 2>&1 && (net stop OGKAgent >nul 2>&1)
rem Chep vao Program Files de tai khoan tre khong sua duoc code chay quyen SYSTEM
robocopy "%SRC%." "%DST%" /E /XD __pycache__ /XF config.json dns_backup_*.json agent.log >nul
if %errorlevel% geq 8 goto :fail
if not exist "%DST%\config.json" if exist "%SRC%config.json" copy "%SRC%config.json" "%DST%\" >nul
cd /d "%DST%"

if not exist server_cert.pem (
    echo Thieu agent\server_cert.pem. Chay start_server.bat tren may server roi chep lai thu muc agent.
    goto :fail
)

set "PY="
for /f "delims=" %%i in ('py -3 -c "import sys;print(sys.executable)" 2^>nul') do set "PY=%%i"
if not defined PY for /f "delims=" %%i in ('python -c "import sys;print(sys.executable)" 2^>nul') do set "PY=%%i"
if not defined PY (
    echo Khong tim thay Python. Hay cai Python 3.10+ tu python.org, chon "Install for all users".
    goto :fail
)
for %%i in ("%PY%") do set "PYW=%%~dpipythonw.exe"

"%PY%" -m pip install -r requirements.txt || goto :fail

findstr /c:"refresh_token" config.json >nul 2>&1 && goto :install
if exist config.json del config.json
set /p "SERVER_URL=Dia chi server (vd https://192.168.56.1:8000): "
set /p "ENROLL_CODE=Ma ghep doi 8 ky tu: "
"%PY%" agent.py --server %SERVER_URL% --enroll-code %ENROLL_CODE% --enroll-only || goto :fail

:install
sc query OGKAgent >nul 2>&1 && ("%PY%" agent_service.py remove)
"%PY%" agent_service.py --startup delayed install || goto :fail
sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/30000 >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v OGKTray /t REG_SZ /d "\"%PYW%\" \"%DST%\tray_ui.py\"" /f >nul
net start OGKAgent || goto :fail
echo.
echo Da cai xong. Tray se hien sau khoang 10 giay. Log: %DST%\agent.log
pause
exit /b 0

:fail
echo.
echo [!] Cai dat that bai, xem thong bao o tren.
pause
exit /b 1
