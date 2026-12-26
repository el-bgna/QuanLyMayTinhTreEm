@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "SRC=%~dp0"
set "DST=%ProgramFiles%\OGK\agent"

sc query OGKAgent >nul 2>&1 && (net stop OGKAgent >nul 2>&1)
rem Tat bieu tuong cua ban cu, neu khong ban moi khong mo duoc va agent tuong la mat bieu tuong
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe'\" | Where-Object { $_.CommandLine -like '*tray_ui.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >nul 2>&1
rem Chep vao Program Files de tai khoan tre khong sua duoc code chay quyen SYSTEM
robocopy "%SRC%." "%DST%" /E /XD __pycache__ /XD data /XF config.json dns_backup_*.json agent.log >nul
if %errorlevel% geq 8 goto :fail
rem ACL: chi SYSTEM va Administrators duoc ghi; thu muc data (token) thi tai khoan thuong khong doc duoc
if not exist "%DST%\data" mkdir "%DST%\data"
if exist "%DST%\config.json" move /y "%DST%\config.json" "%DST%\data\config.json" >nul
if not exist "%DST%\data\config.json" if exist "%SRC%config.json" copy "%SRC%config.json" "%DST%\data\" >nul
icacls "%DST%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" >nul || goto :fail
icacls "%DST%\*" /reset /t /c /q >nul || goto :fail
icacls "%DST%\data" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" >nul || goto :fail
cd /d "%DST%"

if not exist server_cert.pem (
    echo Thieu agent\server_cert.pem. Chay start_server.bat tren may server roi chep lai thu muc agent.
    goto :fail
)

set "PY="
rem Uu tien Python cai cho moi user: tai khoan thuong cua tre moi chay duoc tray
for /d %%d in ("%ProgramFiles%\Python3*") do if exist "%%d\python.exe" set "PY=%%d\python.exe"
if not defined PY for /f "delims=" %%i in ('py -3 -c "import sys;print(sys.executable)" 2^>nul') do set "PY=%%i"
if not defined PY for /f "delims=" %%i in ('python -c "import sys;print(sys.executable)" 2^>nul') do set "PY=%%i"
if not defined PY (
    echo Khong tim thay Python. Hay cai Python 3.10+ tu python.org, chon "Install for all users".
    goto :fail
)
for %%i in ("%PY%") do set "PYW=%%~dpipythonw.exe"

"%PY%" -m pip install -r requirements.txt || goto :fail

if exist data\config.json "%PY%" agent.py --check-enrollment && goto :install
if exist data\config.json del data\config.json
set /p "SERVER_URL=Dia chi server (vd https://192.168.56.1:8000): "
set /p "ENROLL_CODE=Ma ghep doi 8 ky tu: "
"%PY%" agent.py --server %SERVER_URL% --enroll-code %ENROLL_CODE% --enroll-only || goto :fail

:install
sc query OGKAgent >nul 2>&1 && ("%PY%" agent_service.py remove)
"%PY%" agent_service.py --startup delayed install || goto :fail
sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/30000 >nul
<<<<<<< HEAD
set "PYW="
for /f "delims=" %%P in ('python -c "import sys;print(sys.exec_prefix)"') do set "PYW=%%P\pythonw.exe"
if not exist "%PYW%" goto :fail
=======
>>>>>>> final_final
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v OGKTray /t REG_SZ /d "\"%PYW%\" \"%DST%\tray_ui.py\"" /f >nul
net start OGKAgent || goto :fail
echo.
echo Da cai xong. Tray se hien sau khoang 10 giay. Log: %DST%\agent.log
<<<<<<< HEAD
=======
echo.
echo [!] Tai khoan cua tre KHONG duoc nam trong danh sach Administrators duoi day:
powershell -NoProfile -Command "Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { '    ' + $_.Name }"
>>>>>>> final_final
pause
exit /b 0

:fail
echo.
echo [!] Cai dat that bai, xem thong bao o tren.
pause
exit /b 1
