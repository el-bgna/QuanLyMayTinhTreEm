@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
if not exist "%~dp0don_chan_sau_go.ps1" (
    echo Thieu file don_chan_sau_go.ps1 trong cung thu muc. Chua go gi ca.
    pause
    exit /b 1
)

rem 1. Dung va xoa dich vu truoc, de Agent khong ghi lai luat chan
net stop OGKAgent >nul 2>&1
sc delete OGKAgent >nul 2>&1
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and ($_.CommandLine -like '*tray_ui.py*' -or $_.CommandLine -like '*agent.py*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v OGKTray /f >nul 2>&1

rem 2. Don hosts, firewall, DNS, chinh sach trinh duyet
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0don_chan_sau_go.ps1"
if %errorlevel% neq 0 (
    echo Don dep bi loi, xem thong bao o tren.
    pause
    exit /b 1
)

rem 3. Xoa thu muc cai dat. Bo qua neu dang chay script tu chinh thu muc do
if /i not "%~dp0"=="%ProgramFiles%\OGK\agent\" (
    cd /d "%SystemRoot%"
    timeout /t 3 /nobreak >nul
    rmdir /s /q "%ProgramFiles%\OGK"
)

echo.
echo Da go xong. Hay Remove tien ich OGK trong trinh duyet va khoi dong lai may.
pause
