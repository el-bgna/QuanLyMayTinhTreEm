@echo off
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
net stop OGKAgent
cd /d "%ProgramFiles%\OGK\agent" && python agent_service.py remove
sc query OGKAgent >nul 2>&1 && (sc delete OGKAgent >nul)
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe'\" | Where-Object { $_.CommandLine -like '*tray_ui.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >nul 2>&1
rem Xoa thong tin ghep doi de lan cai sau hoi lai dia chi server va ma 8 ky tu
del /f /q "%ProgramFiles%\OGK\agent\data\config.json" >nul 2>&1
del /f /q "%ProgramFiles%\OGK\agent\config.json" >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v OGKTray /f
echo Da go service. File hosts va firewall co the con muc chan cu.
pause
