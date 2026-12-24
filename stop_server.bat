@echo off
powershell -NoProfile -Command "$p = Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'cmd.exe','python.exe' -and $_.CommandLine -match 'uvicorn (server\.main|dashboard\.dashboard_app):app' }; if (-not $p) { Write-Host 'Khong thay server nao dang chay.' } else { $p | ForEach-Object { taskkill /PID $_.ProcessId /T /F 2>$null }; Write-Host 'Da gui lenh tat server.' }"
pause