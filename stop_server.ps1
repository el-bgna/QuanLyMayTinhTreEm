$pattern = 'uvicorn(\.exe"?)?\s+(server\.main|dashboard\.dashboard_app):app'
$ports = 8000, 8001

function Get-ServerProcesses {
    $all = @(Get-CimInstance Win32_Process)
    $roots = @($all | Where-Object { $_.Name -in 'cmd.exe', 'python.exe', 'uvicorn.exe' -and $_.CommandLine -match $pattern })
    $ids = @($roots | ForEach-Object { $_.ProcessId })
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in $ports } | ForEach-Object { $_.OwningProcess })
    $orphans = @($all | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -match 'multiprocessing' -and $listeners -contains $_.ParentProcessId })
    $workers = @($all | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -match 'multiprocessing' -and $ids -contains $_.ParentProcessId })
    @($roots) + @($orphans) + @($workers)
}

$found = @(Get-ServerProcesses)
if ($found.Count -eq 0) {
    Write-Host 'Khong thay server nao dang chay.'
} else {
    foreach ($item in $found) {
        & taskkill.exe /PID $item.ProcessId /T /F 2>&1 | Out-Null
    }
    Start-Sleep -Seconds 1
}

$busy = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in $ports })
if ($busy.Count -gt 0) {
    Write-Host ('[!] Cong ' + (($busy.LocalPort | Sort-Object -Unique) -join ', ') + ' van dang mo.')
    Write-Host '    Neu server duoc mo bang Run as administrator thi phai dong cua so do bang tay.'
} elseif ($found.Count -gt 0) {
    Write-Host 'Da tat server (cong 8000 va 8001 da dong).'
}
