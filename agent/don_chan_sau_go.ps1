#Requires -RunAsAdministrator
# Run AFTER uninstall_service.bat

# 1. hosts file: remove the OGK block
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
Copy-Item $hosts "$hosts.ogk.bak" -Force
$skip = $false
$clean = foreach ($line in (Get-Content $hosts)) {
    if ($line.Trim() -eq "# >>> OGK-AGENT BLOCK START >>>") { $skip = $true; continue }
    if ($line.Trim() -eq "# <<< OGK-AGENT BLOCK END <<<") { $skip = $false; continue }
    if (-not $skip) { $line }
}
Set-Content -Path $hosts -Value $clean -Encoding ASCII

# 2. firewall rule
netsh advfirewall firewall delete rule name="OGK-AGENT-BLOCK" | Out-Null

# 3. DNS still pointing to the removed proxy
Get-DnsClientServerAddress |
    Where-Object { $_.ServerAddresses -contains "127.0.0.1" -or $_.ServerAddresses -contains "::1" } |
    ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses }

# 4. browser DoH policy set by the agent
foreach ($k in "Microsoft\Edge", "Google\Chrome", "CocCoc\Browser") {
    Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\$k" -Name DnsOverHttpsMode -ErrorAction SilentlyContinue
}

ipconfig /flushdns | Out-Null
Write-Host "Done. Remove the OGK browser extension, then restart the computer."
