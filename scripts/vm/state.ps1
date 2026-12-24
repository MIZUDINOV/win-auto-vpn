# Saves the network state to a text file. Reads only, changes nothing.
# Usage: state.ps1 -Out C:\VpnTest\before.txt
param([Parameter(Mandatory)][string]$Out)

$lines = @()
$lines += '== adapters'
$lines += Get-NetAdapter -IncludeHidden | Where-Object Status -eq 'Up' |
    Sort-Object Name | ForEach-Object { "$($_.Name) | $($_.InterfaceDescription)" }
$lines += '== addresses'
$lines += Get-NetIPAddress | Sort-Object InterfaceAlias, IPAddress |
    ForEach-Object { "$($_.InterfaceAlias) | $($_.IPAddress)/$($_.PrefixLength)" }
$lines += '== routes'
$lines += Get-NetRoute | Sort-Object InterfaceAlias, DestinationPrefix, NextHop |
    ForEach-Object { "$($_.InterfaceAlias) | $($_.DestinationPrefix) -> $($_.NextHop) | $($_.RouteMetric)" }
$lines += '== dns'
$lines += Get-DnsClientServerAddress | Sort-Object InterfaceAlias, AddressFamily |
    ForEach-Object { "$($_.InterfaceAlias) | $($_.AddressFamily) | $($_.ServerAddresses -join ',')" }
$lines += '== firewall rules'
$lines += Get-NetFirewallRule -DisplayName 'VPN Service: *' -ErrorAction SilentlyContinue |
    Sort-Object DisplayName | ForEach-Object { $_.DisplayName }
$lines += '== wfp filters'
$wfp = Join-Path $env:TEMP 'vpn-wfp.xml'
netsh wfp show filters "file=$wfp" | Out-Null
$lines += "VPN kill switch: $(@(Select-String -Path $wfp -Pattern 'VPN kill switch' -SimpleMatch).Count)"
Remove-Item $wfp
$lines | Set-Content -Encoding UTF8 $Out
"Saved: $Out"
