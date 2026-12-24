# Checks the VPN inside the lab virtual machine, against the lab server.
# Run as administrator from C:\VpnLab:
#   run.ps1 -Setup             once: addresses, folders, service
#   run.ps1                    all checks, IPv4 profile
#   run.ps1 -Mode v6           all checks, IPv4 and IPv6 profile
#   run.ps1 -Remove            removes the service and its data
param([switch]$Setup, [switch]$Remove, [ValidateSet('v4', 'v6')][string]$Mode = 'v4')
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

# --- Never run on a real computer ----------------------------------------
$model = (Get-CimInstance Win32_ComputerSystem).Model
if ($model -notmatch '^Virtual Machine$|VirtualBox|VMware') { throw "Not a virtual machine: $model" }
$lab = 'C:\VpnLab'
if ($PSScriptRoot -ne $lab) { throw "Expected to run from $lab" }

$direct = "$lab\direct\lab-game.exe"      # excluded
$tunnel = "$lab\tunnel\lab-game.exe"      # not excluded
$launcher = "$lab\launcher\launcher.exe"  # excluded, starts $child
$child = "$lab\child\lab-game.exe"        # excluded only by inheritance
$ctl = "$lab\lab-ctl.exe"
$service = 'VpnService'
$own = '10.99.0.2'; $vpn = '10.8.0.2'
$own6 = 'fd99::2'; $vpn6 = 'fd08::2'; $server6 = '2001:db8::10'

if ($Remove) {
    Stop-Service $service -ErrorAction SilentlyContinue
    sc.exe delete $service
    Remove-Item -Recurse -Force "$env:ProgramData\VpnService" -ErrorAction SilentlyContinue
    return
}
if ($Setup) {
    $nic = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if ($nic.Count -ne 1) { throw "Expected one network adapter, found $($nic.Count)" }
    $i = $nic[0].ifIndex
    Set-NetIPInterface -InterfaceIndex $i -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $i -PrefixOrigin Manual -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    Get-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
    New-NetIPAddress -InterfaceIndex $i -IPAddress $own -PrefixLength 24 -DefaultGateway '10.99.0.1' | Out-Null
    New-NetIPAddress -InterfaceIndex $i -IPAddress $own6 -PrefixLength 64 -DefaultGateway 'fd99::1' | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses '10.99.0.1'
    foreach ($exe in $direct, $tunnel, $launcher, $child) {
        New-Item -ItemType Directory -Force (Split-Path $exe) | Out-Null
        Copy-Item "$lab\lab-game.exe" $exe -Force
        # A game that accepts packets from unknown players has such a rule too.
        Remove-NetFirewallRule -DisplayName "Lab $exe" -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName "Lab $exe" -Direction Inbound -Program $exe -Action Allow | Out-Null
    }
    if (-not (Get-Service $service -ErrorAction SilentlyContinue)) {
        New-Service -Name $service -BinaryPathName "`"$lab\vpn-service.exe`" --service" -StartupType Manual | Out-Null
    }
    'Setup is complete'
    return
}

# --- Helpers --------------------------------------------------------------
$results = New-Object System.Collections.ArrayList
function Check([string]$name, [bool]$ok, $details) {
    [void]$results.Add([pscustomobject]@{ Result = $(if ($ok) { 'PASS' } else { 'FAIL' }); Check = $name; Details = "$details" })
    Write-Host ("{0}  {1}  [{2}]" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name, $details)
}
function Info($name, $details) {
    [void]$results.Add([pscustomobject]@{ Result = 'INFO'; Check = $name; Details = "$details" })
    Write-Host "INFO  $name  [$details]"
}
function Run($exe) {
    $h = @{}
    foreach ($l in (& $exe @args)) { $k, $v = "$l" -split '=', 2; $h[$k] = $v }
    $h
}
function Address($text) { ("$text" -split ' ')[0] }
function Control($command) { (& $direct control $command) -join "`n" }
function Ctl { $out = & $ctl @args; if ($LASTEXITCODE) { "$out" } else { 'ok' } }
function Step($name) { $r = Ctl @args; Check $name ($r -eq 'ok') $r }
function State($file) { & "$lab\state.ps1" -Out "$lab\$file" | Out-Null; Get-Content "$lab\$file" }
function Same($name, $before, $file) {
    $diff = @(Compare-Object $before (State $file))
    Check $name ($diff.Count -eq 0) (($diff | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join '; ')
}
function Everything($title, $exe, $want) {
    $p = Run $exe probe
    foreach ($k in 'tcp', 'udp', 'udp2', 'dualstack_tcp', 'dualstack_udp') {
        Check "${title}: $k" ((Address $p[$k]) -eq $want) $p[$k]
    }
    Check "${title}: one public port for two servers" ($p.udp -and $p.udp -eq $p.udp2) "$($p.udp) / $($p.udp2)"
    foreach ($k in 'cone', 'fragments', 'bulk', 'refused') { Check "${title}: $k" ("$($p[$k])" -like 'ok*') $p[$k] }
}
function Split($title) {
    Check "${title}: ordinary program uses the VPN" ((Address (Run $tunnel probe).tcp) -eq $vpn) ''
    Check "${title}: excluded program is direct" ((Address (Run $direct probe).tcp) -eq $own) ''
}

Start-Transcript "$lab\run-$Mode.log" -Force | Out-Null
try {
    # --- Before -----------------------------------------------------------
    Stop-Service $service -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force "$env:ProgramData\VpnService" -ErrorAction SilentlyContinue
    [void](Control 'wg-up'); [void](Control 'wg-unmute')
    Everything 'No VPN' $direct $own
    $before = State 'before.txt'

    Start-Service $service
    Start-Sleep 2
    Same 'Starting the service changes nothing' $before 'started.txt'

    # --- The server is dead from the start --------------------------------------
    Step 'Import the profile' import "$lab\lab-$Mode.conf"
    Step 'Exclude the game' exclude $direct
    [void](Control 'wg-mute')
    $job = Start-Job { & $using:ctl connect }
    Start-Sleep 2
    Check 'Dead server, connecting: the excluded program works' ((Address (Run $direct probe).tcp) -eq $own) ''
    $n = (Run $direct name 'connecting.game.lab.test').name
    Check 'Dead server, connecting: the excluded program finds servers by name' ((Address $n) -eq $own) $n
    $out = (Receive-Job $job -Wait -AutoRemoveJob) -join '; '
    Check 'Dead server: connecting fails with a message' ($out -match 'error=') $out
    Same 'Dead server: the network is as before' $before 'dead.txt'
    [void](Control 'wg-unmute')

    # --- Connecting and splitting ------------------------------------------
    Step 'Exclude the launcher' exclude $launcher
    Step 'Connect' connect
    if ((Ctl wait connected 1) -ne 'ok') { throw 'Not connected, the remaining checks make no sense' }
    Everything 'VPN' $tunnel $vpn
    Everything 'Direct' $direct $own
    $p = Run $launcher launch $child probe
    Check 'Child of an excluded launcher is direct' ((Address $p.tcp) -eq $own -and (Address $p.udp) -eq $own) "$($p.tcp) / $($p.udp)"
    $t = (Run $tunnel probe $server6).tcp; $d = (Run $direct probe $server6).tcp
    if ($Mode -eq 'v6') {
        Check 'IPv6 through the VPN' ((Address $t) -eq $vpn6) $t
        Check 'IPv6 direct' ((Address $d) -eq $own6) $d
    } else {
        Check 'IPv6 is blocked, not leaked' ("$t" -like 'FAIL*') $t
        Info 'IPv6 of an excluded program' $d
    }

    # --- Leaks --------------------------------------------------------------
    Clear-DnsClientCache
    $r = try { (Resolve-DnsName game.lab.test -Type A -ErrorAction Stop).IPAddress } catch { "$_" }
    Check 'DNS works' ("$r" -eq '203.0.113.10') $r
    $p = Run $tunnel probe --bind $own
    Check 'Ordinary program cannot use the physical adapter' ("$($p.tcp)" -like 'FAIL*' -and "$($p.udp)" -like 'FAIL*') "$($p.tcp) / $($p.udp)"
    $p = Run $direct probe --bind $own
    Info 'Excluded program bound to the physical adapter' "$($p.tcp) / $($p.udp)"
    [void](Control 'sniff-reset')
    Clear-DnsClientCache
    [void](Run $tunnel probe); [void](Run $tunnel probe $server6)
    foreach ($n in 'game.lab.test', 'leak.example', 'printer') { Resolve-DnsName $n -ErrorAction SilentlyContinue | Out-Null }
    Start-Sleep 3
    $wire = Control 'sniff'
    Check 'Nothing but WireGuard on the wire' ($wire -eq 'nothing') ($wire -replace "`n", '; ')

    # --- Rules apply to new processes only -----------------------------------
    $job = Start-Job { & $using:tunnel loop 12 }
    Start-Sleep 4
    Step 'Exclude a running program' exclude $tunnel
    $out = (Receive-Job $job -Wait -AutoRemoveJob) -join '; '
    Check 'Running program stays in the VPN' ($out -match 'udp_addresses=1' -and $out -match "udp=$vpn" -and $out -match 'tcp_alive=true') $out
    Check 'After a restart it is direct' ((Address (Run $tunnel probe).tcp) -eq $own) ''
    Step 'Remove the exclusion' include $tunnel
    Check 'After a restart it is in the VPN again' ((Address (Run $tunnel probe).tcp) -eq $vpn) ''

    # --- The server disappears -------------------------------------------------
    foreach ($how in @('wg-down', 'wg-up'), @('wg-mute', 'wg-unmute')) {
        [void](Control 'sniff-reset')
        [void](Control $how[0])
        $job = Start-Job { 1..8 | ForEach-Object { & $using:tunnel probe --bind 0.0.0.0 } }
        Step "$($how[0]): the state changes to reconnecting" wait reconnecting 60
        $out = (Receive-Job $job -Wait -AutoRemoveJob) -join '; '
        Check "$($how[0]): no answers past the VPN" ($out -notmatch [regex]::Escape($own)) ''
        Check "$($how[0]): the excluded program still works" ((Address (Run $direct probe).tcp) -eq $own) ''
        # Names: excluded programs may ask the ordinary DNS, others may not.
        $id = $how[0]
        $n = (Run $direct name "$id-1.game.lab.test").name
        Check "${id}: the excluded program finds servers by name" ((Address $n) -eq $own) $n
        $n = (Run $launcher launch $child name "$id-2.game.lab.test").name
        Check "${id}: so does the child of the launcher" ((Address $n) -eq $own) $n
        $n = (Run $tunnel name "$id-secret.game.lab.test").name
        Check "${id}: an ordinary program does not" ("$n" -like 'FAIL*') $n
        $names = Control 'names'
        Check "${id}: names of ordinary programs do not leak" ($names -notmatch 'secret') ($names -replace "`n", '; ')
        [void](Control $how[1])
        $job = Start-Job { 1..10 | ForEach-Object { & $using:tunnel probe --bind 0.0.0.0 } }
        Step "$($how[1]): recovers by itself" wait connected 60
        Remove-Job $job -Force
        Split "After $($how[1])"
    }

    # --- The network disappears --------------------------------------------------
    $nic = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1
    $nic | Disable-NetAdapter -Confirm:$false
    Step 'Adapter off: reconnecting' wait reconnecting 20
    $nic | Enable-NetAdapter -Confirm:$false
    Step 'Adapter on: connected' wait connected 60
    Start-Sleep 5
    Split 'After the adapter returned'

    # --- Disconnecting during a game ------------------------------------------------
    $job = Start-Job { & $using:direct loop 25 }
    Start-Sleep 5
    Step 'Disconnect after the game' disconnect after
    Check 'Ordinary program is direct at once' ((Address (Run $tunnel probe).tcp) -eq $own) ''
    $out = (Receive-Job $job -Wait -AutoRemoveJob) -join '; '
    Check 'The game kept its connections' ($out -match 'udp_addresses=1' -and $out -match 'tcp_alive=true' -and $out -match 'udp_lost=[0-2]($|;)') $out
    Step 'The VPN is off once the game has ended' wait disconnected 45
    Same 'Disconnecting restores the network' $before 'disconnected.txt'

    # --- Stopping and crashing ---------------------------------------------------------
    Step 'Connect again' connect
    Stop-Service $service
    Same 'Stopping the service restores the network' $before 'stopped.txt'
    Start-Service $service
    Start-Sleep 2
    Step 'Connect before the crash' connect
    $id = (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
    Stop-Process -Id $id -Force
    Start-Sleep 5
    $left = @(Compare-Object $before (State 'crashed.txt') | ForEach-Object InputObject)
    $bad = @($left | Where-Object { $_ -notlike 'VPN Service: direct *' })
    Check 'After a crash only firewall rules remain' ($bad.Count -eq 0) ($left -join '; ')
    Check 'After a crash the network works' ((Address (Run $tunnel probe).tcp) -eq $own) ''
    Start-Service $service
    Start-Sleep 2
    Step 'Connect after the crash' connect
    Split 'After the crash'
    Step 'Final disconnect' disconnect now
    Same 'Everything is restored' $before 'final.txt'
} catch {
    Check 'The script ran to the end' $false "$_ $($_.InvocationInfo.ScriptLineNumber)"
} finally {
    [void](Control 'wg-up'); [void](Control 'wg-unmute')
    $results | Export-Csv "$lab\results-$Mode.csv" -NoTypeInformation -Encoding UTF8
    Copy-Item "$env:ProgramData\VpnService\logs\*" $lab -ErrorAction SilentlyContinue
    $n = $results | Group-Object Result | ForEach-Object { "$($_.Name) $($_.Count)" }
    Write-Host "`n$($n -join ', ')"
    Stop-Transcript | Out-Null
}
