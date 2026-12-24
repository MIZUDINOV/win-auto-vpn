# Shows the public UDP address as seen by two STUN servers, using one socket.
# Names are resolved once, so the later steps do not depend on DNS.
param([int]$Count = 1)

$servers = foreach ($s in @(@('stun.cloudflare.com', 3478), @('stun.l.google.com', 19302))) {
    $ip = [Net.Dns]::GetHostAddresses($s[0]) |
        Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1
    [pscustomobject]@{ Name = $s[0]; End = New-Object Net.IPEndPoint($ip, $s[1]) }
}
$udp = New-Object Net.Sockets.UdpClient(0)
$udp.Client.ReceiveTimeout = 2000
$random = New-Object Random

function Get-Mapped($server) {
    # Binding request: type 0x0001, length 0, magic cookie, 12-byte transaction id.
    $id = New-Object byte[] 12
    $random.NextBytes($id)
    $request = [byte[]](0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42) + $id
    [void]$udp.Send($request, $request.Length, $server.End)
    $deadline = (Get-Date).AddSeconds(2)
    while ((Get-Date) -lt $deadline) {
        $from = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        try { $r = $udp.Receive([ref]$from) } catch { return 'no answer' }
        # A late answer to an earlier request has another id.
        if ($r.Length -lt 20 -or (Compare-Object $r[8..19] $id -SyncWindow 0)) { continue }
        $i = 20
        while ($i + 4 -le $r.Length) {
            $type = $r[$i] * 256 + $r[$i + 1]
            $len = $r[$i + 2] * 256 + $r[$i + 3]
            # XOR-MAPPED-ADDRESS, IPv4
            if ($type -eq 0x20 -and $len -eq 8 -and $i + 12 -le $r.Length) {
                $port = ($r[$i + 6] -bxor 0x21) * 256 + ($r[$i + 7] -bxor 0x12)
                $ip = ($r[$i + 8] -bxor 0x21), ($r[$i + 9] -bxor 0x12),
                    ($r[$i + 10] -bxor 0xA4), ($r[$i + 11] -bxor 0x42)
                return "$($ip -join '.'):$port"
            }
            $i += 4 + [Math]::Ceiling($len / 4) * 4
        }
    }
    'no answer'
}

for ($n = 1; $n -le $Count; $n++) {
    $line = ($servers | ForEach-Object { "$($_.Name) $(Get-Mapped $_)" }) -join '   '
    "$(Get-Date -Format HH:mm:ss)  $line"
    if ($n -lt $Count) { Start-Sleep -Seconds 1 }
}
$udp.Close()
