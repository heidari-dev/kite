# Called by tun-smoke.ps1 in the dedicated CI job, after the test relay is paired.
$ErrorActionPreference = 'Stop'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$service = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
function Install-Tunnel([string]$name, [string[]]$config) {
    $path = Join-Path $work "$name.conf"
    Set-Content -LiteralPath $path -Encoding ascii -Value $config
    & $service /installtunnelservice $path
    if ($LASTEXITCODE) { throw "could not start $name" }
}
function Check-Block([string]$phase) {
    if ((Get-Service 'WireGuardTunnel$kite-client').Status -ne 'Running') { throw 'WireGuard client stopped' }
    if ((Route-To 'fd42:192::2') -ne 'kite-test-peer') { throw 'off-tunnel probe route changed' }
    if (Reach-LocalIPv6) { throw "WireGuard allowed off-tunnel UDP $phase" }
    Write-Host "WireGuard blocked off-tunnel IPv6 UDP $phase"
}

$peerKey = & $wg genkey
$clientKey = & $wg genkey
$peerPublic = $peerKey | & $wg pubkey
$clientPublic = $clientKey | & $wg pubkey
if (-not $peerPublic -or -not $clientPublic) { throw 'key generation failed' }
$null = Start-Logged (Resolve-Path $FakeVpn).Path @((Join-Path (Split-Path $Kite) 'wintun.dll'), '--ipv6-peer') 'echo'
Wait-For 'echo adapter' { Get-NetAdapter -Name kite-test-peer -ErrorAction SilentlyContinue }
New-NetIPAddress -InterfaceAlias kite-test-peer -IPAddress 'fd42:192::1' -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
try {
    Install-Tunnel 'kite-server' @('[Interface]', "PrivateKey = $peerKey", 'ListenPort = 49192', 'Address = 10.91.0.1/32', '[Peer]', "PublicKey = $clientPublic", 'AllowedIPs = 10.91.0.2/32')
    Kite @('connect', '--tcp', $relay, '--tun')
    Assert-Up $false
    Wait-For 'off-tunnel UDP positive control with Kite connected' { Reach-LocalIPv6 }
    Write-Host 'Local echo answered with Kite connected before the client started'
    Install-Tunnel 'kite-client' @('[Interface]', "PrivateKey = $clientKey", 'Address = 10.91.0.2/32', '[Peer]', "PublicKey = $peerPublic", 'Endpoint = 127.0.0.1:49192', 'AllowedIPs = 0.0.0.0/0, ::/0', 'PersistentKeepalive = 1')
    Wait-For 'authenticated local WireGuard handshake' { (& $wg show kite-client latest-handshakes 2>$null) -match '\s[1-9][0-9]+$' } 20
    Write-Host 'Real WireGuard client completed a handshake with the local peer'
    Check-Block 'with Kite and the peer connected'
    Stop-Service 'WireGuardTunnel$kite-server' -ErrorAction Stop
    Check-Block 'with the WireGuard peer stopped'
    Drop-TunnelRoutes
    Check-Block 'after Kite route loss'
    Kite @('disconnect')
    Wait-For 'Kite adapter removal' { -not (Adapter) }
    Check-Block 'after Kite disconnect'
} finally {
    foreach ($name in 'kite-client','kite-server') {
        if (Get-Service ('WireGuardTunnel$' + $name) -ErrorAction SilentlyContinue) {
            & $service /uninstalltunnelservice $name
        }
    }
}
Wait-For 'off-tunnel UDP positive control after stopping WireGuard' { Reach-LocalIPv6 }
Write-Host 'Local echo answered again after WireGuard was removed'
