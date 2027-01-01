# Smoke test of TUN mode on Windows, with relay-dev standing in for the phone on the loopback
# address. It checks what kite changes on the system and that all of it is gone again, after a
# clean disconnect and after the daemon was killed. The relay runs on this machine, so its own
# connections would enter the tunnel and loop back to it; relay-dev --echo connects to nothing for
# that reason. It answers for 203.0.113.0/24 itself and refuses the rest of what this machine sends
# meanwhile.
#
# Run it from an administrator prompt with wintun.dll next to kite.exe (scripts\fetch-wintun.ps1):
#
#   scripts\tun-smoke.ps1 target\release\kite.exe target\release\examples\relay-dev.exe
#
# Some VPN clients close the TCP connections of every other program when they connect, the loopback
# included. So the test deletes every TCP connection of the daemon but its link to the relay, which
# a phone on USB does not have: flows through the tunnel must not notice. A program's own connection
# that is closed that way must end its flow at once, and TUN mode must open no port.
#
# It also tests the kill switch: with the tunnel's routes taken away, as if the adapter were gone,
# a connection to 1.1.1.1 and a DNS query to 8.8.8.8 must fail while the kill switch is on and the
# relay is dead, and work again after disconnect. A daemon that is killed leaves the block up (that
# is what it is for) until `kite restore` runs. Without the kill switch the same connection gets out,
# but the DNS query must not: the DNS guard blocks DNS out of a network card while TUN mode runs.
# The test needs a working Internet connection for that. Every filter Kite adds is checked to be no
# hard permit, which would override another program's block.
#
# With -FakeVpn (the fake-vpn example) it starts a stand-in for a second VPN on top of the tunnel,
# with its own default route, metric 0 and DNS server, as WireGuard has, and checks that the VPN
# wins the default route, that what a VPN client takes for its own way out is the tunnel, and that
# the tunnel's DNS server steps aside while the VPN is up and comes back when it goes.
#
# Kite's Ethernet adapter is tested by scripts\tun-ethernet.ps1, and with -SingBox by running that program
# on top of the tunnel.
#
# With -Service it tests the installed service Kite instead of a daemon of its own (the installer
# test does this): the service is killed once and must clean up after itself when it comes back.
#
# It changes this machine's routes, DNS settings and firewall filters while it runs, and puts them
# back.
param(
    [Parameter(Mandatory = $true)][string]$Kite,
    [Parameter(Mandatory = $true)][string]$RelayDev,
    [string]$FakeVpn,
    [string]$SingBox,
    [switch]$Service
)

$ErrorActionPreference = 'Stop'
if ($FakeVpn -and (Get-NetAdapter -Name kite-test-peer -IncludeHidden -ErrorAction SilentlyContinue)) {
    throw 'test adapter kite-test-peer already exists'
}
$Kite = (Resolve-Path $Kite).Path
$RelayDev = (Resolve-Path $RelayDev).Path

$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this from an administrator prompt'
}

$work = Join-Path ([IO.Path]::GetTempPath()) ("kite-smoke-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$pipe = if ($Service) { '\\.\pipe\kite' } else { '\\.\pipe\kite-smoke' }
$relay = '127.0.0.1:7000'
$procs = @()

function Fail([string]$Message) {
    foreach ($log in Get-ChildItem $work -Filter *.log -ErrorAction SilentlyContinue) {
        Write-Host "--- $($log.Name)"
        Get-Content $log.FullName
    }
    $log = Join-Path $env:ProgramData 'Kite\kite.log'
    if ($Service -and (Test-Path $log)) {
        Write-Host '--- kite.log of the service'
        Get-Content $log -Tail 60
    }
    Write-State
    throw "FAIL: $Message"
}

function Start-Logged([string]$Exe, [string[]]$Arguments, [string]$Name) {
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $work "$Name.log") -RedirectStandardError (Join-Path $work "$Name.err.log")
    $script:procs += $p
    $p
}

function Wait-For([string]$What, [scriptblock]$Condition, [int]$Seconds = 60) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 500
    }
    Fail "timed out waiting for $What"
}

. (Join-Path $PSScriptRoot 'tun-ethernet.ps1')

# Windows fails the whole list when an adapter comes or goes while it is read.
function All-Adapters {
    foreach ($i in 1..10) {
        try { return Get-NetAdapter -IncludeHidden -ErrorAction Stop } catch { $why = $_; Start-Sleep -Milliseconds 200 }
    }
    Fail "Windows does not list its adapters: $why"
}
# What TUN mode changes, as the system reports it.
function Adapter { Get-NetAdapter -Name kite0 -ErrorAction SilentlyContinue }
function Defaults { @(Get-NetRoute -InterfaceAlias kite0 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }) }
function Defaults4 { @(Defaults | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' }) }
# The catch-all DNS rule of versions up to 0.1.0-rc.2; this one never adds it.
function Rules { @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'kite' }) }
function Dns-Of([string]$Alias) { @((Get-DnsClientServerAddress -InterfaceAlias $Alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses) }
function Route-To([string]$Ip) { (Find-NetRoute -RemoteIPAddress $Ip | Where-Object { $_.InterfaceAlias } | Select-Object -First 1).InterfaceAlias }
# Kite's filters, as the filtering engine lists them.
function Kite-Filters {
    $file = Join-Path $work 'wfp.xml'
    netsh wfp show filters file=$file | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'netsh wfp show filters failed' }
    $xml = [xml](Get-Content -Raw $file)
    @($xml.SelectNodes("//filters/item[starts-with(displayData/name, 'Kite ')]"))
}
function Assert-Filters([bool]$KillSwitch) {
    $filters = Kite-Filters
    $hard = @($filters | Where-Object { $_.SelectNodes('flags/item') | Where-Object { $_.InnerText -eq 'FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT' } })
    if ($hard.Count -ne 0) { Fail "Kite added $($hard.Count) hard permits, which override other programs' blocks" }
    $named = { param($Name) @($filters | Where-Object { $_.SelectSingleNode('displayData/name').InnerText -eq $Name }) }
    $guard = @(& $named 'Kite DNS guard')
    # Per IP version: one block for DNS, and permits for the loopback, and one each way for kite0, virtual
    # adapters and the Ethernet adapter.
    $blocks = @($guard | Where-Object { $_.SelectSingleNode('action/type').InnerText -eq 'FWP_ACTION_BLOCK' })
    if ($guard.Count -ne 16 -or $blocks.Count -ne 2) { Fail "the DNS guard has $($guard.Count) filters and $($blocks.Count) blocks, not 16 and 2" }
    $kill = @(& $named 'Kite kill switch')
    if ($KillSwitch -ne ($kill.Count -gt 0)) { Fail "kill switch filters: $($kill.Count)" }
}
function Assert-Clean([string]$When) {
    if (Adapter) { Fail "${When}: the adapter kite0 is still there" }
    if ((Defaults).Count -ne 0) { Fail "${When}: routes of the tunnel are still there" }
    if ((Rules).Count -ne 0) { Fail "${When}: a DNS rule is still there" }
    if ((Route-To 1.1.1.1) -eq 'kite0') { Fail "${When}: traffic still goes to the tunnel" }
    Assert-NoEthernet $When
}
# One adapter, whose GUID was made for the LUID that Windows gave it, with the DNS server on it: Windows
# may show an adapter without Internet when a GUID comes back with another LUID.
function Assert-Identity {
    $found = @(All-Adapters | Where-Object { $_.Name -eq 'kite0' -or $_.InterfaceGuid -like '{6B697465-*' })
    if ($found.Count -ne 1) { Fail "there are $($found.Count) kite0 adapters" }
    $wanted = '{6B697465-0000-4000-8000-%012X}'.Replace('%012X', ('{0:X12}' -f ([uint64]$found[0].NetLuid -shr 24)))
    if ($found[0].InterfaceGuid -ne $wanted) { Fail "the GUID of kite0 is $($found[0].InterfaceGuid), its LUID makes $wanted" }
    $dns = (Get-DnsClientServerAddress -InterfaceIndex $found[0].ifIndex -AddressFamily IPv4).ServerAddresses
    if ($dns -notcontains '1.1.1.1') { Fail 'kite0 has no DNS server' }
    $file = Get-Content (Join-Path $env:ProgramData 'Kite\adapter.luid') -Raw
    if ($file -ne [string]$found[0].NetLuid) { Fail 'kite0 is not remembered' }
}
# How often Windows deleted one of Kite's adapters since $Since, from its plug and play log. Kite has to
# delete an adapter to create it again with another GUID. (A start is only logged for a new GUID.)
function Adapter-Deletes([datetime]$Since) {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'; Id = 420; StartTime = $Since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'SWD\\Wintun\\\{6B697465-' }).Count
}
function Assert-Up([bool]$KillSwitch) {
    # Windows can list the routes of a new adapter a moment before the adapter.
    Wait-For 'the tunnel routes' { (Adapter) -and (Defaults4).Count -eq 1 -and (Dns-Of kite0) -contains '1.1.1.1' }
    if (-not (Get-NetIPAddress -InterfaceAlias kite0 -AddressFamily IPv4 | Where-Object IPAddress -eq '198.18.0.1')) { Fail 'kite0 has no address' }
    # A VPN that copies the default gateway for the host route to its server needs one on kite0's /30.
    if ((Defaults4)[0].NextHop -ne '198.18.0.2') { Fail "the default route goes through $((Defaults4)[0].NextHop), not 198.18.0.2" }
    if ((Rules).Count -ne 0) { Fail 'kite added a catch-all DNS rule' }
    $to = Route-To 1.1.1.1
    if ($to -ne 'kite0') { Fail "1.1.1.1 is reached through $to, not through the tunnel" }
    $iface = Get-NetIPInterface -InterfaceAlias kite0 -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $nbr = Get-NetNeighbor -InterfaceAlias kite0 -IPAddress 198.18.0.2 -AddressFamily IPv4 -ErrorAction SilentlyContinue
    Write-Host ("kite0 NUD={0} DAD={1} gw={2}" -f $iface.NeighborUnreachabilityDetection, $iface.DadTransmits, $nbr.State)
    $errLog = Join-Path $work 'daemon.err.log'
    if (Test-Path $errLog) {
        Get-Content $errLog | Select-String 'NUD|neighbor|tune' | ForEach-Object { Write-Host "daemon.err: $_" }
    }
    Assert-Identity
    Assert-Ethernet $KillSwitch
    Assert-Filters $KillSwitch
}

# A connection and a DNS query that do not use the tunnel's routes, to a server outside this machine.
function Reach {
    $c = [Net.Sockets.TcpClient]::new()
    try { $c.ConnectAsync('1.1.1.1', 443).Wait(5000) -and $c.Connected } catch { $false } finally { $c.Dispose() }
}
# Whether an open connection to a web server still gets an answer.
function Ask-Http([Net.Sockets.TcpClient]$Client) {
    try {
        $Client.ReceiveTimeout = 5000
        $ask = [Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.1`r`nHost: 1.1.1.1`r`n`r`n")
        $Client.GetStream().Write($ask, 0, $ask.Length)
        $Client.GetStream().Read([byte[]]::new(4096), 0, 4096) -gt 0
    } catch { $false }
}
function Reach-IPv6 {
    $c = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6)
    try { $c.ConnectAsync('2606:4700:4700::1111', 443).Wait(5000) -and $c.Connected } catch { $false } finally { $c.Dispose() }
}
function Reach-Dns {
    [bool](Resolve-DnsName -Name example.com -Server 8.8.8.8 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue)
}
function Reach-LocalIPv6 {
    $udp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6)
    try {
        $udp.Client.ReceiveTimeout = 1500
        $udp.Connect([Net.IPAddress]::Parse('fd42:192::2'), 4192)
        $nonce = [guid]::NewGuid().ToByteArray()
        $null = $udp.Send($nonce, $nonce.Length)
        $sender = [Net.IPEndPoint]::new([Net.IPAddress]::IPv6Any, 0)
        $reply = $udp.Receive([ref]$sender)
        [Convert]::ToBase64String($reply) -eq [Convert]::ToBase64String($nonce)
    } catch [Net.Sockets.SocketException] { $false } finally { $udp.Dispose() }
}
# As if the adapter were gone: the routes of the tunnel off, the rest of the tunnel as it was.
function Drop-TunnelRoutes {
    Defaults | Remove-NetRoute -Confirm:$false
    Start-Sleep -Seconds 1
}
function Assert-Open([string]$When) {
    if (-not (Reach)) { Fail "${When}: a connection to 1.1.1.1 does not get out" }
    if (-not (Reach-Dns)) { Fail "${When}: a DNS query to 8.8.8.8 gets no answer" }
}
function Assert-Blocked([string]$When) {
    if (Reach) { Fail "${When}: a connection to 1.1.1.1 got out of the computer" }
    if (Reach-Dns) { Fail "${When}: a DNS query to 8.8.8.8 got out of the computer" }
}

# Deletes a TCP connection the way a VPN client does, through the IP helper API.
Add-Type -Namespace Kite -Name IpHelper -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct TcpRow { public uint State, LocalAddr, LocalPort, RemoteAddr, RemotePort; }
[DllImport("iphlpapi.dll")]
public static extern uint SetTcpEntry(ref TcpRow row);
'@
function Cut-Tcp($Connection) {
    $row = [Kite.IpHelper+TcpRow]::new()
    $row.State = 12 # MIB_TCP_STATE_DELETE_TCB
    $row.LocalAddr = [BitConverter]::ToUInt32([Net.IPAddress]::Parse($Connection.LocalAddress).GetAddressBytes(), 0)
    $row.RemoteAddr = [BitConverter]::ToUInt32([Net.IPAddress]::Parse($Connection.RemoteAddress).GetAddressBytes(), 0)
    # Ports are in network byte order.
    $swap = { param([uint32]$p) ($p -shr 8) -bor (($p -band 0xff) -shl 8) }
    $row.LocalPort = & $swap $Connection.LocalPort
    $row.RemotePort = & $swap $Connection.RemotePort
    # It fails for one that is gone already, as the second end of a loopback connection is.
    $r = [Kite.IpHelper]::SetTcpEntry([ref]$row)
    $left = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -eq $Connection.LocalPort -and $_.RemotePort -eq $Connection.RemotePort -and $_.LocalAddress -eq $Connection.LocalAddress }
    if ($left) { Fail "SetTcpEntry left $($Connection.LocalPort) -> $($Connection.RemotePort) open: error $r" }
}
function Streams {
    $m = [regex]::Match((& $Kite status --socket $pipe | Out-String), 'streams: (\d+)')
    [int]$m.Groups[1].Value
}
function Echo-Tcp([Net.Sockets.TcpClient]$Client, [int]$Size) {
    $data = [byte[]]::new($Size)
    [Random]::new(1).NextBytes($data)
    $back = [byte[]]::new($Size)
    try {
        $s = $Client.GetStream()
        $s.ReadTimeout = $s.WriteTimeout = 10000
        $s.Write($data, 0, $Size)
        $s.ReadExactly($back, 0, $Size)
        [Linq.Enumerable]::SequenceEqual($data, $back)
    } catch { $false }
}
function Echo-Udp([Net.Sockets.UdpClient]$Client, [byte[]]$Data) {
    try {
        $null = $Client.Send($Data, $Data.Length)
        $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        , $Client.Receive([ref]$from)
    } catch { $null }
}
function Test-SocketCut([int]$KitePid) {
    $ports = @(Get-NetTCPConnection -OwningProcess $KitePid -State Listen -ErrorAction SilentlyContinue)
    $tcp = [Net.Sockets.TcpClient]::new('203.0.113.5', 7)
    $udp = [Net.Sockets.UdpClient]::new('203.0.113.5', 7)
    $dns = [Net.Sockets.UdpClient]::new('9.9.9.9', 53)
    $udp.Client.ReceiveTimeout = $dns.Client.ReceiveTimeout = 5000
    # example.com, type A.
    $query = [byte[]](@(1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) + [Text.Encoding]::ASCII.GetBytes('example') + @(3) + [Text.Encoding]::ASCII.GetBytes('com') + @(0, 0, 1, 0, 1))
    try {
        if (-not (Echo-Tcp $tcp 100000)) { Fail 'no TCP through the tunnel' }
        if ((Echo-Udp $udp @(1, 2, 3)).Count -ne 3) { Fail 'no UDP through the tunnel' }
        if (-not (Echo-Udp $dns $query)) { Fail 'no DNS through the tunnel' }

        $own = @(Get-NetTCPConnection -OwningProcess $KitePid -State Established | Where-Object { $_.LocalAddress -match '\.' -and $_.RemotePort -ne 7000 })
        # Both ends in kite: a flow over the loopback.
        $inside = @($own | Where-Object { $own.LocalPort -contains $_.RemotePort })
        $own | ForEach-Object { Write-Host "kite: $($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort)"; Cut-Tcp $_ }
        Write-Host "cut $($own.Count) TCP connections of kite, $($inside.Count) of them inside it"
        if (-not (Echo-Tcp $tcp 100000)) { Fail "a TCP flow did not survive the cut of kite's own connections" }
        if ((Echo-Udp $udp @(4, 5, 6)).Count -ne 3) { Fail "a UDP flow did not survive the cut of kite's own connections" }
        if (-not (Echo-Udp $dns $query)) { Fail "DNS did not survive the cut of kite's own connections" }
        if ($ports -or $inside) { Fail "TUN mode opened local TCP: ports $($ports.LocalPort), connections $($inside.LocalPort)" }

        # The program's own connection, cut while it is idle: its stream must end at once.
        $before = Streams
        $port = ([Net.IPEndPoint]$tcp.Client.LocalEndPoint).Port
        $mine = Get-NetTCPConnection -OwningProcess $PID -LocalPort $port -RemotePort 7
        Cut-Tcp $mine
        Wait-For "the cut program's stream to end" { (Streams) -lt $before } 5
        if (Echo-Tcp $tcp 10) { Fail 'a cut connection still carries data' }
        Write-Host 'socket cut: flows survive it inside kite, and a cut program loses its flow at once'
    } finally {
        $tcp.Dispose(); $udp.Dispose(); $dns.Dispose()
    }
}
# How a program's connect ends, and after how many milliseconds.
function Connect-Result([string]$Ip) {
    $s = [Net.Sockets.Socket]::new('InterNetwork', 'Stream', 'Tcp')
    $time = [Diagnostics.Stopwatch]::StartNew()
    try { $s.Connect($Ip, 443); $how = 'Connected' } catch { $how = [string]$_.Exception.GetBaseException().SocketErrorCode } finally { $s.Dispose() }
    [pscustomobject]@{ How = $how; Ms = $time.ElapsedMilliseconds }
}
# A connect ends the way the phone's does (relay-dev stands in for the targets).
function Test-Connects {
    $refused = Connect-Result '203.0.113.201'
    $slow = 1..5 | ForEach-Object { Connect-Result '203.0.113.203' }
    $silent = Connect-Result '203.0.113.202'
    Write-Host "connect: refused target $($refused.How) after $($refused.Ms) ms, 300 ms target $($slow.How | Select-Object -Unique) after $($slow.Ms -join ', ') ms, silent target $($silent.How) after $($silent.Ms) ms"
    # Windows sends its SYN three times before it believes a reset, for any server.
    if ($refused.How -ne 'ConnectionRefused' -or $refused.Ms -gt 5000) { Fail 'a refused connect does not fail as one' }
    if ($slow | Where-Object { $_.How -ne 'Connected' -or $_.Ms -lt 295 -or $_.Ms -gt 800 }) { Fail 'a connect does not take as long as the target' }
    if ($silent.How -ne 'TimedOut' -or $silent.Ms -lt 10000) { Fail 'a connect without an answer does not time out' }
}
# The daemon's memory, for the pull request; the service is not measured.
# Windows must see the Internet behind kite0 from the traffic on it, without waiting for its own probe
# (which cannot succeed here): VPN clients refuse to start on an adapter without Internet.
function Test-InternetSeen([datetime]$Since) {
    $guid = (Adapter).InterfaceGuid
    $seen = { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-NCSI/Operational'; Id = 4042; StartTime = $Since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -like "*$guid*" } | Sort-Object TimeCreated }
    $tcp = [Net.Sockets.TcpClient]::new('203.0.113.5', 80)
    try {
        $end = (Get-Date).AddSeconds(60)
        do {
            Echo-Tcp $tcp 4000
            Start-Sleep -Milliseconds 500
            $events = @(& $seen)
            $ok = @($events | Where-Object { $_.Message -match 'Capability: Internet.*PassivePacketHops' })
        } while (-not $ok -and (Get-Date) -lt $end)
    } finally { $tcp.Dispose() }
    $events | ForEach-Object { Write-Host ('ncsi {0:HH:mm:ss.fff} {1}' -f $_.TimeCreated, ($_.Message -replace '\s+', ' ')) }
    if (-not $ok) { Fail 'Windows does not see the Internet behind kite0' }
    Write-Host 'Windows sees the Internet behind kite0 from its traffic'
}

function Write-Rss([string]$When) {
    if ($Service) { return }
    $p = Get-Process -Id $daemon.Id
    Write-Host ("daemon memory, {0}: working set {1:N0} KiB, private {2:N0} KiB" -f $When, ($p.WorkingSet64 / 1KB), ($p.PrivateMemorySize64 / 1KB))
}

function Start-Relay([string]$Name) {
    $p = Start-Logged $RelayDev @($relay, '--echo') $Name
    Wait-For 'relay-dev' { (Get-Content (Join-Path $work "$Name.log") -ErrorAction SilentlyContinue) -match 'listening' }
    $p
}

# Pairing: kite pair asks for the code the phone would show.
function Pair([string]$Name) {
    $pair = [Diagnostics.Process]::new()
    $pair.StartInfo.FileName = $Kite
    $pair.StartInfo.Arguments = "pair --socket $pipe --tcp $relay"
    $pair.StartInfo.RedirectStandardInput = $true
    $pair.StartInfo.RedirectStandardOutput = $true
    $pair.StartInfo.UseShellExecute = $false
    $null = $pair.Start()
    $script:code = $null
    Wait-For 'the pairing code' {
        $m = [regex]::Match((Get-Content (Join-Path $work "$Name.log") -Raw), 'pairing code (\d{6})')
        if ($m.Success) { $script:code = $m.Groups[1].Value }
        $script:code
    }
    $pair.StandardInput.WriteLine($script:code)
    if (-not $pair.WaitForExit(30000) -or $pair.ExitCode -ne 0) { Fail 'pairing failed' }
}

function Kite([string[]]$Arguments) {
    & $Kite @Arguments --socket $pipe
    if ($LASTEXITCODE -ne 0) { Fail "kite $($Arguments -join ' ') exited with $LASTEXITCODE" }
}

# A typed list: with a single card it would be a number, and += below would add to it.
[int[]]$cardsBefore = @(Get-NetAdapter -Physical).ifIndex
$unknown = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Where-Object ifIndex -notin $cardsBefore)
if ($unknown) { throw "the default route is on $($unknown.InterfaceAlias), which is not in the list of network cards" }
Write-Host "network cards of this computer: $($cardsBefore.Count)"
$weakBefore = @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object WeakHostReceive -eq 'Enabled').Count
$foreign = $null
try {
    Assert-Clean 'before the test'
    # Somebody else's loopback adapter, with the same driver. Kite must not touch it.
    [Kite.Foreign]::Add()
    Wait-For 'the other loopback adapter' { All-Adapters | Where-Object { $_.InterfaceDescription -match 'loopback' -and $_.PnPDeviceID -like 'ROOT\NET\*' -and $_.Status -eq 'Up' } }
    $foreign = All-Adapters | Where-Object { $_.InterfaceDescription -match 'loopback' -and $_.PnPDeviceID -like 'ROOT\NET\*' } | Select-Object -First 1
    Set-NetIPInterface -InterfaceIndex $foreign.ifIndex -Dhcp Disabled
    New-NetIPAddress -InterfaceIndex $foreign.ifIndex -IPAddress 10.77.0.1 -PrefixLength 24 | Out-Null
    $cardsBefore += $foreign.ifIndex
    $foreignSince = (Get-PnpDeviceProperty -InstanceId $foreign.PnPDeviceID -KeyName DEVPKEY_Device_LastArrivalDate).Data

    $relayProc = Start-Relay 'relay'
    if (-not $Service) {
        $daemon = Start-Logged $Kite @('daemon', '--socket', $pipe, '--state-dir', (Join-Path $work 'state')) 'daemon'
        Wait-For 'the daemon' { (Get-Content (Join-Path $work 'daemon.err.log') -ErrorAction SilentlyContinue) -match 'daemon ready' }
    }

    Pair 'relay'

    # A network card with a route for half of all addresses would take that half from the tunnel.
    $way = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    New-NetRoute -DestinationPrefix 0.0.0.0/1 -InterfaceIndex $way.ifIndex -NextHop $way.NextHop -PolicyStore ActiveStore | Out-Null
    try {
        $said = "$(& $Kite connect --tcp $relay --tun --socket $pipe 2>&1)"
        if ($LASTEXITCODE -eq 0 -or $said -notmatch 'large part of all IPv4') { Fail "kite started beside a card that has half of all addresses: $said" }
    } finally { Remove-NetRoute -DestinationPrefix 0.0.0.0/1 -InterfaceIndex $way.ifIndex -Confirm:$false }
    Wait-For 'the adapter to go' { -not (Adapter) -and (Defaults).Count -eq 0 } 30
    $around = 'a network card carries traffic'

    # A clean disconnect takes everything away.
    $fresh = -not (Test-Path (Join-Path $env:ProgramData 'Kite\adapter.luid'))
    $since = Get-Date
    Kite @('connect', '--tcp', $relay, '--tun')
    Assert-Up $false
    # The first time Windows has to say which LUID it gives.
    if ($fresh) { Wait-For 'the adapter to have been created twice' { (Adapter-Deletes $since) -eq 1 } 10 }
    Write-Host 'tunnel is up: routes, DNS server, filters, address and the route to 1.1.1.1 are as expected'
    Kite @('status')
    Write-Rss 'tunnel up'
    Test-InternetSeen $since
    Test-Connects
    Test-EthernetClient
    Write-Rss 'after the Ethernet adapter carried traffic'
    if ($SingBox) { Test-SingBox (Resolve-Path $SingBox).Path }
    if (-not $Service) { Test-SocketCut $daemon.Id }

    # relay-dev --echo reaches no resolver: with encrypted DNS on a lookup fails and kite says why. It
    # stays on for the second VPN, whose DNS kite0 must follow all the same.
    Kite @('encrypted-dns', 'on')
    if (Resolve-DnsName -Name example.com -Server 1.1.1.1 -DnsOnly -ErrorAction SilentlyContinue) { Fail 'a name resolved without a resolver' }
    $said = & $Kite status --socket $pipe
    if (-not ($said -match 'encrypted DNS: no server answers')) { Fail "kite status does not say that no resolver answers: $said" }
    Write-Rss 'encrypted DNS on'

    if ($FakeVpn) {
        $vpn = Start-Logged (Resolve-Path $FakeVpn).Path @((Join-Path (Split-Path $Kite) 'wintun.dll')) 'vpn2'
        Wait-For 'the second VPN' { (Get-NetAdapter -Name vpn2 -ErrorAction SilentlyContinue) -and (Dns-Of vpn2) -contains '10.99.0.1' }
        Wait-For 'traffic to take the second VPN' { (Route-To 1.1.1.1) -eq 'vpn2' } 15
        # What WireGuard, OpenVPN and sing-box take for their own way out: the default route with
        # the lowest metric, their own adapter left out.
        $uplink = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 |
            Where-Object { $_.InterfaceAlias -ne 'vpn2' } |
            Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric } |
            Select-Object -First 1
        if ($uplink.InterfaceAlias -ne 'kite0' -or $uplink.NextHop -ne '198.18.0.2') {
            Fail "a VPN would leave through $($uplink.InterfaceAlias) via $($uplink.NextHop), not through the tunnel"
        }
        Wait-For 'kite0 to leave DNS to the second VPN' { (Dns-Of kite0).Count -eq 0 } 15
        # As OpenVPN takes everything: both halves, on a virtual adapter.
        foreach ($half in '0.0.0.0/1', '128.0.0.0/1') { New-NetRoute -DestinationPrefix $half -InterfaceAlias vpn2 -PolicyStore ActiveStore | Out-Null }
        Start-Sleep -Seconds 1
        if ((& $Kite status --socket $pipe) -match $around) { Fail 'kite takes a second VPN for a network card' }
        Start-Sleep -Seconds 6
        Write-Rss 'second VPN up'
        Stop-Process -Id $vpn.Id -Force
        $gone = Get-Date
        Wait-For 'kite0 to take DNS back' { (Dns-Of kite0) -contains '1.1.1.1' } 15
        Write-Host "kite0 took DNS back $([int]((Get-Date) - $gone).TotalMilliseconds) ms after the second VPN was killed"
        Wait-For 'traffic to come back to the tunnel' { (Route-To 1.1.1.1) -eq 'kite0' } 15
        Assert-Ethernet
        Write-Host 'second VPN: it carries the traffic, its way out is the tunnel, and DNS follows it'
    }
    Kite @('encrypted-dns', 'off')

    # Without the kill switch nothing stops a connection that does not use the tunnel's routes; this
    # is what the next part must see blocked. DNS out of the network card stays blocked by the guard.
    if ((& $Kite status --socket $pipe) -match $around) { Fail 'status says that a network card carries traffic while the tunnel does' }
    Drop-TunnelRoutes
    Wait-For 'status to say that the network card carries the traffic' { (& $Kite status --socket $pipe) -match $around } 5
    if (-not (Reach)) { Fail 'without the kill switch, tunnel routes gone: a connection to 1.1.1.1 does not get out' }
    if (Reach-Dns) { Fail 'the DNS guard let a query to 8.8.8.8 out of the network card' }
    Kite @('disconnect')
    Wait-For 'the adapter to go' { -not (Adapter) -and (Defaults).Count -eq 0 } 30
    Assert-Clean 'after disconnect'
    if ((Kite-Filters).Count -ne 0) { Fail 'filters are left after disconnect' }
    Assert-Open 'after disconnect'
    Write-Host 'clean after disconnect'

    # A firewall owned by another program must still block the fallback connection when
    # Kite loses its routes, and Kite's disconnect must leave the other firewall intact.
    $externalBlock = "kite-smoke-external-$([guid]::NewGuid())"
    $hasIPv6 = Reach-IPv6
    if ($FakeVpn) {
        $peer = Start-Logged (Resolve-Path $FakeVpn).Path @((Join-Path (Split-Path $Kite) 'wintun.dll'), '--ipv6-peer') 'ipv6-peer'
        Wait-For 'local IPv6 adapter' { Get-NetAdapter -Name kite-test-peer -ErrorAction SilentlyContinue }
        New-NetIPAddress -InterfaceAlias kite-test-peer -IPAddress 'fd42:192::1' -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
        Wait-For 'local IPv6 UDP response before blocking' { Reach-LocalIPv6 }
        Write-Host 'local IPv6 peer answered before blocking'
    }
    try {
        New-NetFirewallRule -Name $externalBlock -DisplayName $externalBlock -Direction Outbound `
            -Action Block -RemoteAddress '1.1.1.1','8.8.8.8','2606:4700:4700::1111','fd42:192::2' -ErrorAction Stop | Out-Null
        Assert-Blocked 'external firewall, Kite idle'
        if ($FakeVpn -and (Reach-LocalIPv6)) { Fail 'local IPv6 escaped the independent block while idle' }
        if ($hasIPv6 -and (Reach-IPv6)) { Fail 'IPv6 escaped the external firewall with Kite idle' }
        Kite @('connect', '--tcp', $relay, '--tun')
        Assert-Up $false
        if ($FakeVpn -and (Reach-LocalIPv6)) { Fail 'local IPv6 escaped the independent block while connected' }
        Drop-TunnelRoutes
        Assert-Blocked 'external firewall, Kite routes gone'
        if ($FakeVpn -and (Reach-LocalIPv6)) { Fail 'local IPv6 escaped the independent block after route loss' }
        if ($hasIPv6 -and (Reach-IPv6)) { Fail 'IPv6 escaped the external firewall after route loss' }
        Kite @('disconnect')
        Wait-For 'the adapter to go' { -not (Adapter) -and (Defaults).Count -eq 0 } 30
        Assert-Clean 'after disconnect with external firewall'
        Assert-Blocked 'external firewall after Kite disconnect'
        if ($FakeVpn -and (Reach-LocalIPv6)) { Fail 'local IPv6 escaped the independent block after disconnect' }
        if ($hasIPv6 -and (Reach-IPv6)) { Fail 'IPv6 escaped the external firewall after disconnect' }
    } finally {
        Remove-NetFirewallRule -Name $externalBlock -ErrorAction SilentlyContinue
    }
    Assert-Open 'after external firewall removal'
    if ($FakeVpn) {
        Wait-For 'local IPv6 UDP response after rule removal' { Reach-LocalIPv6 }
        Write-Host 'local IPv6 block held while idle, connected, after route loss and after disconnect; echo restored'
        Stop-Process -Id $peer.Id -Force
    }
    if (-not $hasIPv6) { Write-Host 'external firewall: public IPv6 probe skipped, no working baseline' }

    # The kill switch: the phone goes away, the tunnel's routes go too, and nothing may leave.
    Kite @('connect', '--tcp', $relay, '--tun', '--kill-switch')
    Assert-Up $true
    if (-not ((& $Kite status --socket $pipe) -match 'kill switch: on')) { Fail 'status does not show the kill switch' }
    $r = [Kite.Ethernet]::Udp((Ethernet).ifIndex, 200, 1200)
    if ($r -notmatch '^200 of 200 back') { Fail "the kill switch blocks the Ethernet adapter: $r" }
    # More than a megabyte has gone through by now, so this limit ends the connection at once.
    Kite @('data', 'limit', '0.001')
    Wait-For 'the data limit to end the connection' { (& $Kite status --socket $pipe 2>&1) -match 'state: idle' }
    Wait-For 'the adapter to go' { -not (Adapter) -and (Defaults).Count -eq 0 } 30
    Assert-Blocked 'kill switch on, data limit reached'
    & $Kite connect --tcp $relay --tun --kill-switch --socket $pipe 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { Fail 'kite connected past the data limit' }
    Kite @('data', 'limit', 'off')
    # Proxy mode changes nothing about the block, so the status still tells of it, and Disconnect lifts it.
    Kite @('connect', '--tcp', $relay)
    if (-not ((& $Kite status --socket $pipe) -match 'kill switch: on')) { Fail 'the status in proxy mode hides the block of an earlier connection' }
    Assert-Blocked 'proxy mode after the kill switch'
    Kite @('disconnect')
    Assert-Open 'after disconnect from proxy mode'
    # A connection from before ends too, instead of going on around the tunnel.
    $old = [Net.Sockets.TcpClient]::new('1.1.1.1', 80)
    if (-not (Ask-Http $old)) { Fail 'no answer from 1.1.1.1 before the kill switch' }
    Kite @('connect', '--tcp', $relay, '--tun', '--kill-switch')
    Assert-Up $true
    if (Ask-Http $old) { Fail 'a connection that was open before the kill switch still gets out' }
    $old.Dispose()
    Write-Host 'data limit: it ends the connection, nothing gets out, and it connects again without it'
    Stop-Process -Id $relayProc.Id -Force
    Wait-For 'the tunnel to notice the lost relay' { (& $Kite status --socket $pipe) -match 'state: reconnecting' }
    Drop-TunnelRoutes
    Assert-Blocked 'kill switch on, relay gone'
    Test-EthernetOrphan 'kill switch on, relay gone'
    Write-Host 'kill switch: nothing gets out while the relay is gone'
    Kite @('disconnect')
    Wait-For 'the adapter to go' { -not (Adapter) -and (Defaults).Count -eq 0 } 30
    Assert-Clean 'after disconnect with the kill switch'
    Assert-Open 'after disconnect with the kill switch'
    Write-Host 'kill switch: lifted by disconnect'

    # A new relay, a new pairing.
    $relayProc = Start-Relay 'relay2'
    Pair 'relay2'

    # A daemon that is killed leaves the DNS guard and the kill switch's block behind; restore takes
    # them away. The service is started again by the service manager, and cleans up when it starts,
    # except for the block.
    Kite @('connect', '--tcp', $relay, '--tun', '--kill-switch')
    Assert-Up $true
    if ($Service) {
        $id = (Get-CimInstance Win32_Service -Filter "Name='Kite'").ProcessId
        Stop-Process -Id $id -Force
        Wait-For 'the service to run again' {
            $now = (Get-CimInstance Win32_Service -Filter "Name='Kite'").ProcessId
            $now -ne 0 -and $now -ne $id
        } 60
        Wait-For 'the service to clean up' { -not (Adapter) -and (Defaults).Count -eq 0 } 60
        Assert-Clean 'after the service restarted'
        Assert-Blocked 'after the service was killed with the kill switch on'
        if ("$(& $Kite status --socket $pipe 2>&1)" -notmatch 'stays blocked') { Fail 'the service that started again does not say that traffic is blocked' }
        # A new start that fails must not lift it. A network card with a better metric makes it fail
        # late, with everything already set up.
        $card = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
        $was = $card.RouteMetric
        try {
            Set-NetIPInterface -InterfaceIndex $card.ifIndex -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 1
            Set-NetRoute -InterfaceIndex $card.ifIndex -DestinationPrefix '0.0.0.0/0' -RouteMetric 0
            $out = & $Kite connect --tcp $relay --tun --kill-switch --socket $pipe 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -or $out -notmatch 'better metric') { Fail "the start should fail on the card's metric: $out" }
            Assert-Blocked 'after a start with the kill switch failed'
            if ("$(& $Kite status --socket $pipe 2>&1)" -notmatch 'kill switch: on') { Fail 'status hides the block after a start that failed' }
        } finally {
            Set-NetRoute -InterfaceIndex $card.ifIndex -DestinationPrefix '0.0.0.0/0' -RouteMetric $was
            Set-NetIPInterface -InterfaceIndex $card.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled
        }
        Wait-For 'the adapter of the failed start to go' { -not (Adapter) -and (Defaults).Count -eq 0 } 60
        Write-Host 'a failed start leaves the block of the lost tunnel in place'
        & $Kite restore
        if ($LASTEXITCODE -ne 0) { Fail "kite restore exited with $LASTEXITCODE" }
        Assert-Open 'after restore'
        Write-Host 'clean after the service was killed and started again'
    }
    else {
        Stop-Process -Id $daemon.Id -Force
        $daemon.WaitForExit()
        Start-Sleep -Seconds 2
        Write-Host ("after the kill: adapter={0} routes={1}" -f [bool](Adapter), (Defaults).Count)
        Assert-Blocked 'after the daemon was killed with the kill switch on'
        if (-not (Ethernet)) { Fail 'the killed daemon took the Ethernet adapter along, so nothing is tested' }
        Test-EthernetOrphan 'after the daemon was killed'
        & $Kite restore
        if ($LASTEXITCODE -ne 0) { Fail "kite restore exited with $LASTEXITCODE" }
        Wait-For 'the adapter to go' { -not (Adapter) } 30
        Assert-Clean 'after restore'
        Assert-Open 'after restore'
        Write-Host 'clean after kill and restore'
    }
    if ((Kite-Filters).Count -ne 0) { Fail 'filters are left after restore' }

    # A new process remembers the adapter and creates it once.
    if ($Service) { Restart-Service Kite }
    else {
        $daemon = Start-Logged $Kite @('daemon', '--socket', $pipe, '--state-dir', (Join-Path $work 'state')) 'daemon'
    }
    Wait-For 'the new process' { & $Kite peers --socket $pipe 2>$null | Out-Null; $LASTEXITCODE -eq 0 }
    $since = Get-Date
    Kite @('connect', '--tcp', $relay, '--tun')
    Assert-Up $false
    Start-Sleep -Seconds 5
    if ((Adapter-Deletes $since) -ne 0) { Fail 'the start after a restart created the adapter more than once' }
    Kite @('disconnect')
    Wait-For 'the adapter to go' { -not (Adapter) -and (Defaults).Count -eq 0 } 30
    Assert-Clean 'after the second start'
    # The log does show the one deletion there is.
    Wait-For 'the deletion in the log' { (Adapter-Deletes $since) -eq 1 } 10
    Write-Host 'after a restart: one kite0, created once, with the GUID of its LUID; gone after disconnect'

    # What 0.1.0-rc.2 left when it was killed: its state file and its catch-all DNS rule. The next
    # start or restore takes the rule away.
    Set-Content -Path (Join-Path $env:ProgramData 'Kite\tun.state') -Value '' -NoNewline
    Add-DnsClientNrptRule -Namespace '.' -NameServers '1.1.1.1' -Comment 'kite'
    & $Kite restore
    if ($LASTEXITCODE -ne 0) { Fail "kite restore exited with $LASTEXITCODE" }
    if ((Rules).Count -ne 0) { Fail 'restore left the DNS rule of an earlier version' }
    if (Test-Path (Join-Path $env:ProgramData 'Kite\tun.state')) { Fail 'restore left the state of an earlier version' }
    Write-Host 'clean after what an earlier version left'

    $now = Get-NetAdapter -IncludeHidden -InterfaceIndex $foreign.ifIndex
    $arrived = (Get-PnpDeviceProperty -InstanceId $foreign.PnPDeviceID -KeyName DEVPKEY_Device_LastArrivalDate).Data
    $address = (Get-NetIPAddress -InterfaceIndex $foreign.ifIndex -AddressFamily IPv4).IPAddress
    if ($now.InterfaceGuid -ne $foreign.InterfaceGuid -or $now.Status -ne 'Up' -or $address -ne '10.77.0.1' -or $arrived -ne $foreignSince) {
        Fail "Kite touched another program's loopback adapter: $($now.Status), $address, arrived $arrived, before $foreignSince"
    }
    Write-Host "another program's loopback adapter was left alone"
}
finally {
    foreach ($p in $procs) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    & $Kite restore 2>$null
    if ($foreign) { pnputil /remove-device $foreign.PnPDeviceID | Out-Null }
    Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'kite' } | Remove-DnsClientNrptRule -Force
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
