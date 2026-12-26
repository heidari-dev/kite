# Tests "block Microsoft connections" on Windows, with relay-dev standing in for the phone. The filters
# match the program that connects, so a copy of curl.exe under the name of a listed program stands in for
# Microsoft's, and curl.exe itself for everything else. Proxy mode is enough: the filters do not depend on
# the tunnel's routes, and TUN mode has scripts\tun-smoke.ps1.
#
# Run it from an administrator prompt, with a working Internet connection:
#
#   scripts\block-microsoft.ps1 target\release\kite.exe target\release\examples\relay-dev.exe
#
# It adds filters to this machine while it runs, and takes them away.
param(
    [Parameter(Mandatory = $true)][string]$Kite,
    [Parameter(Mandatory = $true)][string]$RelayDev
)

$ErrorActionPreference = 'Stop'
$Kite = (Resolve-Path $Kite).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ("kite-block-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$pipe = '\\.\pipe\kite-block'
$relay = '127.0.0.1:7100'
$url = 'https://github.com/robots.txt'
$curl = "$env:SystemRoot\System32\curl.exe"
$listed = Join-Path $work 'olk.exe'
Copy-Item $curl $listed
# To a filter this is Windows' host of services with a token that names none of them, which is how the
# update services look when they connect as whoever asked them to.
$unnamed = Join-Path $work 'system32\svchost.exe'
New-Item -ItemType Directory -Path (Split-Path $unnamed) | Out-Null
Copy-Item $curl $unnamed
$tcp6 = [Net.Sockets.TcpListener]::new([Net.IPAddress]::IPv6Loopback, 0)
$tcp6.Start()
$udp6 = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::IPv6Loopback, 0))

function Fail([string]$Message) {
    Get-ChildItem $work -Filter *.log | ForEach-Object { Write-Host "--- $($_.Name)"; Get-Content $_.FullName }
    throw "FAIL: $Message"
}
function Start-Logged([string]$Exe, [string[]]$Arguments, [string]$Name) {
    Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $work "$Name.log") -RedirectStandardError (Join-Path $work "$Name.err.log")
}
function Wait-For([string]$What, [scriptblock]$Condition, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $deadline) { Fail "timed out waiting for $What" }
        Start-Sleep -Milliseconds 200
    }
}
function Kite([string[]]$Arguments) {
    $said = & $Kite @Arguments --socket $pipe
    if ($LASTEXITCODE -ne 0) { Fail "kite $($Arguments -join ' ') exited with $LASTEXITCODE" }
    $said
}
function Start-Daemon {
    $script:daemon = Start-Logged $Kite @('daemon', '--socket', $pipe, '--state-dir', (Join-Path $work 'state')) 'daemon'
    Wait-For 'the daemon' { (Get-Content (Join-Path $work 'daemon.err.log') -ErrorAction SilentlyContinue) -match 'daemon ready' }
}
function Connect { Kite @('connect', '--tcp', $relay, '--listen', '127.0.0.1:1081') | Out-Null }
# Everything of Kite in the filtering engine, sublayers included.
function Left-Over {
    $file = Join-Path $work 'wfp.xml'
    netsh wfp show state file=$file | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'netsh wfp show state failed' }
    # Not as XML: other providers' data in it can hold bytes that no parser takes.
    [regex]::Matches((Get-Content -Raw $file), '<name>Kite ').Count
}
# What each program gets: 0, or 7 for a refused connection.
function Check([string]$When, [bool]$Blocked) {
    & $listed -sS --retry 2 -m 20 -o NUL $url 2>$null
    $one = $LASTEXITCODE
    & $curl -sS --retry 2 --retry-all-errors -m 20 -o NUL $url
    $other = $LASTEXITCODE
    if ($other -ne 0) { Fail "${When}: another program does not get out ($other)" }
    if (($one -eq 7) -ne $Blocked -or (-not $Blocked -and $one -ne 0)) { Fail "${When}: the listed program got $one" }
    & $unnamed -sS --retry 2 -m 20 -o NUL $url 2>$null
    if (($LASTEXITCODE -eq 7) -ne $Blocked) { Fail "${When}: a service without a name got $LASTEXITCODE" }
    # Nothing answers there: 28, a timeout, is a connection that was made.
    & $unnamed -s -m 1 -o NUL "http://[::1]:$($tcp6.LocalEndpoint.Port)/"
    if (($LASTEXITCODE -eq 7) -ne $Blocked) { Fail "${When}: IPv6 got $LASTEXITCODE" }
    & $unnamed -s -m 1 -o NUL "tftp://[::1]:$($udp6.Client.LocalEndPoint.Port)/x"
    if (($udp6.Available -eq 0) -ne $Blocked) { Fail "${When}: UDP got $($udp6.Available) bytes through" }
    while ($udp6.Available) { $from = $null; $null = $udp6.Receive([ref]$from) }
    $left = Left-Over
    if (($left -gt 0) -ne $Blocked) { Fail "${When}: $left filters and sublayers of Kite" }
    Write-Host "${When}: listed program and unnamed service, IPv6 and UDP too, $(if ($Blocked) { 'blocked' } else { 'open' }), others open, $left filters and sublayers"
}

$relayProc = $null
$daemon = $null
$pair = $null
$big = $null
$second = $null
try {
    $relayProc = Start-Logged (Resolve-Path $RelayDev).Path @($relay) 'relay'
    Wait-For 'relay-dev' { (Get-Content (Join-Path $work 'relay.log') -ErrorAction SilentlyContinue) -match 'listening' }
    Start-Daemon
    $pair = [Diagnostics.Process]::new()
    $pair.StartInfo.FileName = $Kite
    $pair.StartInfo.Arguments = "pair --socket $pipe --tcp $relay"
    $pair.StartInfo.RedirectStandardInput = $true
    $pair.StartInfo.UseShellExecute = $false
    $null = $pair.Start()
    Wait-For 'the pairing code' { (Get-Content (Join-Path $work 'relay.log') -Raw) -match 'pairing code (\d{6})' }
    $null = (Get-Content (Join-Path $work 'relay.log') -Raw) -match 'pairing code (\d{6})'
    $pair.StandardInput.WriteLine($Matches[1])
    if (-not $pair.WaitForExit(30000) -or $pair.ExitCode -ne 0) { Fail 'pairing failed' }

    # Off is the default, and connecting then adds nothing.
    if ((Kite @('block-microsoft')) -ne 'block Microsoft connections: off') { Fail 'it is not off at first' }
    Connect
    Check 'connected, off' $false

    # A download that is running is cut.
    $big = Start-Logged $listed @('-sS', '--limit-rate', '20k', '-o', 'NUL', 'https://github.com/git-for-windows/git/releases/download/v2.45.0.windows.1/Git-2.45.0-64-bit.exe', '-L') 'open'
    $null = $big.Handle
    Start-Sleep -Seconds 4
    if ($big.HasExited) { Fail "the download ended by itself ($($big.ExitCode))" }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Kite @('block-microsoft', 'on') | Out-Null
    $on = $clock.ElapsedMilliseconds
    # curl notices late: with a limit it reads 100 KB at once and then sleeps for as long as that should have
    # taken, which is 5 s. Windows knows at once.
    Wait-For 'the open connection to be cut' { -not (Get-NetTCPConnection -OwningProcess $big.Id -State Established -ErrorAction SilentlyContinue) } 10
    $cut = $clock.ElapsedMilliseconds
    if (-not $big.WaitForExit(20000)) { Fail 'the download goes on without its connection' }
    Write-Host "turning it on took $on ms, an open download was cut after $cut ms and curl ended after $($clock.ElapsedMilliseconds) ms"
    Check 'turned on while connected' $true
    if (-not ((Kite @('status')) -contains 'block Microsoft connections: on')) { Fail 'status does not say on' }

    # Through a proxy on this computer too.
    & $listed -sS -m 20 -x 'socks5h://127.0.0.1:1081' -o NUL $url 2>$null
    if ($LASTEXITCODE -ne 7) { Fail "the listed program got $LASTEXITCODE through Kite's proxy" }
    & $curl -sS -m 20 -x 'socks5h://127.0.0.1:1081' -o NUL $url
    if ($LASTEXITCODE -ne 0) { Fail "another program got $LASTEXITCODE through Kite's proxy" }

    foreach ($i in 1..20) {
        Kite @('block-microsoft', 'off') | Out-Null
        Kite @('block-microsoft', 'on') | Out-Null
    }
    Check 'after 20 times off and on' $true
    Kite @('block-microsoft', 'off') | Out-Null
    Check 'turned off' $false

    Kite @('block-microsoft', 'on') | Out-Null
    Kite @('disconnect') | Out-Null
    Check 'disconnected, still on' $false
    Connect
    Wait-For 'the filters after connecting' { (Left-Over) -gt 0 }
    Check 'connected again' $true

    Stop-Process -Id $daemon.Id -Force
    $daemon.WaitForExit()
    Wait-For 'the filters of a killed daemon to go' { (Left-Over) -eq 0 } 10
    Check 'daemon killed' $false
    Start-Daemon
    if ((Kite @('block-microsoft')) -notcontains 'block Microsoft connections: on') { Fail 'the setting is not kept' }
    Check 'daemon started again, not connected' $false

    # Somebody else holds the name of the sublayer, as a second Kite would: it cannot go up, the connection
    # stays, and status says why.
    Connect
    Wait-For 'the filters after connecting' { (Left-Over) -gt 0 }
    $first = Join-Path $work 'first'
    Copy-Item (Join-Path $work 'state') $first -Recurse
    $second = Start-Logged $Kite @('daemon', '--socket', "$pipe-2", '--state-dir', $first) 'second'
    Wait-For 'the second daemon' { (Get-Content (Join-Path $work 'second.err.log') -ErrorAction SilentlyContinue) -match 'daemon ready' }
    & $Kite connect --tcp $relay --listen 127.0.0.1:1082 --socket "$pipe-2" | Out-Null
    $said = (& $Kite status --socket "$pipe-2") -join "`n"
    Stop-Process -Id $second.Id -Force
    if ($said -notmatch 'state: connected' -or $said -notmatch 'Microsoft connections are not blocked: ') { Fail "a failure is not told: $said" }
    Write-Host "a failure leaves the connection up and is told: $($said -split "`n" -match 'not blocked')"
    Kite @('block-microsoft', 'off') | Out-Null
    Check 'at the end' $false
    Write-Host 'block Microsoft connections: all as expected'
} finally {
    foreach ($p in $daemon, $relayProc, $pair, $big, $second) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force } }
}
