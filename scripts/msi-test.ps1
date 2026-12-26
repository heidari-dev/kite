# Installs the MSI on this machine, checks what it did, runs the TUN smoke test against the
# installed service, uninstalls it and checks that nothing is left. CI runs it on a Windows runner;
# by hand it needs an administrator prompt and changes this computer (a service, a local group,
# routes and DNS settings for a moment), then puts it all back:
#
#   scripts\msi-test.ps1 dist\kite-0.1.0-x86_64.msi target\release\examples\relay-dev.exe
#
# With -Newer, an installer of a later version, it upgrades while Full mode runs, and then uninstalls
# while it runs again.
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$RelayDev,
    [string]$Newer
)

$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path $Msi).Path
$RelayDev = (Resolve-Path $RelayDev).Path
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path ([IO.Path]::GetTempPath()) 'kite-msi'
New-Item -ItemType Directory -Path $log -Force | Out-Null
$app = Join-Path $env:ProgramFiles 'Kite'
$data = Join-Path $env:ProgramData 'Kite'
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Kite\Kite.lnk'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()

function Fail([string]$Message) {
    foreach ($f in Get-ChildItem $log -Filter *.log -ErrorAction SilentlyContinue) {
        Write-Host "--- $($f.Name) (tail)"
        Get-Content $f.FullName -Tail 60
    }
    if (Test-Path (Join-Path $data 'kite.log')) {
        Write-Host '--- kite.log'
        Get-Content (Join-Path $data 'kite.log') -Tail 60
    }
    throw "FAIL: $Message"
}

function Msiexec([string]$What, [string]$Name, [string]$Ui = '/qn') {
    $p = Start-Process msiexec.exe -ArgumentList $What, "`"$Msi`"", $Ui, '/l*v', "`"$log\$Name.log`"" -PassThru
    $null = $p.Handle # or there is no exit code
    # A window that waits for an answer would never end.
    if (-not $p.WaitForExit(240000)) { Fail "msiexec $What did not end" }
    if ($p.ExitCode -ne 0) { Fail "msiexec $What exited with $($p.ExitCode)" }
}

function Check([bool]$Condition, [string]$Message) { if (-not $Condition) { Fail $Message } }

Check (-not (Get-Service Kite -ErrorAction SilentlyContinue)) 'the service Kite exists before the install'
Check (-not (Test-Path $app)) 'Program Files\Kite exists before the install'
Check (-not (Get-LocalGroup -Name kite -ErrorAction SilentlyContinue)) 'the group kite exists before the install'

Msiexec '/i' 'install'

# What the install did.
foreach ($f in 'kite.exe', 'kite-desktop.exe', 'wintun.dll', 'wintun-LICENSE.txt', 'LICENSE.txt', 'third-party.txt',
        'adb.exe', 'AdbWinApi.dll', 'AdbWinUsbApi.dll', 'adb-NOTICE.txt') {
    Check (Test-Path (Join-Path $app $f)) "$f was not installed"
}
$svc = Get-CimInstance Win32_Service -Filter "Name='Kite'"
Check ($null -ne $svc) 'the service Kite was not installed'
Check ($svc.State -eq 'Running') "the service is $($svc.State), not Running"
Check ($svc.StartMode -eq 'Auto') "the service starts as $($svc.StartMode), not Auto"
Check ($svc.StartName -eq 'LocalSystem') "the service runs as $($svc.StartName)"
# The path to the program is quoted, or a program in C:\ called Program.exe would run instead.
$expected = "`"$app\kite.exe`" daemon --service"
Check ($svc.PathName -eq $expected) "the service command is $($svc.PathName), not $expected"
$privs = (sc.exe qprivs Kite | Select-String 'Se\w+Privilege' -AllMatches).Matches.Value | Sort-Object
Write-Host "required privileges: $($privs -join ', ')"
Check ($privs.Count -ge 1 -and $privs.Count -le 4) 'the service token is not cut down'
Check (Test-Path $menu) 'no Start menu entry'
Check ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').Kite -like '*kite-desktop.exe*--hidden') 'no autostart entry'
Check ($null -ne (Get-LocalGroup -Name kite -ErrorAction SilentlyContinue)) 'the group kite was not made'
$members = (Get-LocalGroupMember -Group kite).SID.Value
Check ($members -contains $me.User.Value) 'the person who installed is not in the group kite'
Check ((Get-Content (Join-Path $data 'users')) -contains $me.User.Value) 'the person who installed is not in the users file'
# The data directory is closed to ordinary users.
$acl = (icacls $data | Out-String)
foreach ($other in 'BUILTIN\Users', 'Everyone', 'Authenticated Users') {
    Check (-not $acl.Contains($other)) "$other can reach $data"
}
$adbSig = Get-AuthenticodeSignature (Join-Path $app 'adb.exe')
Check ($adbSig.Status -eq 'Valid' -and $adbSig.SignerCertificate.GetNameInfo('SimpleName', $false) -eq 'Google LLC') 'adb.exe is not signed by Google LLC'
Write-Host 'installed as expected'

# The service answers on its pipe.
$out = & "$app\kite.exe" peers 2>&1
Check ($LASTEXITCODE -eq 0) "kite peers through the service failed: $out"

# Pairing in the window, over WiFi: consent, the helper, the code, Done, and the connection after it.
& (Join-Path $here 'window-pair.ps1') $RelayDev

# Everything TUN mode does, with the cut-down token of the installed service.
& (Join-Path $here 'tun-smoke.ps1') "$app\kite.exe" $RelayDev -Service
if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { Fail 'the smoke test against the service failed' }

# An upgrade and the uninstall in the middle of a connection. Nothing of the tunnel may stay behind.
function Connect-Full {
    $relay = Start-Process -FilePath $RelayDev -ArgumentList '127.0.0.1:7000', '--echo' -PassThru -WindowStyle Hidden -RedirectStandardOutput "$log\relay.out"
    $pair = [Diagnostics.Process]::new()
    $pair.StartInfo.FileName = "$app\kite.exe"
    $pair.StartInfo.Arguments = 'pair --tcp 127.0.0.1:7000'
    $pair.StartInfo.RedirectStandardInput = $pair.StartInfo.RedirectStandardOutput = $true
    $pair.StartInfo.UseShellExecute = $false
    $null = $pair.Start()
    # The code shows once the computer asks.
    foreach ($i in 1..100) { Start-Sleep -Milliseconds 200; if ((Get-Content "$log\relay.out" -Raw) -match 'pairing code (\d{6})') { break } }
    $pair.StandardInput.WriteLine($Matches[1])
    Check ($pair.WaitForExit(30000) -and $pair.ExitCode -eq 0) 'pairing failed'
    & "$app\kite.exe" connect --tcp 127.0.0.1:7000 --tun | Out-Null
    Check ($LASTEXITCODE -eq 0) 'kite connect failed'
    foreach ($i in 1..60) { if (@(Ethernet-Devices).Count -and (Get-NetIPInterface -InterfaceAlias kite0 -AddressFamily IPv4 -ErrorAction SilentlyContinue).WeakHostReceive -eq 'Enabled') { break }; Start-Sleep 1 }
    Check (@(Ethernet-Devices).Count -eq 1) 'no Ethernet adapter'
    $relay
}
function Ethernet-Devices { Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object InstanceId -like 'ROOT\KITE\*' }
function Check-TunnelGone([string]$When) {
    Check (-not (Get-NetAdapter -Name kite0 -ErrorAction SilentlyContinue)) "${When}: the adapter is still there"
    Check (@(Ethernet-Devices).Count -eq 0) "${When}: the Ethernet adapter is still there"
    Check (-not (Get-NetIPAddress -IPAddress 198.51.100.1, 198.18.0.1 -ErrorAction SilentlyContinue)) "${When}: an address is still there"
}
if ($Newer) {
    $relay = Connect-Full
    # The app is open too, as it is for everybody who updates. The installer must end it without help
    # from Windows, which cannot close it, and open the new one.
    $open = Start-Process (Join-Path $app 'kite-desktop.exe') -PassThru
    Start-Sleep -Seconds 5
    Check (-not $open.HasExited) 'the app does not run'
    $since = Get-Date
    $Msi = (Resolve-Path $Newer).Path
    Msiexec '/i' 'upgrade' '/qb!-'
    $took = [int]((Get-Date) - $since).TotalSeconds
    $restarts = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-RestartManager'; Id = 10002, 10006, 10010; StartTime = $since } -ErrorAction SilentlyContinue
    if ($restarts) { Fail "Windows had to close something during the upgrade: $($restarts.Message -join '; ')" }
    Check $open.HasExited 'the old app still runs after the upgrade'
    foreach ($i in 1..20) { if (Get-Process kite-desktop -ErrorAction SilentlyContinue) { break }; Start-Sleep -Milliseconds 500 }
    Check ($null -ne (Get-Process kite-desktop -ErrorAction SilentlyContinue)) 'the app did not come back after the upgrade'
    Write-Host "upgraded with the app open in $took s: it was closed and came back"
    Check-TunnelGone 'after an upgrade while connected'
    Check ((Get-Service Kite).Status -eq 'Running') 'the service does not run after the upgrade'
    Stop-Process -Id $relay.Id -Force
    Write-Host 'upgraded while connected: the tunnel and its adapters are gone, the service runs'
}
$relay = Connect-Full

# Uninstall.
Msiexec '/x' 'uninstall'
Stop-Process -Id $relay.Id -Force
Check-TunnelGone 'after the uninstall'
Check (-not (Get-Service Kite -ErrorAction SilentlyContinue)) 'the service is still there'
Check (-not (Test-Path $app)) 'Program Files\Kite is still there'
Check (-not (Test-Path $data)) '%ProgramData%\Kite is still there'
Check (-not (Test-Path $menu)) 'the Start menu entry is still there'
Check (-not (Get-LocalGroup -Name kite -ErrorAction SilentlyContinue)) 'the group kite is still there'
Check (-not ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').PSObject.Properties.Name -contains 'Kite')) 'the autostart entry is still there'
Check (-not (Get-NetAdapter -Name kite0 -ErrorAction SilentlyContinue)) 'the adapter is still there'
Check (@(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'kite' }).Count -eq 0) 'the DNS rule is still there'
Write-Host 'uninstalled, nothing left'
