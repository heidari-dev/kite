# Pairs a phone over WiFi in the installed Kite window: it presses the buttons a person presses and reads
# what the window says, through Windows accessibility. The phone is relay-dev with --android. Run by
# msi-test.ps1 on a CI runner, where Windows asks for no consent; the app and the service must be
# installed and no phone paired.
#
#   scripts\window-pair.ps1 target\release\examples\relay-dev.exe
param([Parameter(Mandatory = $true)][string]$RelayDev)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -Namespace Kite -Name Mouse -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint x, uint y, int data, System.UIntPtr extra);
'@
$RelayDev = (Resolve-Path $RelayDev).Path
$app = Join-Path $env:ProgramFiles 'Kite'
$settings = Join-Path $env:APPDATA 'kite\desktop.json'
# This computer's own address on its network: Auto takes a phone on a private address only, not loopback.
# Not Get-NetIPConfiguration: it fails now and then when an adapter has just come or gone.
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
$address = "$((Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress):47810"
$script:ui = $null

function Elements {
    if (-not $script:ui) { return @() }
    $script:ui.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition)
}
function Fail([string]$Message) {
    Write-Host '--- the window says'
    Elements | ForEach-Object { try { $_.Current.Name } catch {} } | Where-Object { $_ } | Select-Object -Unique | Write-Host
    $log = Join-Path $env:ProgramData 'Kite\kite.log'
    if (Test-Path $log) { Write-Host '--- kite.log'; Get-Content $log -Tail 30 | Write-Host }
    throw "FAIL: $Message"
}
# Waits for the first text or control whose name matches, and returns it.
function Find([string]$Pattern, [int]$Seconds = 30, [switch]$Enabled) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        foreach ($e in Elements) {
            # An element can go away between the look and the question.
            try { if ($e.Current.Name -match $Pattern -and ($e.Current.IsEnabled -or -not $Enabled)) { return $e } } catch {}
        }
        Start-Sleep -Milliseconds 300
    }
    Fail "not in $Seconds s: $Pattern"
}
function Press([string]$Name) {
    (Find "^$Name$" -Enabled).GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
}
function Open-Window([string]$WifiAddress) {
    New-Item -ItemType Directory -Force (Split-Path $settings) | Out-Null
    # Proxy mode, so that connecting changes nothing on the network of this computer.
    @{ mode = 'proxy'; kill_switch = $false; wifi = $true; wifi_addr = $WifiAddress; theme = 'light' } |
        ConvertTo-Json -Compress | Set-Content -Encoding ascii $settings
    $process = Start-Process (Join-Path $app 'kite-desktop.exe') -PassThru
    # By its name too: the program has a helper window without a name, which can come first and stays empty.
    $mine = [Windows.Automation.AndCondition]::new(
        [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ProcessIdProperty, $process.Id),
        [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty, 'Kite'))
    foreach ($i in 1..60) {
        $script:ui = [Windows.Automation.AutomationElement]::RootElement.FindFirst('Children', $mine)
        if ($script:ui) { return $process }
        Start-Sleep -Milliseconds 500
    }
    throw 'FAIL: the window did not open'
}
# "kite: not connected" before the first connection, which has no state line.
function State { if ("$(& "$app\kite.exe" status 2>&1)" -match 'state: (\w+)') { $Matches[1] } else { 'none' } }

$phone = [Diagnostics.Process]::new()
$phone.StartInfo.FileName = $RelayDev
$phone.StartInfo.Arguments = "$address --android --echo"
$phone.StartInfo.RedirectStandardInput = $true
$phone.StartInfo.UseShellExecute = $false
$null = $phone.Start()
$desktop = $null
try {
    # The address typed in, then Auto, which finds the phone where it was last time.
    foreach ($typed in $address, '') {
        $desktop = Open-Window $typed
        Press 'Settings'
        $null = Find '^Kill switch$'
        # What is scrolled out of sight is not listed, so to the end of the page with the wheel.
        $box = $script:ui.Current.BoundingRectangle
        $null = [Kite.Mouse]::SetCursorPos([int]($box.X + $box.Width / 2), [int]($box.Y + $box.Height / 2))
        foreach ($i in 1..10) { [Kite.Mouse]::mouse_event(0x0800, 0, 0, -120, [UIntPtr]::Zero); Start-Sleep -Milliseconds 50 }
        $null = Find "^Version $([regex]::Escape((& "$app\kite.exe" --version) -replace '^\S+ '))$"
        $null = Find '^Help$' -Enabled
        foreach ($i in 1..10) { [Kite.Mouse]::mouse_event(0x0800, 0, 0, 120, [UIntPtr]::Zero); Start-Sleep -Milliseconds 50 }
        Press '.*Back'
        $null = Find '^New phone found$'
        $null = Find '^Open Kite on your phone'
        Press 'Pair this phone'
        if ($typed) {
            # The phone's user has not picked WiFi on it: it refuses, and the window says what to do.
            $null = Find '^The phone is not ready to pair' 60
            $phone.StandardInput.WriteLine('open')
            Press 'Pair this phone'
        } # The second time the phone still knows this computer, so it asks for the code at once.
        $code = (Find '^Pairing code( \d){6}$' 60).Current.Name -replace '\D'
        $phone.StandardInput.WriteLine($code)
        Press 'Done'
        $end = (Get-Date).AddSeconds(30)
        while ((State) -ne 'connected') {
            if ((Get-Date) -gt $end) { Fail "paired, but the service is $(State)" }
            Start-Sleep -Milliseconds 500
        }
        $null = Find '^Connected$'
        Write-Host "paired and connected over WiFi from the window, $(if ($typed) { 'address typed in' } else { 'address found by Auto' })"
        Press 'Disconnect'
        $null = Find '^Ready to connect$'
        Stop-Process -Id $desktop.Id -Force
        $desktop.WaitForExit()
        $key = (& "$app\kite.exe" peers | Select-String '[0-9a-f]{64}').Matches[0].Value
        & "$app\kite.exe" peers remove $key | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'FAIL: the phone could not be removed' }
    }
} finally {
    if ($desktop -and -not $desktop.HasExited) { Stop-Process -Id $desktop.Id -Force }
    if (-not $phone.HasExited) { $phone.Kill() }
    Remove-Item $settings -ErrorAction SilentlyContinue
}
