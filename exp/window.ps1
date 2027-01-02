$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type -Namespace K -Name W -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool GetWindowRect(System.IntPtr h, out RECT r);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);
public struct RECT { public int L, T, R, B; }
'@
New-Item -ItemType Directory -Force shots, "$env:APPDATA\kite" | Out-Null
net localgroup kite /add; net localgroup kite $env:USERNAME /add
$env:KITE_SOCKET = '\\.\pipe\kite-fake'

function State($vpn, $down, $dns, $limit = $null, $mode = 'tun', $name = "Anna's Galaxy A54", $used = 1200000000) {
    @{
        status  = @{
            state = 'connected'; transport = 'usb'; mode = $mode; kill_switch = $false; error = $null; pairing = $false
            phone = $name; phone_vpn = $vpn; no_internet = $down; encrypted_dns = [bool]$dns; dns_error = $dns
            listen = $(if ($mode -eq 'proxy') { '127.0.0.1:1080' } else { $null })
            data = @{ used = $used; since = 1796126400; limit = $limit; mbps = $null }
        }
        stats   = @{ streams = 12; max_streams = 256; reconnects = 0; uptime_secs = 760; bytes_up = 375000; bytes_down = 3000000 }
        devices = @(@{ serial = 'R58M1234ABC'; state = 'device' })
        peers   = @('aabbccddeeff00112233445566778899')
    } | ConvertTo-Json -Depth 5 | Set-Content fake.json
}

function Shot($h, $name) {
    $r = New-Object K.W+RECT; $null = [K.W]::GetWindowRect($h, [ref]$r)
    $b = [Drawing.Bitmap]::new($r.R - $r.L, $r.B - $r.T)
    [Drawing.Graphics]::FromImage($b).CopyFromScreen($r.L, $r.T, 0, 0, $b.Size); $b.Save("$pwd\shots\$name.png")
}

State $false $false $null
$d = Start-Process target\debug\examples\fake-daemon.exe "$env:KITE_SOCKET fake.json" -PassThru -NoNewWindow
$long = "The phone with the very long name of somebody's whole family"
foreach ($look in @('light', '1'), @('dark', '1'), @('light', '1.5'), @('light', '2.25')) {
    $theme, $scale = $look
    "{`"mode`":`"tun`",`"kill_switch`":false,`"wifi`":false,`"wifi_addr`":`"`",`"theme`":`"$theme`"}" | Set-Content -Encoding ascii "$env:APPDATA\kite\desktop.json"
    $env:KITE_TEXT_SCALE = $scale
    $p = Start-Process target\debug\kite-desktop.exe -PassThru -RedirectStandardError "shots\$theme$scale.log"
    Start-Sleep 6; $p.Refresh(); $h = $p.MainWindowHandle; $null = [K.W]::SetForegroundWindow($h); Start-Sleep 1
    Shot $h "$theme$scale-0plain"
    State $true $false $null; Start-Sleep 3; Shot $h "$theme$scale-1vpn"
    State $false $true $null; Start-Sleep 3; Shot $h "$theme$scale-2noinet"
    State $true $true $null; Start-Sleep 3; Shot $h "$theme$scale-3stuck"
    State $false $false 'timed out' 5000000000 'tun' $long 4800000000; Start-Sleep 3; Shot $h "$theme$scale-4dns"
    State $true $false $null 5000000000 'proxy' $long; Start-Sleep 3; Shot $h "$theme$scale-5proxy"
    State $false $false $null
    Stop-Process $p; $p.WaitForExit()
}
Stop-Process $d
Get-ChildItem shots\*.log | Get-Content
