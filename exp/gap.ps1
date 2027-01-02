# A server that only the phone's VPN reaches, and that VPN away for a while. WAY kite|direct  HOW drop|refuse
$ErrorActionPreference = 'Continue'; $d = 'Ubuntu-24.04'; $server = '203.0.113.50'; $kite = "$env:ProgramFiles\Kite\kite.exe"
function L([string]$c) { wsl -d $d -u root -- bash -c $c 2>&1 | ForEach-Object { "$_" -replace "`0" } }
function Tell($t) { Write-Host "$([DateTimeOffset]::UtcNow.ToString('HH:mm:ss')) $t" }
function Now { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000 }
$os = (Get-CimInstance Win32_OperatingSystem).Caption -replace '\D'
if ($os -eq '2022') { wsl --update --web-download 2>&1 | Out-Null; wsl --set-default-version 2 2>&1 | Out-Null }
foreach ($i in 1..3) { wsl --install -d $d --no-launch 2>&1 | Out-Null; if ((L 'echo up') -eq 'up') { break }; Start-Sleep 5 }
$keep = Start-Process wsl "-d $d -u root -- sleep 100000" -PassThru -WindowStyle Hidden
New-Item -ItemType Directory -Force out | Out-Null; $i = Start-Process msiexec -ArgumentList '/i', (Get-Item 'msi\*.msi').FullName, '/qn' -Wait -PassThru; Tell "installer $($i.ExitCode)"; L "cp exp/tls.py tools/lab-phone /root/; bash exp/server.sh vpn.test $server" | Set-Content out\server.txt
L "cp /root/client/client.p12 /root/client/ca.crt . ; echo 'vpn.test $server' > /root/names; touch /root/rules; cp tools/lab-phone /root/; chmod +x /root/lab-phone" | Out-Null
function Phone { Start-Process wsl "-d $d -u root -- env REAL=1 /root/lab-phone 127.0.0.1 0.0.0.0:47810 /root/names /root/rules /root/phone.log old name=Lab" -PassThru -WindowStyle Hidden -RedirectStandardInput (New-Item in.txt -Force).FullName }
$p = Phone; Start-Sleep 2
Import-Certificate -FilePath ca.crt -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-PfxCertificate -FilePath client.p12 -CertStoreLocation Cert:\LocalMachine\My -Password (ConvertTo-SecureString test-only -AsPlainText -Force) | Out-Null
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`r`n$server vpn.test"; Start-Service RasMan, IKEEXT
Add-VpnConnection -Name dial -ServerAddress vpn.test -TunnelType Ikev2 -AuthenticationMethod MachineCertificate -EncryptionLevel Required -AllUserConnection -Force
Set-VpnConnectionIPsecConfiguration -ConnectionName dial -AllUserConnection -AuthenticationTransformConstants SHA256128 -CipherTransformConstants AES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -PfsGroup None -Force
$q = [Diagnostics.Process]::new(); $q.StartInfo.FileName = $kite; $q.StartInfo.Arguments = 'pair --tcp 127.0.0.1:47810'; $q.StartInfo.RedirectStandardInput = $q.StartInfo.RedirectStandardError = $q.StartInfo.RedirectStandardOutput = $true; $q.StartInfo.UseShellExecute = $false; $null = $q.Start()
foreach ($i in 1..40) { Start-Sleep -Milliseconds 500; $c = [regex]::Match((L 'cat /root/phone.log') -join "`n", 'pairing code (\d{6})'); if ($c.Success) { break } }; $q.StandardInput.WriteLine($c.Groups[1].Value); $null = $q.WaitForExit(30000); Tell "pair $($q.ExitCode)"

function Page { "$(curl.exe -s -m 1 http://10.99.99.1/)" }
$wslip = (L "ip -4 -o addr show eth0 | sed 's/.*inet //; s,/.*,,'").Trim(); $nic = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -match 'WSL' }).InterfaceIndex
# The server also has the public address itself, so that Windows can reach it without the phone.
L "ip -n srv addr add $server/32 dev lo; ip route add $server/32 via 10.77.0.2; sysctl -qw net.ipv4.ip_forward=1; iptables -P FORWARD ACCEPT 2>/dev/null; sed -i 's/left=10.77.0.2/left=%any/' /etc/ipsec.conf; ip netns exec srv ipsec update; ip netns exec srv ipsec reload; sleep 1" | Out-Null
function Direct([bool]$on) { if ($on) { New-NetRoute -DestinationPrefix "$server/32" -InterfaceIndex $nic -NextHop $wslip -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null } else { Remove-NetRoute -DestinationPrefix "$server/32" -Confirm:$false -ErrorAction SilentlyContinue } }
$way = $env:WAY; $how = $env:HOW
# The same in both ways: what the server gets and sends over its card is dropped, or the phone is told that nobody is there.
$rules = if ($how -eq 'drop') { 'INPUT -i v1 -j DROP' } else { 'INPUT -i v1 -p udp -j REJECT --reject-with icmp-port-unreachable' }
function Away([bool]$on) { L "ip netns exec srv iptables $(if ($on) { '-I' } else { '-D' }) $rules; echo `$(date +%s.%N)" }
function Listed { (rasdial) -match '^dial$' }
L 'iptables -P FORWARD ACCEPT; true' | Out-Null
if ($way -eq 'direct') { Direct $true } else { Tell "$(& $kite connect --tcp 127.0.0.1:47810 --tun 2>&1)"; Start-Sleep 5 }
Tell "ready: $way, $how"
foreach ($away in 10, 20, 40) { foreach ($n in 1..3) {
    $from = Get-Date; $dial = [Diagnostics.Stopwatch]::StartNew(); $null = rasdial dial; $x = $LASTEXITCODE; $dialled = [int]$dial.ElapsedMilliseconds
    $w = [Diagnostics.Stopwatch]::StartNew(); $yes = 0; while ($w.Elapsed.TotalSeconds -lt 5) { if ((Page) -match '^you are') { $yes++ }; Start-Sleep -Milliseconds 300 }
    Away $true | Out-Null; $w.Restart(); $gone = -1
    while ($w.Elapsed.TotalSeconds -lt $away) { $null = Page; if ($gone -lt 0 -and -not (Listed)) { $gone = [int]$w.ElapsedMilliseconds }; Start-Sleep -Milliseconds 200 }
    # Who dials while it is away gets an answer of Windows only.
    $try = ''; if ($gone -ge 0 -and $n -eq 1) { $q = [Diagnostics.Stopwatch]::StartNew(); $null = rasdial dial; $try = ", dialled again meanwhile: $LASTEXITCODE after $([int]$q.ElapsedMilliseconds) ms" }
    Away $false | Out-Null; $w.Restart(); $back = -1
    while ($w.Elapsed.TotalSeconds -lt 25) { if ((Page) -match '^you are') { $back = [int]$w.ElapsedMilliseconds; break }; if ($gone -lt 0 -and -not (Listed)) { $gone = 100000 + [int]$w.ElapsedMilliseconds }; if ($gone -ge 0) { break }; Start-Sleep -Milliseconds 200 }
    $again = ''; if ($gone -ge 0) { $q = [Diagnostics.Stopwatch]::StartNew(); $null = rasdial dial; $c = $LASTEXITCODE; while ($q.Elapsed.TotalSeconds -lt 25 -and (Page) -notmatch '^you are') { Start-Sleep -Milliseconds 200 }; $again = ", a new dial: $c, page after $([int]$q.ElapsedMilliseconds) ms" }
    Tell "GAP | $way | $how | away $away s | round $n | dial $x in $dialled ms, pages $yes | $(if ($gone -ge 100000) { "ended $($gone - 100000) ms after it was back" } elseif ($gone -ge 0) { "ENDED after $gone ms" } else { 'stayed' }) | $(if ($back -ge 0) { "page again after $back ms" } else { 'no page by itself' })$again$try"
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'RasClient'; StartTime = $from } -ErrorAction SilentlyContinue | Sort-Object TimeCreated | Where-Object { $_.Id -in 20226, 20227 } | ForEach-Object { Tell "   $($_.TimeCreated.ToString('HH:mm:ss.fff')) $($_.Id) $(($_.Message -replace '\s+', ' ' -replace 'CoId=\S+ ?'))" }
    rasdial dial /disconnect 2>&1 | Out-Null; Start-Sleep 3
} }
L 'tail -60 /root/phone.log' | Set-Content out\phone.txt; L "grep -av 'fragment' /tmp/charon.log | tail -150" | Set-Content out\charon.txt; exit 0
