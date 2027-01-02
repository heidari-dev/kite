# How long does Windows' own IKEv2 connection stay up here, by who dials it?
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

Direct $true
Add-Type -TypeDefinition @"
using System; using System.Net.NetworkInformation; using System.Runtime.InteropServices; using System.Text;
public static class Ras {
  [DllImport("rasapi32.dll", CharSet = CharSet.Unicode)] static extern uint RasDialW(IntPtr ext, string book, IntPtr p, uint kind, IntPtr notify, out IntPtr h);
  [DllImport("rasapi32.dll")] static extern uint RasHangUpW(IntPtr h);
  public static IntPtr H;
  // The connection belongs to this process, which goes on. The structure has grown with Windows, so each known size is tried.
  public static string Dial(string book, string name) { uint r = 0; foreach (int size in new[] { 2112, 2120, 2108, 2100, 2096 }) { var p = Marshal.AllocHGlobal(4096); for (int i = 0; i < 4096; i += 4) Marshal.WriteInt32(p, i, 0); Marshal.WriteInt32(p, size); var b = Encoding.Unicode.GetBytes(name); Marshal.Copy(b, 0, p + 4, b.Length); H = IntPtr.Zero; r = RasDialW(IntPtr.Zero, book, p, 0, IntPtr.Zero, out H); Marshal.FreeHGlobal(p); if (r != 632) return r + " (size " + size + ")"; if (H != IntPtr.Zero) RasHangUpW(H); } return r.ToString(); }
  public static void End() { if (H != IntPtr.Zero) RasHangUpW(H); H = IntPtr.Zero; }
  public static bool Up() { foreach (var n in NetworkInterface.GetAllNetworkInterfaces()) if (n.NetworkInterfaceType == NetworkInterfaceType.Ppp && n.OperationalStatus == OperationalStatus.Up) return true; return false; }
}
"@
$pbk = "$env:ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk"
Add-VpnConnection -Name mine -ServerAddress vpn.test -TunnelType Ikev2 -AuthenticationMethod MachineCertificate -EncryptionLevel Required -Force
Set-VpnConnectionIPsecConfiguration -ConnectionName mine -AuthenticationTransformConstants SHA256128 -CipherTransformConstants AES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -PfsGroup None -Force
Tell "session $((Get-Process -Id $PID).SessionId), $(whoami)"
foreach ($n in 1..2) { foreach ($who in 'rasdial', 'rasdial, own entry', 'this process', 'this process, own entry') {
    $x = switch ($who) { 'rasdial' { $null = rasdial dial; $LASTEXITCODE } 'rasdial, own entry' { $null = rasdial mine; $LASTEXITCODE } 'this process' { [Ras]::Dial($pbk, 'dial') } default { [Ras]::Dial("$env:APPDATA\Microsoft\Network\Connections\Pbk\rasphone.pbk", 'mine') } }
    $w = [Diagnostics.Stopwatch]::StartNew(); $yes = 0; while ($w.Elapsed.TotalSeconds -lt 20 -and ([Ras]::Up() -or $w.ElapsedMilliseconds -lt 700)) { if ((Page) -match '^you are') { $yes++ }; Start-Sleep -Milliseconds 250 }
    Tell "PROBE | $who | round $n | dial $x | pages $yes | $(if ($w.Elapsed.TotalSeconds -ge 20) { 'STAYED for 20 s' } else { "gone after $($w.ElapsedMilliseconds) ms" })"
    [Ras]::End(); rasdial dial /disconnect 2>&1 | Out-Null; rasdial mine /disconnect 2>&1 | Out-Null; Start-Sleep 2
} }
exit 0
