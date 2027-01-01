# Checks of Kite's Ethernet adapter, for tun-smoke.ps1, which loads this file and has the helpers it uses.
# The adapter is for VPN clients that leave out virtual adapters when they look for the computer's way
# out. These tests do what such a client does: choose an adapter, bind to it, talk through the tunnel.

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.ComponentModel; using System.Diagnostics; using System.Net;
using System.Net.Sockets; using System.Runtime.InteropServices; using System.Text; using System.Threading; using System.Threading.Tasks;
namespace Kite {
  public static class Ethernet {
    static readonly IPEndPoint Echo = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 7);
    // A socket that sends on the interface with this index; 0 leaves the choice to Windows.
    public static Socket Bound(SocketType type, ProtocolType proto, int index) {
      var s = new Socket(AddressFamily.InterNetwork, type, proto);
      if (index != 0) s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(index));
      s.ReceiveBufferSize = 4 << 20; s.SendTimeout = s.ReceiveTimeout = 10000;
      return s;
    }
    // Sends datagrams with a number each, a few at a time, and counts what comes back.
    public static string Udp(int index, int count, int size) {
      using (var s = Bound(SocketType.Dgram, ProtocolType.Udp, index)) {
        s.Connect(Echo); s.ReceiveTimeout = 3000;
        var seen = new HashSet<int>(); int twice = 0, wrong = 0; var buf = new byte[65535]; var data = new byte[size]; new Random(1).NextBytes(data);
        for (int sent = 0; sent < count || seen.Count < count;) {
          for (; sent < count && sent - seen.Count < 16; sent++) { BitConverter.GetBytes(sent).CopyTo(data, 0); s.Send(data); }
          try {
            int n = s.Receive(buf), id = BitConverter.ToInt32(buf, 0);
            if (n != size || !buf.AsSpan(4, n - 4).SequenceEqual(data.AsSpan(4))) wrong++; else if (!seen.Add(id)) twice++;
          } catch (SocketException) { break; }
        }
        s.ReceiveTimeout = 500; try { while (true) { s.Receive(buf); twice++; } } catch (SocketException) { }
        return string.Format("{0} of {1} back, {2} twice, {3} wrong, from {4}", seen.Count, count, twice, wrong, ((IPEndPoint)s.LocalEndPoint).Address);
      }
    }
    // Sends bytes over one connection, compares what comes back; the megabits per second each way, or -1.
    public static double Tcp(int index, int size) {
      using (var s = Bound(SocketType.Stream, ProtocolType.Tcp, index)) {
        var data = new byte[1 << 20]; new Random(2).NextBytes(data);
        try {
          s.Connect(Echo); var time = Stopwatch.StartNew();
          var writer = Task.Run(() => { for (int n = 0; n < size;) n += s.Send(data, n % data.Length, Math.Min(65536, Math.Min(size - n, data.Length - n % data.Length)), SocketFlags.None); });
          var buf = new byte[65536];
          for (int got = 0; got < size;) {
            int n = s.Receive(buf); if (n == 0) return -1;
            for (int i = 0; i < n; i++) if (buf[i] != data[(got + i) % data.Length]) return -1;
            got += n;
          }
          writer.Wait(); return size * 8.0 / time.Elapsed.TotalSeconds / 1e6;
        } catch (SocketException) { return -1; }
      }
    }
    // What leaves by the adapters with these addresses for 203.0.113.0/24 while `act` runs and 2 s after.
    public static int Leaves(string[] cards, Action act) {
      int seen = 0; var all = new List<Socket>();
      foreach (var card in cards) {
        var raw = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP); raw.ReceiveBufferSize = 8 << 20;
        raw.Bind(new IPEndPoint(IPAddress.Parse(card), 0)); raw.IOControl(IOControlCode.ReceiveAll, new byte[] { 1, 0, 0, 0 }, new byte[4]); all.Add(raw);
        new Thread(() => { var b = new byte[65535]; try { while (true) { int n = raw.Receive(b); if (n >= 20 && b[16] == 203 && b[17] == 0 && b[18] == 113) Interlocked.Increment(ref seen); } } catch { } }) { IsBackground = true }.Start();
      }
      try { act(); Thread.Sleep(2000); } finally { foreach (var raw in all) raw.Dispose(); }
      return seen;
    }
    // Sends without waiting for an answer, TCP too. Returns how many sends Windows took.
    public static int Shout(int index) {
      int taken = 0;
      using (var u = Bound(SocketType.Dgram, ProtocolType.Udp, index)) for (int i = 0; i < 50; i++) try { u.SendTo(new byte[500], Echo); taken++; } catch (SocketException) { }
      using (var t = Bound(SocketType.Stream, ProtocolType.Tcp, index)) { t.Blocking = false; try { t.Connect(Echo); } catch (SocketException) { } Thread.Sleep(500); }
      return taken;
    }
  }
  // Another program's loopback adapter, made the way such programs do.
  public static class Foreign {
    [StructLayout(LayoutKind.Sequential)] struct Dev { public int cb; public Guid cls; public uint inst; public IntPtr res; }
    [DllImport("setupapi.dll", SetLastError = true)] static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid g, IntPtr h);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool SetupDiCreateDeviceInfoW(IntPtr s, string n, ref Guid g, string d, IntPtr h, uint f, ref Dev x);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr s, ref Dev x, uint p, byte[] b, uint n);
    [DllImport("setupapi.dll", SetLastError = true)] static extern bool SetupDiCallClassInstaller(uint f, IntPtr s, ref Dev x);
    [DllImport("newdev.dll", SetLastError = true)] static extern bool DiInstallDevice(IntPtr w, IntPtr s, ref Dev x, IntPtr d, uint f, out bool reboot);
    static void Ok(bool b, string w) { if (!b) throw new Win32Exception(Marshal.GetLastWin32Error(), w); }
    public static void Add() {
      var net = new Guid("4d36e972-e325-11ce-bfc1-08002be10318"); var s = SetupDiCreateDeviceInfoList(ref net, IntPtr.Zero);
      var d = new Dev(); d.cb = Marshal.SizeOf(typeof(Dev)); bool reboot;
      Ok(SetupDiCreateDeviceInfoW(s, "NET", ref net, null, IntPtr.Zero, 1, ref d), "create");
      var id = Encoding.Unicode.GetBytes("*msloop\0\0"); Ok(SetupDiSetDeviceRegistryPropertyW(s, ref d, 1, id, (uint)id.Length), "id");
      Ok(SetupDiCallClassInstaller(0x19, s, ref d), "register"); Ok(DiInstallDevice(IntPtr.Zero, s, ref d, IntPtr.Zero, 0, out reboot), "driver");
    }
  }
}
'@

# Also devices that Windows still knows but that are not there.
function Ethernet-Devices { @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object InstanceId -like 'ROOT\KITE\*') }
function Ethernet { All-Adapters | Where-Object PnPDeviceID -like 'ROOT\KITE\*' | Select-Object -First 1 }
# Both adapters as Windows has them now, for the log of a failed test.
function Write-State {
    Write-Host '--- the adapters'
    foreach ($a in Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'kite0' -or $_.PnPDeviceID -like 'ROOT\KITE\*' }) {
        $by = @{ InterfaceIndex = $a.ifIndex; ErrorAction = 'SilentlyContinue' }
        $if = Get-NetIPInterface @by -AddressFamily IPv4
        $routes = Get-NetRoute @by -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '0.0.0.0/0' | ForEach-Object { "$($_.NextHop) metric $($_.RouteMetric)" }
        $near = Get-NetNeighbor @by -AddressFamily IPv4 | Where-Object IPAddress -in '198.18.0.2', '198.51.100.2' | ForEach-Object { "$($_.IPAddress) $($_.LinkLayerAddress) $($_.State)" }
        $network = Get-NetConnectionProfile @by | ForEach-Object { "$($_.Name), $($_.NetworkCategory), $($_.IPv4Connectivity)" }
        Write-Host "$($a.Name): $($a.Status), $((Get-NetIPAddress @by -AddressFamily IPv4).IPAddress), weak receive $($if.WeakHostReceive), weak send $($if.WeakHostSend), metric $($if.InterfaceMetric), default route $routes, gateway $near, network $network"
    }
}
function Default-Routes {
    @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Index = $_.ifIndex; Alias = $_.InterfaceAlias; NextHop = $_.NextHop; Metric = $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric }
    } | Sort-Object Metric)
}
# The addresses of the network cards, for the leak checks.
function Cards { @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -and $_.PnPDeviceID -notlike 'ROOT\*' } | Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object IPAddress) }

$script:ethernetGuids = @()
function Assert-Ethernet([bool]$KillSwitch) {
    $begin = Get-Date
    Wait-For 'the Ethernet adapter' { (Get-NetIPInterface -InterfaceAlias kite0 -AddressFamily IPv4).WeakHostReceive -eq 'Enabled' }
    $e = Ethernet
    if ((Ethernet-Devices).Count -ne 1 -or -not $e) { Fail "there are $((Ethernet-Devices).Count) Ethernet adapters of Kite" }
    $script:ethernetGuids += $e.InterfaceGuid
    Write-Host ("Ethernet adapter after {0:N1} s: {1}, '{2}', type {3}, {4}, hardware {5}, connector {6}" -f ((Get-Date) - $begin).TotalSeconds, $e.Name, $e.InterfaceDescription, $e.InterfaceType, $e.Status, $e.HardwareInterface, $e.ConnectorPresent)
    if ($e.InterfaceType -ne 6 -or $e.Status -ne 'Up' -or -not $e.HardwareInterface -or -not $e.ConnectorPresent) { Fail 'the Ethernet adapter does not look like one' }
    $ip = @(Get-NetIPAddress -InterfaceIndex $e.ifIndex -AddressFamily IPv4)
    if ($ip.Count -ne 1 -or $ip[0].IPAddress -ne '198.51.100.1' -or $ip[0].PrefixLength -ne 30) { Fail "the Ethernet adapter has the addresses $($ip.IPAddress)" }
    if (Dns-Of $e.Name) { Fail 'the Ethernet adapter has DNS servers' }
    $v6 = Get-NetIPInterface -InterfaceIndex $e.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue
    if ($v6 -and ($v6.Forwarding -ne 'Disabled' -or $v6.WeakHostReceive -ne 'Disabled')) { Fail 'the Ethernet adapter forwards IPv6' }
    $if = Get-NetIPInterface -InterfaceIndex $e.ifIndex -AddressFamily IPv4
    if ($if.Forwarding -ne 'Disabled' -or $if.Dhcp -ne 'Disabled' -or $if.WeakHostReceive -ne 'Disabled' -or $if.WeakHostSend -ne 'Disabled') { Fail "the Ethernet adapter forwards ($($if.Forwarding)), asks DHCP ($($if.Dhcp)) or takes foreign addresses" }
    $weak = @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.WeakHostReceive -eq 'Enabled' -and $_.InterfaceAlias -ne 'kite0' })
    if ($weak.Count -ne $script:weakBefore) { Fail "weak host receive is on for $($weak.InterfaceAlias)" }
    # Every other default route wins, with the kill switch only kite0's.
    $place = if ($KillSwitch) { 1 } else { -1 }
    Wait-For 'the default routes' { $routes = @(Default-Routes); $routes[0].Alias -eq 'kite0' -and $routes[$place].Index -eq $e.ifIndex } 20
}
function Assert-NoEthernet([string]$When) {
    Wait-For "the Ethernet adapter to go ($When)" { (Ethernet-Devices).Count -eq 0 } 30
    if (Get-NetIPAddress -IPAddress 198.51.100.1 -ErrorAction SilentlyContinue) { Fail "${When}: 198.51.100.1 is still there" }
    foreach ($guid in $script:ethernetGuids) {
        foreach ($key in "Services\Tcpip\Parameters\Interfaces\$guid", "Services\Tcpip6\Parameters\Interfaces\$guid", "Services\NetBT\Parameters\Interfaces\Tcpip_$guid", "Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\$guid") {
            if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\$key") { Fail "${When}: $key is still there" }
        }
    }
}

# What sing-tun, Proton VPN and Lantern do: the best default route whose adapter is up and neither
# virtual nor the loopback. The runner also has a network card, which a computer with only a phone does
# not; such a client would take it, so it is left out here.
function Choose-Outer {
    foreach ($r in Default-Routes) {
        $a = Get-NetAdapter -IncludeHidden -InterfaceIndex $r.Index
        if ($a.Status -eq 'Up' -and $a.InterfaceType -notin 53, 24 -and $a.ifIndex -notin $script:cardsBefore) { return $a }
    }
}
function Test-EthernetClient {
    $outer = Choose-Outer
    if (-not $outer -or $outer.PnPDeviceID -notlike 'ROOT\KITE\*') {
        Default-Routes | ForEach-Object { Write-Host "default route: $($_.Alias), index $($_.Index), metric $($_.Metric)" }
        Fail "a client would choose '$($outer.Name)'; the cards known from before are $($script:cardsBefore -join ', ')"
    }
    $i = $outer.ifIndex
    # Ordinary traffic at the same time.
    $other = Start-ThreadJob { [Kite.Ethernet]::Tcp(0, 30MB) }
    foreach ($case in @(2000, 148), @(2000, 1200), @(200, 1472), @(100, 9000)) {
        $r = [Kite.Ethernet]::Udp($i, $case[0], $case[1])
        Write-Host "Ethernet adapter, UDP of $($case[1]) bytes: $r"
        if ($r -notmatch "^$($case[0]) of $($case[0]) back, 0 twice, 0 wrong, from 198\.51\.100\.1$") { Fail 'UDP over the Ethernet adapter' }
    }
    $ordinary = $other | Receive-Job -Wait -AutoRemoveJob
    if ($ordinary -lt 0) { Fail 'ordinary traffic broke beside the Ethernet adapter' }
    $over = [Kite.Ethernet]::Tcp($i, 30MB)
    if ($over -lt 0) { Fail 'TCP over the Ethernet adapter' }
    $alone = 1..3 | ForEach-Object { [Kite.Ethernet]::Tcp(0, 60MB) } | Sort-Object | Select-Object -Index 1
    Write-Host ("throughput, each way: kite0 {0:N0} Mbit/s, kite0 beside UDP {1:N0}, Ethernet adapter {2:N0}" -f $alone, $ordinary, $over)
    # Nothing of it on a network card.
    $left = [Kite.Ethernet]::Leaves((Cards), { [Kite.Ethernet]::Shout($i) | Out-Null })
    if ($left -ne 0) { Fail "$left packets sent on the Ethernet adapter left by a network card" }
    # The same on a network card is seen, so the check would notice.
    $card = (Get-NetIPAddress -IPAddress @(Cards)[0]).InterfaceIndex
    $seen = [Kite.Ethernet]::Leaves((Cards), { [Kite.Ethernet]::Shout($card) | Out-Null })
    if ($seen -lt 50) { Fail "the leak check saw $seen of 51 packets on a network card" }
    # Windows neither sees the Internet on it, nor loses it on kite0.
    $profiles = Get-NetConnectionProfile
    $profiles | ForEach-Object { Write-Host "network '$($_.Name)' on $($_.InterfaceAlias): IPv4 $($_.IPv4Connectivity), IPv6 $($_.IPv6Connectivity)" }
    if (($profiles | Where-Object InterfaceIndex -eq $i).IPv4Connectivity -eq 'Internet') { Fail 'Windows sees the Internet on the Ethernet adapter' }
    if (($profiles | Where-Object InterfaceAlias -eq 'kite0').IPv4Connectivity -ne 'Internet') { Fail 'Windows lost the Internet on kite0' }
    Write-Host 'Ethernet adapter: a client that skips virtual adapters chooses it and talks through the tunnel'
}
# Kite is gone and the adapter is not: what is sent on it stays in the computer.
function Test-EthernetOrphan([string]$When) {
    $e = Ethernet
    if (-not $e) { Write-Host "${When}: the Ethernet adapter is gone already"; return }
    $script:took = 0
    $left = [Kite.Ethernet]::Leaves((Cards), { $script:took = [Kite.Ethernet]::Shout($e.ifIndex) })
    if ($left -ne 0) { Fail "${When}: $left packets sent on the Ethernet adapter left by a network card" }
    Write-Host "${When}: nothing sent on the Ethernet adapter leaves ($script:took datagrams taken)"
}
# sing-box in TUN mode on top, looking for its way out by itself. Without the network card's route, as on
# a computer with only a phone.
function Test-SingBox([string]$Exe) {
    $config = Join-Path $work 'sing-box.json'
    Set-Content $config '{"log":{"level":"debug"},"inbounds":[{"type":"tun","interface_name":"sb0","address":["172.19.0.1/30"],"auto_route":true,"stack":"gvisor"}],"outbounds":[{"type":"direct"}],"route":{"auto_detect_interface":true}}'
    $cards = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Where-Object { $_.ifIndex -in $script:cardsBefore })
    try {
        $cards | Remove-NetRoute -Confirm:$false
        $box = Start-Logged $Exe @('run', '-c', $config) 'sing-box'
        Wait-For 'sing-box to take the default route' { (Route-To 203.0.113.5) -eq 'sb0' } 20
        Start-Sleep -Seconds 2
        $tcp = [Kite.Ethernet]::Tcp(0, 5MB)
        $udp = [Kite.Ethernet]::Udp(0, 200, 1200)
    }
    finally {
        if ($box -and -not $box.HasExited) { Stop-Process -Id $box.Id -Force }
        $cards | ForEach-Object { New-NetRoute -InterfaceIndex $_.ifIndex -DestinationPrefix 0.0.0.0/0 -NextHop $_.NextHop -RouteMetric $_.RouteMetric -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null }
    }
    $said = Get-ChildItem $work -Filter 'sing-box*.log' | Get-Content | ForEach-Object { $_ -replace '\x1b\[[0-9;]*m', '' }
    $chosen = @($said | Select-String 'updated default interface (.+), index')
    Write-Host ("sing-box over Kite: {0}; TCP {1:N0} Mbit/s, UDP {2}" -f ($chosen | Select-Object -Last 1), $tcp, $udp)
    if ($tcp -lt 0 -or $udp -notmatch '^200 of 200 back, 0 twice, 0 wrong') { Fail 'sing-box does not work over Kite' }
    if (-not $chosen -or $chosen[-1].Matches[0].Groups[1].Value -ne (Ethernet).Name) { Fail 'sing-box did not choose the Ethernet adapter' }
    Wait-For 'traffic to come back to the tunnel' { (Route-To 1.1.1.1) -eq 'kite0' } 15
}
