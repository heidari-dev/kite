//! A second adapter for TUN mode, of Ethernet type: VPN clients that look for the computer's way out
//! leave out virtual adapters, which a Wintun adapter always is. It is Microsoft's loopback adapter
//! (`netloop.inf`, part of Windows), which has no wire: what programs send on it is read here with a
//! raw socket and goes nowhere else.
//!
//! The device lives below `ROOT\KITE`, which no other program uses, so it is found again after a crash
//! without a file or a name, and no other loopback adapter is ever touched. Windows keeps such a device
//! across a restart, so [`remove`] has to run when TUN mode ends or starts. Its address and routes are
//! not kept.

use crate::route::{self, Route};
use crate::{check, wide};
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DiInstallDevice, DiUninstallDevice, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoList,
    SetupDiCreateDeviceInfoW, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
    SetupDiOpenDevRegKey, SetupDiSetClassInstallParamsW, SetupDiSetDeviceRegistryPropertyW,
    DICD_GENERATE_ID, DICS_FLAG_GLOBAL, DICS_PROPCHANGE, DIF_PROPERTYCHANGE, DIF_REGISTERDEVICE,
    DIREG_DRV, GUID_DEVCLASS_NET, HDEVINFO, SETUP_DI_REGISTRY_PROPERTY, SPDRP_FRIENDLYNAME,
    SPDRP_HARDWAREID, SP_CLASSINSTALL_HEADER, SP_DEVINFO_DATA, SP_PROPCHANGE_PARAMS,
};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Networking::WinSock::{WSAIoctl, RCVALL_IPLEVEL, SIO_RCVALL};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    RRF_RT_REG_SZ,
};

/// The device's name below `ROOT`; Windows adds a number.
const DEVICE: &str = "KITE";
const INSTANCE: &str = r"ROOT\KITE\";
/// Microsoft's loopback adapter.
const HARDWARE: &str = "*msloop";
/// What Windows shows for it.
const LABEL: &str = "Kite Ethernet adapter";
/// Above anything a network card gets, as interface metric and again on the route.
const METRIC: u32 = 9999;
/// Longest wait for Windows to bring the installed device up.
const READY: Duration = Duration::from_secs(20);
/// Read but not yet taken packets the system keeps.
const BACKLOG: usize = 2 << 20;

/// How long a read waits before its thread may look whether to stop.
const TURN: Duration = Duration::from_secs(1);

/// One change to the device at a time: a removal waits for a creation that was told to stop.
static CHANGING: Mutex<()> = Mutex::new(());

/// A list of devices, freed on drop.
struct Devices(HDEVINFO);

impl Drop for Devices {
    fn drop(&mut self) {
        // SAFETY: a list from SetupAPI, not used after this.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn ok(done: i32, what: &str) -> io::Result<()> {
    if done != 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    Err(io::Error::new(e.kind(), format!("{what}: {e}")))
}

fn device_info() -> SP_DEVINFO_DATA {
    SP_DEVINFO_DATA {
        cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
        ..Default::default()
    }
}

impl Devices {
    fn check(list: HDEVINFO) -> io::Result<Self> {
        if list == INVALID_HANDLE_VALUE as HDEVINFO {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(list))
    }

    /// Every network device, also those that are not there now.
    fn network() -> io::Result<Self> {
        // SAFETY: the class lives through the call; no enumerator or window is given.
        Self::check(unsafe { SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, null(), null_mut(), 0) })
    }

    fn at(&self, index: u32) -> io::Result<Option<SP_DEVINFO_DATA>> {
        let mut dev = device_info();
        // SAFETY: a valid list; `dev` is writable and has its size set.
        if unsafe { SetupDiEnumDeviceInfo(self.0, index, &mut dev) } != 0 {
            return Ok(Some(dev));
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
            return Ok(None);
        }
        Err(e)
    }

    fn instance(&self, dev: &SP_DEVINFO_DATA) -> io::Result<String> {
        let mut id = [0u16; 256];
        // SAFETY: a device of this list; the buffer has the length given.
        let done = unsafe {
            SetupDiGetDeviceInstanceIdW(self.0, dev, id.as_mut_ptr(), id.len() as u32, null_mut())
        };
        ok(done, "reading a device ID")?;
        Ok(text(&id))
    }

    fn hardware(&self, dev: &SP_DEVINFO_DATA) -> io::Result<String> {
        let mut id = [0u16; 256];
        // SAFETY: a device of this list; the buffer has the length given, in bytes.
        let done = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                self.0,
                dev,
                SPDRP_HARDWAREID,
                null_mut(),
                id.as_mut_ptr().cast(),
                size_of_val(&id) as u32,
                null_mut(),
            )
        };
        ok(done, "reading a hardware ID")?;
        // The first of a list.
        Ok(text(&id))
    }

    fn set(
        &self,
        dev: &mut SP_DEVINFO_DATA,
        property: SETUP_DI_REGISTRY_PROPERTY,
        value: &[u16],
    ) -> io::Result<()> {
        // SAFETY: a device of this list; the buffer has the length given, in bytes.
        let done = unsafe {
            SetupDiSetDeviceRegistryPropertyW(
                self.0,
                dev,
                property,
                value.as_ptr().cast(),
                size_of_val(value) as u32,
            )
        };
        ok(done, "naming the device")
    }

    /// The GUID of the network interface that Windows made for the device.
    fn interface(&self, dev: &SP_DEVINFO_DATA) -> io::Result<u128> {
        // SAFETY: a device of this list; the key is closed below.
        let key =
            unsafe { SetupDiOpenDevRegKey(self.0, dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ) };
        if key as isize == INVALID_HANDLE_VALUE as isize {
            return Err(io::Error::last_os_error());
        }
        let mut id = [0u16; 64];
        let mut size = size_of_val(&id) as u32;
        // SAFETY: an open key; `id` holds `size` bytes.
        let read = check(unsafe {
            RegGetValueW(
                key,
                null(),
                wide("NetCfgInstanceId").as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                id.as_mut_ptr().cast(),
                &mut size,
            )
        });
        // SAFETY: opened above, not used after this.
        unsafe { RegCloseKey(key) };
        read?;
        guid(&text(&id)).ok_or_else(|| io::Error::other("a network device without a GUID"))
    }

    /// Stops and starts the device, so that it takes its settings from the registry.
    fn restart(&self, dev: &SP_DEVINFO_DATA) -> io::Result<()> {
        let params = SP_PROPCHANGE_PARAMS {
            ClassInstallHeader: SP_CLASSINSTALL_HEADER {
                cbSize: size_of::<SP_CLASSINSTALL_HEADER>() as u32,
                InstallFunction: DIF_PROPERTYCHANGE,
            },
            StateChange: DICS_PROPCHANGE,
            Scope: DICS_FLAG_GLOBAL,
            HwProfile: 0,
        };
        // SAFETY: a device of this list; the header is the first field of `params`, whose size is given.
        let set = unsafe {
            SetupDiSetClassInstallParamsW(
                self.0,
                dev,
                (&raw const params).cast(),
                size_of_val(&params) as u32,
            )
        };
        ok(set, "restarting the device")?;
        // SAFETY: a device of this list, with the parameters set above.
        let done = unsafe { SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, self.0, dev) };
        ok(done, "restarting the device")
    }
}

/// The text up to the first zero.
fn text(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Whether a device is the one Kite makes.
fn is_ours(instance: &str, hardware: &str) -> bool {
    instance
        .get(..INSTANCE.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(INSTANCE))
        && hardware.eq_ignore_ascii_case(HARDWARE)
}

/// Removes the adapter, whoever left it. Without one there is nothing to do.
pub fn remove() -> io::Result<()> {
    let _changing = CHANGING.lock().unwrap_or_else(PoisonError::into_inner);
    remove_all()
}

fn remove_all() -> io::Result<()> {
    // One at a time from a fresh list. There is never more than one, but for a bug.
    for _ in 0..16 {
        if !remove_one()? {
            return Ok(());
        }
    }
    Err(io::Error::other("the Ethernet adapter keeps coming back"))
}

/// Whether there was one to remove.
fn remove_one() -> io::Result<bool> {
    let devices = Devices::network()?;
    let mut index = 0;
    while let Some(dev) = devices.at(index)? {
        index += 1;
        // A device that says nothing about itself is not ours.
        let ours = devices.instance(&dev).is_ok_and(|instance| {
            devices
                .hardware(&dev)
                .is_ok_and(|hardware| is_ours(&instance, &hardware))
        });
        if !ours {
            continue;
        }
        let interface = devices.interface(&dev).ok();
        let mut reboot = 0;
        // SAFETY: a device of this list; no window is given.
        let done = unsafe { DiUninstallDevice(null_mut(), devices.0, &dev, 0, &mut reboot) };
        ok(done, "removing the Ethernet adapter")?;
        if reboot != 0 {
            return Err(io::Error::other(
                "the Ethernet adapter goes away at the next restart of Windows",
            ));
        }
        if let Some(interface) = interface {
            route::forget(interface);
        }
        return Ok(true);
    }
    Ok(false)
}

/// Creates the adapter with `address` in a /30 whose other address is its gateway, and a default route
/// that every other one beats. Replaces one that was left. Takes seconds; `stop` is asked between the
/// steps, and what was made by then is removed, as it is after an error.
pub fn create(address: Ipv4Addr, gateway: Ipv4Addr, stop: impl Fn() -> bool) -> io::Result<u64> {
    let _changing = CHANGING.lock().unwrap_or_else(PoisonError::into_inner);
    let stopped = || {
        if stop() {
            Err(io::Error::from(io::ErrorKind::Interrupted))
        } else {
            Ok(())
        }
    };
    stopped()?;
    remove_all()?;
    let made = install(&stopped)
        .and_then(|luid| set_up(luid, address, gateway).map(|()| luid))
        .and_then(|luid| stopped().map(|()| luid));
    if made.is_err() {
        let _ = remove_all();
    }
    made
}

fn install(stopped: &impl Fn() -> io::Result<()>) -> io::Result<u64> {
    // SAFETY: the class lives through the call; no window is given.
    let devices =
        Devices::check(unsafe { SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, null_mut()) })?;
    let mut dev = device_info();
    // SAFETY: a valid list; the name and the class live through the call; `dev` is writable.
    let done = unsafe {
        SetupDiCreateDeviceInfoW(
            devices.0,
            wide(DEVICE).as_ptr(),
            &GUID_DEVCLASS_NET,
            null(),
            null_mut(),
            DICD_GENERATE_ID,
            &mut dev,
        )
    };
    ok(done, "creating the device")?;
    // A list of one, so it ends in two zeros.
    let hardware: Vec<u16> = HARDWARE.encode_utf16().chain([0, 0]).collect();
    devices.set(&mut dev, SPDRP_HARDWAREID, &hardware)?;
    // SAFETY: a device of this list.
    let done = unsafe { SetupDiCallClassInstaller(DIF_REGISTERDEVICE, devices.0, &dev) };
    ok(done, "registering the device")?;
    stopped()?;
    let mut reboot = 0;
    // Only this device, with the driver Windows has for it: installing by hardware ID would also restart
    // every other loopback adapter.
    // SAFETY: a device of this list; no window and no particular driver is given.
    let done = unsafe { DiInstallDevice(null_mut(), devices.0, &dev, null(), 0, &mut reboot) };
    ok(done, "installing the driver")?;
    if reboot != 0 {
        return Err(io::Error::other("Windows has to restart first"));
    }
    stopped()?;
    let interface = devices.interface(&dev)?;
    no_dhcp(interface)?;
    devices.set(&mut dev, SPDRP_FRIENDLYNAME, &wide(LABEL))?;
    devices.restart(&dev)?;
    let start = Instant::now();
    loop {
        stopped()?;
        match route::luid_of_guid(interface) {
            Ok(luid) if route::is_up(luid)? => return Ok(luid),
            _ if start.elapsed() > READY => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the device does not start",
                ));
            }
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Without an address from DHCP Windows would give the adapter one of its own.
fn no_dhcp(interface: u128) -> io::Result<()> {
    let off = 0u32;
    // SAFETY: the strings and the value live through the call; the size is the value's.
    check(unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            wide(route::settings(interface)).as_ptr(),
            wide("EnableDHCP").as_ptr(),
            REG_DWORD,
            (&raw const off).cast(),
            4,
        )
    })
}

fn set_up(luid: u64, address: Ipv4Addr, gateway: Ipv4Addr) -> io::Result<()> {
    route::isolate(luid, METRIC)?;
    route::add_address(luid, address, 30)?;
    // An Ethernet adapter asks for its gateway's hardware address; nobody is there to answer.
    route::set_permanent_neighbor(luid, gateway, &[2, 0, 0, 0, 0, 2])?;
    route::add(
        &Route {
            luid,
            dest: Ipv4Addr::UNSPECIFIED.into(),
            prefix: 0,
            next_hop: gateway.into(),
        },
        METRIC,
    )
}

/// Reads `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
fn guid(interface: &str) -> Option<u128> {
    let inner = interface.strip_prefix('{')?.strip_suffix('}')?;
    let hex = inner.replace('-', "");
    let dashes = inner.match_indices('-').map(|(at, _)| at);
    if !dashes.eq([8, 13, 18, 23]) || hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok()
}

/// Reads every IPv4 packet on the adapter with a given address, sent and received. It blocks, for a
/// thread of its own: through the runtime's poller every window of a TCP connection waits its turn.
pub struct Tap(UdpSocket);

impl Tap {
    /// Needs an administrator, as every raw socket.
    pub fn open(address: Ipv4Addr) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(0)))?;
        socket.set_recv_buffer_size(BACKLOG)?;
        socket.bind(&SocketAddrV4::new(address, 0).into())?;
        let mode = RCVALL_IPLEVEL;
        let mut returned = 0;
        // SAFETY: an open socket; `mode` lives through the call, its size is given; no output and no
        // overlapped call.
        let done = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as usize,
                SIO_RCVALL,
                (&raw const mode).cast(),
                size_of_val(&mode) as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
                None,
            )
        };
        if done != 0 {
            return Err(io::Error::last_os_error());
        }
        socket.set_read_timeout(Some(TURN))?;
        Ok(Self(socket.into()))
    }

    /// The next packet's length in `buf`, or None after [`TURN`] without one.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.0.recv(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_kites_own_device_is_taken_for_one() {
        assert!(is_ours(r"ROOT\KITE\0000", "*msloop"));
        assert!(is_ours(r"root\kite\0012", "*MSLOOP"));
        for (instance, hardware) in [
            (r"ROOT\NET\0000", "*msloop"),
            (r"ROOT\KITES\0000", "*msloop"),
            (r"ROOT\KITE", "*msloop"),
            (r"ROOT\KITE\0000", "wintun"),
            (
                r"SWD\Wintun\{6B697465-0000-4000-8000-000035008000}",
                "Wintun",
            ),
            ("", ""),
            ("ROOT\\KITÉ\\0000", "*msloop"),
        ] {
            assert!(!is_ours(instance, hardware), "{instance} {hardware}");
        }
    }

    #[test]
    fn interface_guids_are_read_strictly() {
        assert_eq!(
            guid("{6B697465-0000-4000-8000-000035008004}"),
            Some(0x6b69_7465_0000_4000_8000_0000_3500_8004)
        );
        for bad in [
            "",
            "{}",
            "6B697465-0000-4000-8000-000035008004",
            "{6B697465-0000-4000-8000-00003500800}",
            "{6B697465-0000-4000-8000-00003500800G}",
            "{6B697465000040008000000035008004----}",
            "{+B697465-0000-4000-8000-000035008004}",
        ] {
            assert_eq!(guid(bad), None, "{bad}");
        }
    }
}
