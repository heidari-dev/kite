//! Direct WinUSB access for Android phones whose USB composite parent uses a vendor driver
//! (such as Samsung's `dg_ssudbus`) instead of `usbccgp`, while the child ADB interface node
//! itself runs `WINUSB`.

use std::ffi::{c_void, OsStr};
use std::future::Future;
use std::io;
use std::mem::size_of_val;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::pin::Pin;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Child, CM_Get_DevNode_PropertyW, CM_Get_Device_IDW, CM_Get_Device_ID_Size,
    CM_Get_Device_Interface_ListW, CM_Get_Device_Interface_List_SizeW, CM_Get_Sibling,
    CM_Locate_DevNodeW, CM_Open_DevNode_Key, RegDisposition_OpenExisting,
    CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_LOCATE_DEVNODE_NORMAL, CM_REGISTRY_HARDWARE,
    CR_BUFFER_SMALL, CR_SUCCESS,
};
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_HardwareIds, DEVPKEY_Device_Service, DEVPROPTYPE, DEVPROP_TYPE_STRING,
    DEVPROP_TYPE_STRING_LIST,
};
use windows_sys::Win32::Devices::Usb::{
    UsbdPipeTypeBulk, WinUsb_Free, WinUsb_GetOverlappedResult, WinUsb_Initialize,
    WinUsb_QueryInterfaceSettings, WinUsb_QueryPipe, WinUsb_ReadPipe, WinUsb_SetPipePolicy,
    WinUsb_WritePipe, PIPE_TRANSFER_TIMEOUT, RAW_IO, SHORT_PACKET_TERMINATE,
    USB_INTERFACE_DESCRIPTOR, WINUSB_INTERFACE_HANDLE, WINUSB_PIPE_INFORMATION,
};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_BAD_COMMAND, ERROR_DEVICE_NOT_CONNECTED,
    ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_SUCH_DEVICE, ERROR_OPERATION_ABORTED,
    ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegQueryValueExW, HKEY, KEY_READ, REG_MULTI_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};

/// Standard Google Android ADB WinUSB device interface GUID.
const ADB_INTERFACE_GUID: GUID = GUID::from_u128(0xf72f_e0d4_cbcb_407d_8814_9ed6_73d0_dd6b);
/// Says how much to read next from what the last read brought (nothing at first), so that no read asks
/// for more than the phone will send. Must be a multiple of the pipe's max packet size, for `RAW_IO`.
pub type NextRead = Box<dyn FnMut(&[u8]) -> usize + Send>;
/// Largest buffered write coalesced into a single bulk transfer before an explicit flush.
const MAX_OUT: usize = 64 * 1024;

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from `CM_Open_DevNode_Key` and is closed once here.
            unsafe { RegCloseKey(self.0) };
        }
    }
}

struct SharedHandle {
    file: OwnedHandle,
    winusb: WINUSB_INTERFACE_HANDLE,
    stop: OwnedHandle,
}

// SAFETY: WinUSB permits concurrent `WinUsb_ReadPipe` on `ep_in` and `WinUsb_WritePipe` on
// `ep_out` with independent `OVERLAPPED` instances; `WinUsb_Free` runs only in `Drop` after all
// worker threads exit.
unsafe impl Send for SharedHandle {}
// SAFETY: see `Send` impl above.
unsafe impl Sync for SharedHandle {}

impl Drop for SharedHandle {
    fn drop(&mut self) {
        // SAFETY: both worker threads have already exited before the last `Arc<SharedHandle>` drops.
        unsafe {
            WinUsb_Free(self.winusb);
        }
    }
}

struct WriteReq {
    data: Vec<u8>,
    done: oneshot::Sender<io::Result<()>>,
}

/// Async byte stream backed by a direct WinUSB bulk pipe pair.
pub struct WinUsbStream {
    shared: Arc<SharedHandle>,
    rx_read: Option<mpsc::Receiver<io::Result<Vec<u8>>>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    tx_write: Option<mpsc::Sender<WriteReq>>,
    out_buf: Vec<u8>,
    pending_write: Option<oneshot::Receiver<io::Result<()>>>,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
}

impl Drop for WinUsbStream {
    fn drop(&mut self) {
        // SAFETY: `self.shared.stop` is a live manual-reset event handle.
        unsafe { SetEvent(self.shared.stop.as_raw_handle()) };
        self.rx_read = None;
        self.tx_write = None;
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
        if let Some(h) = self.writer.take() {
            let _ = h.join();
        }
    }
}

impl WinUsbStream {
    fn start_flush(&mut self) -> io::Result<()> {
        let data = std::mem::take(&mut self.out_buf);
        let Some(tx) = self.tx_write.as_ref() else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        let (done, rx) = oneshot::channel();
        tx.try_send(WriteReq { data, done })
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.pending_write = Some(rx);
        Ok(())
    }

    fn poll_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(rx) = self.pending_write.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.pending_write = None;
                match res {
                    Ok(r) => Poll::Ready(r),
                    Err(_) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
                }
            }
        }
    }
}

impl AsyncRead for WinUsbStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_pos < self.read_buf.len() {
                let avail = &self.read_buf[self.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.read_pos += n;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let Some(rx) = self.rx_read.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(Some(Ok(chunk))) => {
                    self.read_buf = chunk;
                    self.read_pos = 0;
                }
            }
        }
    }
}

impl AsyncWrite for WinUsbStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_pending_write(cx)?.is_pending() {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.out_buf.len() >= MAX_OUT {
            self.start_flush()?;
            if self.poll_pending_write(cx)?.is_pending() {
                return Poll::Pending;
            }
        }
        let take = buf.len().min(MAX_OUT - self.out_buf.len());
        self.out_buf.extend_from_slice(&buf[..take]);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_write.is_none() && !self.out_buf.is_empty() {
            self.start_flush()?;
        }
        self.poll_pending_write(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// Opens the phone's child `WINUSB` ADB interface under `parent_instance_id` directly, bypassing
/// non-`usbccgp` composite parent drivers. `next_read` gets the max packet size of the reads.
pub fn open_adb(
    parent_instance_id: &OsStr,
    interface_number: u8,
    next_read: impl FnOnce(usize) -> NextRead,
) -> io::Result<WinUsbStream> {
    let Some(path) = find_child_interface_path(parent_instance_id, interface_number)? else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the phone's ADB interface does not use WinUSB",
        ));
    };
    let file = open_device_file(&path)?;
    let (shared, in_pipe, out_pipe, packet) = init_winusb(file)?;
    let next_read = next_read(packet);

    let (tx_read, rx_read) = mpsc::channel(16);
    let (tx_write, rx_write) = mpsc::channel(2);

    let reader_shared = shared.clone();
    let reader = std::thread::Builder::new()
        .name("kite-winusb-in".into())
        .spawn(move || read_loop(reader_shared, in_pipe, next_read, tx_read))
        .map_err(io::Error::other)?;

    let writer_shared = shared.clone();
    let writer = std::thread::Builder::new()
        .name("kite-winusb-out".into())
        .spawn(move || write_loop(writer_shared, out_pipe, rx_write))
        .map_err(io::Error::other)?;

    Ok(WinUsbStream {
        shared,
        rx_read: Some(rx_read),
        read_buf: Vec::new(),
        read_pos: 0,
        tx_write: Some(tx_write),
        out_buf: Vec::new(),
        pending_write: None,
        reader: Some(reader),
        writer: Some(writer),
    })
}

/// Whether Windows gave the phone's ADB interface a driver. Without one no program can reach it, adb neither.
pub fn adb_has_driver(parent_instance_id: &OsStr, interface_number: u8) -> bool {
    let parent_wide = crate::wide(parent_instance_id);
    let mut parent = 0u32;
    // SAFETY: `parent_wide` is null-terminated; `parent` receives the devnode handle.
    if unsafe { CM_Locate_DevNodeW(&mut parent, parent_wide.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
        != CR_SUCCESS
    {
        // Unplugged meanwhile.
        return true;
    }
    let service = |node| devnode_string_prop(node, &DEVPKEY_Device_Service).unwrap_or_default();
    let mut children = Vec::new();
    let mut child = 0u32;
    // SAFETY: `parent` is a valid devnode and `child` receives its first child.
    let mut rc = unsafe { CM_Get_Child(&mut child, parent, 0) };
    while rc == CR_SUCCESS {
        let hardware = devnode_string_list_prop(child, &DEVPKEY_Device_HardwareIds);
        children.push((hardware, service(child)));
        let mut next = 0u32;
        // SAFETY: `child` is a valid devnode and `next` receives its next sibling.
        rc = unsafe { CM_Get_Sibling(&mut next, child, 0) };
        child = next;
    }
    reaches_adb(&service(parent), &children, interface_number)
}

/// `children` are the hardware IDs and the driver service of each part that Windows split the phone into.
fn reaches_adb(parent: &str, children: &[(Vec<String>, String)], interface: u8) -> bool {
    if !parent.eq_ignore_ascii_case("usbccgp") {
        // A phone that is only ADB has WinUSB itself. A maker's driver names the parts its own way. Any other
        // driver has the whole phone, as MTP has when the phone offers two USB configurations.
        return parent.eq_ignore_ascii_case("winusb") || !children.is_empty();
    }
    let part = format!("&mi_{interface:02x}");
    children.iter().any(|(hardware, service)| {
        !service.is_empty() && hardware.iter().any(|id| contains_ci(id, &part))
    })
}

fn find_child_interface_path(
    parent_instance_id: &OsStr,
    interface_number: u8,
) -> io::Result<Option<Vec<u16>>> {
    let parent_wide = crate::wide(parent_instance_id);
    let mut parent = 0u32;
    // SAFETY: `parent_wide` is null-terminated; `parent` receives the devnode handle.
    if unsafe { CM_Locate_DevNodeW(&mut parent, parent_wide.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
        != CR_SUCCESS
    {
        return Ok(None);
    }

    let mi_needle = format!("&mi_{interface_number:02x}");
    let mut fallback = None;
    let mut child = 0u32;
    // SAFETY: `parent` is a valid devnode and `child` receives its first child.
    let mut rc = unsafe { CM_Get_Child(&mut child, parent, 0) };
    while rc == CR_SUCCESS {
        let is_winusb = devnode_string_prop(child, &DEVPKEY_Device_Service)
            .is_some_and(|s| s.eq_ignore_ascii_case("winusb"));
        if is_winusb {
            let hw = devnode_string_list_prop(child, &DEVPKEY_Device_HardwareIds);
            if hw.iter().any(|id| contains_ci(id, &mi_needle)) {
                if let Some(path) = child_interface_path(child)? {
                    return Ok(Some(path));
                }
            } else if fallback.is_none() && hw.iter().any(|id| matches_adb_class(id)) {
                fallback = Some(child);
            }
        }
        let mut next = 0u32;
        // SAFETY: `child` is a valid devnode and `next` receives its next sibling.
        rc = unsafe { CM_Get_Sibling(&mut next, child, 0) };
        child = next;
    }

    if let Some(child) = fallback {
        return child_interface_path(child);
    }
    Ok(None)
}

fn child_interface_path(devinst: u32) -> io::Result<Option<Vec<u16>>> {
    let child_id = devnode_id(devinst)?;
    let child_id_wide = crate::wide(&child_id);
    for guid in interface_guids(devinst) {
        if let Some(path) = first_interface_for_guid(&guid, &child_id_wide) {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn first_interface_for_guid(guid: &GUID, dev_id: &[u16]) -> Option<Vec<u16>> {
    loop {
        let mut len = 0u32;
        // SAFETY: queries required UTF-16 buffer length for interfaces present on `dev_id`.
        if unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                guid,
                dev_id.as_ptr(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        } != CR_SUCCESS
            || len <= 1
        {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` has space for `len` UTF-16 elements.
        let rc = unsafe {
            CM_Get_Device_Interface_ListW(
                guid,
                dev_id.as_ptr(),
                buf.as_mut_ptr(),
                len,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if rc == CR_BUFFER_SMALL {
            continue;
        }
        if rc != CR_SUCCESS {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0)?;
        if end == 0 {
            return None;
        }
        buf.truncate(end + 1);
        return Some(buf);
    }
}

fn devnode_id(devinst: u32) -> io::Result<String> {
    let mut len = 0u32;
    // SAFETY: queries character count (without null) for `devinst`.
    if unsafe { CM_Get_Device_ID_Size(&mut len, devinst, 0) } != CR_SUCCESS {
        return Err(io::Error::other("cannot read USB child device ID size"));
    }
    let mut buf = vec![0u16; len as usize + 1];
    // SAFETY: `buf` holds `len + 1` UTF-16 code units.
    if unsafe { CM_Get_Device_IDW(devinst, buf.as_mut_ptr(), buf.len() as u32, 0) } != CR_SUCCESS {
        return Err(io::Error::other("cannot read USB child device ID"));
    }
    Ok(wide_to_string(&buf))
}

fn devnode_prop_bytes(
    devinst: u32,
    key: &windows_sys::Win32::Foundation::DEVPROPKEY,
    want_type: DEVPROPTYPE,
) -> Option<Vec<u8>> {
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: probes required property byte size for `devinst`.
    let rc = unsafe { CM_Get_DevNode_PropertyW(devinst, key, &mut kind, null_mut(), &mut size, 0) };
    if rc != CR_BUFFER_SMALL || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is writable for `size` bytes.
    if unsafe { CM_Get_DevNode_PropertyW(devinst, key, &mut kind, buf.as_mut_ptr(), &mut size, 0) }
        != CR_SUCCESS
        || kind != want_type
    {
        return None;
    }
    buf.truncate(size as usize);
    Some(buf)
}

fn devnode_string_prop(
    devinst: u32,
    key: &windows_sys::Win32::Foundation::DEVPROPKEY,
) -> Option<String> {
    let bytes = devnode_prop_bytes(devinst, key, DEVPROP_TYPE_STRING)?;
    let words = bytes_to_u16(&bytes);
    Some(wide_to_string(&words))
}

fn devnode_string_list_prop(
    devinst: u32,
    key: &windows_sys::Win32::Foundation::DEVPROPKEY,
) -> Vec<String> {
    let Some(bytes) = devnode_prop_bytes(devinst, key, DEVPROP_TYPE_STRING_LIST) else {
        return Vec::new();
    };
    split_multi_sz(&bytes_to_u16(&bytes))
}

fn interface_guids(devinst: u32) -> Vec<GUID> {
    let mut guids = Vec::new();
    let mut hkey = null_mut();
    // SAFETY: opens the device's hardware registry key read-only; wrapped in `RegKey` on success.
    if unsafe {
        CM_Open_DevNode_Key(
            devinst,
            KEY_READ,
            0,
            RegDisposition_OpenExisting,
            &mut hkey,
            CM_REGISTRY_HARDWARE,
        )
    } == CR_SUCCESS
    {
        let key = RegKey(hkey);
        for name in ["DeviceInterfaceGUIDs", "DeviceInterfaceGUID"] {
            for text in reg_strings(key.0, name) {
                if let Some(guid) = parse_guid(&text) {
                    if !guids.iter().any(|g| guid_eq(g, &guid)) {
                        guids.push(guid);
                    }
                }
            }
        }
    }
    if !guids.iter().any(|g| guid_eq(g, &ADB_INTERFACE_GUID)) {
        guids.push(ADB_INTERFACE_GUID);
    }
    guids
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn reg_strings(hkey: HKEY, value_name: &str) -> Vec<String> {
    let name = crate::wide(value_name);
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: queries required byte length for `value_name`.
    if unsafe {
        RegQueryValueExW(
            hkey,
            name.as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut size,
        )
    } != 0
        || size == 0
    {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is writable for `size` bytes.
    if unsafe {
        RegQueryValueExW(
            hkey,
            name.as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr(),
            &mut size,
        )
    } != 0
    {
        return Vec::new();
    }
    buf.truncate(size as usize);
    let words = bytes_to_u16(&buf);
    if kind == REG_MULTI_SZ {
        split_multi_sz(&words)
    } else if kind == REG_SZ {
        let s = wide_to_string(&words);
        if s.is_empty() {
            Vec::new()
        } else {
            vec![s]
        }
    } else {
        Vec::new()
    }
}

fn open_device_file(path: &[u16]) -> io::Result<OwnedHandle> {
    // SAFETY: `path` is null-terminated and opened with exclusive-device overlapped semantics.
    let h = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: called immediately after `CreateFileW` returned `INVALID_HANDLE_VALUE`.
        let code = unsafe { GetLastError() };
        return Err(match code {
            ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION => io::Error::new(
                io::ErrorKind::AddrInUse,
                "USB: another program holds the phone's ADB interface (adb? close it, or run adb start-server)",
            ),
            ERROR_FILE_NOT_FOUND | ERROR_DEVICE_NOT_CONNECTED | ERROR_NO_SUCH_DEVICE => {
                io::Error::new(io::ErrorKind::NotConnected, "USB: the phone was unplugged")
            }
            _ => io::Error::from_raw_os_error(code as i32),
        });
    }
    // SAFETY: `h` is a valid non-null file handle from `CreateFileW`.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

fn init_winusb(file: OwnedHandle) -> io::Result<(Arc<SharedHandle>, u8, u8, usize)> {
    let mut winusb = null_mut();
    // SAFETY: `file` is a valid WinUSB device file handle; `winusb` receives the initialized handle.
    if unsafe { WinUsb_Initialize(file.as_raw_handle(), &mut winusb) } == 0 {
        // SAFETY: immediate error check on failure.
        return Err(io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32
        ));
    }
    let stop_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    if stop_raw.is_null() {
        // SAFETY: `winusb` was just initialized and no threads exist yet.
        unsafe { WinUsb_Free(winusb) };
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `stop_raw` is a newly created event handle.
    let stop = unsafe { OwnedHandle::from_raw_handle(stop_raw as RawHandle) };
    let shared = Arc::new(SharedHandle { file, winusb, stop });

    let mut desc = USB_INTERFACE_DESCRIPTOR::default();
    // SAFETY: `shared.winusb` is initialized; `desc` is writable out data.
    if unsafe { WinUsb_QueryInterfaceSettings(shared.winusb, 0, &mut desc) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut ep_in, mut ep_out) = (None, None);
    for idx in 0..desc.bNumEndpoints {
        let mut pipe = WINUSB_PIPE_INFORMATION::default();
        // SAFETY: `idx < bNumEndpoints` and `pipe` is writable.
        if unsafe { WinUsb_QueryPipe(shared.winusb, 0, idx, &mut pipe) } == 0 {
            continue;
        }
        if pipe.PipeType == UsbdPipeTypeBulk {
            if pipe.PipeId & 0x80 != 0 {
                ep_in = ep_in.or(Some((pipe.PipeId, usize::from(pipe.MaximumPacketSize))));
            } else {
                ep_out = ep_out.or(Some(pipe.PipeId));
            }
        }
    }
    let (Some((in_pipe, packet)), Some(out_pipe)) = (ep_in, ep_out) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the phone's ADB interface has no bulk endpoints",
        ));
    };

    let enable: u8 = 1;
    let no_timeout: u32 = 0;
    // SAFETY: `enable` and `no_timeout` match the WinUSB pipe policy types (`u8` / `u32`).
    unsafe {
        let _ = WinUsb_SetPipePolicy(
            shared.winusb,
            in_pipe,
            RAW_IO,
            size_of_val(&enable) as u32,
            (&enable as *const u8).cast::<c_void>(),
        );
        let _ = WinUsb_SetPipePolicy(
            shared.winusb,
            out_pipe,
            SHORT_PACKET_TERMINATE,
            size_of_val(&enable) as u32,
            (&enable as *const u8).cast::<c_void>(),
        );
        for pipe in [in_pipe, out_pipe] {
            let _ = WinUsb_SetPipePolicy(
                shared.winusb,
                pipe,
                PIPE_TRANSFER_TIMEOUT,
                size_of_val(&no_timeout) as u32,
                (&no_timeout as *const u32).cast::<c_void>(),
            );
        }
    }
    Ok((shared, in_pipe, out_pipe, packet))
}

enum WaitOutcome {
    Bytes(u32),
    Stopped,
    Error(u32),
}

fn create_io_event() -> io::Result<OwnedHandle> {
    // SAFETY: creates an unnamed manual-reset unsignaled event.
    let h = unsafe { CreateEventW(null(), 1, 0, null()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is owned exclusively here.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

fn wait_overlapped(
    shared: &SharedHandle,
    io_event: HANDLE,
    ov: &mut OVERLAPPED,
    started_ok: i32,
    immediate: u32,
) -> WaitOutcome {
    if started_ok != 0 {
        return WaitOutcome::Bytes(immediate);
    }
    // SAFETY: reads thread-local error immediately after WinUsb call returned 0.
    let err = unsafe { GetLastError() };
    if err != ERROR_IO_PENDING {
        return WaitOutcome::Error(err);
    }
    let handles = [io_event, shared.stop.as_raw_handle()];
    // SAFETY: both event handles stay valid until `WaitForMultipleObjects` returns.
    let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
    if wait == WAIT_OBJECT_0 {
        let mut xfer = 0u32;
        // SAFETY: `ov` belongs to this pending I/O operation which just completed.
        if unsafe { WinUsb_GetOverlappedResult(shared.winusb, ov, &mut xfer, 0) } != 0 {
            WaitOutcome::Bytes(xfer)
        } else {
            WaitOutcome::Error(unsafe { GetLastError() })
        }
    } else if wait == WAIT_OBJECT_0 + 1 {
        let mut xfer = 0u32;
        // SAFETY: cancels and waits synchronously while `ov` and buffer are still alive on stack.
        unsafe {
            CancelIoEx(shared.file.as_raw_handle(), ov);
            let _ = WinUsb_GetOverlappedResult(shared.winusb, ov, &mut xfer, 1);
        }
        WaitOutcome::Stopped
    } else {
        // SAFETY: immediate error read after unexpected wait result.
        let code = unsafe { GetLastError() };
        let mut xfer = 0u32;
        // SAFETY: drains pending I/O before returning and releasing stack buffer.
        unsafe {
            CancelIoEx(shared.file.as_raw_handle(), ov);
            let _ = WinUsb_GetOverlappedResult(shared.winusb, ov, &mut xfer, 1);
        }
        WaitOutcome::Error(code)
    }
}

fn map_transfer_error(code: u32) -> io::Error {
    match code {
        ERROR_BAD_COMMAND
        | ERROR_FILE_NOT_FOUND
        | ERROR_DEVICE_NOT_CONNECTED
        | ERROR_NO_SUCH_DEVICE => {
            io::Error::new(io::ErrorKind::NotConnected, "the phone was unplugged")
        }
        ERROR_OPERATION_ABORTED => io::Error::from(io::ErrorKind::BrokenPipe),
        _ => io::Error::from_raw_os_error(code as i32),
    }
}

fn read_loop(
    shared: Arc<SharedHandle>,
    in_pipe: u8,
    mut next_read: NextRead,
    tx: mpsc::Sender<io::Result<Vec<u8>>>,
) {
    let Ok(io_event) = create_io_event() else {
        let _ = tx.blocking_send(Err(io::Error::last_os_error()));
        return;
    };
    let mut buf = Vec::new();
    let mut size = next_read(&[]);
    loop {
        // Only grows, to the longest ADB packet.
        if buf.len() < size {
            buf.resize(size, 0u8);
        }
        // SAFETY: `io_event` is valid and reset before issuing overlapped I/O.
        unsafe { ResetEvent(io_event.as_raw_handle()) };
        let mut ov = OVERLAPPED {
            hEvent: io_event.as_raw_handle(),
            ..Default::default()
        };
        let mut xfer = 0u32;
        // SAFETY: `buf` stays pinned in this loop iteration until `wait_overlapped` finishes.
        let ok = unsafe {
            WinUsb_ReadPipe(
                shared.winusb,
                in_pipe,
                buf.as_mut_ptr(),
                size as u32,
                &mut xfer,
                &ov,
            )
        };
        match wait_overlapped(&shared, io_event.as_raw_handle(), &mut ov, ok, xfer) {
            // A zero-length USB packet marks a message boundary, not stream EOF.
            WaitOutcome::Bytes(0) => continue,
            WaitOutcome::Bytes(n) => {
                let got = &buf[..n as usize];
                size = next_read(got);
                if tx.blocking_send(Ok(got.to_vec())).is_err() {
                    break;
                }
            }
            WaitOutcome::Stopped => break,
            WaitOutcome::Error(code) => {
                let _ = tx.blocking_send(Err(map_transfer_error(code)));
                break;
            }
        }
    }
}

fn write_loop(shared: Arc<SharedHandle>, out_pipe: u8, mut rx: mpsc::Receiver<WriteReq>) {
    let Ok(io_event) = create_io_event() else {
        return;
    };
    while let Some(req) = rx.blocking_recv() {
        if req.data.is_empty() {
            let _ = req.done.send(Ok(()));
            continue;
        }
        // SAFETY: `io_event` is valid and reset before issuing overlapped I/O.
        unsafe { ResetEvent(io_event.as_raw_handle()) };
        let mut ov = OVERLAPPED {
            hEvent: io_event.as_raw_handle(),
            ..Default::default()
        };
        let mut xfer = 0u32;
        // SAFETY: `req.data` lives on this stack frame until `wait_overlapped` completes.
        let ok = unsafe {
            WinUsb_WritePipe(
                shared.winusb,
                out_pipe,
                req.data.as_ptr(),
                req.data.len() as u32,
                &mut xfer,
                &ov,
            )
        };
        match wait_overlapped(&shared, io_event.as_raw_handle(), &mut ov, ok, xfer) {
            WaitOutcome::Bytes(n) if n as usize == req.data.len() => {
                let _ = req.done.send(Ok(()));
            }
            WaitOutcome::Bytes(_) => {
                let _ = req
                    .done
                    .send(Err(io::Error::from(io::ErrorKind::WriteZero)));
                break;
            }
            WaitOutcome::Stopped => {
                let _ = req
                    .done
                    .send(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                break;
            }
            WaitOutcome::Error(code) => {
                let _ = req.done.send(Err(map_transfer_error(code)));
                break;
            }
        }
    }
}

fn bytes_to_u16(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect()
}

fn wide_to_string(words: &[u16]) -> String {
    let len = words.iter().position(|&c| c == 0).unwrap_or(words.len());
    std::ffi::OsString::from_wide(&words[..len])
        .to_string_lossy()
        .into_owned()
}

fn split_multi_sz(words: &[u16]) -> Vec<String> {
    words
        .split(|&c| c == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| {
            std::ffi::OsString::from_wide(slice)
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn matches_adb_class(hw_id: &str) -> bool {
    contains_ci(hw_id, "class_ff&subclass_42&prot_01")
}

/// Parses `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` or bare hyphenated UUID strings.
fn parse_guid(s: &str) -> Option<GUID> {
    let trimmed = s.trim().trim_start_matches('{').trim_end_matches('}');
    let mut parts = trimmed.split('-');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if parts.next().is_some()
        || p1.len() != 8
        || p2.len() != 4
        || p3.len() != 4
        || p4.len() != 4
        || p5.len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(p1, 16).ok()?;
    let data2 = u16::from_str_radix(p2, 16).ok()?;
    let data3 = u16::from_str_radix(p3, 16).ok()?;
    let mut data4 = [0u8; 8];
    for (i, slot) in data4.iter_mut().enumerate() {
        let hex = if i < 2 {
            &p4[i * 2..i * 2 + 2]
        } else {
            let j = i - 2;
            &p5[j * 2..j * 2 + 2]
        };
        *slot = u8::from_str_radix(hex, 16).ok()?;
    }
    Some(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As Windows Server 2022 and 2025 set up phones with these descriptors.
    #[test]
    fn a_phone_without_a_driver_for_adb_is_told_from_the_others() {
        let part = |id: &str, service: &str| (vec![id.to_string()], service.to_string());
        let mtp = part(r"USB\VID_18D1&PID_4EE2&MI_00", "WUDFWpdMtp");
        let adb = |service| part(r"USB\VID_18D1&PID_4EE2&MI_01", service);
        assert!(reaches_adb("usbccgp", &[mtp.clone(), adb("WINUSB")], 1));
        assert!(!reaches_adb("usbccgp", &[mtp.clone(), adb("")], 1));
        assert!(!reaches_adb("usbccgp", &[mtp], 1));
        assert!(reaches_adb("WINUSB", &[], 0));
        // Two configurations: MTP, or a modem, has the whole phone.
        assert!(!reaches_adb("WUDFWpdMtp", &[], 1));
        assert!(!reaches_adb("usbser", &[], 3));
        let samsung = part(r"USB\VID_04E8&PID_6860&ADB", "WINUSB");
        assert!(reaches_adb("dg_ssudbus", &[samsung], 3));
    }

    #[test]
    fn parses_windows_registry_guids() {
        let parsed = parse_guid("{F72FE0D4-CBCB-407d-8814-9ED673D0DD6B}").unwrap();
        assert_eq!(parsed.data1, ADB_INTERFACE_GUID.data1);
        assert_eq!(parsed.data2, ADB_INTERFACE_GUID.data2);
        assert_eq!(parsed.data3, ADB_INTERFACE_GUID.data3);
        assert_eq!(parsed.data4, ADB_INTERFACE_GUID.data4);
        assert!(parse_guid("not-a-guid").is_none());
        assert!(parse_guid("{F72FE0D4-CBCB-407d-8814-9ED673D0DD6}").is_none());
    }

    #[test]
    fn matches_samsung_interface_and_adb_class_ids() {
        let samsung_hw = [
            "USB\\VID_04E8&PID_6860&REV_0400&ADB",
            "USB\\Vid_04E8&Pid_6860&MI_03",
            "USB\\Vid_04E8&Pid_6860&Class_FF&SubClass_42&Prot_01",
        ];
        assert!(samsung_hw.iter().any(|id| contains_ci(id, "&mi_03")));
        assert!(!samsung_hw.iter().any(|id| contains_ci(id, "&mi_01")));
        assert!(samsung_hw.iter().any(|id| matches_adb_class(id)));
    }

    #[test]
    fn splits_utf16_multi_sz_lists() {
        let mut raw: Vec<u16> = "a\0b\0\0".encode_utf16().collect();
        assert_eq!(split_multi_sz(&raw), vec!["a", "b"]);
        raw.clear();
        assert!(split_multi_sz(&raw).is_empty());
    }
}
