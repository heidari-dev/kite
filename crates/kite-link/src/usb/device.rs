//! Finding phones on USB (usbfs on Linux, WinUSB on Windows, through `nusb`), claiming the ADB
//! interface and handing the stream to the session code.
//!
//! The tunnel code expects an async stream, so the USB side is bridged over an in-memory duplex
//! pipe served by a background task.

use super::key::AdbKey;
use super::session;
use super::wire::{Reads, CHUNK};
use nusb::io::EndpointWrite;
use nusb::transfer::{Buffer, Bulk, Direction, In, Out};
use nusb::{DeviceInfo, Endpoint};
use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Class, subclass and protocol of the interface adb talks to.
const ADB: (u8, u8, u8) = (0xff, 0x42, 0x01);
const USB_MEDIA: (u8, u8, u8) = (0x06, 0x01, 0x01);
/// Bytes per USB write; a multiple of every max packet size.
const TRANSFER: usize = 16 * 1024;
/// Writes kept queued, so that the bus does not idle from each completion to the next submit. Four
/// hold the data of a whole ADB packet.
const WRITES: usize = 4;

struct Phone {
    serial: String,
    info: DeviceInfo,
    interface: u8,
}

/// The phones with an ADB interface that have a serial of a kind adb uses.
async fn phones() -> io::Result<Vec<Phone>> {
    let list = nusb::list_devices().await?;
    Ok(list
        .filter_map(|info| {
            let interface = info
                .interfaces()
                .find(|i| (i.class(), i.subclass(), i.protocol()) == ADB)?
                .interface_number();
            Some(Phone {
                serial: serial(&info)?.to_owned(),
                info,
                interface,
            })
        })
        .collect())
}

fn serial(info: &DeviceInfo) -> Option<&str> {
    info.serial_number().filter(|s| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
    })
}

fn device_state(interfaces: impl Iterator<Item = (u8, u8, u8)>) -> Option<&'static str> {
    let mut media = false;
    for interface in interfaces {
        if interface == ADB {
            return Some("device");
        }
        media |= interface == USB_MEDIA;
    }
    media.then_some("no-adb")
}

/// Whether the system lets anything reach the phone's ADB interface.
fn has_driver(info: &DeviceInfo, interface: u8) -> bool {
    #[cfg(windows)]
    return kite_win::usb::adb_has_driver(info.instance_id(), interface);
    #[cfg(not(windows))]
    {
        let _ = (info, interface);
        true
    }
}

/// USB descriptors can show an ADB or media interface. Only opening ADB checks authorization.
pub async fn devices() -> io::Result<Vec<(String, String)>> {
    Ok(nusb::list_devices()
        .await?
        .filter_map(|info| {
            let serial = serial(&info)?;
            let state = device_state(
                info.interfaces()
                    .map(|i| (i.class(), i.subclass(), i.protocol())),
            )?;
            let adb = info
                .interfaces()
                .find(|i| (i.class(), i.subclass(), i.protocol()) == ADB);
            let state = match adb {
                Some(i) if !has_driver(&info, i.interface_number()) => "no-driver",
                _ => state,
            };
            Some((serial.to_owned(), state.to_owned()))
        })
        .collect())
}

#[cfg(test)]
#[test]
fn a_media_interface_without_adb_is_only_a_usb_hint() {
    assert_eq!(device_state([USB_MEDIA, ADB].into_iter()), Some("device"));
    assert_eq!(device_state([USB_MEDIA].into_iter()), Some("no-adb"));
    assert_eq!(device_state([(0x03, 0, 0)].into_iter()), None);
}

/// Serials in use: one session at a time for each phone.
static BUSY: Mutex<Option<HashSet<String>>> = Mutex::new(None);

struct Claim(String);

impl Claim {
    fn new(serial: &str) -> io::Result<Self> {
        let mut busy = BUSY.lock().unwrap_or_else(PoisonError::into_inner);
        if !busy.get_or_insert_default().insert(serial.to_string()) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("a connection to phone {serial} is open already"),
            ));
        }
        Ok(Self(serial.to_string()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Some(busy) = BUSY.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
            busy.remove(&self.0);
        }
    }
}

/// An error that says Windows, or the phone's driver, does not let Kite use the ADB interface,
/// which adb may still be able to.
#[derive(Debug)]
struct DriverRefused(String);

impl std::fmt::Display for DriverRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DriverRefused {}

/// Whether `e` is the USB layer saying that the phone's driver stands in the way (Windows only).
pub fn driver_refused(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<DriverRefused>())
}

/// What went wrong with the USB device, in words that say what to do.
fn usb_error(e: nusb::Error) -> io::Error {
    use nusb::ErrorKind::{Busy, Disconnected, PermissionDenied};
    let (kind, advice) = match e.kind() {
        PermissionDenied => (
            io::ErrorKind::PermissionDenied,
            if cfg!(windows) {
                "Windows does not let Kite use the phone's ADB interface; see docs/windows.md".to_string()
            } else {
                "no permission to use the phone over USB; install the udev rule (the kite package does), \
                 replug the phone, or run adb start-server"
                    .to_string()
            },
        ),
        Busy => (
            io::ErrorKind::AddrInUse,
            "another program holds the phone's ADB interface (adb? close it, or run adb start-server)".into(),
        ),
        Disconnected => (io::ErrorKind::NotConnected, "the phone was unplugged".into()),
        _ if cfg!(windows) => (
            io::ErrorKind::Other,
            format!(
                "{e}; give the phone's ADB interface the WinUSB driver, or reinstall Kite, which \
                 comes with adb; see docs/windows.md"
            ),
        ),
        _ => (io::ErrorKind::Other, e.to_string()),
    };
    let text = format!("USB: {advice}");
    // On Windows these two are the driver's doing; elsewhere nothing here goes through adb.
    if cfg!(windows) && matches!(kind, io::ErrorKind::PermissionDenied | io::ErrorKind::Other) {
        io::Error::new(kind, DriverRefused(text))
    } else {
        io::Error::new(kind, text)
    }
}

fn select(phones: Vec<Phone>, serial: Option<&str>) -> io::Result<Phone> {
    let mut phones = phones;
    match (serial, phones.len()) {
        (Some(want), _) => phones
            .into_iter()
            .find(|p| p.serial == want)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no phone with serial {want} is connected by USB"),
                )
            }),
        (None, 0) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no phone found; connect it by USB and turn on USB debugging",
        )),
        (None, 1) => Ok(phones.remove(0)),
        (None, _) => {
            let names: Vec<_> = phones.iter().map(|p| p.serial.as_str()).collect();
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "several phones are connected ({}); choose one with --serial",
                    names.join(", ")
                ),
            ))
        }
    }
}

/// The phone's packets as a stream of bytes. Reads ask for what is known to come, see [`Reads`].
struct Reader {
    endpoint: Endpoint<Bulk, In>,
    reads: Reads,
    /// The bytes that the reads under way ask for.
    queued: usize,
    /// What the last read brought, and how much of it has been taken.
    done: Option<(Buffer, usize)>,
    /// Buffers of earlier reads, to use again.
    spare: Vec<Buffer>,
}

impl Reader {
    fn new(endpoint: Endpoint<Bulk, In>) -> Self {
        Self {
            reads: Reads::new(endpoint.max_packet_size()),
            endpoint,
            queued: 0,
            done: None,
            spare: Vec::new(),
        }
    }

    fn queue(&mut self) {
        while let Some(len) = self.reads.next(self.queued) {
            // Two kinds: for one USB packet, and for a piece of the data.
            let packet = self.endpoint.max_packet_size();
            let piece = len > packet;
            let fits = |b: &Buffer| (b.capacity() >= CHUNK) == piece;
            let mut buffer = match self.spare.iter().position(fits) {
                Some(i) => self.spare.swap_remove(i),
                None if piece => self.endpoint.allocate(CHUNK.next_multiple_of(packet)),
                None => self.endpoint.allocate(packet),
            };
            buffer.clear();
            buffer.set_requested_len(len);
            self.endpoint.submit(buffer);
            self.queued += len;
        }
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if let Some((buffer, taken)) = &mut this.done {
                let left = &buffer[*taken..];
                let n = left.len().min(buf.remaining());
                if n > 0 || buf.remaining() == 0 {
                    buf.put_slice(&left[..n]);
                    *taken += n;
                    return Poll::Ready(Ok(()));
                }
            }
            if let Some((buffer, _)) = this.done.take() {
                this.spare.push(buffer);
            }
            this.queue();
            let done = ready!(this.endpoint.poll_next_complete(cx));
            this.queued -= done.buffer.requested_len();
            done.status?;
            this.reads.took(&done.buffer);
            this.done = Some((done.buffer, 0));
            // Before what came is used, so that the bus does not wait for that.
            this.queue();
        }
    }
}

/// The two bulk endpoints as one stream. A flush ends the message with a short or zero-length
/// packet, which is how the phone tells where a packet stops.
struct Usb {
    read: Reader,
    write: EndpointWrite<Bulk>,
    ending: bool,
}

impl AsyncRead for Usb {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for Usb {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ending {
            self.write.submit_end();
            self.ending = true;
        }
        let done = Pin::new(&mut self.write).poll_flush(cx);
        if done.is_ready() {
            self.ending = false;
        }
        done
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// Connects to the phone with `serial` (or the only one), over USB, and opens the relay's socket on
/// it. `key_path` is the ADB key this computer shows the phone.
pub async fn open(serial: Option<&str>, key_path: &Path) -> io::Result<crate::Stream> {
    let phone = select(phones().await?, serial)?;
    if !has_driver(&phone.info, phone.interface) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows has no driver for this phone's USB debugging; install the USB driver of the phone's \
             maker, or use WiFi",
        ));
    }
    let claim = Claim::new(&phone.serial)?;
    let path = key_path.to_path_buf();
    // The first time this makes a key, which takes a while.
    let key = tokio::task::spawn_blocking(move || AdbKey::load_or_create(&path))
        .await
        .map_err(io::Error::other)??;

    match open_nusb(&phone).await {
        Ok((usb, held)) => finish_open(usb, &key, (held, claim)).await,
        Err(e) if driver_refused(&e) => open_fallback(&phone, e, &key, claim).await,
        Err(e) => Err(e),
    }
}

async fn open_nusb(phone: &Phone) -> io::Result<(Usb, (nusb::Device, nusb::Interface))> {
    let device = phone.info.open().await.map_err(usb_error)?;
    let interface = device
        .claim_interface(phone.interface)
        .await
        .map_err(usb_error)?;
    let (mut ep_in, mut ep_out) = (None, None);
    if let Some(desc) = interface.descriptor() {
        for ep in desc.endpoints() {
            if ep.transfer_type() == nusb::descriptors::TransferType::Bulk {
                match ep.direction() {
                    Direction::In => ep_in = ep_in.or(Some(ep.address())),
                    Direction::Out => ep_out = ep_out.or(Some(ep.address())),
                }
            }
        }
    }
    let (Some(ep_in), Some(ep_out)) = (ep_in, ep_out) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the phone's ADB interface has no bulk endpoints",
        ));
    };
    let ep_in = interface.endpoint::<Bulk, In>(ep_in)?;
    let ep_out = interface.endpoint::<Bulk, Out>(ep_out)?;
    // The device names the sizes, and transfers are cut to them: 0 would be a division by zero.
    if ep_in.max_packet_size() == 0 || ep_out.max_packet_size() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the phone's ADB interface names no packet size",
        ));
    }
    let usb = Usb {
        read: Reader::new(ep_in),
        write: ep_out.writer(TRANSFER).with_num_transfers(WRITES),
        ending: false,
    };
    Ok((usb, (device, interface)))
}

#[cfg(windows)]
async fn open_fallback(
    phone: &Phone,
    nusb_err: io::Error,
    key: &AdbKey,
    claim: Claim,
) -> io::Result<crate::Stream> {
    let parent_id = phone.info.instance_id().to_os_string();
    let interface = phone.interface;
    let next_read = |packet| -> kite_win::usb::NextRead {
        let mut reads = Reads::new(packet);
        Box::new(move |got| {
            reads.took(got);
            // One read at a time, so there always is a next one.
            reads.next(0).unwrap_or(packet)
        })
    };
    let open = move || kite_win::usb::open_adb(&parent_id, interface, next_read);
    match tokio::task::spawn_blocking(open)
        .await
        .map_err(io::Error::other)?
    {
        Ok(usb) => finish_open(usb, key, claim).await,
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Err(nusb_err),
        Err(e) => Err(e),
    }
}

#[cfg(not(windows))]
async fn open_fallback(
    _: &Phone,
    nusb_err: io::Error,
    _: &AdbKey,
    _: Claim,
) -> io::Result<crate::Stream> {
    Err(nusb_err)
}

async fn finish_open<T, H>(mut usb: T, key: &AdbKey, held: H) -> io::Result<crate::Stream>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Send + 'static,
{
    let connected = session::connect(&mut usb, key).await?;
    let remote = session::open_stream(&mut usb).await?;

    let (client, server) = tokio::io::duplex(crate::DUPLEX_BUF);
    let bridge = tokio::spawn(async move {
        // `claim` and any USB handles live until `serve` returns.
        let _held = held;
        let _ = session::serve(usb, server, remote, connected.max).await;
    });
    Ok(crate::Stream::Usb(client, bridge))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_the_drivers_refusal_from_other_errors() {
        let refused = io::Error::other(DriverRefused("USB: x".into()));
        assert!(driver_refused(&refused));
        assert_eq!(refused.to_string(), "USB: x");
        assert!(!driver_refused(&io::Error::other("USB: x")));
        assert!(!driver_refused(&io::Error::from(io::ErrorKind::NotFound)));
    }

    #[test]
    fn one_session_per_serial() {
        let first = Claim::new("R5CT1234").unwrap();
        let again = Claim::new("R5CT1234").map(drop).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AddrInUse);
        // Another phone is another session.
        let other = Claim::new("R5CT9999").unwrap();
        drop(first);
        Claim::new("R5CT1234").unwrap();
        drop(other);
    }
}
