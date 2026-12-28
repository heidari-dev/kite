//! Transports that yield a single byte stream between computer and phone.

#![forbid(unsafe_code)]

pub mod adb;
#[cfg(windows)]
mod bundled;
pub mod connects;
pub mod dot;
pub mod ipfrag;
pub mod knock;
pub mod mdns;
pub mod usb;
pub mod usbmux;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

/// Buffer capacity for in-memory USB/usbmux duplex pipes (four max ADB packets).
pub(crate) const DUPLEX_BUF: usize = 256 * 1024;

/// Connects to a server on this computer (adb, usbmuxd). On Windows a port nothing listens on is
/// refused at once, not after about 2 s.
pub(crate) async fn connect_local(addr: SocketAddr) -> io::Result<TcpStream> {
    #[cfg(windows)]
    return kite_win::connect_local(addr).await;
    #[cfg(not(windows))]
    TcpStream::connect(addr).await
}

/// A connected transport stream between Kite and the phone relay.
pub enum Stream {
    Tcp(TcpStream),
    Memory(DuplexStream),
    Usb(DuplexStream, JoinHandle<()>),
}

impl Stream {
    /// Sets `TCP_NODELAY` when backed by a TCP socket; in-memory streams already have no Nagle wait.
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_nodelay(nodelay),
            Self::Memory(_) | Self::Usb(..) => Ok(()),
        }
    }

    /// Returns the remote socket address when backed by TCP.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr(),
            Self::Memory(_) | Self::Usb(..) => {
                Err(io::Error::from(io::ErrorKind::AddrNotAvailable))
            }
        }
    }

    /// Closes the stream and releases an exclusive direct USB claim before returning.
    pub async fn close(self) {
        if let Self::Usb(stream, mut bridge) = self {
            drop(stream);
            if tokio::time::timeout(std::time::Duration::from_secs(1), &mut bridge)
                .await
                .is_err()
            {
                bridge.abort();
                let _ = bridge.await;
            }
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Memory(s) | Self::Usb(s, _) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Memory(s) | Self::Usb(s, _) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Memory(s) | Self::Usb(s, _) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Memory(s) => Pin::new(s).poll_shutdown(cx),
            // A tunnel's runtime ends with the tunnel, and would cut the bridge off in the middle of a packet.
            Self::Usb(s, bridge) => {
                ready!(Pin::new(s).poll_shutdown(cx))?;
                if !bridge.is_finished() {
                    let _ = ready!(Pin::new(bridge).poll(cx));
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// What `kite devices` shows for an iPhone, where an Android phone has its adb state.
const IPHONE: &str = "iPhone";

/// Opens the relay stream on a phone connected by USB: an iPhone if one is attached (usbmuxd,
/// to TCP port `port` of the iPhone), else an Android phone (adb, with the ADB key in `adb_key`).
/// `serial` picks one of several, whichever kind it belongs to.
pub async fn open(serial: Option<&str>, port: u16, adb_key: &Path) -> io::Result<Stream> {
    // A usbmuxd that does not work must not stop an Android phone from being used.
    let phones = iphones().await;
    if wants_iphone(phones.as_deref().unwrap_or_default(), serial) {
        return usbmux::open(serial, port).await;
    }
    adb::open(serial, adb_key).await.map_err(|e| match phones {
        Err(usbmuxd) => io::Error::new(e.kind(), format!("{e} (usbmuxd: {usbmuxd})")),
        Ok(_) => e,
    })
}

/// The phones connected by USB as `(serial, state)`: the iPhones, then the Android phones.
pub async fn devices() -> io::Result<Vec<(String, String)>> {
    let android = adb::devices().await;
    match (iphones().await, android) {
        (Ok(phones), Ok(android)) => Ok(phones
            .into_iter()
            .map(|d| (d.serial, IPHONE.to_string()))
            .chain(android)
            .collect()),
        (Ok(phones), Err(_)) if !phones.is_empty() => Ok(phones
            .into_iter()
            .map(|d| (d.serial, IPHONE.to_string()))
            .collect()),
        // A usbmuxd that does not work must not hide the Android phones.
        (_, Ok(android)) => Ok(android),
        (_, Err(e)) => Err(e),
    }
}

/// The iPhones on USB; none when there is no usbmuxd on this computer.
async fn iphones() -> io::Result<Vec<usbmux::Device>> {
    match usbmux::devices().await {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(Vec::new())
        }
        r => r,
    }
}

/// An iPhone is used when `serial` names one, or when no serial is given and one is attached.
fn wants_iphone(phones: &[usbmux::Device], serial: Option<&str>) -> bool {
    match serial {
        Some(want) => phones.iter().any(|d| d.serial == want),
        None => !phones.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iphones_come_first_unless_the_serial_is_an_android_one() {
        let phone = |serial: &str| usbmux::Device {
            id: 1,
            serial: serial.into(),
        };
        assert!(!wants_iphone(&[], None));
        assert!(wants_iphone(&[phone("A")], None));
        assert!(wants_iphone(&[phone("A")], Some("A")));
        assert!(!wants_iphone(&[phone("A")], Some("R5CT123")));
        assert!(!wants_iphone(&[], Some("A")));
    }

    #[tokio::test]
    async fn memory_stream_carries_bytes_without_loopback_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (a, mut b) = tokio::io::duplex(crate::DUPLEX_BUF);
        let mut s = Stream::Memory(a);
        s.set_nodelay(true).unwrap();
        assert_eq!(
            s.peer_addr().unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable
        );
        s.write_all(b"kite").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 4];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"kite");
    }

    #[tokio::test(start_paused = true)]
    async fn closing_usb_waits_for_the_bridge_to_release_its_claim() {
        use tokio::io::AsyncReadExt;
        use tokio::sync::oneshot;

        for stalled in [false, true] {
            let (client, mut server) = tokio::io::duplex(64);
            let (claim, mut released) = oneshot::channel::<()>();
            let bridge = tokio::spawn(async move {
                let _claim = claim;
                assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
                if stalled {
                    std::future::pending::<()>().await;
                }
            });
            Stream::Usb(client, bridge).close().await;
            assert!(matches!(
                released.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_a_usb_stream_waits_for_what_is_on_its_way() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(64);
        let (sent, mut out) = tokio::sync::oneshot::channel();
        let bridge = tokio::spawn(async move {
            let mut data = Vec::new();
            server.read_to_end(&mut data).await.unwrap();
            // A phone that takes the rest slowly.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            sent.send(data).unwrap();
        });
        let mut s = Stream::Usb(client, bridge);
        s.write_all(b"the last packet").await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(out.try_recv().unwrap(), b"the last packet");
        // Asked again, it does not wait for a task that is gone.
        s.shutdown().await.unwrap();
    }
}
