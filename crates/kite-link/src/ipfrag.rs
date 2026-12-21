//! IP fragments on the TUN device.
//!
//! The computer splits a UDP datagram bigger than the adapter's MTU into IP fragments, and the
//! userspace stack (tun2proxy) drops fragments, so the datagram never arrives. The other way, the
//! stack drops any UDP reply bigger than its own MTU. Both break the large IKEv2 messages that carry
//! certificates. [`Device`] puts fragments together before the stack reads them and splits what
//! the stack writes to the adapter's MTU, so the stack can run with [`STACK_MTU`] while the adapter
//! keeps its usual 1500.

use crate::connects::Connects;
use etherparse::defrag::IpDefragBuf;
use etherparse::{
    IpFragOffset, IpNumber, IpSlice, Ipv4Header, Ipv6ExtensionSlice, Ipv6FragmentHeader, Ipv6Header,
};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The MTU for the stack: the largest IP packet, so no datagram is cut or dropped there.
pub const STACK_MTU: u16 = u16::MAX;
/// Datagrams put together at once; a new one pushes out the oldest. At most 64 KiB each.
const MAX_PENDING: usize = 8;
/// A datagram whose fragments do not all arrive within this is dropped.
const MAX_AGE: Duration = Duration::from_secs(5);
/// Fragments taken in one read before it yields, so a flood cannot hold the stack's task.
const MAX_HELD_PER_READ: usize = 64;
const IPV6_HEADER: usize = 40;
const FRAGMENT_HEADER: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    proto: IpNumber,
}

struct Pending {
    key: Key,
    ttl: u8,
    buf: IpDefragBuf,
    started: Instant,
}

/// What became of a packet read from the adapter.
#[derive(Debug, PartialEq, Eq)]
pub enum Reassembly {
    /// Not a fragment (or not IP): pass it on as it is.
    Whole,
    /// A fragment, kept until the rest arrives, or dropped.
    Held,
    /// The last missing fragment: the whole packet.
    Complete(Vec<u8>),
}

/// Puts IPv4 and IPv6 fragments back together, within [`MAX_PENDING`] and [`MAX_AGE`].
#[derive(Default)]
pub struct Reassembler {
    pending: Vec<Pending>,
}

impl Reassembler {
    pub fn push(&mut self, packet: &[u8], now: Instant) -> Reassembly {
        let Ok(ip) = IpSlice::from_slice(packet) else {
            return Reassembly::Whole;
        };
        let (key, ttl, offset, more, payload) = match &ip {
            IpSlice::Ipv4(v4) => {
                let h = v4.header();
                if !h.is_fragmenting_payload() {
                    return Reassembly::Whole;
                }
                let key = Key {
                    src: h.source_addr().into(),
                    dst: h.destination_addr().into(),
                    id: h.identification().into(),
                    proto: v4.payload().ip_number,
                };
                (
                    key,
                    h.ttl(),
                    h.fragments_offset(),
                    h.more_fragments(),
                    v4.payload().payload,
                )
            }
            IpSlice::Ipv6(v6) => {
                let frag = v6.extensions().clone().into_iter().find_map(|e| match e {
                    Ipv6ExtensionSlice::Fragment(f) => Some(f.to_header()),
                    _ => None,
                });
                let Some(frag) = frag.filter(Ipv6FragmentHeader::is_fragmenting_payload) else {
                    return Reassembly::Whole;
                };
                let h = v6.header();
                let key = Key {
                    src: h.source_addr().into(),
                    dst: h.destination_addr().into(),
                    id: frag.identification,
                    proto: v6.payload().ip_number,
                };
                (
                    key,
                    h.hop_limit(),
                    frag.fragment_offset,
                    frag.more_fragments,
                    v6.payload().payload,
                )
            }
        };
        self.pending
            .retain(|p| now.saturating_duration_since(p.started) < MAX_AGE);
        let i = match self.pending.iter().position(|p| p.key == key) {
            Some(i) => i,
            None => {
                if self.pending.len() == MAX_PENDING {
                    self.pending.remove(0);
                }
                self.pending.push(Pending {
                    key,
                    ttl,
                    buf: IpDefragBuf::new(key.proto, Vec::new(), Vec::new()),
                    started: now,
                });
                self.pending.len() - 1
            }
        };
        // Overlapping, oversized or contradicting fragments drop the whole datagram (RFC 5722):
        // an overlap could rewrite a header that was already seen.
        let start = usize::from(offset.byte_offset());
        let end = start + payload.len();
        let overlaps = self.pending[i]
            .buf
            .sections()
            .iter()
            .any(|s| start < usize::from(s.end) && usize::from(s.start) < end);
        if overlaps || self.pending[i].buf.add(offset, more, payload).is_err() {
            self.pending.remove(i);
            return Reassembly::Held;
        }
        if !self.pending[i].buf.is_complete() {
            return Reassembly::Held;
        }
        let done = self.pending.remove(i);
        let (data, _) = done.buf.take_bufs();
        build(done.key, done.ttl, &data).map_or(Reassembly::Held, Reassembly::Complete)
    }
}

/// An unfragmented packet with the given payload. None if it does not fit one IP packet.
fn build(key: Key, ttl: u8, payload: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(payload.len()).ok()?;
    let mut out = Vec::with_capacity(IPV6_HEADER + payload.len());
    match (key.src, key.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut h = Ipv4Header::new(len, ttl, key.proto, src.octets(), dst.octets()).ok()?;
            h.header_checksum = h.calc_header_checksum();
            h.write(&mut out).ok()?;
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let h = Ipv6Header {
                traffic_class: 0,
                flow_label: Default::default(),
                payload_length: len,
                next_header: key.proto,
                hop_limit: ttl,
                source: src.octets(),
                destination: dst.octets(),
            };
            h.write(&mut out).ok()?;
        }
        _ => return None,
    }
    out.extend_from_slice(payload);
    Some(out)
}

/// Splits an IP packet into fragments of at most `mtu` bytes. None if it is not IP or `mtu` is
/// too small to carry any payload.
///
/// The stack is the source of these packets, so it fragments them like a sending host would, even
/// with the don't-fragment bit set. The IPv6 packets it writes have no extension headers, so the
/// whole payload is fragmentable.
pub fn fragment(packet: &[u8], mtu: usize, id: u32) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    match packet.first()? >> 4 {
        4 => {
            let (h, rest) = Ipv4Header::from_slice(packet).ok()?;
            let payload = rest.get(..usize::from(h.payload_len().ok()?))?;
            let chunk = mtu.checked_sub(h.header_len())? & !7;
            if chunk == 0 {
                return None;
            }
            let base = usize::from(h.fragment_offset.value()) * 8;
            let count = payload.len().div_ceil(chunk);
            for (n, part) in payload.chunks(chunk).enumerate() {
                let mut f = h.clone();
                f.dont_fragment = false;
                f.more_fragments = n + 1 < count || h.more_fragments;
                let offset = u16::try_from((base + n * chunk) / 8).ok()?;
                f.fragment_offset = IpFragOffset::try_new(offset).ok()?;
                // The stack gives every packet the same identification; fragments need their own.
                f.identification = id as u16;
                f.set_payload_len(part.len()).ok()?;
                f.header_checksum = f.calc_header_checksum();
                let mut p = Vec::with_capacity(f.header_len() + part.len());
                f.write(&mut p).ok()?;
                p.extend_from_slice(part);
                out.push(p);
            }
        }
        6 => {
            let (h, rest) = Ipv6Header::from_slice(packet).ok()?;
            let payload = rest.get(..usize::from(h.payload_length))?;
            let chunk = mtu.checked_sub(IPV6_HEADER + FRAGMENT_HEADER)? & !7;
            if chunk == 0 {
                return None;
            }
            let count = payload.len().div_ceil(chunk);
            for (n, part) in payload.chunks(chunk).enumerate() {
                let offset = IpFragOffset::try_new(u16::try_from(n * chunk / 8).ok()?).ok()?;
                let frag = Ipv6FragmentHeader::new(h.next_header, offset, n + 1 < count, id);
                let mut f = h.clone();
                f.next_header = IpNumber::IPV6_FRAGMENTATION_HEADER;
                f.set_payload_length(FRAGMENT_HEADER + part.len()).ok()?;
                let mut p = Vec::with_capacity(IPV6_HEADER + FRAGMENT_HEADER + part.len());
                f.write(&mut p).ok()?;
                p.extend_from_slice(&frag.to_bytes());
                p.extend_from_slice(part);
                out.push(p);
            }
        }
        _ => return None,
    }
    Some(out)
}

/// Windows takes an adapter for one without Internet while everything on it comes from fewer than 8
/// hops away, until its own slower probe says otherwise; VPN clients refuse to start meanwhile. The
/// stack writes its packets itself, so they look like zero hops.
const HOPS: u8 = 15;

/// Puts [`HOPS`] on a packet that carries data, which came from its target. The stack's own answers
/// (SYN-ACK, ACK) say nothing about the Internet and stay as they are.
fn add_hops(packet: &mut [u8]) -> Option<()> {
    let carries_data = |protocol: u8, payload: &[u8]| match protocol {
        6 => payload
            .get(12)
            .is_some_and(|b| payload.len() > usize::from(b >> 4) * 4),
        17 => payload.len() > 8,
        _ => false,
    };
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let len = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            if header < 20 || !carries_data(*packet.get(9)?, packet.get(header..len)?) {
                return None;
            }
            packet[8] = packet[8].checked_sub(HOPS)?;
            // The TTL is the high byte of its word, so the checksum grows by as much (RFC 1624).
            let sum = u32::from(u16::from_be_bytes([packet[10], packet[11]]));
            let sum = sum + (u32::from(HOPS) << 8);
            let sum = (sum & 0xffff) + (sum >> 16);
            packet[10..12].copy_from_slice(&(sum as u16).to_be_bytes());
        }
        6 => {
            if !carries_data(*packet.get(6)?, packet.get(IPV6_HEADER..)?) {
                return None;
            }
            packet[7] = packet[7].checked_sub(HOPS)?;
        }
        _ => return None,
    }
    Some(())
}

/// The part of `packet` that a program on this computer sent from `source` for the tunnel to carry, or
/// None. `packet` is what a raw socket read on an adapter: anything the computer sends or receives
/// there, whole, as fragments or as a large send that the adapter would have cut up.
///
/// Only TCP and UDP over IPv4 pass, to an address that is not on the adapter's own link (`source` with
/// its /30), the computer itself or a group. Checksums are left as they are: the adapter may have been
/// meant to fill them in, and the stack does not look at them.
pub fn sent_from(packet: &mut [u8], source: Ipv4Addr) -> Option<&[u8]> {
    let header = usize::from(*packet.first()? & 0xf) * 4;
    if packet[0] >> 4 != 4 || header < 20 || packet.len() < header {
        return None;
    }
    let address = |at: usize| Some(Ipv4Addr::from(*packet.get(at..at + 4)?.first_chunk::<4>()?));
    let (from, to) = (address(12)?, address(16)?);
    let link = |ip: Ipv4Addr| u32::from(ip) >> 2;
    if from != source
        || link(to) == link(source)
        || to.is_loopback()
        || to.is_unspecified()
        || to.octets()[0] >= 224
        || !matches!(packet[9], 6 | 17)
    {
        return None;
    }
    let mut total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    // A large send has no length yet.
    if total == 0 {
        let length = u16::try_from(packet.len()).ok()?;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        total = packet.len();
    }
    if total < header {
        return None;
    }
    packet.get(..total)
}

/// Whether `packet` is for one of `addresses`, or is not IPv4.
pub fn is_for(packet: &[u8], addresses: &[Ipv4Addr]) -> bool {
    match packet.first() {
        Some(first) if first >> 4 == 4 => packet
            .get(16..20)
            .and_then(|to| to.first_chunk::<4>())
            .is_some_and(|to| addresses.contains(&Ipv4Addr::from(*to))),
        _ => true,
    }
}

/// A TUN device whose reads come out reassembled and whose writes go in no bigger than `mtu`.
/// It expects one IP packet per read and write, as a TUN device and the stack use it.
///
/// It also shows [`Connects`] what passes, keeps back what that holds, and writes what it has to say.
pub struct Device<D> {
    inner: D,
    mtu: usize,
    reassembler: Reassembler,
    /// Fragments of the packet being written, and that packet's length.
    queued: VecDeque<Vec<u8>>,
    queued_len: usize,
    next_id: u32,
    /// The packet being written, with its hops; only on Windows.
    far: Vec<u8>,
    connects: Arc<Connects>,
}

impl<D> Device<D> {
    pub fn new(inner: D, mtu: u16, connects: Arc<Connects>) -> Self {
        Device {
            inner,
            mtu: mtu.into(),
            reassembler: Reassembler::default(),
            queued: VecDeque::new(),
            queued_len: 0,
            next_id: 0,
            far: Vec::new(),
            connects,
        }
    }
}

impl<D: AsyncRead + AsyncWrite + Unpin> AsyncRead for Device<D> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // The stack reads whenever it has nothing else to do, so this is where these go out.
        while let Poll::Ready(packet) = this.connects.poll_packet(cx) {
            match Pin::new(&mut this.inner).poll_write(cx, &packet) {
                Poll::Ready(r) => drop(r?),
                Poll::Pending => {
                    this.connects.put_back(packet);
                    break;
                }
            }
        }
        for _ in 0..MAX_HELD_PER_READ {
            let start = buf.filled().len();
            ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
            let packet = &buf.filled()[start..];
            if packet.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let now = Instant::now();
            match this.reassembler.push(packet, now) {
                Reassembly::Whole if this.connects.sent(packet, now) => return Poll::Ready(Ok(())),
                Reassembly::Whole => buf.set_filled(start),
                Reassembly::Held => buf.set_filled(start),
                Reassembly::Complete(whole) => {
                    buf.set_filled(start);
                    if whole.len() <= buf.remaining() && this.connects.sent(&whole, now) {
                        buf.put_slice(&whole);
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
        // A run of fragments gives the stack's other work a turn before reading on.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<D: AsyncWrite + Unpin> AsyncWrite for Device<D> {
    /// After `Pending` the caller must offer the same packet again, as `write_all` does: the
    /// fragments still queued are that packet's.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.queued.is_empty() && !this.connects.answered(buf) {
            return Poll::Ready(Ok(buf.len()));
        }
        let buf = if cfg!(windows) && this.queued.is_empty() {
            this.far.clear();
            this.far.extend_from_slice(buf);
            let _ = add_hops(&mut this.far);
            &this.far[..]
        } else {
            buf
        };
        if this.queued.is_empty() {
            if buf.len() <= this.mtu {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            this.next_id = this.next_id.wrapping_add(1);
            let Some(parts) = fragment(buf, this.mtu, this.next_id) else {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            };
            this.queued = parts.into();
            this.queued_len = buf.len();
        }
        while let Some(part) = this.queued.front() {
            if let Err(e) = ready!(Pin::new(&mut this.inner).poll_write(cx, part)) {
                this.queued.clear();
                return Poll::Ready(Err(e));
            }
            this.queued.pop_front();
        }
        Poll::Ready(Ok(this.queued_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    #[test]
    fn only_data_gets_hops_and_the_checksum_stays_right() {
        let tcp = |data: &[u8]| {
            let mut p = Vec::new();
            PacketBuilder::ipv4([203, 0, 113, 9], [198, 18, 0, 1], 128)
                .tcp(443, 40000, 7, 1000)
                .ack(8)
                .write(&mut p, data)
                .unwrap();
            p
        };
        let mut v6 = Vec::new();
        PacketBuilder::ipv6([1; 16], [2; 16], 128)
            .udp(443, 40000)
            .write(&mut v6, b"x")
            .unwrap();
        for ttl in 0..=255u8 {
            let mut p = tcp(b"data");
            p[8] = ttl;
            let sum = Ipv4Header::from_slice(&p).unwrap().0.calc_header_checksum();
            p[10..12].copy_from_slice(&sum.to_be_bytes());
            let changed = add_hops(&mut p).is_some();
            assert_eq!(changed, ttl >= HOPS);
            let (h, _) = Ipv4Header::from_slice(&p).unwrap();
            assert_eq!(h.time_to_live, if changed { ttl - HOPS } else { ttl });
            // 0 and 0xffff mean the same here.
            assert_eq!(
                h.header_checksum % 0xffff,
                h.calc_header_checksum() % 0xffff
            );
        }
        assert!(add_hops(&mut v6).is_some());
        assert_eq!(v6[7], 128 - HOPS);
        // The stack's own answer, and anything cut short.
        assert!(add_hops(&mut tcp(b"")).is_none());
        let whole = tcp(b"data");
        for n in 0..whole.len() {
            let mut part = whole[..n].to_vec();
            let _ = add_hops(&mut part);
            let mut odd = whole[..n].to_vec();
            odd.iter_mut().for_each(|b| *b = 0xff);
            let _ = add_hops(&mut odd);
        }
    }

    fn udp4(len: usize) -> Vec<u8> {
        let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let b = PacketBuilder::ipv4([198, 18, 0, 1], [203, 0, 113, 9], 64).udp(500, 4500);
        let mut p = Vec::new();
        b.write(&mut p, &payload).unwrap();
        p
    }

    fn udp6(len: usize) -> Vec<u8> {
        let payload: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let b = PacketBuilder::ipv6([0xfd; 16], [0x20; 16], 64).udp(500, 4500);
        let mut p = Vec::new();
        b.write(&mut p, &payload).unwrap();
        p
    }

    fn udp_payload(packet: &[u8]) -> Vec<u8> {
        let s = etherparse::SlicedPacket::from_ip(packet).unwrap();
        match s.transport {
            Some(etherparse::TransportSlice::Udp(u)) => u.payload().to_vec(),
            other => panic!("not UDP: {other:?}"),
        }
    }

    fn roundtrip(packet: &[u8], order: impl Fn(&mut Vec<Vec<u8>>)) -> Vec<u8> {
        let mut parts = fragment(packet, 1500, 7).unwrap();
        assert!(parts.len() > 1);
        assert!(parts.iter().all(|p| p.len() <= 1500));
        order(&mut parts);
        let mut r = Reassembler::default();
        let now = Instant::now();
        let last = parts.pop().unwrap();
        for p in &parts {
            assert_eq!(r.push(p, now), Reassembly::Held);
        }
        match r.push(&last, now) {
            Reassembly::Complete(whole) => whole,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ipv4_datagram_survives_fragmenting_in_any_order() {
        let packet = udp4(3000);
        assert_eq!(
            udp_payload(&roundtrip(&packet, |_| {})),
            udp_payload(&packet)
        );
        assert_eq!(
            udp_payload(&roundtrip(&packet, |p| p.reverse())),
            udp_payload(&packet)
        );
    }

    #[test]
    fn ipv6_datagram_survives_fragmenting_in_any_order() {
        let packet = udp6(5000);
        assert_eq!(
            udp_payload(&roundtrip(&packet, |_| {})),
            udp_payload(&packet)
        );
        assert_eq!(
            udp_payload(&roundtrip(&packet, |p| p.rotate_left(1))),
            udp_payload(&packet)
        );
    }

    #[test]
    fn largest_ipv4_datagram_fits_one_packet_again() {
        let packet = udp4(usize::from(u16::MAX) - 28);
        assert_eq!(roundtrip(&packet, |_| {}).len(), packet.len());
    }

    #[test]
    fn only_what_a_program_sent_is_taken_from_the_adapter() {
        const SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
        let udp = |from: [u8; 4], to: [u8; 4]| {
            let mut p = Vec::new();
            PacketBuilder::ipv4(from, to, 64)
                .udp(500, 4500)
                .write(&mut p, &[7; 100])
                .unwrap();
            p
        };
        let own = SOURCE.octets();
        let good = udp(own, [203, 0, 113, 9]);
        assert_eq!(sent_from(&mut good.clone(), SOURCE), Some(&good[..]));
        for (from, to) in [
            // An answer, the link itself, the computer, groups and broadcasts.
            ([203, 0, 113, 9], own),
            (own, [198, 51, 100, 2]),
            (own, [198, 51, 100, 3]),
            (own, [127, 0, 0, 1]),
            (own, [0, 0, 0, 0]),
            (own, [224, 0, 0, 251]),
            (own, [255, 255, 255, 255]),
            ([198, 18, 0, 1], [203, 0, 113, 9]),
        ] {
            assert_eq!(
                sent_from(&mut udp(from, to), SOURCE),
                None,
                "{from:?} {to:?}"
            );
        }
        let mut icmp = good.clone();
        icmp[9] = 1;
        assert_eq!(sent_from(&mut icmp, SOURCE), None);
        assert_eq!(sent_from(&mut udp6(100), SOURCE), None);
        // Cut short anywhere, it is dropped, never read past its end.
        for n in 0..good.len() {
            assert_eq!(sent_from(&mut good[..n].to_vec(), SOURCE), None, "{n}");
        }
        // Padding is cut off, and a header that lies about its length is refused.
        let mut padded = [&good[..], &[0; 9]].concat();
        assert_eq!(sent_from(&mut padded, SOURCE), Some(&good[..]));
        let mut lying = good.clone();
        lying[3] = 19;
        assert_eq!(sent_from(&mut lying, SOURCE), None);
        // A large send: no length in the header, more than the MTU.
        let mut large = udp(own, [203, 0, 113, 9]);
        large.resize(9000, 1);
        large[2..4].fill(0);
        let taken = sent_from(&mut large, SOURCE).unwrap();
        assert_eq!(
            (taken.len(), &taken[2..4]),
            (9000, &9000u16.to_be_bytes()[..])
        );
        let mut too_large = udp(own, [203, 0, 113, 9]);
        too_large.resize(70_000, 1);
        too_large[2..4].fill(0);
        assert_eq!(sent_from(&mut too_large, SOURCE), None);
    }

    #[test]
    fn only_the_tunnels_own_addresses_get_an_answer() {
        let ours = [
            Ipv4Addr::new(203, 0, 113, 9),
            Ipv4Addr::new(198, 51, 100, 1),
        ];
        assert!(is_for(&udp4(10), &ours));
        assert!(!is_for(&udp4(10), &ours[1..]));
        assert!(is_for(&udp6(10), &ours));
        assert!(!is_for(&udp4(10)[..19], &ours));
    }

    #[test]
    fn small_and_non_ip_packets_pass_through() {
        let mut r = Reassembler::default();
        assert_eq!(r.push(&udp4(100), Instant::now()), Reassembly::Whole);
        assert_eq!(r.push(&[0xff; 30], Instant::now()), Reassembly::Whole);
        assert_eq!(fragment(&[0xff; 3000], 1500, 1), None);
        assert_eq!(fragment(&udp4(3000), 20, 1), None);
    }

    #[test]
    fn stale_and_excess_datagrams_are_dropped() {
        let mut r = Reassembler::default();
        let start = Instant::now();
        let first = fragment(&udp4(3000), 1500, 1).unwrap();
        assert_eq!(r.push(&first[0], start), Reassembly::Held);
        // The rest arrives too late: the start is gone, so the datagram never completes.
        let late = start + MAX_AGE;
        for p in &first[1..] {
            assert_eq!(r.push(p, late), Reassembly::Held);
        }
        assert_eq!(r.pending.len(), 1);
        for id in 0..2 * MAX_PENDING as u32 {
            let parts = fragment(&udp4(3000), 1500, 100 + id).unwrap();
            r.push(&parts[0], late);
        }
        assert_eq!(r.pending.len(), MAX_PENDING);
    }

    #[test]
    fn overlapping_fragments_drop_the_datagram() {
        let mut r = Reassembler::default();
        let now = Instant::now();
        let a = fragment(&udp4(3000), 1500, 1).unwrap();
        let b = fragment(&udp4(3000), 1000, 1).unwrap();
        assert_eq!(r.push(&a[0], now), Reassembly::Held);
        assert_eq!(r.push(&b[1], now), Reassembly::Held);
        assert!(r.pending.is_empty());
    }

    #[tokio::test]
    async fn device_splits_writes_and_joins_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let packet = udp4(4000);
        let parts = fragment(&packet, 1500, 3).unwrap();
        let mut dev = device(parts.iter().cloned());
        let mut buf = vec![0; usize::from(STACK_MTU)];
        let n = dev.read(&mut buf).await.unwrap();
        assert_eq!(udp_payload(&buf[..n]), udp_payload(&packet));

        let mut dev = device([]);
        dev.write_all(&packet).await.unwrap();
        dev.write_all(&udp4(10)).await.unwrap();
        assert_eq!(dev.inner.written.len(), parts.len() + 1);
        assert!(dev.inner.written.iter().all(|p| p.len() <= 1500));
    }

    #[tokio::test]
    async fn device_holds_the_answer_to_a_connect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (program, target) = ([198, 18, 0, 1], [203, 0, 113, 5]);
        let mut syn = Vec::new();
        PacketBuilder::ipv4(program, target, 64)
            .tcp(40000, 443, 100, 1000)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        let mut syn_ack = Vec::new();
        PacketBuilder::ipv4(target, program, 64)
            .tcp(443, 40000, 7, 1000)
            .syn()
            .ack(101)
            .write(&mut syn_ack, &[])
            .unwrap();
        let mut dev = device([syn.clone(), udp4(1), udp4(1)]);
        let mut buf = vec![0; 2000];
        let n = dev.read(&mut buf).await.unwrap();
        assert_eq!(buf[..n], syn);
        // The stack's write succeeds, and nothing goes out until the connect is through.
        dev.write_all(&syn_ack).await.unwrap();
        assert_ne!(dev.read(&mut buf).await.unwrap(), 0);
        assert!(dev.inner.written.is_empty());
        let ends = ((program, 40000).into(), (target, 443).into());
        dev.connects.begin(ends.0, ends.1).connected();
        assert_ne!(dev.read(&mut buf).await.unwrap(), 0);
        assert_eq!(dev.inner.written, [syn_ack]);
    }

    #[tokio::test]
    async fn a_connect_in_fragments_is_held_too() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (program, target) = ([198, 18, 0, 1], [203, 0, 113, 5]);
        let build = |from, to, ports: (u16, u16), ack: Option<u32>, data: &[u8]| {
            let b = PacketBuilder::ipv4(from, to, 64)
                .tcp(ports.0, ports.1, 100, 1000)
                .syn();
            let mut p = Vec::new();
            match ack {
                Some(ack) => b.ack(ack).write(&mut p, data).unwrap(),
                None => b.write(&mut p, data).unwrap(),
            }
            p
        };
        let syn = build(program, target, (40000, 443), None, &[7; 64]);
        let mut dev = device(fragment(&syn, 60, 9).unwrap());
        let mut buf = vec![0; 2000];
        assert_eq!(dev.read(&mut buf).await.unwrap(), syn.len());
        let answer = build(target, program, (443, 40000), Some(101), &[]);
        dev.write_all(&answer).await.unwrap();
        assert!(dev.inner.written.is_empty());
    }

    #[test]
    fn a_fragment_past_64_kib_drops_the_datagram() {
        let mut h = Ipv4Header::new(16, 64, IpNumber::UDP, [10, 0, 0, 1], [10, 0, 0, 2]).unwrap();
        h.more_fragments = true;
        h.fragment_offset = IpFragOffset::try_new(8191).unwrap();
        h.header_checksum = h.calc_header_checksum();
        let mut p = Vec::new();
        h.write(&mut p).unwrap();
        p.extend_from_slice(&[0; 16]);
        let mut r = Reassembler::default();
        assert_eq!(r.push(&p, Instant::now()), Reassembly::Held);
        assert!(r.pending.is_empty());
    }

    #[test]
    fn a_run_of_fragments_yields() {
        let held = (0..100).map(|id| fragment(&udp4(3000), 1500, id).unwrap().remove(0));
        let mut dev = device(held);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut mem = vec![0; 2000];
        let mut buf = ReadBuf::new(&mut mem);
        assert!(Pin::new(&mut dev).poll_read(&mut cx, &mut buf).is_pending());
        assert_eq!(dev.inner.reads.len(), 100 - MAX_HELD_PER_READ);
    }

    /// An adapter that yields each packet in its own read, and keeps each write as one packet.
    struct Fake {
        reads: VecDeque<Vec<u8>>,
        written: Vec<Vec<u8>>,
    }

    fn device(reads: impl IntoIterator<Item = Vec<u8>>) -> Device<Fake> {
        let fake = Fake {
            reads: reads.into_iter().collect(),
            written: Vec::new(),
        };
        Device::new(fake, 1500, Arc::default())
    }

    impl AsyncRead for Fake {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(p) = self.reads.pop_front() {
                buf.put_slice(&p);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Fake {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
}
