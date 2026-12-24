//! The ADB packet format: a 24-byte header (six little-endian words: command, two arguments, the
//! length of the data, a checksum of it, and the command with every bit flipped) and the data.
//! Everything here comes from the device, so every length is checked before anything is allocated.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const CNXN: u32 = 0x4e58_4e43;
pub const AUTH: u32 = 0x4854_5541;
pub const OPEN: u32 = 0x4e45_504f;
pub const OKAY: u32 = 0x5941_4b4f;
pub const CLSE: u32 = 0x4553_4c43;
pub const WRTE: u32 = 0x4554_5257;

/// The protocol version we speak: the first one without data checksums.
pub const VERSION: u32 = 0x0100_0001;
/// The most data one packet may carry, announced in CNXN and enforced on what comes back.
pub const MAX_DATA: usize = 64 * 1024;
pub const HEADER_LEN: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub command: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub data: Vec<u8>,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// The command, the two arguments and the length of the data, from a header the device sent.
pub fn parse_header(h: &[u8; HEADER_LEN]) -> io::Result<(u32, u32, u32, usize)> {
    let word = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let (command, arg0, arg1, len, magic) = (word(0), word(4), word(8), word(12), word(20));
    if magic != !command {
        return Err(bad("a damaged ADB packet"));
    }
    if ![CNXN, AUTH, OPEN, OKAY, CLSE, WRTE].contains(&command) {
        return Err(bad("an unknown ADB command"));
    }
    let len = usize::try_from(len).map_err(|_| bad("an ADB packet that is too long"))?;
    if len > MAX_DATA {
        return Err(bad("an ADB packet that is too long"));
    }
    Ok((command, arg0, arg1, len))
}

/// A packet as bytes: the header (the checksum is zero, as the version we announce allows) and
/// the data. The data must fit [`MAX_DATA`].
pub fn encode(command: u32, arg0: u32, arg1: u32, data: &[u8]) -> io::Result<Vec<u8>> {
    if data.len() > MAX_DATA {
        return Err(bad("an ADB packet that is too long"));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + data.len());
    for word in [command, arg0, arg1, data.len() as u32, 0, !command] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(data);
    Ok(out)
}

/// The longest read: data comes in several, so that the first can be used while the last is on its way.
pub const CHUNK: usize = 16 * 1024;
/// Reads of one USB packet kept queued behind the data: for the next header and the start of its data, so
/// that the bus does not wait for us between the two.
const AHEAD: usize = 8;

/// How much the next USB read may ask for. A bulk read ends when it is full or at a short packet, and
/// the phone sends no empty packet after data that fills its last one. So a read that asks for more
/// than what is left of an ADB packet can wait for ever with the end of the data in it.
pub struct Reads {
    /// The endpoint's max packet size.
    packet: usize,
    header: Vec<u8>,
    /// What is left of the data whose header has come.
    left: usize,
}

impl Reads {
    pub fn new(packet: usize) -> Self {
        Self {
            // The device names it, and reads of 0 bytes would never bring anything.
            packet: packet.max(1),
            header: Vec::with_capacity(HEADER_LEN),
            left: 0,
        }
    }

    /// Takes note of what a read brought.
    pub fn took(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.left > 0 {
                let n = self.left.min(bytes.len());
                self.left -= n;
                bytes = &bytes[n..];
                continue;
            }
            let n = (HEADER_LEN - self.header.len()).min(bytes.len());
            self.header.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if let Ok(header) = self.header.as_slice().try_into() {
                match parse_header(header) {
                    Ok((_, _, _, len)) => {
                        self.left = len;
                        self.header.clear();
                    }
                    // Looks for the next one byte by byte, as `read_first_message` does.
                    Err(_) => drop(self.header.remove(0)),
                }
            }
        }
    }

    /// The size of the next read to queue behind reads for `queued` bytes, if one is needed: the rest of the
    /// data in whole USB packets, then a few of one packet, which whatever comes next completes.
    pub fn next(&self, queued: usize) -> Option<usize> {
        if self.left > queued {
            let rest = (self.left - queued).min(CHUNK);
            return Some(rest.next_multiple_of(self.packet));
        }
        let wanted = self.left.next_multiple_of(self.packet) + AHEAD * self.packet;
        (queued < wanted).then_some(self.packet)
    }
}

/// Reads one packet. The caller puts a timeout around it.
pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Message> {
    read_message_with(r, None).await
}

/// Reads one packet. Waiting for the header may take as long as the stream is idle; `body` limits
/// how long the data of a packet whose header has come may take.
pub async fn read_message_with<R: AsyncRead + Unpin>(
    r: &mut R,
    body: Option<std::time::Duration>,
) -> io::Result<Message> {
    let mut header = [0u8; HEADER_LEN];
    r.read_exact(&mut header).await?;
    read_data(r, parse_header(&header)?, body).await
}

/// Reads one packet while connecting. A session that was cut off in a packet leaves the rest of its
/// data in the phone's pipe, before the answers to this one: that is skipped, up to a whole packet.
pub async fn read_first_message<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Message> {
    let mut header = [0u8; HEADER_LEN];
    r.read_exact(&mut header).await?;
    for _ in 0..MAX_DATA {
        // Each header has its first word again at the end, with every bit flipped.
        if (0..4).all(|i| header[i] == !header[HEADER_LEN - 4 + i]) {
            break;
        }
        header.copy_within(1.., 0);
        r.read_exact(&mut header[HEADER_LEN - 1..]).await?;
    }
    read_data(r, parse_header(&header)?, None).await
}

async fn read_data<R: AsyncRead + Unpin>(
    r: &mut R,
    (command, arg0, arg1, len): (u32, u32, u32, usize),
    body: Option<std::time::Duration>,
) -> io::Result<Message> {
    let mut data = vec![0u8; len];
    match body {
        None => {
            r.read_exact(&mut data).await?;
        }
        Some(wait) => {
            tokio::time::timeout(wait, r.read_exact(&mut data))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "the phone stopped in a packet")
                })??;
        }
    }
    Ok(Message {
        command,
        arg0,
        arg1,
        data,
    })
}

/// For the fuzz target: the packets in `bytes`, as far as they parse. Never panics.
#[doc(hidden)]
pub fn parse_all(mut bytes: &[u8]) -> usize {
    let mut packets = 0;
    while let Some((header, rest)) = bytes.split_first_chunk::<HEADER_LEN>() {
        let Ok((_, _, _, len)) = parse_header(header) else {
            break;
        };
        let Some(rest) = rest.get(len..) else { break };
        bytes = rest;
        packets += 1;
    }
    packets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_survives_the_round_trip() {
        let bytes = encode(WRTE, 7, 9, b"hello").unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 5);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let m = rt.block_on(read_message(&mut &bytes[..])).unwrap();
        assert_eq!(
            m,
            Message {
                command: WRTE,
                arg0: 7,
                arg1: 9,
                data: b"hello".to_vec()
            }
        );
        assert_eq!(parse_all(&bytes), 1);
        assert_eq!(parse_all(&[bytes.clone(), bytes].concat()), 2);
    }

    #[test]
    fn refuses_what_the_device_must_not_send() {
        let good = encode(OKAY, 1, 2, b"").unwrap();
        let header = |f: &dyn Fn(&mut [u8; HEADER_LEN])| {
            let mut h: [u8; HEADER_LEN] = good[..HEADER_LEN].try_into().unwrap();
            f(&mut h);
            parse_header(&h)
        };
        assert!(header(&|_| {}).is_ok());
        // The magic word does not match the command.
        assert!(header(&|h| h[20] ^= 1).is_err());
        // A command we do not know, with a matching magic.
        assert!(header(&|h| {
            h[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
            h[20..24].copy_from_slice(&(!0x1234_5678u32).to_le_bytes());
        })
        .is_err());
        // Too much data, and a length that does not fit a usize on 32-bit systems.
        for len in [MAX_DATA as u32 + 1, u32::MAX] {
            assert!(header(&|h| h[12..16].copy_from_slice(&len.to_le_bytes())).is_err());
        }
        assert!(encode(WRTE, 0, 0, &vec![0; MAX_DATA + 1]).is_err());
    }

    #[test]
    fn a_truncated_packet_is_an_error_not_a_hang_or_a_panic() {
        let bytes = encode(WRTE, 1, 2, b"data").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for cut in 0..bytes.len() {
            assert!(
                rt.block_on(read_message(&mut &bytes[..cut])).is_err(),
                "{cut}"
            );
        }
        assert_eq!(parse_all(&bytes[..bytes.len() - 1]), 0);
    }

    #[test]
    fn a_read_asks_for_what_is_left_of_the_packet() {
        for packet in [64, 512, 1024] {
            for len in [0, 1, 24, 511, 512, 513, 1024, 20480, 65535, MAX_DATA] {
                let bytes = encode(WRTE, 1, 2, &vec![0; len]).unwrap();
                let mut reads = Reads::new(packet);
                // Nothing known yet: single packets, which whatever comes completes.
                assert_eq!(reads.next(0), Some(packet));
                assert_eq!(reads.next((AHEAD - 1) * packet), Some(packet));
                assert_eq!(reads.next(AHEAD * packet), None);
                reads.took(&bytes[..HEADER_LEN]);
                // The packets that were queued behind the header take the start of the data.
                let mut queued = (AHEAD - 1) * packet;
                while let Some(n) = reads.next(queued) {
                    let rest = len.saturating_sub(queued);
                    let wanted = rest.clamp(1, CHUNK).next_multiple_of(packet);
                    assert_eq!(n, wanted, "{len} bytes, {queued} queued");
                    queued += n;
                }
                assert_eq!(queued, len.next_multiple_of(packet) + AHEAD * packet);
                reads.took(&bytes[HEADER_LEN..]);
                assert_eq!(reads.next(AHEAD * packet), None);
            }
        }
        // A header in pieces, a damaged one, and a device that names no packet size.
        let mut reads = Reads::new(0);
        let bytes = encode(WRTE, 1, 2, &[0; 100]).unwrap();
        reads.took(&bytes[..10]);
        assert_eq!(reads.next(0), Some(1));
        reads.took(&bytes[10..HEADER_LEN]);
        assert_eq!(reads.next(0), Some(100));
        let mut reads = Reads::new(512);
        reads.took(&[0xff; HEADER_LEN]);
        assert_eq!(reads.next(0), Some(512));
        // It finds the next packet by itself.
        reads.took(&encode(WRTE, 1, 2, &[0; 600]).unwrap()[..HEADER_LEN]);
        assert_eq!(reads.next(0), Some(1024));
    }
}
