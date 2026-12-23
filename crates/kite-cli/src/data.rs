//! What may be used of the phone's data: the counter of everything Kite carried, the data limit that
//! ends the connection and the speed limit. One for the life of the daemon, whatever connects.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tokio::time::Instant;

/// How far a direction may fall behind its speed limit and still catch up. Timers are late by up to
/// 16 ms on Windows, which must not make the limit slower than what was asked for.
const CATCH_UP: Duration = Duration::from_millis(100);

/// Which way bytes go, as an index.
#[derive(Clone, Copy)]
pub enum Way {
    Up,
    Down,
}

pub struct Data {
    /// Both ways, since the last reset.
    used: AtomicU64,
    /// When the counter started, in seconds since 1970.
    since: AtomicU64,
    /// `u64::MAX` is no limit.
    limit: AtomicU64,
    /// Told when `used` or `limit` make [`Data::full`] true.
    filled: Notify,
    /// Bytes per second, each way; 0 is no limit.
    rate: AtomicU64,
    /// When what has passed so far is through at that rate, one per [`Way`].
    through: [Mutex<Option<Instant>>; 2],
}

impl Default for Data {
    fn default() -> Self {
        Self {
            used: AtomicU64::new(0),
            since: AtomicU64::new(now()),
            limit: AtomicU64::new(u64::MAX),
            filled: Notify::new(),
            rate: AtomicU64::new(0),
            through: Default::default(),
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Data {
    /// The counter as it was kept.
    pub fn restore(&self, used: u64, since: u64) {
        self.used.store(used, Ordering::Relaxed);
        self.since.store(since, Ordering::Relaxed);
    }

    pub fn reset(&self) {
        self.restore(0, now());
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    pub fn since(&self) -> u64 {
        self.since.load(Ordering::Relaxed)
    }

    pub fn set_limit(&self, bytes: Option<u64>) {
        self.limit
            .store(bytes.unwrap_or(u64::MAX), Ordering::Relaxed);
        if self.full() {
            self.filled.notify_one();
        }
    }

    pub fn limit(&self) -> Option<u64> {
        Some(self.limit.load(Ordering::Relaxed)).filter(|l| *l != u64::MAX)
    }

    /// The data limit is reached: nothing connects until it is raised or the counter is reset.
    pub fn full(&self) -> bool {
        self.used() >= self.limit.load(Ordering::Relaxed)
    }

    /// Completes once it is [`Data::full`].
    pub async fn filled(&self) {
        // A notice from before the wait is kept, and one that is out of date only looks again.
        while !self.full() {
            self.filled.notified().await;
        }
    }

    pub fn set_rate(&self, mbps: Option<u32>) {
        let bytes = u64::from(mbps.unwrap_or(0)) * 1_000_000 / 8;
        self.rate.store(bytes, Ordering::Relaxed);
        for way in &self.through {
            *way.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
    }

    /// In Mbps.
    pub fn rate(&self) -> Option<u32> {
        let mbps = self.rate.load(Ordering::Relaxed) * 8 / 1_000_000;
        u32::try_from(mbps).ok().filter(|m| *m != 0)
    }

    /// How much one stream may move at a time: with a speed limit about 25 ms worth, so that no
    /// stream holds up the others for long.
    pub fn share(&self) -> usize {
        match self.rate.load(Ordering::Relaxed) {
            0 => usize::MAX,
            rate => usize::try_from(rate / 40).map_or(usize::MAX, |n| n.max(2048)),
        }
    }

    /// Counts `n` bytes, and says until when their stream has to wait for the speed limit.
    pub fn count(&self, way: Way, n: u64) -> Option<Instant> {
        let used = self.used.fetch_add(n, Ordering::Relaxed).saturating_add(n);
        if used >= self.limit.load(Ordering::Relaxed) {
            self.filled.notify_one();
        }
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 || n == 0 {
            return None;
        }
        let now = Instant::now();
        let mut through = self.through[way as usize]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let start = through.map_or(now, |t| t.max(now.checked_sub(CATCH_UP).unwrap_or(now)));
        let end = start + Duration::from_nanos(n.saturating_mul(1_000_000_000) / rate);
        *through = Some(end);
        Some(end).filter(|end| *end > now)
    }
}

/// What a connection that the data limit ended, or refused, says.
pub const LIMIT_REACHED: &str = "the data limit is reached; reset the counter or raise the limit";

pub fn limit_reached() -> io::Error {
    io::Error::new(io::ErrorKind::QuotaExceeded, LIMIT_REACHED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_limit_is_told_once_reached_and_not_after_a_reset() {
        let data = Data::default();
        let told = || tokio::time::timeout(Duration::from_secs(1), data.filled());
        assert!(told().await.is_err() && data.limit().is_none());
        data.set_limit(Some(100));
        data.count(Way::Up, 60);
        assert!(!data.full() && told().await.is_err());
        data.count(Way::Down, 40);
        assert!(data.full() && told().await.is_ok());
        // The notice of the crossing is still there, and means nothing now.
        data.reset();
        assert!(!data.full() && told().await.is_err());
        data.count(Way::Down, 50);
        assert!(told().await.is_err());
        // A limit below what is used is reached at once.
        data.set_limit(Some(50));
        assert!(told().await.is_ok());
        data.set_limit(None);
        assert!(told().await.is_err() && data.used() == 50);
    }

    #[tokio::test(start_paused = true)]
    async fn the_speed_limit_holds_for_all_streams_together_and_per_way() {
        let data = Data::default();
        assert_eq!((data.count(Way::Down, 1 << 30), data.rate()), (None, None));
        data.set_rate(Some(8));
        assert_eq!((data.rate(), data.share()), (Some(8), 25_000));
        let start = Instant::now();
        // 2 MB down by two streams in turn, and 1 MB up beside them, at 1 MB a second.
        let down = async {
            for _ in 0..200 {
                if let Some(at) = data.count(Way::Down, 10_000) {
                    tokio::time::sleep_until(at).await;
                }
            }
            start.elapsed().as_secs_f64()
        };
        let up = async {
            for _ in 0..100 {
                if let Some(at) = data.count(Way::Up, 10_000) {
                    tokio::time::sleep_until(at).await;
                }
            }
            start.elapsed().as_secs_f64()
        };
        let (down, up) = tokio::join!(down, up);
        assert!((1.9..2.1).contains(&down), "{down}");
        assert!((0.9..1.1).contains(&up), "{up}");
        // A pause does not save up more than a moment's worth.
        tokio::time::sleep(Duration::from_secs(60)).await;
        let wait = data.count(Way::Down, 1_000_000).unwrap() - Instant::now();
        assert!(wait >= Duration::from_millis(890), "{wait:?}");
        data.set_rate(None);
        assert_eq!(
            (data.count(Way::Down, 1 << 30), data.share()),
            (None, usize::MAX)
        );
    }
}
