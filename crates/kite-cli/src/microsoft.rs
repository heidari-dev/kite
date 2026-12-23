//! "Block Microsoft connections": the filters of [`kite_win::firewall::microsoft`], up while the setting
//! is on and a session is connected. They stop with this program, however it ends. Windows only.
//!
//! Beside them the lookups in the tunnel refuse the names of Windows' updates and reports: the update
//! service connects as whoever asked it to, a user or the system, and no filter can tell that apart from
//! a download of another maker's program through the same `svchost.exe`.

use crate::proxy::Dns;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Names of updates and diagnostics, and all below them, from the endpoint lists that Microsoft publishes
/// for Windows, Delivery Optimization, Defender and Edge.
const NAMES: &[&str] = &[
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "dsp.mp.microsoft.com",
    "api.cdp.microsoft.com",
    "definitionupdates.microsoft.com",
    "events.data.microsoft.com",
    "settings-win.data.microsoft.com",
];

/// Not refused although below one of them: lists of certificate authorities, the update catalog's website
/// and Edge's extensions.
const KEPT: &[&str] = &[
    "ctldl.windowsupdate.com",
    "catalog.update.microsoft.com",
    "catalog.s.download.windowsupdate.com",
    "catalog.sf.dl.delivery.mp.microsoft.com",
    "msedgeextensions.sf.tlu.dl.delivery.mp.microsoft.com",
    "msedgeextensions.f.tlu.dl.delivery.mp.microsoft.com",
];

/// Whether the lookup of `name`, in lower case, is refused.
pub fn refused(name: &str) -> bool {
    let listed = |list: &[&str]| {
        list.iter().any(|end| {
            name.strip_suffix(end)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
    };
    listed(NAMES) && !listed(KEPT)
}

/// The filters; dropping them takes them down.
type Filters = Box<dyn Send>;

pub struct Microsoft {
    up: fn() -> io::Result<Filters>,
    dns: Arc<Dns>,
    now: Mutex<Now>,
}

#[derive(Default)]
struct Now {
    on: bool,
    connected: bool,
    filters: Option<Filters>,
    error: Option<String>,
}

#[cfg(windows)]
fn filters() -> io::Result<Filters> {
    Ok(Box::new(kite_win::firewall::microsoft::block()?))
}

#[cfg(not(windows))]
fn filters() -> io::Result<Filters> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Microsoft {
    pub fn new(dns: Arc<Dns>) -> Self {
        Self {
            up: filters,
            dns,
            now: Mutex::default(),
        }
    }

    /// The names are refused exactly while the filters are up.
    fn put(&self, now: &mut Now, filters: Option<Filters>) {
        self.dns.refuse_microsoft(filters.is_some());
        now.filters = filters;
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Turns it on or off, at once if a session is connected. Only turning it on can fail, and then
    /// nothing has changed.
    pub fn set(&self, on: bool) -> io::Result<()> {
        let mut now = self.now();
        if !on {
            self.put(&mut now, None);
        } else if now.connected && now.filters.is_none() {
            let filters = (self.up)()?;
            self.put(&mut now, Some(filters));
        }
        now.on = on;
        now.error = None;
        Ok(())
    }

    /// Why it is not up although it is on.
    pub fn error(&self) -> Option<String> {
        self.now().error.clone()
    }

    /// The session is connected until the result is dropped. It goes on without the filters if they
    /// cannot be put up; [`Self::error`] says so.
    pub fn connected(&self) -> Connected<'_> {
        let mut now = self.now();
        now.connected = true;
        if now.on {
            match (self.up)() {
                Ok(filters) => self.put(&mut now, Some(filters)),
                Err(e) => {
                    eprintln!("kite: Microsoft connections are not blocked: {e}");
                    now.error = Some(e.to_string());
                }
            }
        }
        Connected(self)
    }
}

pub struct Connected<'a>(&'a Microsoft);

impl Drop for Connected<'_> {
    fn drop(&mut self) {
        let mut now = self.0.now();
        now.connected = false;
        self.0.put(&mut now, None);
        now.error = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn with(up: fn() -> io::Result<Filters>) -> Microsoft {
        Microsoft {
            up,
            dns: Arc::default(),
            now: Mutex::default(),
        }
    }

    #[test]
    fn updates_and_reports_are_refused_by_name_and_nothing_else_is() {
        for name in [
            "fe2cr.update.microsoft.com",
            "au.download.windowsupdate.com",
            "windowsupdate.com",
            "geo.prod.do.dsp.mp.microsoft.com",
            "msedge.api.cdp.microsoft.com",
            "msedge.b.tlu.dl.delivery.mp.microsoft.com",
            "v10.events.data.microsoft.com",
        ] {
            assert!(refused(name), "{name}");
        }
        for name in [
            "",
            "microsoft.com",
            "www.microsoft.com",
            "login.live.com",
            "outlook.office.com",
            "teams.microsoft.com",
            "download.microsoft.com",
            "update.code.visualstudio.com",
            "marketplace.visualstudio.com",
            "www.msftconnecttest.com",
            "time.windows.com",
            "github.com",
            "ctldl.windowsupdate.com",
            "www.catalog.update.microsoft.com",
            "msedgeextensions.sf.tlu.dl.delivery.mp.microsoft.com",
            "notwindowsupdate.com",
            "update.microsoft.com.example.org",
        ] {
            assert!(!refused(name), "{name}");
        }
    }

    #[test]
    fn the_filters_are_up_only_while_it_is_on_and_connected() {
        static UP: AtomicUsize = AtomicUsize::new(0);
        struct One;
        impl Drop for One {
            fn drop(&mut self) {
                UP.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let up = || UP.load(Ordering::Relaxed);
        let m = with(|| {
            UP.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(One))
        });
        drop(m.connected());
        m.set(true).unwrap();
        assert_eq!(up(), 0, "not connected");
        let connected = m.connected();
        assert_eq!(up(), 1);
        assert!(m.dns.refuses());
        m.set(true).unwrap();
        assert_eq!(up(), 1, "on twice is on once");
        m.set(false).unwrap();
        assert_eq!(up(), 0);
        assert!(!m.dns.refuses());
        m.set(true).unwrap();
        assert_eq!(up(), 1);
        drop(connected);
        assert_eq!(up(), 0);
        assert!(!m.dns.refuses());
        m.set(false).unwrap();
        let _connected = m.connected();
        assert_eq!(up(), 0, "off");
    }

    #[test]
    fn it_is_never_touched_while_off() {
        let m = with(|| panic!("asked for filters"));
        let connected = m.connected();
        m.set(false).unwrap();
        drop(connected);
        assert_eq!(m.error(), None);
    }

    #[test]
    fn a_failure_is_told_and_leaves_nothing_half_done() {
        let m = with(|| Err(io::Error::other("no engine")));
        let connected = m.connected();
        assert!(m.set(true).is_err());
        assert!(!m.now().on, "a refused change is no change");
        drop(connected);
        m.set(true).unwrap();
        let connected = m.connected();
        assert_eq!(m.error().as_deref(), Some("no engine"));
        assert!(!m.dns.refuses());
        // Off again, and there is nothing to complain about.
        m.set(false).unwrap();
        assert_eq!(m.error(), None);
        drop(connected);
    }
}
