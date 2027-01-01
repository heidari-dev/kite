//! This computer's Noise key and the phones it has paired with, in the user's config directory:
//! `kite/key` (32 bytes) and `kite/phones` (one hex public key per line). Both are owner-only,
//! and a file that other users can read or write is refused.

use crate::auto::Last;
use kite_relay::noise::{StaticKey, KEY_LEN};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Far more than any real list of phones; the file is read whole.
const MAX_PHONES_FILE: u64 = 64 * 1024;
const MAX_LAST_FILE: u64 = 256;

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// The store in the user's config directory, created if missing.
    pub fn open() -> io::Result<Self> {
        Self::at(config_dir()?.join("kite"))
    }

    /// The store in `dir`, created owner-only if missing.
    pub fn at(dir: PathBuf) -> io::Result<Self> {
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(fs::DirBuilder::new().recursive(true), 0o700)
            .create(&dir)?;
        // On Windows the directory gets a protected ACL: this user, SYSTEM and Administrators.
        #[cfg(windows)]
        kite_win::private_dir(&dir)?;
        #[cfg(not(any(unix, windows)))]
        fs::create_dir_all(&dir)?;
        // Another user who can write the directory could swap the files.
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&dir)?.permissions()) & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is open to other users; run chmod 700 on it",
                    dir.display()
                ),
            ));
        }
        Ok(Self { dir })
    }

    /// The file with the key this computer shows phones as an ADB host (made by `kite-link`).
    pub fn adb_key_path(&self) -> PathBuf {
        self.dir.join("adbkey")
    }

    /// This computer's key, created on first use.
    pub fn key(&self) -> io::Result<StaticKey> {
        let path = self.dir.join("key");
        let mut file = match open_private(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = StaticKey::generate()?;
                // A hard link never replaces an existing file: if another kite created the key
                // first, use that one.
                let tmp = write_temp(&path, key.as_bytes())?;
                let linked = fs::hard_link(&tmp, &path);
                let _ = fs::remove_file(&tmp);
                return match linked {
                    Ok(()) => Ok(key),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => self.key(),
                    Err(e) => Err(e),
                };
            }
            Err(e) => return Err(e),
        };
        if file.metadata()?.len() != KEY_LEN as u64 {
            return Err(bad_file(&path));
        }
        let mut bytes = [0u8; KEY_LEN];
        file.read_exact(&mut bytes)?;
        StaticKey::from_bytes(&mut bytes)
    }

    /// Public keys of the paired phones.
    pub fn phones(&self) -> io::Result<Vec<[u8; KEY_LEN]>> {
        let path = self.dir.join("phones");
        let mut file = match open_private(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        if file.metadata()?.len() > MAX_PHONES_FILE {
            return Err(bad_file(&path));
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|_| bad_file(&path))?;
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| decode(l).ok_or_else(|| bad_file(&path)))
            .collect()
    }

    pub fn add_phone(&self, key: [u8; KEY_LEN]) -> io::Result<()> {
        let mut phones = self.phones()?;
        if !phones.contains(&key) {
            phones.push(key);
        }
        self.save(&phones)
    }

    /// What the paired phones call themselves. Only for showing; a file that cannot be read holds none.
    pub fn phone_names(&self) -> HashMap<[u8; KEY_LEN], String> {
        let mut text = String::new();
        let read = open_private(&self.dir.join("phone-names"))
            .and_then(|f| f.take(MAX_PHONES_FILE).read_to_string(&mut text));
        if read.is_err() {
            return HashMap::new();
        }
        text.lines()
            .filter_map(|l| {
                let (key, name) = l.split_once(' ')?;
                Some((decode(key)?, kite_relay::pair::clean_name(name)?))
            })
            .collect()
    }

    pub fn save_phone_names(&self, names: &HashMap<[u8; KEY_LEN], String>) -> io::Result<()> {
        let line = |(key, name): (&[u8; KEY_LEN], &String)| format!("{} {name}\n", hex(&key[..]));
        let text: String = names.iter().map(line).collect();
        write_private(&self.dir.join("phone-names"), text.as_bytes())
    }

    /// The phone of the last connection that came up.
    pub fn last_phone(&self) -> Option<[u8; KEY_LEN]> {
        decode(self.short_file("last-phone")?.trim())
    }

    pub fn save_last_phone(&self, key: &[u8; KEY_LEN]) -> io::Result<()> {
        write_private(
            &self.dir.join("last-phone"),
            format!("{}\n", hex(&key[..])).as_bytes(),
        )
    }

    /// Removes the one phone whose hex key starts with `prefix`.
    pub fn remove_phone(&self, prefix: &str) -> io::Result<[u8; KEY_LEN]> {
        let prefix = prefix.to_ascii_lowercase();
        let mut phones = self.phones()?;
        let found: Vec<_> = phones
            .iter()
            .filter(|k| hex(&k[..]).starts_with(&prefix))
            .copied()
            .collect();
        match found[..] {
            [key] if !prefix.is_empty() => {
                phones.retain(|k| *k != key);
                self.save(&phones)?;
                Ok(key)
            }
            [] => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no paired phone has that key",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "that matches several phones; give more of the key",
            )),
        }
    }

    /// Whether "connect when the phone is plugged in" is on: the file `autoconnect` is there. A
    /// file that other users can write counts as off.
    pub fn auto_connect(&self) -> bool {
        open_private(&self.dir.join("autoconnect")).is_ok()
    }

    pub fn set_auto_connect(&self, on: bool) -> io::Result<()> {
        let path = self.dir.join("autoconnect");
        if on {
            return write_private(&path, b"on\n");
        }
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Whether encrypted DNS is on: the file `encrypted-dns` is there. One that cannot be trusted or
    /// read counts as on, the stricter way.
    pub fn encrypted_dns(&self) -> bool {
        !matches!(
            open_private(&self.dir.join("encrypted-dns")),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        )
    }

    pub fn set_encrypted_dns(&self, on: bool) -> io::Result<()> {
        let path = self.dir.join("encrypted-dns");
        if on {
            return write_private(&path, b"on\n");
        }
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Whether "Steady connection" is on, kept like encrypted DNS.
    pub fn steady(&self) -> bool {
        !matches!(
            open_private(&self.dir.join("steady")),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        )
    }

    pub fn set_steady(&self, on: bool) -> io::Result<()> {
        let path = self.dir.join("steady");
        if on {
            return write_private(&path, b"on\n");
        }
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Whether "block Microsoft connections" is on: the file `block-microsoft` is there. It holds
    /// back security updates, so on Unix one that other users can write counts as off; on Windows the
    /// directory is closed to them.
    pub fn block_microsoft(&self) -> bool {
        open_private(&self.dir.join("block-microsoft")).is_ok()
    }

    pub fn set_block_microsoft(&self, on: bool) -> io::Result<()> {
        self.set_number("block-microsoft", on.then_some(1))
    }

    /// The counter of used data and when it started. A file that cannot be read starts it again: there is
    /// nothing better to go on.
    pub fn data_used(&self) -> Option<(u64, u64)> {
        let text = self.short_file("data-used")?;
        let (used, since) = text.trim().split_once(' ')?;
        Some((used.parse().ok()?, since.parse().ok()?))
    }

    pub fn save_data_used(&self, used: u64, since: u64) -> io::Result<()> {
        write_private(
            &self.dir.join("data-used"),
            format!("{used} {since}\n").as_bytes(),
        )
    }

    pub fn data_limit(&self) -> Option<u64> {
        let limit = self.short_file("data-limit")?.trim().parse().ok()?;
        kite_ipc::DATA_LIMITS.contains(&limit).then_some(limit)
    }

    pub fn set_data_limit(&self, bytes: Option<u64>) -> io::Result<()> {
        self.set_number("data-limit", bytes)
    }

    /// In Mbps.
    pub fn speed_limit(&self) -> Option<u32> {
        let mbps = self.short_file("speed-limit")?.trim().parse().ok()?;
        kite_ipc::SPEED_LIMITS.contains(&mbps).then_some(mbps)
    }

    pub fn set_speed_limit(&self, mbps: Option<u32>) -> io::Result<()> {
        self.set_number("speed-limit", mbps.map(u64::from))
    }

    /// One short line of ours; `None` if it is not there or not to be trusted.
    fn short_file(&self, name: &str) -> Option<String> {
        let mut text = String::new();
        open_private(&self.dir.join(name))
            .ok()?
            .take(MAX_LAST_FILE)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    }

    /// Writes the file `name`, or removes it for `None`.
    fn set_number(&self, name: &str, number: Option<u64>) -> io::Result<()> {
        let path = self.dir.join(name);
        if let Some(number) = number {
            return write_private(&path, format!("{number}\n").as_bytes());
        }
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// On unless the user turned it off. The name differs from rc.2's `phone-connect-disabled`, whose
    /// switch read like auto-connect and was turned off by mistake: everyone starts with it on.
    pub fn allow_phone_connect(&self) -> bool {
        matches!(
            open_private(&self.dir.join("phone-connect-off")),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        )
    }

    pub fn set_allow_phone_connect(&self, on: bool) -> io::Result<()> {
        let path = self.dir.join("phone-connect-off");
        if !on {
            return write_private(&path, b"off\n");
        }
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Whether the user quit the desktop app and has not opened it since: the file `quit` is there.
    pub fn quit(&self) -> bool {
        open_private(&self.dir.join("quit")).is_ok()
    }

    pub fn set_quit(&self, on: bool) -> io::Result<()> {
        let path = self.dir.join("quit");
        if on {
            return write_private(&path, b"on\n");
        }
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// The kill switch the user chose, once they did. A file that cannot be trusted or read counts as on, the
    /// stricter way.
    pub fn kill_switch(&self) -> Option<bool> {
        match open_private(&self.dir.join("kill-switch")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            _ => Some(self.short_file("kill-switch").as_deref() != Some("off\n")),
        }
    }

    pub fn set_kill_switch(&self, on: bool) -> io::Result<()> {
        let text: &[u8] = if on { b"on\n" } else { b"off\n" };
        write_private(&self.dir.join("kill-switch"), text)
    }

    pub fn last_connection(&self) -> Option<kite_ipc::Request> {
        let file = match open_private(&self.dir.join("last-connection")) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let last = self.last_usb().ok()??;
                let request = kite_ipc::Request::Connect {
                    transport: kite_ipc::Transport::Usb {
                        serial: last.serial,
                    },
                    mode: last.mode,
                    kill_switch: last.kill_switch,
                    listen: None,
                };
                request.check().ok()?;
                return Some(request);
            }
            Err(_) => return None,
        };
        let mut data = Vec::new();
        file.take(kite_ipc::MAX_REQUEST as u64 + 1)
            .read_to_end(&mut data)
            .ok()?;
        let request = kite_ipc::Request::parse(&data).ok()?;
        matches!(request, kite_ipc::Request::Connect { .. }).then_some(request)
    }

    pub fn save_connection(&self, request: &kite_ipc::Request) -> io::Result<()> {
        write_private(&self.dir.join("last-connection"), &request.line())
    }

    /// The last USB connection that came up, if there was one.
    pub fn last_usb(&self) -> io::Result<Option<Last>> {
        let path = self.dir.join("last-usb");
        let mut file = match open_private(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        // One short line: a serial is at most 64 characters.
        let mut text = String::new();
        (&mut file)
            .take(MAX_LAST_FILE)
            .read_to_string(&mut text)
            .map_err(|_| bad_file(&path))?;
        Last::decode(&text).map(Some).ok_or_else(|| bad_file(&path))
    }

    pub fn save_last_usb(&self, last: &Last) -> io::Result<()> {
        write_private(&self.dir.join("last-usb"), last.encode().as_bytes())
    }

    /// Where a phone was last reached over WiFi or its hotspot. A file that cannot be read is none.
    pub fn last_wifi(&self) -> Option<SocketAddr> {
        let mut text = String::new();
        open_private(&self.dir.join("last-wifi"))
            .ok()?
            .take(MAX_LAST_FILE)
            .read_to_string(&mut text)
            .ok()?;
        let at: SocketAddr = text.trim().parse().ok()?;
        // The phone listens on private addresses only, see `kite_relay::wifi::shareable`.
        kite_relay::wifi::shareable(at.ip()).then_some(at)
    }

    pub fn save_last_wifi(&self, at: SocketAddr) -> io::Result<()> {
        write_private(&self.dir.join("last-wifi"), format!("{at}\n").as_bytes())
    }

    fn save(&self, phones: &[[u8; KEY_LEN]]) -> io::Result<()> {
        let text: String = phones.iter().map(|k| hex(&k[..]) + "\n").collect();
        write_private(&self.dir.join("phones"), text.as_bytes())
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn decode(s: &str) -> Option<[u8; KEY_LEN]> {
    // from_str_radix alone would take a leading '+'.
    if s.len() != 2 * KEY_LEN || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0u8; KEY_LEN];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(key)
}

fn config_dir() -> io::Result<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    };
    base.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no config directory: set HOME or XDG_CONFIG_HOME",
        )
    })
}

fn bad_file(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{} is damaged; remove it and pair again", path.display()),
    )
}

/// Opens a file for reading, unless other users can read or write it.
fn open_private(path: &Path) -> io::Result<fs::File> {
    let file = fs::File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is open to other users; run chmod 600 on it",
                    path.display()
                ),
            ));
        }
    }
    // On Windows the directory's protected ACL (see `Store::at`) is what keeps others out.
    Ok(file)
}

/// Replaces `path` with `data` through an owner-only temporary file, so a crash leaves either
/// the old file or the new one.
// shortcut: two kite processes changing the phone list at once can lose one change; add a lock
// file if pairing ever runs from more than one process.
pub(crate) fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = write_temp(path, data)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Writes `data` to a new owner-only file next to `path`, named for this process.
fn write_temp(path: &Path, data: &[u8]) -> io::Result<PathBuf> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(tmp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (Store, PathBuf) {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("kite-store-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        (Store::at(root.join("kite")).unwrap(), root)
    }

    #[test]
    fn key_is_created_once_and_reloaded() {
        let (store, root) = temp_store();
        let first = store.key().unwrap().public().unwrap();
        assert_eq!(store.key().unwrap().public().unwrap(), first);
        fs::write(store.dir.join("key"), b"short").unwrap();
        assert!(store.key().is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn phones_are_added_listed_and_removed() {
        let (store, root) = temp_store();
        assert!(store.phones().unwrap().is_empty());
        let (a, b) = ([0xab; KEY_LEN], [0xac; KEY_LEN]);
        store.add_phone(a).unwrap();
        store.add_phone(b).unwrap();
        store.add_phone(a).unwrap();
        assert_eq!(store.phones().unwrap(), vec![a, b]);
        let kind = |r: io::Result<[u8; KEY_LEN]>| r.unwrap_err().kind();
        assert_eq!(kind(store.remove_phone("a")), io::ErrorKind::InvalidInput);
        assert_eq!(kind(store.remove_phone("")), io::ErrorKind::InvalidInput);
        assert_eq!(kind(store.remove_phone("ff")), io::ErrorKind::NotFound);
        assert_eq!(store.remove_phone("ABAB").unwrap(), a);
        assert_eq!(store.phones().unwrap(), vec![b]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_kill_switch_is_unknown_until_it_is_chosen() {
        let (store, root) = temp_store();
        assert_eq!(store.kill_switch(), None);
        for on in [true, false] {
            store.set_kill_switch(on).unwrap();
            assert_eq!(store.kill_switch(), Some(on));
        }
        // What cannot be read is the stricter one.
        write_private(&store.dir.join("kill-switch"), b"of").unwrap();
        assert_eq!(store.kill_switch(), Some(true));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn auto_connect_and_the_last_usb_connection_are_kept() {
        let (store, root) = temp_store();
        assert!(!store.auto_connect());
        assert_eq!(store.last_usb().unwrap(), None);
        store.set_auto_connect(true).unwrap();
        assert!(store.auto_connect());
        store.set_auto_connect(false).unwrap();
        store.set_auto_connect(false).unwrap();
        assert!(!store.auto_connect());

        let last = Last {
            mode: kite_ipc::Mode::Tun,
            kill_switch: true,
            serial: Some("R5CT1234".into()),
        };
        store.save_last_usb(&last).unwrap();
        assert_eq!(store.last_usb().unwrap(), Some(last));
        fs::write(store.dir.join("last-usb"), "tun 1 A B").unwrap();
        assert_eq!(
            store.last_usb().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_last_wifi_address_is_kept_and_a_bad_file_is_none() {
        let (store, root) = temp_store();
        assert_eq!(store.last_wifi(), None);
        let at = "192.168.43.1:47810".parse().unwrap();
        store.save_last_wifi(at).unwrap();
        assert_eq!(store.last_wifi(), Some(at));
        for bad in ["phone.local:47810", "203.0.113.5:47810"] {
            fs::write(store.dir.join("last-wifi"), bad).unwrap();
            assert_eq!(store.last_wifi(), None, "{bad}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_open_autoconnect_file_counts_as_off() {
        use std::os::unix::fs::PermissionsExt;
        let (store, root) = temp_store();
        store.set_auto_connect(true).unwrap();
        let path = store.dir.join("autoconnect");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!store.auto_connect());
        // Encrypted DNS the other way: nobody else can turn it off.
        // The counter and the limits, which a damaged file does not turn into something else.
        assert_eq!(
            (store.data_used(), store.data_limit(), store.speed_limit()),
            (None, None, None)
        );
        store.save_data_used(3_200_000_000, 1_796_083_200).unwrap();
        store.set_data_limit(Some(5_000_000_000)).unwrap();
        store.set_speed_limit(Some(2)).unwrap();
        assert_eq!(store.data_used(), Some((3_200_000_000, 1_796_083_200)));
        assert_eq!(
            (store.data_limit(), store.speed_limit()),
            (Some(5_000_000_000), Some(2))
        );
        store.set_data_limit(None).unwrap();
        store.set_data_limit(None).unwrap();
        assert_eq!(store.data_limit(), None);
        write_private(&store.dir.join("data-used"), b"3200000000\n").unwrap();
        write_private(&store.dir.join("data-limit"), b"0\n").unwrap();
        write_private(&store.dir.join("speed-limit"), b"99999999999\n").unwrap();
        assert_eq!(
            (store.data_used(), store.data_limit(), store.speed_limit()),
            (None, None, None)
        );

        store.set_encrypted_dns(true).unwrap();
        let path = store.dir.join("encrypted-dns");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(store.encrypted_dns());

        // This one stops security updates, so a file that others can write does not turn it on.
        assert!(!store.block_microsoft());
        store.set_block_microsoft(true).unwrap();
        assert!(store.block_microsoft());
        let path = store.dir.join("block-microsoft");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!store.block_microsoft());
        store.set_block_microsoft(false).unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn damaged_phone_list_is_refused() {
        let (store, root) = temp_store();
        store.add_phone([1; KEY_LEN]).unwrap();
        let path = store.dir.join("phones");
        let plus = format!("+{}\n", &hex(&[1; KEY_LEN])[1..]);
        for bad in ["zz\n", plus.as_str()] {
            fs::write(&path, bad).unwrap();
            assert_eq!(
                store.phones().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn files_are_owner_only_and_open_ones_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (store, root) = temp_store();
        store.key().unwrap();
        store.add_phone([1; KEY_LEN]).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.dir), 0o700);
        for name in ["key", "phones"] {
            let path = store.dir.join(name);
            assert_eq!(mode(&path), 0o600, "{name}");
            for open in [0o640, 0o604, 0o620] {
                fs::set_permissions(&path, fs::Permissions::from_mode(open)).unwrap();
                let e = if name == "key" {
                    store.key().map(drop).unwrap_err()
                } else {
                    store.phones().map(drop).unwrap_err()
                };
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{name} {open:o}");
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::set_permissions(&store.dir, fs::Permissions::from_mode(0o770)).unwrap();
        let e = Store::at(store.dir.clone()).map(drop).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        fs::remove_dir_all(root).unwrap();
    }
}
