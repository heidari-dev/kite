//! Pairing: which computers the phone serves, and how a new one is added.
//!
//! After the Noise handshake the phone sends one status byte. A known computer gets `OK` and the
//! tunnel starts. An unknown one gets `PAIR` if pairing is open, else `DENIED`.
//!
//! Pairing then runs inside the encrypted session:
//!
//! 1. phone -> computer: `PAIR`, commit = BLAKE2s(tag, n_phone)
//! 2. computer -> phone: n_computer
//! 3. phone -> computer: n_phone; the computer checks it against the commitment
//! 4. both derive a 6-digit code from the handshake hash and both nonces
//! 5. the phone asks its user to allow the computer ([`Pairing::request`], [`Pairing::answer`]);
//!    only after a yes does it show the code
//! 6. the user types the code on the computer, which compares it with its own value and sends it
//! 7. phone -> computer: `OK` and the computer's key is stored, or `DENIED`
//!
//! A man in the middle runs two handshakes with different hashes, so the two codes differ. The
//! commitment fixes each side's nonce before it sees the other's, so no side can grind its
//! inputs until the codes match: an attacker gets one guess in a million per attempt, and the
//! phone locks pairing after [`MAX_FAILURES`] failed attempts.
//!
//! Display mode (the Android app) turns it around: the computer shows the code and the user types
//! it on the phone. After step 4 the phone checks the typed code and sends `DISPLAY`; the computer
//! shows the phone's fingerprint and waits for its user to click Done
//! ([`PairAttempt::phone_accepted`], then [`PairAttempt::confirm_display_with_io`]); it sends `OK`,
//! the phone answers `OK` and stores the computer, and the computer stores the phone. The computer
//! cannot check the code itself here: whatever answered its dial can work the code out and report
//! a match, so the click, made once the phone says Code accepted, is what ties the key to the
//! user's phone. The computer waits the whole [`CODE_LIFETIME`] for the phone, not one protocol
//! step.

use crate::noise::{self, Purpose, Session, StaticKey, KEY_LEN};
use snow::params::HashChoice;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use std::io;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

/// The computer is known: the tunnel starts.
const OK: u8 = 0;
/// The computer is unknown and may pair.
const PAIR: u8 = 1;
/// The computer is unknown and may not pair now.
const DENIED: u8 = 2;
const DISPLAY: u8 = 3;
const USB_FOREGROUND_REQUIRED: u8 = 4;
const USB_BUSY: u8 = 5;
const USB_LOCKED: u8 = 6;
const PROBE_READY: u8 = 7;
const PROBE_PAIR_REQUESTED: u8 = 8;
const PROBE_PAIRED: u8 = 9;
const PROBE_CONNECT_REQUESTED: u8 = 10;
/// After a probe's reply: this computer does not follow a request to connect.
const NO_REQUESTS: u8 = 11;
/// Longest name of a phone that is sent or taken, in bytes.
pub const MAX_NAME: usize = 64;
/// How long the computer waits for the phone's name, which follows at once. A phone from before that, and
/// one without a name, sends none.
const NAME_TIMEOUT: Duration = Duration::from_millis(300);
/// How long the phone waits for that. A computer that follows them just hangs up.
const NOTE_TIMEOUT: Duration = Duration::from_secs(1);
const DISCOVERY_LIFETIME: Duration = Duration::from_secs(15);

/// How long a code is valid, and how long pairing stays open after [`Pairing::open`].
pub const CODE_LIFETIME: Duration = Duration::from_secs(120);
/// Failed attempts in a row before pairing locks.
pub const MAX_FAILURES: u32 = 5;
/// How long pairing stays locked.
pub const LOCKOUT: Duration = Duration::from_secs(60);
/// Longest wait for each pairing message other than the typed code.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// The phone's list of paired computers and the state of a pairing in progress. Share one
/// instance between the app and every tunnel.
///
/// The app loads the stored keys with [`Pairing::new`], asks the user about
/// [`Pairing::request`] while it is `Some`, shows [`Pairing::pairing_code`] while that is `Some`,
/// and saves [`Pairing::peers`] after a pairing completes or a peer is removed.
pub struct Pairing {
    state: Mutex<State>,
    answered: Notify,
    /// Bumped on every removal, so a tunnel can notice its computer was unpaired.
    removals: watch::Sender<()>,
    /// The user turned the relay off.
    left: watch::Sender<bool>,
}

#[derive(Default)]
struct State {
    peers: Vec<[u8; KEY_LEN]>,
    open_until: Option<Instant>,
    /// At most one pairing runs at a time.
    pending: Option<Pending>,
    failures: u32,
    locked_until: Option<Instant>,
    usb_foreground: bool,
    /// What the phone's user calls it, for paired computers.
    name: String,
    next_id: u64,
    seen_until: Option<Instant>,
    paired_probe: Option<([u8; KEY_LEN], Instant)>,
    connect_request: Option<([u8; KEY_LEN], Instant)>,
    /// A paired computer looked for this phone, over USB or WiFi.
    paired_seen_until: Option<Instant>,
    /// The computer of `paired_probe` said it does not follow requests to connect.
    no_requests: bool,
}

struct DisplayRequest {
    expected: [u8; 4],
    key: [u8; KEY_LEN],
    tries_left: u8,
}

struct Pending {
    id: u64,
    display: bool,
    /// The computer is on the cable.
    usb: bool,
    entry: Option<DisplayRequest>,
    /// The computer asking to pair, until the user has answered.
    request: Option<[u8; KEY_LEN]>,
    decision: Option<bool>,
    code: Option<u32>,
    expires: Instant,
}

impl Pairing {
    /// Starts with the computers paired earlier. An unknown computer may pair only while
    /// pairing is open, see [`Pairing::open`].
    pub fn new(peers: Vec<[u8; KEY_LEN]>) -> Self {
        Self {
            state: Mutex::new(State {
                peers,
                ..State::default()
            }),
            answered: Notify::new(),
            removals: watch::channel(()).0,
            left: watch::channel(false).0,
        }
    }

    /// The user turns the relay off: every tunnel ends, now and from here on, and its computer is
    /// told that this was meant.
    pub fn leave(&self) {
        self.left.send_replace(true);
    }

    /// Lets one more computer pair within [`CODE_LIFETIME`]. Call it only when the user asks
    /// to pair: any device on the link can take the open slot, and the code cannot tell them
    /// apart from the user's computer.
    pub fn open(&self) {
        self.lock().open_until = Some(Instant::now() + CODE_LIFETIME);
    }

    /// `usb`: the probe came in on the USB socket. Only such a computer can be asked to connect,
    /// so a phone-side Connect reaches the computer the phone is plugged into, not one on WiFi.
    fn discovery_reply(&self, key: [u8; KEY_LEN], usb: bool) -> u8 {
        let mut state = self.lock();
        let now = Instant::now();
        let seen_until = now + DISCOVERY_LIFETIME;
        state.seen_until = Some(seen_until);
        if state.peers.contains(&key) {
            state.paired_seen_until = Some(seen_until);
            if !usb {
                return PROBE_PAIRED;
            }
            state.paired_probe = Some((key, seen_until));
            if state
                .connect_request
                .is_some_and(|(target, until)| key == target && now < until)
            {
                return PROBE_CONNECT_REQUESTED;
            }
            return PROBE_PAIRED;
        }
        if state.open_until.is_some_and(|until| now < until)
            && !state.locked_until.is_some_and(|until| now < until)
        {
            PROBE_PAIR_REQUESTED
        } else {
            PROBE_READY
        }
    }

    /// Recent discovery: None while no computer has reached this relay, true for a paired one
    /// that probed over USB.
    pub fn discovery(&self) -> Option<bool> {
        let state = self.lock();
        let now = Instant::now();
        state.seen_until.filter(|until| now < *until).map(|_| {
            state
                .paired_probe
                .is_some_and(|(key, until)| now < until && state.peers.contains(&key))
        })
    }

    /// Whether a paired computer looked for this phone in the last 15 s, whatever the way.
    pub fn paired_nearby(&self) -> bool {
        self.lock()
            .paired_seen_until
            .is_some_and(|until| Instant::now() < until)
    }

    /// One that was there over WiFi cannot reach the phone any more. One on USB is back in seconds.
    pub fn forget_nearby(&self) {
        self.lock().paired_seen_until = None;
    }

    /// The cable is out: the computer on it cannot be asked for anything until it is seen again.
    pub fn unplugged(&self) {
        let mut state = self.lock();
        state.seen_until = None;
        state.paired_seen_until = None;
        state.paired_probe = None;
        state.connect_request = None;
    }

    /// Whether the paired computer on USB follows a request to connect. Its user can turn that off.
    pub fn takes_requests(&self) -> bool {
        !self.lock().no_requests
    }

    /// A local user asks the paired computer that probed over USB in the last 15 s to connect.
    pub fn request_connect(&self) -> bool {
        let mut state = self.lock();
        let now = Instant::now();
        let Some((key, _)) = state
            .paired_probe
            .filter(|(key, until)| now < *until && state.peers.contains(key) && !state.no_requests)
        else {
            return false;
        };
        state.connect_request = Some((key, now + DISCOVERY_LIFETIME));
        true
    }

    pub fn cancel_request(&self) {
        let mut state = self.lock();
        state.open_until = None;
        state.connect_request = None;
        state.pending = None;
        self.answered.notify_waiters();
    }

    /// The 6-digit code to show while a computer is pairing, or None.
    pub fn pairing_code(&self) -> Option<String> {
        let state = self.lock();
        let pending = state.pending.as_ref()?;
        let code = pending.code?;
        (pending.expires > Instant::now()).then(|| format!("{code:06}"))
    }

    /// The computer waiting for the user's answer, or None. Show [`fingerprint`] of it and ask
    /// whether to let it use the phone's connection.
    pub fn request(&self) -> Option<[u8; KEY_LEN]> {
        let state = self.lock();
        let pending = state.pending.as_ref()?;
        if pending.decision.is_some() || pending.expires <= Instant::now() {
            return None;
        }
        pending.request
    }

    /// The user's answer about `key`, the one [`Pairing::request`] returned when it was asked.
    /// Ignored when that computer is no longer the one waiting.
    pub fn answer(&self, key: &[u8; KEY_LEN], allow: bool) {
        let mut state = self.lock();
        if let Some(p) = state
            .pending
            .as_mut()
            .filter(|p| p.request.as_ref() == Some(key))
        {
            p.decision.get_or_insert(allow);
            self.answered.notify_waiters();
        }
    }

    pub fn set_usb_foreground(&self, foreground: bool) {
        let mut state = self.lock();
        state.usb_foreground = foreground;
        // A code the user already matched only waits for Done on the computer; it still expires.
        if !foreground
            && state
                .pending
                .as_ref()
                .is_some_and(|p| p.display && p.decision != Some(true))
        {
            state.pending = None;
            self.answered.notify_waiters();
        }
    }

    /// The current USB attempt and whether the user has entered the matching code.
    pub fn usb_request(&self) -> Option<(u64, [u8; KEY_LEN], bool)> {
        let state = self.lock();
        let pending = state.pending.as_ref()?;
        let entry = pending.entry.as_ref()?;
        (pending.expires > Instant::now() && pending.decision != Some(false)).then_some((
            pending.id,
            entry.key,
            pending.decision == Some(true),
        ))
    }

    /// What the phone is called. Only a paired computer is told, after the handshake.
    pub fn set_name(&self, name: &str) {
        self.lock().name = clean_name(name).unwrap_or_default();
    }

    /// `OK` or another answer for a paired computer, and the phone's name after it.
    fn with_name(&self, answer: u8) -> Vec<u8> {
        let state = self.lock();
        let mut message = vec![answer];
        if !state.name.is_empty() {
            message.push(state.name.len() as u8);
            message.extend_from_slice(state.name.as_bytes());
        }
        message
    }

    /// Whether the computer of [`Pairing::usb_request`] is on the cable, where it finishes by itself.
    pub fn request_is_usb(&self) -> bool {
        self.lock().pending.as_ref().is_some_and(|p| p.usb)
    }

    /// Three local guesses per code. None cancels the attempt.
    pub fn answer_usb(&self, id: u64, typed: Option<&str>) -> Option<bool> {
        let mut state = self.lock();
        let pending = state
            .pending
            .as_mut()
            .filter(|p| p.id == id && p.expires > Instant::now() && p.decision.is_none())?;
        let entry = pending.entry.as_mut()?;
        let allowed = typed
            .and_then(|code| parse_code(code).ok())
            .is_some_and(|code| bool::from(code.ct_eq(&entry.expected)));
        if typed.is_some() && !allowed {
            entry.tries_left -= 1;
        }
        if allowed || typed.is_none() || entry.tries_left == 0 {
            pending.decision = Some(allowed);
            self.answered.notify_waiters();
        }
        Some(allowed)
    }

    /// Public keys of the paired computers.
    pub fn peers(&self) -> Vec<[u8; KEY_LEN]> {
        self.lock().peers.clone()
    }

    /// Unpairs a computer. Tunnels it has up end through [`serve`].
    pub fn remove(&self, key: &[u8; KEY_LEN]) -> bool {
        let mut state = self.lock();
        let before = state.peers.len();
        state.peers.retain(|k| k != key);
        state.paired_seen_until = None;
        let removed = state.peers.len() != before;
        drop(state);
        if removed {
            self.removals.send_replace(());
        }
        removed
    }

    /// Completes once `key` is not paired.
    async fn unpaired(&self, key: &[u8; KEY_LEN]) {
        // Subscribing first means a removal after the check below still wakes the wait.
        let mut removals = self.removals.subscribe();
        while self.knows(key) {
            if removals.changed().await.is_err() {
                return;
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update is a plain assignment, so a poisoned State is still a valid one.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn knows(&self, key: &[u8; KEY_LEN]) -> bool {
        self.lock().peers.contains(key)
    }

    /// Takes the single pairing slot, if pairing is allowed now.
    fn begin(&self, display: bool, usb: bool, require_open: bool) -> Result<Slot<'_>, u8> {
        let now = Instant::now();
        let mut state = self.lock();
        if state.locked_until.is_some_and(|t| t > now) {
            return Err(USB_LOCKED);
        }
        if state.pending.as_ref().is_some_and(|p| p.expires > now) {
            return Err(USB_BUSY);
        }
        if display && !state.usb_foreground {
            return Err(USB_FOREGROUND_REQUIRED);
        }
        if require_open && !state.open_until.is_some_and(|t| t > now) {
            return Err(DENIED);
        }
        let expires = now + CODE_LIFETIME;
        state.next_id = state.next_id.wrapping_add(1);
        let id = state.next_id;
        state.pending = Some(Pending {
            id,
            display,
            usb,
            entry: None,
            request: None,
            decision: None,
            code: None,
            expires,
        });
        Ok(Slot {
            pairing: self,
            id,
            expires,
            committed: false,
            paired: false,
        })
    }
}

impl std::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pairing(..)")
    }
}

/// A pairing in progress. Once the computer has sent its half of the code, dropping it without
/// success counts as a failed attempt, so a computer that hangs up or times out costs a try like
/// a wrong code does. Before that it has seen nothing to guess with, so hanging up is free (a
/// paired computer the phone forgot, retrying a tunnel). A code the user matched on the phone
/// costs nothing either: the guess was right, and only Done on the computer was missing.
struct Slot<'a> {
    pairing: &'a Pairing,
    id: u64,
    expires: Instant,
    committed: bool,
    paired: bool,
}

impl Slot<'_> {
    /// The pending entry, if it is still this slot's and not one a later pairing started after
    /// this one expired.
    fn mine<'s>(&self, state: &'s mut State) -> Option<&'s mut Pending> {
        state.pending.as_mut().filter(|p| p.id == self.id)
    }

    /// Puts `key` in front of the user and waits for the answer. True means allowed.
    async fn ask(&self, key: [u8; KEY_LEN]) -> bool {
        if let Some(p) = self.mine(&mut self.pairing.lock()) {
            p.request = Some(key);
        }
        self.decision().await
    }

    async fn decision(&self) -> bool {
        loop {
            // Registered before the state is read, so an answer in between is not missed.
            let answered = self.pairing.answered.notified();
            tokio::pin!(answered);
            answered.as_mut().enable();
            let decision = self.mine(&mut self.pairing.lock()).map(|p| p.decision);
            match decision {
                Some(Some(allow)) => return allow,
                // The slot expired and a later pairing took the entry over.
                None => return false,
                Some(None) => answered.await,
            }
        }
    }

    fn enter(&self, key: [u8; KEY_LEN], code: u32) -> io::Result<()> {
        let mut state = self.pairing.lock();
        let pending = self
            .mine(&mut state)
            .ok_or_else(|| denied("pairing ended"))?;
        pending.entry = Some(DisplayRequest {
            expected: code.to_be_bytes(),
            key,
            tries_left: 3,
        });
        Ok(())
    }

    async fn revoked(&self) {
        loop {
            let changed = self.pairing.answered.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.mine(&mut self.pairing.lock()).is_none() {
                return;
            }
            changed.await;
        }
    }

    fn show(&self, code: u32) {
        if let Some(p) = self.mine(&mut self.pairing.lock()) {
            p.code = Some(code);
        }
    }

    /// Stores the computer's key. Only after the code matched and the phone said OK.
    fn store(&mut self, key: [u8; KEY_LEN]) -> io::Result<()> {
        let mut state = self.pairing.lock();
        if Instant::now() >= self.expires || self.mine(&mut state).is_none() {
            return Err(denied("pairing ended"));
        }
        if !state.peers.contains(&key) {
            state.peers.push(key);
        }
        state.open_until = None;
        state.failures = 0;
        state.pending = None;
        self.paired = true;
        Ok(())
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if self.paired {
            return;
        }
        let mut state = self.pairing.lock();
        let matched = self
            .mine(&mut state)
            .is_some_and(|p| p.display && p.decision == Some(true));
        if self.mine(&mut state).is_some() {
            state.pending = None;
        }
        if !self.committed || matched {
            return;
        }
        state.failures += 1;
        if state.failures >= MAX_FAILURES {
            state.failures = 0;
            state.locked_until = Some(Instant::now() + LOCKOUT);
        }
    }
}

/// A short name for a computer's key, to show on the phone and on the computer so the user can
/// tell that both mean the same one: 8 bytes of a BLAKE2s hash in four groups, like `3F2A 91C0 77D4 0B1E`.
pub fn fingerprint(key: &[u8; KEY_LEN]) -> Option<String> {
    let hash = blake2s(&[b"kite key fingerprint", key]).ok()?;
    let hex: String = hash[..8].iter().map(|b| format!("{b:02X}")).collect();
    Some(
        hex.as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Phone side: runs the handshake and returns a session for a tunnel, or `None` after handling a
/// discovery probe or pairing. An unknown computer that may not pair gets an error.
pub async fn accept<T>(io: T, key: &StaticKey, pairing: &Pairing) -> io::Result<Option<Session<T>>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    accept_on(io, key, pairing, false, false).await
}

/// The Android abstract socket offers desktop-displayed pairing.
pub async fn accept_android_usb<T>(
    io: T,
    key: &StaticKey,
    pairing: &Pairing,
) -> io::Result<Option<Session<T>>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    accept_on(io, key, pairing, true, true).await
}

/// The Android app offers desktop-displayed pairing on both transports.
pub async fn accept_android<T>(
    io: T,
    key: &StaticKey,
    pairing: &Pairing,
) -> io::Result<Option<Session<T>>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    accept_on(io, key, pairing, true, false).await
}

async fn accept_on<T>(
    io: T,
    key: &StaticKey,
    pairing: &Pairing,
    desktop_display: bool,
    usb: bool,
) -> io::Result<Option<Session<T>>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut s, peer) = noise::accept_on(io, key, true).await?;
    if peer.purpose == Purpose::Probe {
        let response = pairing.discovery_reply(peer.key, usb);
        if pairing.knows(&peer.key) {
            send(&mut s, &pairing.with_name(response)).await?;
        } else {
            send(&mut s, &[response]).await?;
        }
        if usb && pairing.knows(&peer.key) {
            let note = tokio::time::timeout(NOTE_TIMEOUT, s.read_u8()).await;
            pairing.lock().no_requests = matches!(note, Ok(Ok(NO_REQUESTS)));
        }
        return Ok(None);
    }
    let display = desktop_display && peer.purpose == Purpose::UsbDisplay;
    if !display && pairing.knows(&peer.key) {
        send(&mut s, &[OK]).await?;
        let mut state = pairing.lock();
        if state
            .connect_request
            .is_some_and(|(target, _)| target == peer.key)
        {
            state.connect_request = None;
        }
        return Ok(Some(s));
    }
    // A code to type is only asked for while the app is in front. Over WiFi it takes more: anything on the
    // network could ask. A computer that is paired here already, and lost its side of it, is not anything.
    let require_open = !display || !usb && !pairing.knows(&peer.key);
    let mut slot = match pairing.begin(display, usb, require_open) {
        Ok(slot) => slot,
        Err(reason) => {
            let _ = send(&mut s, &[if display { reason } else { DENIED }]).await;
            return Err(denied("unknown computer and pairing is not open"));
        }
    };
    let mine = random()?;
    let mut msg = [if display { DISPLAY } else { PAIR }; 1 + 32];
    msg[1..].copy_from_slice(&commit(&mine)?);
    send(&mut s, &msg).await?;
    let mut theirs = [0u8; 32];
    step(STEP_TIMEOUT, s.read_exact(&mut theirs)).await?;
    slot.committed = true;
    send(&mut s, &mine).await?;
    let code = code(&peer.hash, &theirs, &mine)?;
    if display {
        slot.enter(peer.key, code)?;
        tokio::select! {
            biased;
            () = slot.revoked() => return Err(denied("pairing ended")),
            result = tokio::time::timeout_at(slot.expires, receive_usb_consent(&mut s, &slot)) => {
                result.map_err(|_| denied("pairing timed out"))??;
            }
        }
        // Stored only once OK is out, so a failed send cannot leave the phone half paired.
        send(&mut s, &pairing.with_name(OK)).await?;
        slot.store(peer.key)?;
        return Ok(None);
    }
    let left = slot.expires.saturating_duration_since(Instant::now());
    // The code stays hidden until the user has allowed this computer, so one that reaches the
    // socket first cannot pair unnoticed, even though it can work out the code itself. Keep
    // reading meanwhile: a computer that hangs up frees the slot at once, and a code it sent
    // early is held until the answer.
    let mut typed = [0u8; 4];
    let mut got = 0;
    let allowed = step(left, async {
        let ask = slot.ask(peer.key);
        tokio::pin!(ask);
        loop {
            tokio::select! {
                allow = &mut ask => return Ok(allow),
                n = s.read(&mut typed[got..]), if got < typed.len() => match n? {
                    0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                    n => got += n,
                },
            }
        }
    })
    .await?;
    if !allowed {
        let _ = send(&mut s, &[DENIED]).await;
        return Err(denied("pairing declined on the phone"));
    }
    slot.show(code);
    let left = slot.expires.saturating_duration_since(Instant::now());
    step(left, s.read_exact(&mut typed[got..])).await?;
    if !bool::from(typed.ct_eq(&code.to_be_bytes())) {
        let _ = send(&mut s, &[DENIED]).await;
        return Err(denied("wrong pairing code"));
    }
    // Stored only once OK is out, so a failed send cannot leave the phone half paired.
    send(&mut s, &pairing.with_name(OK)).await?;
    slot.store(peer.key)?;
    Ok(None)
}

async fn receive_usb_consent<T>(s: &mut Session<T>, slot: &Slot<'_>) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    // An early command or a disconnected desktop ends the attempt without local consent.
    let allowed = tokio::select! {
        result = s.read_u8() => {
            result?;
            return Err(denied("desktop answered before the phone"));
        }
        allow = slot.decision() => allow,
    };
    if !allowed {
        let _ = send(s, &[DENIED]).await;
        return Err(denied("code declined on the phone"));
    }
    send(s, &[DISPLAY]).await?;
    if s.read_u8().await? != OK {
        return Err(denied("pairing declined on the desktop"));
    }
    Ok(())
}

/// Phone side: serves the tunnel of `session` (see [`crate::serve`]) until it ends, the user turns
/// the relay off ([`Pairing::leave`]) or its computer is removed from `pairing`. The last two drop
/// every stream at once and tell the computer.
pub async fn serve<T>(session: Session<T>, cfg: crate::Config, pairing: &Pairing) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    serve_until(session, cfg, pairing, std::future::pending()).await
}

/// [`serve`], which `leave` ends too, as [`Pairing::leave`] does.
pub async fn serve_until<T>(
    session: Session<T>,
    cfg: crate::Config,
    pairing: &Pairing,
    leave: impl std::future::Future<Output = ()>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Some(key) = session.peer_key() else {
        return Err(denied("session without a peer key"));
    };
    let cfg = crate::Config {
        steady: std::sync::Arc::new(crate::steady::Steady::new(Some(key))),
        ..cfg
    };
    let (steady, net) = (cfg.steady.clone(), cfg.net.clone());
    let _end = steady.until_dropped(&net);
    let _online = net.join(key);
    let mut left = pairing.left.subscribe();
    let leave = async {
        tokio::select! {
            _ = left.wait_for(|left| *left) => {}
            () = pairing.unpaired(&key) => {}
            () = leave => {}
        }
    };
    let ended = crate::serve_until(session, cfg, leave).await;
    if !pairing.knows(&key) {
        return Err(denied("computer was unpaired"));
    }
    ended
}

/// Computer side: runs the handshake with a phone whose key is in `phones` and returns the
/// session for yamux. Any other phone is refused before this computer's key is sent.
pub async fn connect<T>(io: T, key: &StaticKey, phones: &[[u8; KEY_LEN]]) -> io::Result<Session<T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut s, _) = noise::connect(io, key, |k| phones.contains(k))
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => denied("the phone is not paired with this computer"),
            _ => e,
        })?;
    match status(&mut s).await? {
        OK => Ok(s),
        PAIR => Err(denied(
            "the phone does not know this computer; run kite pair",
        )),
        _ => Err(denied("the phone refused this computer")),
    }
}

/// Whether a relay is reachable and has a pending request to pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneAvailability {
    Ready,
    PairRequested,
    Paired,
    ConnectRequested,
}

/// Checks for a live relay before pairing or opening a tunnel. This is discovery only.
/// A positive reply does not authenticate the phone or grant it permission to connect.
pub async fn probe<T>(io: T) -> io::Result<PhoneAvailability>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    probe_on(io, &StaticKey::generate()?, &[]).await
}

/// A phone that proved its key, and what its user calls it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phone {
    pub key: [u8; KEY_LEN],
    pub name: Option<String>,
}

/// The phone's name after an answer, if it sends one.
async fn read_name<T: AsyncRead + Unpin>(s: &mut Session<T>) -> Option<String> {
    let read = async {
        let mut name = vec![0; s.read_u8().await?.into()];
        s.read_exact(&mut name).await?;
        io::Result::Ok(name)
    };
    let name = tokio::time::timeout(NAME_TIMEOUT, read).await.ok()?.ok()?;
    clean_name(std::str::from_utf8(&name).ok()?)
}

/// A name that is safe to show: on one line, in its own direction, and not too long. None if nothing is left.
pub fn clean_name(name: &str) -> Option<String> {
    let hidden = |c: char| matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}');
    let mut clean = String::new();
    for c in name
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !hidden(*c))
    {
        if clean.len() + c.len_utf8() > MAX_NAME {
            break;
        }
        clean.push(c);
    }
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

/// Polls a pinned phone using this computer's stored key. Also says which pinned phone answered.
/// `takes_requests`: whether this computer follows a phone that asks it to connect. The phone does
/// not offer Connect otherwise.
pub async fn probe_with_key<T>(
    io: T,
    key: &StaticKey,
    phones: &[[u8; KEY_LEN]],
    takes_requests: bool,
) -> io::Result<(PhoneAvailability, Phone)>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    if phones.is_empty() {
        return Err(denied("no pinned phone for discovery"));
    }
    probe_peer(io, key, phones, takes_requests).await
}

async fn probe_on<T>(
    io: T,
    key: &StaticKey,
    phones: &[[u8; KEY_LEN]],
) -> io::Result<PhoneAvailability>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    probe_peer(io, key, phones, true)
        .await
        .map(|(reply, _)| reply)
}

async fn probe_peer<T>(
    io: T,
    key: &StaticKey,
    phones: &[[u8; KEY_LEN]],
    takes_requests: bool,
) -> io::Result<(PhoneAvailability, Phone)>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut s, peer) = noise::connect_probe(io, key, phones).await?;
    let reply = match status(&mut s).await? {
        PROBE_READY => PhoneAvailability::Ready,
        PROBE_PAIR_REQUESTED => PhoneAvailability::PairRequested,
        PROBE_PAIRED if !phones.is_empty() => PhoneAvailability::Paired,
        PROBE_CONNECT_REQUESTED if !phones.is_empty() => PhoneAvailability::ConnectRequested,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid discovery reply",
            ))
        }
    };
    if !takes_requests {
        // A phone from before this has hung up already.
        let _ = send(&mut s, &[NO_REQUESTS]).await;
    }
    let name = match reply {
        PhoneAvailability::Paired | PhoneAvailability::ConnectRequested => read_name(&mut s).await,
        PhoneAvailability::Ready | PhoneAvailability::PairRequested => None,
    };
    let key = peer.key;
    Ok((reply, Phone { key, name }))
}

/// Computer side of a pairing, waiting for the user to type the code the phone shows.
pub struct PairAttempt<T> {
    session: Session<T>,
    phone: [u8; KEY_LEN],
    code: u32,
    display_id: Option<u64>,
    /// Display mode: the phone reported that its user typed the matching code.
    accepted: bool,
}

impl<T> std::fmt::Debug for PairAttempt<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairAttempt(..)")
    }
}

/// Computer side: starts pairing with whatever phone answers. Its key is trusted only once
/// [`PairAttempt::finish`] has matched the code.
pub async fn start<T>(io: T, key: &StaticKey) -> io::Result<PairAttempt<T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    start_on(io, key, false).await
}

pub async fn start_usb_display<T>(io: T, key: &StaticKey) -> io::Result<PairAttempt<T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    start_on(io, key, true).await
}

async fn start_on<T>(io: T, key: &StaticKey, usb_display: bool) -> io::Result<PairAttempt<T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut s, peer) = if usb_display {
        noise::connect_usb_pairing(io, key).await?
    } else {
        noise::connect(io, key, |_| true).await?
    };
    let display = match status(&mut s).await? {
        PAIR => false,
        DISPLAY if usb_display => true,
        USB_FOREGROUND_REQUIRED if usb_display => return Err(denied(
            "On Android, open Kite and tap the kite if it is not sharing. Keep Kite open, then try pairing again",
        )),
        USB_BUSY if usb_display => return Err(denied(
            "Another pairing is in progress. Close it or wait for it to expire, then try pairing again",
        )),
        USB_LOCKED if usb_display => return Err(denied(
            "Too many pairing attempts. Wait one minute, then try pairing again",
        )),
        // Android over WiFi, or an iPhone: neither takes a computer before its user opens pairing.
        DENIED if usb_display => return Err(denied(
            "The phone is not ready to pair. On Android pick WiFi, in the first steps or in Settings under Add another computer. On iPhone tap Pair a computer. Then try again",
        )),
        OK => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the phone already knows this computer; remove it on the phone to pair again",
            ))
        }
        _ => {
            return Err(denied(
                "the phone refused pairing: open pairing in the app, or wait if it is locked",
            ))
        }
    };
    let mut commitment = [0u8; 32];
    step(STEP_TIMEOUT, s.read_exact(&mut commitment)).await?;
    let mine = random()?;
    send(&mut s, &mine).await?;
    let mut theirs = [0u8; 32];
    step(STEP_TIMEOUT, s.read_exact(&mut theirs)).await?;
    if !bool::from(commit(&theirs)?.ct_eq(&commitment)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the phone broke the pairing protocol",
        ));
    }
    let code = code(&peer.hash, &mine, &theirs)?;
    Ok(PairAttempt {
        session: s,
        phone: peer.key,
        code,
        display_id: display.then(|| {
            u64::from_be_bytes([
                mine[0], mine[1], mine[2], mine[3], mine[4], mine[5], mine[6], mine[7],
            ])
        }),
        accepted: false,
    })
}

impl<T: AsyncRead + AsyncWrite + Unpin> PairAttempt<T> {
    pub fn displayed_code(&self) -> Option<(u64, String)> {
        self.display_id.map(|id| (id, format!("{:06}", self.code)))
    }

    pub fn display_id(&self) -> Option<u64> {
        self.display_id
    }

    /// Gives the pairing up; the stream is for the caller to close.
    pub fn into_io(self) -> T {
        self.session.into_io()
    }

    /// Display mode: waits until `deadline` for the phone to report that its user typed the code,
    /// and returns the phone's key to show as a fingerprint. Nothing is trusted yet: whatever
    /// answered the dial (a rogue host on the LAN, a process on the adb port, an app holding the
    /// phone's socket) can work out the code and report a match at once, so only a person who
    /// sees the phone say Code accepted may go on to [`PairAttempt::confirm_display_with_io`].
    pub async fn phone_accepted(&mut self, deadline: Instant) -> io::Result<[u8; KEY_LEN]> {
        if self.display_id.is_none() || self.accepted {
            return Err(denied("wrong pairing mode"));
        }
        // The whole code lifetime, not one step: the user is typing on the phone meanwhile.
        let mut answer = [0u8; 1];
        tokio::time::timeout_at(deadline, self.session.read_exact(&mut answer))
            .await
            .map_err(|_| denied("The code expired. Try pairing again"))??;
        if answer[0] != DISPLAY {
            return Err(denied("The phone declined pairing. Try pairing again"));
        }
        self.accepted = true;
        Ok(self.phone)
    }

    /// Display mode: call only after the user on this computer confirmed that the phone shows
    /// Paired. Has the phone store this computer and returns the phone's key to store on this
    /// side, with the stream for the caller to close.
    pub async fn confirm_display_with_io(mut self) -> io::Result<(Phone, T)> {
        if !self.accepted {
            return Err(denied("the phone has not accepted the code"));
        }
        send(&mut self.session, &[OK]).await?;
        if status(&mut self.session).await? != OK {
            return Err(denied("Pairing ended on the phone. Try pairing again"));
        }
        let name = read_name(&mut self.session).await;
        let key = self.phone;
        Ok((Phone { key, name }, self.session.into_io()))
    }

    /// Checks `typed` against this side's code and, if it matches, has the phone store this
    /// computer. Returns the phone's key to store on this side.
    pub async fn finish(mut self, typed: &str) -> io::Result<Phone> {
        if self.display_id.is_some() {
            return Err(denied("wrong pairing mode"));
        }
        let typed = parse_code(typed)?;
        if !bool::from(typed.ct_eq(&self.code.to_be_bytes())) {
            // Dropping the session counts as a failed attempt on the phone.
            return Err(denied(
                "the code does not match; if it was typed right, something between this \
                 computer and the phone is intercepting the link",
            ));
        }
        send(&mut self.session, &typed).await?;
        match status(&mut self.session).await? {
            OK => Ok(Phone {
                key: self.phone,
                name: read_name(&mut self.session).await,
            }),
            _ => Err(denied("the phone refused the code")),
        }
    }
}

fn parse_code(typed: &str) -> io::Result<[u8; 4]> {
    let typed = typed.trim();
    match typed.parse::<u32>() {
        Ok(n) if typed.len() == 6 && typed.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(n.to_be_bytes())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the code is 6 digits",
        )),
    }
}

async fn status<T: AsyncRead + Unpin>(s: &mut Session<T>) -> io::Result<u8> {
    let mut b = [0u8; 1];
    step(STEP_TIMEOUT, s.read_exact(&mut b)).await?;
    Ok(b[0])
}

/// A peer that stops reading must not hold the pairing slot past its expiry.
async fn send<T: AsyncWrite + Unpin>(s: &mut Session<T>, msg: &[u8]) -> io::Result<()> {
    step(STEP_TIMEOUT, async {
        s.write_all(msg).await?;
        s.flush().await
    })
    .await
}

async fn step<R>(
    limit: Duration,
    f: impl std::future::Future<Output = io::Result<R>>,
) -> io::Result<R> {
    tokio::time::timeout(limit, f)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "pairing timed out"))?
}

fn denied(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

fn blake2s(parts: &[&[u8]]) -> io::Result<[u8; 32]> {
    let mut h = DefaultResolver
        .resolve_hash(&HashChoice::Blake2s)
        .ok_or_else(|| io::Error::other("no BLAKE2s"))?;
    for p in parts {
        h.input(p);
    }
    let mut out = [0u8; 32];
    h.result(&mut out);
    Ok(out)
}

fn commit(nonce: &[u8; 32]) -> io::Result<[u8; 32]> {
    blake2s(&[b"kite pairing commit", nonce])
}

/// The 6-digit code. The modulo bias over 2^32 is under 0.03 %.
fn code(hash: &[u8; 32], computer: &[u8; 32], phone: &[u8; 32]) -> io::Result<u32> {
    let h = blake2s(&[b"kite pairing code", hash, computer, phone])?;
    Ok(u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000)
}

fn random() -> io::Result<[u8; 32]> {
    let mut rng = DefaultResolver
        .resolve_rng()
        .ok_or_else(|| io::Error::other("no RNG"))?;
    let mut out = [0u8; 32];
    rng.try_fill_bytes(&mut out)
        .map_err(|e| io::Error::other(format!("RNG: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{duplex, DuplexStream};

    fn opened() -> Arc<Pairing> {
        let pairing = Arc::new(Pairing::new(Vec::new()));
        pairing.open();
        pairing
    }

    fn key() -> Arc<StaticKey> {
        Arc::new(StaticKey::generate().unwrap())
    }

    /// Plays the user: allows the computer the phone asks about and returns the code it shows.
    async fn allow(pairing: &Pairing) -> String {
        let key = loop {
            if let Some(key) = pairing.request() {
                break key;
            }
            tokio::task::yield_now().await;
        };
        pairing.answer(&key, true);
        loop {
            if let Some(code) = pairing.pairing_code() {
                return code;
            }
            tokio::task::yield_now().await;
        }
    }

    /// Starts the phone side of one connection in a task.
    fn phone(
        pairing: &Arc<Pairing>,
        key: &Arc<StaticKey>,
    ) -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>) {
        let (a, b) = duplex(4096);
        let (pairing, key) = (pairing.clone(), key.clone());
        let task = tokio::spawn(async move { accept(b, &key, &pairing).await.map(drop) });
        (a, task)
    }

    #[tokio::test(start_paused = true)]
    async fn android_usb_reports_the_phone_request_without_taking_the_pairing_slot() {
        let pairing = Pairing::new(vec![]);
        let phone = key();
        for available in [
            PhoneAvailability::Ready,
            PhoneAvailability::PairRequested,
            PhoneAvailability::Ready,
        ] {
            let (desktop, android) = duplex(4096);
            let (reply, tunnel) = tokio::join!(
                probe(desktop),
                accept_android_usb(android, &phone, &pairing)
            );
            assert_eq!(reply.unwrap(), available);
            assert!(tunnel.unwrap().is_none());
            assert!(pairing.usb_request().is_none());
            {
                let state = pairing.lock();
                assert!(state.pending.is_none());
                assert_eq!(state.failures, 0);
            }
            if available == PhoneAvailability::PairRequested {
                tokio::time::advance(CODE_LIFETIME).await;
            } else {
                pairing.open();
            }
        }
    }

    #[tokio::test]
    async fn discovering_a_relay_without_probe_support_does_not_start_pairing() {
        let key = key();
        let (desktop, old_relay) = duplex(4096);
        let (reply, accepted) = tokio::join!(probe(desktop), noise::accept(old_relay, &key));
        assert_eq!(reply.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(accepted.is_err());
    }

    #[tokio::test]
    async fn a_phone_connect_request_is_visible_only_to_the_paired_computer() {
        let phone = key();
        let paired = key();
        let stranger = key();
        let public_phone = [phone.public().unwrap()];
        let pairing = Pairing::new(vec![paired.public().unwrap()]);
        assert!(!pairing.request_connect());

        let discover = |computer, trusted| {
            let pairing = &pairing;
            let phone = &phone;
            async move {
                let (desktop, android) = duplex(4096);
                let (result, accepted) = tokio::join!(
                    probe_on(desktop, computer, trusted),
                    accept_android_usb(android, phone, pairing),
                );
                assert!(accepted.unwrap().is_none());
                result.unwrap()
            }
        };
        assert_eq!(
            discover(&paired, &public_phone).await,
            PhoneAvailability::Paired
        );
        assert_eq!(pairing.discovery(), Some(true));
        assert!(pairing.request_connect());
        assert_eq!(discover(&stranger, &[]).await, PhoneAvailability::Ready);
        assert_eq!(
            discover(&paired, &public_phone).await,
            PhoneAvailability::ConnectRequested
        );

        let (desktop, android) = duplex(4096);
        let (connected, accepted) = tokio::join!(
            connect(desktop, &paired, &public_phone),
            accept_android(android, &phone, &pairing),
        );
        assert!(connected.is_ok());
        assert!(accepted.unwrap().is_some());
        assert_eq!(
            discover(&paired, &public_phone).await,
            PhoneAvailability::Paired
        );
    }

    #[tokio::test]
    async fn android_wifi_displays_a_code_only_when_pairing_is_open() {
        let pairing = Pairing::new(vec![]);
        let phone = key();
        let computer = key();
        pairing.set_usb_foreground(true);
        let (desktop, android) = duplex(4096);
        let (result, accepted) = tokio::join!(
            start_usb_display(desktop, &computer),
            accept_android(android, &phone, &pairing),
        );
        assert!(result.is_err());
        assert!(accepted.is_err());
        assert!(pairing.usb_request().is_none());
        pairing.open();
        let (desktop, android) = duplex(4096);
        let request = async {
            let attempt = start_usb_display(desktop, &computer).await.unwrap();
            assert!(attempt.displayed_code().is_some());
        };
        let ((), _) = tokio::join!(request, accept_android(android, &phone, &pairing));
        assert!(pairing.peers().is_empty());
    }

    #[tokio::test]
    async fn a_computer_that_forgot_the_phone_pairs_again_over_wifi() {
        let (phone, computer, stranger) = (key(), key(), key());
        let known = computer.public().unwrap();
        let pairing = Pairing::new(vec![known]);
        // Not while Kite is not on the phone's screen, and never a computer the phone does not know.
        for (who, in_front) in [(&computer, false), (&stranger, true)] {
            pairing.set_usb_foreground(in_front);
            let (desktop, android) = duplex(4096);
            let (attempt, _) = tokio::join!(
                start_usb_display(desktop, who),
                accept_android(android, &phone, &pairing),
            );
            assert!(attempt.is_err());
        }
        assert!(pairing.usb_request().is_none());

        let (desktop, android) = duplex(4096);
        let user = async {
            let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
            let (_, code) = attempt.displayed_code().unwrap();
            let (id, who, _) = loop {
                if let Some(request) = pairing.usb_request() {
                    break request;
                }
                tokio::task::yield_now().await;
            };
            assert_eq!(who, known);
            assert!(!pairing.request_is_usb());
            // The code counts as for a new computer.
            assert_eq!(pairing.answer_usb(id, Some("000000x")), Some(false));
            assert_eq!(pairing.answer_usb(id, Some(&code)), Some(true));
            let deadline = Instant::now() + CODE_LIFETIME;
            attempt.phone_accepted(deadline).await.unwrap();
            attempt.confirm_display_with_io().await.unwrap().0.key
        };
        let (phones_key, accepted) = tokio::join!(user, accept_android(android, &phone, &pairing));
        assert!(accepted.unwrap().is_none());
        assert_eq!(phones_key, phone.public().unwrap());
        assert_eq!(pairing.peers(), [known]);
    }

    #[tokio::test]
    async fn android_usb_pairs_only_after_the_phone_accepts_the_displayed_code() {
        let pairing = Arc::new(Pairing::new(vec![]));
        pairing.set_usb_foreground(true);
        let phone = key();
        let computer = key();
        let (desktop, android) = duplex(4096);
        let task = {
            let pairing = pairing.clone();
            let phone = phone.clone();
            tokio::spawn(async move { accept_android_usb(android, &phone, &pairing).await })
        };
        let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
        let (_, code) = attempt.displayed_code().unwrap();
        let (id, peer, verified) = pairing.usb_request().unwrap();
        assert_eq!(peer, computer.public().unwrap());
        assert!(!verified);
        assert!(pairing.peers().is_empty());
        assert_eq!(pairing.answer_usb(id, Some(&code)), Some(true));
        let accepted = attempt
            .phone_accepted(Instant::now() + CODE_LIFETIME)
            .await
            .unwrap();
        assert_eq!(accepted, phone.public().unwrap());
        // The phone stores this computer only after the person at the computer clicks Done.
        assert!(pairing.peers().is_empty());
        let (Phone { key: paired, .. }, _) = attempt.confirm_display_with_io().await.unwrap();
        assert!(task.await.unwrap().unwrap().is_none());
        assert_eq!(paired, phone.public().unwrap());
        assert_eq!(pairing.peers(), vec![peer]);
    }

    #[tokio::test]
    async fn a_responder_that_reports_a_match_is_not_trusted_without_the_click() {
        let (computer, rogue) = (key(), key());
        let rogue_public = rogue.public().unwrap();
        for done in [false, true] {
            let (desktop, far) = duplex(4096);
            let rogue = rogue.clone();
            // It answers the dial instead of the phone, works out the code itself and claims at
            // once that the phone's user typed it. Returns whether the computer said OK.
            let task = tokio::spawn(async move {
                let (mut s, _) = noise::accept_on(far, &rogue, true).await?;
                let mine = random()?;
                let mut msg = [DISPLAY; 1 + 32];
                msg[1..].copy_from_slice(&commit(&mine)?);
                send(&mut s, &msg).await?;
                let mut theirs = [0u8; 32];
                s.read_exact(&mut theirs).await?;
                send(&mut s, &mine).await?;
                send(&mut s, &[DISPLAY]).await?;
                let mut next = [0u8; 1];
                let trusted = s.read(&mut next).await? == 1 && next[0] == OK;
                if trusted {
                    send(&mut s, &[OK]).await?;
                }
                io::Result::Ok(trusted)
            });
            let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
            let shown = attempt
                .phone_accepted(Instant::now() + CODE_LIFETIME)
                .await
                .unwrap();
            assert_eq!(
                shown, rogue_public,
                "the fingerprint shown is the responder's"
            );
            if done {
                // Only a person who clicks Done trusts it; on a real phone they would see no tick.
                let (Phone { key: pinned, .. }, _) =
                    attempt.confirm_display_with_io().await.unwrap();
                assert_eq!(pinned, rogue_public);
                assert!(task.await.unwrap().unwrap());
            } else {
                // Cancel, or the code expires: the attempt is dropped and nothing is sent.
                drop(attempt);
                assert!(!task.await.unwrap().unwrap_or(false));
            }
        }
    }

    #[tokio::test]
    async fn confirming_before_the_phone_accepts_is_refused() {
        let pairing = Arc::new(Pairing::new(vec![]));
        pairing.set_usb_foreground(true);
        let (phone, computer) = (key(), key());
        let (desktop, android) = duplex(4096);
        let task = {
            let (pairing, phone) = (pairing.clone(), phone.clone());
            tokio::spawn(async move { accept_android_usb(android, &phone, &pairing).await })
        };
        let attempt = start_usb_display(desktop, &computer).await.unwrap();
        let e = attempt.confirm_display_with_io().await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(task.await.unwrap().is_err());
        assert!(pairing.peers().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_computer_waits_the_whole_code_lifetime_for_the_phone() {
        let pairing = Arc::new(Pairing::new(vec![]));
        pairing.set_usb_foreground(true);
        let (phone, computer) = (key(), key());
        let (desktop, android) = duplex(4096);
        let task = {
            let (pairing, phone) = (pairing.clone(), phone.clone());
            tokio::spawn(async move { accept_android_usb(android, &phone, &pairing).await })
        };
        let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
        let deadline = Instant::now() + CODE_LIFETIME;
        let (_, code) = attempt.displayed_code().unwrap();
        // A slow user: far past the 10 s a single protocol step may take.
        let typing = async {
            tokio::time::sleep(CODE_LIFETIME - Duration::from_secs(20)).await;
            let (id, _, _) = pairing.usb_request().unwrap();
            pairing.answer_usb(id, Some(&code))
        };
        let (accepted, typed) = tokio::join!(attempt.phone_accepted(deadline), typing);
        assert_eq!(typed, Some(true));
        assert_eq!(accepted.unwrap(), phone.public().unwrap());
        attempt.confirm_display_with_io().await.unwrap();
        assert!(task.await.unwrap().unwrap().is_none());
        assert_eq!(pairing.peers(), vec![computer.public().unwrap()]);
        assert_eq!(pairing.lock().failures, 0, "a slow user burnt a try");

        // Past the lifetime the computer gives up, and that costs one try, not several.
        pairing.lock().peers.clear();
        let (desktop, android) = duplex(4096);
        let task = {
            let (pairing, phone) = (pairing.clone(), phone.clone());
            tokio::spawn(async move { accept_android_usb(android, &phone, &pairing).await })
        };
        let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
        let e = attempt
            .phone_accepted(Instant::now() + CODE_LIFETIME)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        drop(attempt);
        assert!(task.await.unwrap().is_err());
        assert_eq!(pairing.lock().failures, 1);
        assert!(pairing.peers().is_empty());
    }

    #[tokio::test]
    async fn a_connect_request_goes_only_to_a_computer_on_usb() {
        let (phone, computer) = (key(), key());
        let pinned = [phone.public().unwrap()];
        let pairing = Pairing::new(vec![computer.public().unwrap()]);
        let (desktop, android) = duplex(4096);
        let (reply, accepted) = tokio::join!(
            probe_on(desktop, &computer, &pinned),
            accept_android(android, &phone, &pairing),
        );
        assert_eq!(reply.unwrap(), PhoneAvailability::Paired);
        assert!(accepted.unwrap().is_none());
        // Seen over WiFi only: the phone has no computer to ask, but knows one is there.
        assert_eq!(pairing.discovery(), Some(false));
        assert!(pairing.paired_nearby());
        assert!(!pairing.request_connect());

        let (desktop, android) = duplex(4096);
        let (reply, _) = tokio::join!(
            probe_on(desktop, &computer, &pinned),
            accept_android_usb(android, &phone, &pairing),
        );
        assert_eq!(reply.unwrap(), PhoneAvailability::Paired);
        assert!(pairing.request_connect());
        // A WiFi probe of the same computer is not told about the request.
        let (desktop, android) = duplex(4096);
        let (reply, _) = tokio::join!(
            probe_on(desktop, &computer, &pinned),
            accept_android(android, &phone, &pairing),
        );
        assert_eq!(reply.unwrap(), PhoneAvailability::Paired);
        let (desktop, android) = duplex(4096);
        let (reply, _) = tokio::join!(
            probe_on(desktop, &computer, &pinned),
            accept_android_usb(android, &phone, &pairing),
        );
        assert_eq!(reply.unwrap(), PhoneAvailability::ConnectRequested);
        // Unplugged: there is nobody to ask, and the request is not kept for the next cable.
        pairing.unplugged();
        assert_eq!(pairing.discovery(), None);
        assert!(!pairing.paired_nearby() && !pairing.request_connect());
        let (desktop, android) = duplex(4096);
        let (reply, _) = tokio::join!(
            probe_on(desktop, &computer, &pinned),
            accept_android_usb(android, &phone, &pairing),
        );
        assert_eq!(reply.unwrap(), PhoneAvailability::Paired);
    }

    #[tokio::test]
    async fn a_computer_that_follows_no_requests_is_not_asked() {
        let (phone, computer) = (key(), key());
        let pinned = [phone.public().unwrap()];
        let pairing = Pairing::new(vec![computer.public().unwrap()]);
        // Its user turns that off, and on again.
        for takes in [true, false, true] {
            let (desktop, android) = duplex(4096);
            let (reply, accepted) = tokio::join!(
                probe_with_key(desktop, &computer, &pinned, takes),
                accept_android_usb(android, &phone, &pairing),
            );
            reply.unwrap();
            assert!(accepted.unwrap().is_none());
            assert_eq!(pairing.discovery(), Some(true));
            assert_eq!(pairing.takes_requests(), takes);
            assert_eq!(pairing.request_connect(), takes);
        }
    }

    #[tokio::test]
    async fn a_probe_with_the_stored_key_names_the_phone_that_answered() {
        let (phone, computer, other) = (key(), key(), key());
        let pinned = [other.public().unwrap(), phone.public().unwrap()];
        let pairing = Pairing::new(vec![computer.public().unwrap()]);
        let (desktop, android) = duplex(4096);
        let (reply, _) = tokio::join!(
            probe_with_key(desktop, &computer, &pinned, true),
            accept_android_usb(android, &phone, &pairing),
        );
        assert_eq!(
            reply.unwrap(),
            (
                PhoneAvailability::Paired,
                Phone {
                    key: phone.public().unwrap(),
                    name: None
                }
            )
        );
    }

    #[tokio::test]
    async fn only_a_paired_computer_hears_the_phones_name() {
        let (phone, computer, stranger) = (key(), key(), key());
        let pinned = [phone.public().unwrap()];
        let pairing = Pairing::new(vec![computer.public().unwrap()]);
        pairing.set_name("Sara\u{2019}s \u{202e}S22\n");
        for (who, usb, name) in [
            (&computer, true, Some("Sara\u{2019}s S22")),
            (&computer, false, Some("Sara\u{2019}s S22")),
            (&stranger, false, None),
        ] {
            let (desktop, android) = duplex(4096);
            let accept = async {
                if usb {
                    accept_android_usb(android, &phone, &pairing).await
                } else {
                    accept_android(android, &phone, &pairing).await
                }
            };
            let (reply, _) = tokio::join!(probe_with_key(desktop, who, &pinned, true), accept);
            assert_eq!(reply.unwrap().1.name.as_deref(), name);
        }
        // And the one that pairs, with the answer to its code.
        pairing.open();
        pairing.set_usb_foreground(true);
        let (desktop, android) = duplex(4096);
        let pair = async {
            let mut attempt = start_usb_display(desktop, &stranger).await.unwrap();
            let (_, code) = attempt.displayed_code().unwrap();
            let (id, ..) = loop {
                if let Some(request) = pairing.usb_request() {
                    break request;
                }
                tokio::task::yield_now().await;
            };
            pairing.answer_usb(id, Some(&code));
            let deadline = Instant::now() + CODE_LIFETIME;
            attempt.phone_accepted(deadline).await.unwrap();
            attempt.confirm_display_with_io().await.unwrap().0
        };
        let (paired, _) = tokio::join!(pair, accept_android(android, &phone, &pairing));
        assert_eq!(paired.name.as_deref(), Some("Sara\u{2019}s S22"));
    }

    #[test]
    fn names_are_made_safe_to_show() {
        assert_eq!(clean_name(" Galaxy S22 ").as_deref(), Some("Galaxy S22"));
        for nothing in ["", " \t\n", "\u{200f}\u{202e}", "\u{61c}\u{ad}\u{e0041}"] {
            assert_eq!(clean_name(nothing), None);
        }
        // Cut between characters, not in one.
        let long = clean_name(&"\u{67e}".repeat(100)).unwrap();
        assert_eq!((long.len(), long.chars().count()), (MAX_NAME, MAX_NAME / 2));
    }

    #[tokio::test]
    async fn android_usb_declines_pairing_when_kite_is_in_the_background() {
        let pairing = Arc::new(Pairing::new(vec![]));
        let phone = key();
        let computer = key();
        let (desktop, android) = duplex(4096);
        let (attempt, accepted) = tokio::join!(
            start_usb_display(desktop, &computer),
            accept_android_usb(android, &phone, &pairing),
        );
        assert!(attempt.is_err());
        assert!(accepted.is_err());
        assert!(pairing.usb_request().is_none());
        assert!(pairing.peers().is_empty());
    }

    #[tokio::test]
    async fn android_usb_discards_failed_and_abandoned_attempts() {
        enum Answer {
            WrongCode,
            Cancel,
            Disconnect,
        }

        let pairing = Pairing::new(vec![]);
        pairing.set_usb_foreground(true);
        let phone = key();
        let computer = key();

        for answer in [Answer::WrongCode, Answer::Cancel, Answer::Disconnect] {
            let (desktop, android) = duplex(4096);
            let enter_code = async {
                let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
                let (_, code) = attempt.displayed_code().unwrap();
                let (id, _, verified) = pairing.usb_request().unwrap();
                assert!(!verified);
                let typed = match answer {
                    Answer::WrongCode => Some(if code == "000000" { "000001" } else { "000000" }),
                    Answer::Cancel => None,
                    Answer::Disconnect => return,
                };
                assert_eq!(pairing.answer_usb(id, typed), Some(false));
                if typed.is_some() {
                    assert!(pairing.usb_request().is_some());
                    assert_eq!(pairing.answer_usb(id, typed), Some(false));
                    assert!(pairing.usb_request().is_some());
                    assert_eq!(pairing.answer_usb(id, typed), Some(false));
                    assert!(pairing.usb_request().is_none());
                }
                assert!(attempt
                    .phone_accepted(Instant::now() + CODE_LIFETIME)
                    .await
                    .is_err());
            };
            let ((), accepted) =
                tokio::join!(enter_code, accept_android_usb(android, &phone, &pairing));
            assert!(accepted.is_err());
            assert!(pairing.usb_request().is_none());
            assert!(pairing.peers().is_empty());
        }
    }

    #[tokio::test]
    async fn pairs_then_connects_and_refuses_strangers() {
        let (pairing, pk, ck) = (opened(), key(), key());
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &ck).await.unwrap();
        let code = allow(&pairing).await;
        let phone_key = attempt.finish(&code).await.unwrap().key;
        task.await.unwrap().unwrap();
        assert_eq!(phone_key, pk.public().unwrap());
        assert_eq!(pairing.peers(), vec![ck.public().unwrap()]);
        assert_eq!(pairing.pairing_code(), None);

        // The paired computer connects to the pinned phone.
        let (io, task) = phone(&pairing, &pk);
        connect(io, &ck, &[phone_key]).await.unwrap();
        task.await.unwrap().unwrap();

        // Another phone key is refused before the computer reveals its own.
        let (io, task) = phone(&pairing, &pk);
        let e = connect(io, &ck, &[key().public().unwrap()])
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(task.await.unwrap().is_err());

        // A stranger may neither pair nor connect once a computer is paired.
        let stranger = key();
        let (io, task) = phone(&pairing, &pk);
        let e = start(io, &stranger).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(task.await.unwrap().is_err());
        let (io, task) = phone(&pairing, &pk);
        let error = connect(io, &stranger, &[phone_key]).await.unwrap_err();
        assert_eq!(error.to_string(), "the phone refused this computer");
        assert!(task.await.unwrap().is_err());
        assert_eq!(pairing.peers().len(), 1);

        // Opening pairing in the app lets one more in.
        pairing.open();
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &stranger).await.unwrap();
        attempt.finish(&allow(&pairing).await).await.unwrap();
        task.await.unwrap().unwrap();
        let (io, task) = phone(&pairing, &pk);
        connect(io, &stranger, &[phone_key]).await.unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(pairing.peers().len(), 2);
        assert!(pairing.remove(&stranger.public().unwrap()));
        assert_eq!(pairing.peers(), vec![ck.public().unwrap()]);
    }

    #[tokio::test]
    async fn removing_a_computer_ends_only_its_tunnels() {
        let (pk, a, b) = (key(), key(), key());
        let (pa, pb) = (a.public().unwrap(), b.public().unwrap());
        let pairing = Arc::new(Pairing::new(vec![pa, pb]));
        let mut tunnels = Vec::new();
        for ck in [&a, &b] {
            let (near, far) = duplex(64 * 1024);
            let (key, p) = (pk.clone(), pairing.clone());
            let task = tokio::spawn(async move {
                let s = accept(far, &key, &p).await?.expect("paired tunnel");
                serve(s, crate::Config::default(), &p).await
            });
            let session = connect(near, ck, &[pk.public().unwrap()]).await.unwrap();
            tunnels.push((task, session));
        }
        assert!(pairing.remove(&pa));
        let (task_a, _a) = tunnels.remove(0);
        let e = tokio::time::timeout(Duration::from_secs(5), task_a)
            .await
            .expect("tunnel of the removed computer is still up")
            .unwrap()
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let (task_b, _b) = &mut tunnels[0];
        assert!(tokio::time::timeout(Duration::from_millis(200), task_b)
            .await
            .is_err());

        // The removed key is refused like any stranger.
        let (io, task) = phone(&pairing, &pk);
        assert!(connect(io, &a, &[pk.public().unwrap()]).await.is_err());
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn man_in_the_middle_gets_a_different_code() {
        // The attacker answers the computer as a phone and pairs with the real phone itself.
        let (real, attacker) = (opened(), opened());
        let (pk, mk, ck) = (key(), key(), key());
        let (to_phone, phone_task) = phone(&real, &pk);
        let (to_attacker, attacker_task) = phone(&attacker, &mk);
        let _attacker_to_phone = start(to_phone, &mk).await.unwrap();
        let computer = start(to_attacker, &ck).await.unwrap();

        // The user types what the real phone shows; the two handshakes differ, so do the codes.
        let shown = allow(&real).await;
        assert_ne!(shown, allow(&attacker).await);
        let e = computer.finish(&shown).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(attacker_task.await.unwrap().is_err());
        assert!(attacker.peers().is_empty());
        drop(_attacker_to_phone);
        assert!(phone_task.await.unwrap().is_err());
        assert!(real.peers().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn code_expires_after_two_minutes() {
        let (pairing, pk, ck) = (opened(), key(), key());
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &ck).await.unwrap();
        let code = allow(&pairing).await;
        tokio::time::sleep(CODE_LIFETIME + Duration::from_secs(1)).await;
        assert_eq!(pairing.pairing_code(), None);
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(attempt.finish(&code).await.is_err());
        assert!(pairing.peers().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn five_failures_lock_pairing_for_a_minute() {
        let (pairing, pk, ck) = (opened(), key(), key());
        for _ in 0..MAX_FAILURES {
            let (io, task) = phone(&pairing, &pk);
            let attempt = start(io, &ck).await.unwrap();
            let shown: u32 = allow(&pairing).await.parse().unwrap();
            let wrong = format!("{:06}", (shown + 1) % 1_000_000);
            assert!(attempt.finish(&wrong).await.is_err());
            assert!(task.await.unwrap().is_err());
        }
        let (io, task) = phone(&pairing, &pk);
        let e = start(io, &ck).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(task.await.unwrap().is_err());

        tokio::time::sleep(LOCKOUT).await;
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &ck).await.unwrap();
        attempt.finish(&allow(&pairing).await).await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_code_stays_hidden_until_the_user_allows() {
        let (pairing, pk, ck) = (opened(), key(), key());
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &ck).await.unwrap();
        // The computer can work out the code itself and sends it at once.
        let early = format!("{:06}", attempt.code);
        let finish = tokio::spawn(async move { attempt.finish(&early).await });
        while pairing.request().is_none() {
            tokio::task::yield_now().await;
        }
        let asked = ck.public().unwrap();
        assert_eq!(pairing.request(), Some(asked));
        assert_eq!(pairing.pairing_code(), None);
        assert!(pairing.peers().is_empty());

        // An answer about another computer changes nothing.
        pairing.answer(&[9; KEY_LEN], true);
        assert_eq!(pairing.request(), Some(asked));
        pairing.answer(&asked, true);
        finish.await.unwrap().unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(pairing.peers(), vec![ck.public().unwrap()]);
        assert_eq!(pairing.request(), None);
    }

    #[tokio::test]
    async fn declining_ends_the_pairing() {
        let (pairing, pk, ck) = (opened(), key(), key());
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &ck).await.unwrap();
        let early = format!("{:06}", attempt.code);
        let finish = tokio::spawn(async move { attempt.finish(&early).await });
        while pairing.request().is_none() {
            tokio::task::yield_now().await;
        }
        let asked = ck.public().unwrap();
        pairing.answer(&asked, false);
        pairing.answer(&asked, true); // the first answer stands
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            finish.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(pairing.peers().is_empty());
        assert_eq!(pairing.pairing_code(), None);
        assert_eq!(pairing.request(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_request_expires() {
        let (pairing, pk, ck) = (opened(), key(), key());
        let (io, task) = phone(&pairing, &pk);
        let _attempt = start(io, &ck).await.unwrap();
        while pairing.request().is_none() {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(CODE_LIFETIME + Duration::from_secs(1)).await;
        assert_eq!(pairing.request(), None);
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        pairing.answer(&ck.public().unwrap(), true); // nothing is waiting
        assert!(pairing.peers().is_empty());
    }

    #[tokio::test]
    async fn a_computer_that_hangs_up_frees_the_slot() {
        let (pairing, pk, ck) = (opened(), key(), key());
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &ck).await.unwrap();
        while pairing.request().is_none() {
            tokio::task::yield_now().await;
        }
        drop(attempt);
        assert!(task.await.unwrap().is_err());
        assert_eq!(pairing.request(), None);
        // The slot is free again: the next attempt is asked.
        let (io, task) = phone(&pairing, &pk);
        let _attempt = start(io, &ck).await.unwrap();
        while pairing.request().is_none() {
            tokio::task::yield_now().await;
        }
        drop(task);
    }

    #[test]
    fn fingerprints_are_four_groups_and_differ_per_key() {
        let (a, b) = (
            fingerprint(&[1; KEY_LEN]).unwrap(),
            fingerprint(&[2; KEY_LEN]).unwrap(),
        );
        assert_ne!(a, b);
        assert_eq!(a.len(), 19);
        assert!(a.split(' ').all(|g| g.len() == 4
            && g.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())));
    }

    #[tokio::test(start_paused = true)]
    async fn one_pairing_at_a_time_and_only_while_open() {
        let pairing = Pairing::new(Vec::new());
        assert!(
            pairing.begin(false, false, true).is_err(),
            "pairing without open()"
        );
        pairing.open();
        let stale = pairing.begin(false, false, true).unwrap();
        assert!(
            pairing.begin(false, false, true).is_err(),
            "second pairing while one is pending"
        );

        // The first slot outlives its expiry; a later pairing must not lose its code when the
        // old slot finally drops.
        tokio::time::sleep(CODE_LIFETIME + Duration::from_secs(1)).await;
        pairing.open();
        let mut slot = pairing.begin(false, false, true).unwrap();
        slot.show(42);
        drop(stale);
        assert_eq!(pairing.pairing_code().as_deref(), Some("000042"));
        assert!(
            pairing.begin(false, false, true).is_err(),
            "slot freed by a stale drop"
        );
        slot.store([1; KEY_LEN]).unwrap();
        assert_eq!(pairing.peers(), vec![[1; KEY_LEN]]);
        assert_eq!(pairing.pairing_code(), None);
        assert!(
            pairing.begin(false, false, true).is_err(),
            "pairing stays open after success"
        );
    }

    #[tokio::test]
    async fn closed_pairing_refuses_a_new_computer() {
        let (pairing, pk) = (Arc::new(Pairing::new(Vec::new())), key());
        let (io, task) = phone(&pairing, &pk);
        let e = start(io, &key()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(task.await.unwrap().is_err());
        assert!(pairing.peers().is_empty());
    }

    #[tokio::test]
    async fn computer_refuses_a_phone_that_breaks_its_commitment() {
        let (a, b) = duplex(4096);
        let pk = key();
        tokio::spawn(async move {
            let (mut s, _) = noise::accept(b, &pk).await?;
            let mut msg = [PAIR; 33];
            msg[1..].copy_from_slice(&commit(&[1; 32])?);
            send(&mut s, &msg).await?;
            let mut theirs = [0u8; 32];
            s.read_exact(&mut theirs).await?;
            send(&mut s, &[2; 32]).await?;
            io::Result::Ok(s)
        });
        let e = start(a, &key()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn code_must_be_six_digits() {
        assert_eq!(parse_code(" 012345\n").unwrap(), 12345u32.to_be_bytes());
        for bad in [
            "",
            "12345",
            "1234567",
            "+12345",
            "12 345",
            "abcdef",
            // A non-ASCII digit that some parsers accept.
            "\u{661}23456",
        ] {
            assert!(parse_code(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_computer_that_hangs_up_before_its_half_of_the_code_costs_nothing() {
        // Auto-connect from a computer the phone forgot, while pairing is open.
        let (pairing, pk, ck) = (opened(), key(), key());
        for _ in 0..=MAX_FAILURES {
            let (io, task) = phone(&pairing, &pk);
            let e = connect(io, &ck, &[pk.public().unwrap()]).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert!(task.await.unwrap().is_err());
        }
        assert_eq!(pairing.lock().failures, 0);
        assert!(pairing.lock().locked_until.is_none());
        let (io, task) = phone(&pairing, &pk);
        let attempt = start(io, &ck).await.unwrap();
        attempt.finish(&allow(&pairing).await).await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_matched_code_survives_the_app_leaving_the_screen_and_costs_nothing() {
        let pairing = Arc::new(Pairing::new(vec![]));
        let (phone, computer) = (key(), key());
        for done in [true, false] {
            pairing.set_usb_foreground(true);
            let (desktop, android) = duplex(4096);
            let task = {
                let (pairing, phone) = (pairing.clone(), phone.clone());
                tokio::spawn(async move { accept_android_usb(android, &phone, &pairing).await })
            };
            let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
            let (_, code) = attempt.displayed_code().unwrap();
            let (id, _, _) = pairing.usb_request().unwrap();
            assert_eq!(pairing.answer_usb(id, Some(&code)), Some(true));
            pairing.set_usb_foreground(false);
            attempt
                .phone_accepted(Instant::now() + CODE_LIFETIME)
                .await
                .unwrap();
            if done {
                attempt.confirm_display_with_io().await.unwrap();
                assert!(task.await.unwrap().unwrap().is_none());
                assert_eq!(pairing.peers(), vec![computer.public().unwrap()]);
                pairing.lock().peers.clear();
            } else {
                // The person at the computer closes the window instead of clicking Done.
                drop(attempt);
                assert!(task.await.unwrap().is_err());
            }
            assert_eq!(pairing.lock().failures, 0);
        }
    }

    #[tokio::test]
    async fn leaving_the_screen_before_a_match_still_ends_the_attempt_and_costs_a_try() {
        let pairing = Arc::new(Pairing::new(vec![]));
        pairing.set_usb_foreground(true);
        let (phone, computer) = (key(), key());
        let (desktop, android) = duplex(4096);
        let task = {
            let (pairing, phone) = (pairing.clone(), phone.clone());
            tokio::spawn(async move { accept_android_usb(android, &phone, &pairing).await })
        };
        let mut attempt = start_usb_display(desktop, &computer).await.unwrap();
        assert!(pairing.usb_request().is_some());
        pairing.set_usb_foreground(false);
        assert!(pairing.usb_request().is_none());
        assert!(attempt
            .phone_accepted(Instant::now() + CODE_LIFETIME)
            .await
            .is_err());
        assert!(task.await.unwrap().is_err());
        assert_eq!(pairing.lock().failures, 1);
    }
}
