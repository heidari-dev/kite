//! Which phone on this network is meant, when its address was not given.

use crate::store::{hex, Store};
use kite_relay::noise::KEY_LEN;
use kite_relay::pair::{self, Phone, PhoneAvailability};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

/// Longest wait for one phone to say who it is.
const ASK: Duration = Duration::from_secs(3);

pub enum Nearby {
    One(SocketAddr),
    /// Several paired phones, the last used first.
    Several(Vec<(SocketAddr, Phone)>),
}

/// The phones on this network: whoever answers mDNS, or else whoever listens on the gateway's address
/// or the phone's last one. Never empty.
pub async fn candidates(mark: Option<u32>, store: &Store) -> io::Result<Vec<SocketAddr>> {
    let mut found = kite_link::mdns::discover(mark).await?;
    if found.is_empty() {
        let mut candidates: Vec<SocketAddr> = kite_link::knock::gateways()
            .into_iter()
            .map(|ip| (ip, kite_relay::wifi::PORT).into())
            .collect();
        // Asked once each: on the phone's hotspot both are the same, and it serves few strangers at once.
        candidates.extend(store.last_wifi().filter(|at| !candidates.contains(at)));
        found = kite_link::knock::knock(&candidates, mark).await;
    }
    if found.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no phone answered on this network: is Share over WiFi on, and are both on the same WiFi? \
             If the phone has a VPN on, allow local network (LAN) access in it, or use USB. \
             Or give the phone's address: --wifi ADDRESS",
        ));
    }
    Ok(found)
}

/// The phone to use: the paired one, or `want`, or the only one there.
pub async fn look(store: &Store, want: Option<[u8; KEY_LEN]>) -> io::Result<Nearby> {
    choose(candidates(None, store).await?, store, want).await
}

async fn choose(
    found: Vec<SocketAddr>,
    store: &Store,
    want: Option<[u8; KEY_LEN]>,
) -> io::Result<Nearby> {
    if let ([one], None) = (&found[..], want) {
        return Ok(Nearby::One(*one));
    }
    let mut known = store.phones()?;
    known.retain(|k| want.is_none_or(|phone| phone == *k));
    let mut asking = tokio::task::JoinSet::new();
    for at in found.iter().copied() {
        let (key, known) = (store.key()?, known.clone());
        asking.spawn(async move {
            let ask = async {
                if known.is_empty() {
                    return Err(io::ErrorKind::NotFound.into());
                }
                let stream = tokio::net::TcpStream::connect(at).await?;
                pair::probe_with_key(stream, &key, &known, true).await
            };
            let phone = tokio::time::timeout(ASK, ask).await.ok()?.ok()?.1;
            Some((at, phone))
        });
    }
    let mut paired = Vec::new();
    while let Some(answer) = asking.join_next().await {
        paired.extend(answer.map_err(io::Error::other)?);
    }
    match paired[..] {
        [(at, _)] => return Ok(Nearby::One(at)),
        [] => {}
        _ => {
            let last = store.last_phone();
            paired.sort_by_cached_key(|(_, p)| (Some(p.key) != last, p.name.clone(), p.key));
            return Ok(Nearby::Several(paired));
        }
    }
    if want.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no phone answered on this network that is the chosen one",
        ));
    }
    // None is paired. The one whose user is about to pair it is meant.
    let mut waiting = Vec::new();
    for at in &found {
        let ask = async { pair::probe(tokio::net::TcpStream::connect(at).await?).await };
        if let Ok(Ok(PhoneAvailability::PairRequested)) = tokio::time::timeout(ASK, ask).await {
            waiting.push(*at);
        }
    }
    match (&waiting[..], &found[..]) {
        ([one], _) | ([], [one]) => Ok(Nearby::One(*one)),
        _ => Err(io::Error::other(
            "several new phones are on this network: turn Share over WiFi off on all but the one to pair",
        )),
    }
}

/// How [`several`] begins. The rest names the phones and their addresses, which the log does not get.
pub const SEVERAL: &str = "several of your phones are on this network";

/// For the command line, which cannot ask.
pub fn several(phones: &[(SocketAddr, Phone)]) -> io::Error {
    let list: Vec<_> = phones
        .iter()
        .map(|(at, p)| match &p.name {
            Some(name) => format!("{name} at {at}"),
            None => format!("{} at {at}", &hex(&p.key)[..8]),
        })
        .collect();
    io::Error::other(format!(
        "{SEVERAL} ({}); pick one with --wifi ADDRESS",
        list.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kite_relay::noise::StaticKey;
    use std::sync::Arc;

    /// A phone that knows the computer with this store, or not.
    async fn phone(
        store: &Store,
        knows: bool,
        name: &str,
        open: bool,
    ) -> (SocketAddr, [u8; KEY_LEN]) {
        let key = StaticKey::generate().unwrap();
        let public = key.public().unwrap();
        let computer = store.key().unwrap().public().unwrap();
        let pairing = Arc::new(pair::Pairing::new(if knows {
            vec![computer]
        } else {
            vec![]
        }));
        pairing.set_name(name);
        if open {
            pairing.open();
        }
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = relay.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = relay.accept().await {
                let _ = pair::accept_android(stream, &key, &pairing).await;
            }
        });
        (at, public)
    }

    fn one(nearby: io::Result<Nearby>) -> SocketAddr {
        match nearby.unwrap() {
            Nearby::One(at) => at,
            Nearby::Several(_) => panic!("several"),
        }
    }

    #[tokio::test]
    async fn the_paired_phone_is_meant_and_several_are_asked_about() {
        let dir = std::env::temp_dir().join(format!("kite-nearby-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(dir.clone()).unwrap();
        let (new, _) = phone(&store, false, "New", false).await;
        let (waiting, _) = phone(&store, false, "Waiting", true).await;
        let (a, a_key) = phone(&store, true, "Galaxy A17", false).await;
        let (s, s_key) = phone(&store, true, "Galaxy S22", false).await;

        // Nothing paired yet: the phone whose user picked WiFi, or the only one.
        assert_eq!(one(choose(vec![new], &store, None).await), new);
        assert_eq!(one(choose(vec![new, waiting], &store, None).await), waiting);
        assert!(choose(vec![new, a], &store, None).await.is_err());

        store.add_phone(a_key).unwrap();
        assert_eq!(one(choose(vec![new, waiting, a, s], &store, None).await), a);
        store.add_phone(s_key).unwrap();
        for (last, order) in [(None, [a, s]), (Some(s_key), [s, a])] {
            if let Some(last) = last {
                store.save_last_phone(&last).unwrap();
            }
            let Nearby::Several(found) = choose(vec![s, new, a], &store, None).await.unwrap()
            else {
                panic!("one");
            };
            assert_eq!(found.iter().map(|(at, _)| *at).collect::<Vec<_>>(), order);
            assert!(several(&found)
                .to_string()
                .contains("Galaxy S22 at 127.0.0.1:"));
        }
        // The one that was picked, also when it is the only one there.
        assert_eq!(one(choose(vec![s, new, a], &store, Some(a_key)).await), a);
        assert!(choose(vec![s], &store, Some(a_key)).await.is_err());
        // Not one that is not paired any more.
        store.remove_phone(&hex(&a_key)).unwrap();
        assert!(choose(vec![s, a], &store, Some(a_key)).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
