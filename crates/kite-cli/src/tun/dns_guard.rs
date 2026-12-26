use nlink::netlink::nftables::{
    BaseChain, Chain, CmpOp, Expr, Family, FilterHook, MetaKey, Priority, Register, Rule,
    Transaction, Verdict, NFT_TABLE_F_OWNER,
};
use nlink::netlink::{Connection, Nftables};
use std::io;

const TABLE: &str = "kite_resolved";
const LOCKED: &str = "kite_resolved_locked";
const OWNER: &str = "Kite TUN resolver guard";
const DNS: &str = "resolver";
const ARPHRD_LOOPBACK: u16 = 772;
const EINVAL: i32 = 22;

fn matches(rule: Rule, key: MetaKey, bytes: Vec<u8>) -> Rule {
    rule.expr(Expr::Meta {
        dreg: Register::R0,
        key,
    })
    .expr(Expr::Cmp {
        sreg: Register::R0,
        op: CmpOp::Eq,
        data: bytes,
    })
}

/// Stops name lookups on every link but the loopback and tunnels: everything the user `resolver` sends, which
/// is systemd-resolved, or without one what any program sends to port 53. Routing rules cannot redirect a
/// socket that is bound to a link.
///
/// Keep the socket open for the lifetime of the TUN. Without the kill switch the kernel
/// removes an owned table when that socket closes, even on SIGKILL.
pub(super) async fn install(
    resolver: Option<u32>,
    kill_switch: bool,
) -> io::Result<Connection<Nftables>> {
    let (conn, stale) = look().await.map_err(|e| {
        if absent(&e) {
            io::Error::other(format!(
                "{e}; Full mode needs nf_tables in the kernel, Proxy mode does not"
            ))
        } else {
            io::Error::other(e)
        }
    })?;
    let (table, flags) = if kill_switch {
        (LOCKED, 0)
    } else {
        (TABLE, NFT_TABLE_F_OWNER)
    };
    let output = Chain::new(table, "out")
        .map_err(io::Error::other)?
        .family(Family::Inet)
        .base(BaseChain::filter(FilterHook::Postrouting, Priority::SrcNat));
    let dns = Chain::new(table, DNS)
        .map_err(io::Error::other)?
        .family(Family::Inet);
    let sent = || Rule::new(table, "out").family(Family::Inet);
    let lookups = match resolver {
        Some(uid) => vec![matches(sent(), MetaKey::SkUid, uid.to_ne_bytes().into())],
        None => vec![sent().match_udp_dport(53), sent().match_tcp_dport(53)],
    };
    let rule = || Rule::new(table, DNS).family(Family::Inet);
    let mut batch = stale
        .unwrap_or_else(|| conn.transaction())
        .add_table_with_comment(table, Family::Inet, flags, Some(OWNER))
        .add_chain(output)
        .add_chain(dns);
    for rule in lookups {
        batch = batch.add_rule(rule.try_jump(DNS).map_err(io::Error::other)?);
    }
    batch = batch.add_rule(
        matches(
            rule(),
            MetaKey::OifType,
            ARPHRD_LOOPBACK.to_ne_bytes().into(),
        )
        .then(Verdict::Return),
    );
    // A physical link can also advertise ~. or win a route lookup. Only trust tunnel
    // kinds supplied by the kernel. Return continues evaluation by other firewalls.
    for kind in [c"tun", c"wireguard", c"xfrm", c"vti", c"vti6"] {
        batch = batch.add_rule(
            matches(rule(), MetaKey::OifKind, kind.to_bytes_with_nul().into())
                .then(Verdict::Return),
        );
    }
    batch
        .add_rule(rule().drop())
        .commit(&conn)
        .await
        .map_err(|e| {
            // An older kernel does not know a table that goes with its socket.
            if !kill_switch && e.errno() == Some(EINVAL) {
                io::Error::other(format!(
                    "{e}; Full mode needs Linux 5.12 or newer, Proxy mode does not"
                ))
            } else {
                io::Error::other(e)
            }
        })?;
    Ok(conn)
}

/// Replace an old kill-switch guard in the same transaction as the new guard.
/// If another firewall replaces the table during inspection the kernel refuses the batch.
async fn stale_removal(conn: &Connection<Nftables>) -> nlink::netlink::Result<Option<Transaction>> {
    let generation = conn.generation().await?;
    let ours = conn
        .list_tables_in(Family::Inet)
        .await?
        .into_iter()
        .any(|table| table.name == LOCKED && table.comment.as_deref() == Some(OWNER));
    Ok(ours.then(|| {
        conn.transaction()
            .expect_generation(generation)
            .del_table(LOCKED, Family::Inet)
    }))
}

async fn look() -> nlink::netlink::Result<(Connection<Nftables>, Option<Transaction>)> {
    let conn = Connection::<Nftables>::new()?;
    let removal = stale_removal(&conn).await?;
    Ok((conn, removal))
}

/// Whether the first question failed because the kernel has no nf_tables: a kernel without its part of
/// netlink answers one of the last three, without nf_tables in it EINVAL.
fn absent(e: &nlink::netlink::Error) -> bool {
    matches!(e.errno(), Some(2 | EINVAL | 93 | 95 | 97))
}

pub(super) async fn restore() -> io::Result<()> {
    match look().await {
        // There cannot be a guard from an earlier run.
        Err(e) if absent(&e) => Ok(()),
        Err(e) => Err(io::Error::other(e)),
        Ok((conn, Some(removal))) => removal.commit(&conn).await.map_err(io::Error::other),
        Ok((_, None)) => Ok(()),
    }
}
