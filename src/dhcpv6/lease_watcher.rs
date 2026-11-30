//! systemd-networkd が取得した DHCPv6 IA_PD プレフィックスの監視。
//!
//! systemd-networkd は DHCPv6-PD の情報を `/run/systemd/netif/leases/` に書き出さない
//! （同ディレクトリは DHCPv4 リース専用）。そのため D-Bus の
//! `org.freedesktop.network1.Manager.DescribeLink(ifindex)` が返す JSON の
//! `DHCPv6Client.Prefixes` を情報源とする。
//!
//! 再取得の契機:
//! - netlink の IPv6 ルート / アドレス / リンク変化イベント
//!   （networkd は委任プレフィックスに対し `unreachable <prefix> proto dhcp` を追加・削除する）
//! - 取りこぼし対策の定期ポーリング

use std::net::Ipv6Addr;
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::watch;

use crate::error::MapEError;

/// networkd の D-Bus 名・オブジェクトパス・インターフェース
const NETWORKD_BUS_NAME: &str = "org.freedesktop.network1";
const NETWORKD_OBJECT_PATH: &str = "/org/freedesktop/network1";
const NETWORKD_MANAGER_IFACE: &str = "org.freedesktop.network1.Manager";

/// 定期ポーリング間隔（netlink イベント取りこぼし対策）
const POLL_INTERVAL: Duration = Duration::from_secs(30);

/// netlink イベントが連続した場合にまとめるための待ち時間
const DEBOUNCE: Duration = Duration::from_millis(500);

#[derive(Debug, Deserialize)]
struct DescribeLink {
    #[serde(rename = "DHCPv6Client")]
    dhcpv6_client: Option<Dhcpv6Client>,
}

#[derive(Debug, Deserialize)]
struct Dhcpv6Client {
    #[serde(rename = "Prefixes", default)]
    prefixes: Vec<DelegatedPrefix>,
}

#[derive(Debug, Deserialize)]
struct DelegatedPrefix {
    #[serde(rename = "Prefix")]
    prefix: Vec<u8>,
    #[serde(rename = "PrefixLength")]
    prefix_length: u8,
}

/// `DescribeLink` が返す JSON から IA_PD プレフィックスを取り出す。
///
/// プレフィックス長が 64 以下の最初のエントリを返す。
/// DHCPv6 クライアント情報やプレフィックスが無い場合は `None`。
pub fn parse_describe_link(json: &str) -> Result<Option<(Ipv6Addr, u8)>, MapEError> {
    let desc: DescribeLink = serde_json::from_str(json)
        .map_err(|e| MapEError::NetlinkError(format!("DescribeLink JSON parse failed: {e}")))?;

    let Some(client) = desc.dhcpv6_client else {
        return Ok(None);
    };

    for p in client.prefixes {
        if p.prefix_length > 64 {
            continue;
        }
        let Ok(octets) = <[u8; 16]>::try_from(p.prefix.as_slice()) else {
            continue;
        };
        return Ok(Some((Ipv6Addr::from(octets), p.prefix_length)));
    }
    Ok(None)
}

/// D-Bus 経由で networkd に問い合わせ、現在の IA_PD プレフィックスを返す。
async fn query_prefix(
    conn: &zbus::Connection,
    ifindex: u32,
) -> Result<Option<(Ipv6Addr, u8)>, MapEError> {
    let ifindex_i32 = i32::try_from(ifindex)
        .map_err(|_| MapEError::NetlinkError(format!("ifindex out of range: {ifindex}")))?;

    let reply = conn
        .call_method(
            Some(NETWORKD_BUS_NAME),
            NETWORKD_OBJECT_PATH,
            Some(NETWORKD_MANAGER_IFACE),
            "DescribeLink",
            &(ifindex_i32,),
        )
        .await
        .map_err(|e| MapEError::NetlinkError(format!("networkd DescribeLink failed: {e}")))?;

    let json: String = reply
        .body()
        .deserialize()
        .map_err(|e| MapEError::NetlinkError(format!("DescribeLink reply decode failed: {e}")))?;

    parse_describe_link(&json)
}

/// netlink のルート / アドレス / リンク変化を購読するソケットを作る。
///
/// イベントは再取得のきっかけにしか使わないため、メッセージは解析しない。
/// （rtnetlink の接続で受けると全メッセージが解析され、新しいカーネルのリンク属性で
/// netlink-packet-route が警告を出す）
fn subscribe_netlink() -> Result<netlink_sys::TokioSocket, MapEError> {
    use netlink_sys::{AsyncSocket, SocketAddr, TokioSocket, protocols::NETLINK_ROUTE};
    use rtnetlink::constants::{RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK};

    let mut socket = TokioSocket::new(NETLINK_ROUTE)
        .map_err(|e| MapEError::NetlinkError(format!("netlink socket failed: {e}")))?;
    let groups = RTMGRP_IPV6_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_LINK;
    socket
        .socket_mut()
        .bind(&SocketAddr::new(0, groups))
        .map_err(|e| MapEError::NetlinkError(format!("netlink bind failed: {e}")))?;
    Ok(socket)
}

/// 指定インターフェースの IA_PD プレフィックスを監視し、変化があれば `tx` に送る。
///
/// プレフィックスが得られた場合は `Some((addr, len))`、失われた場合は `None` を送る。
/// D-Bus 問い合わせに失敗した場合は状態を変えずにログを出して次の契機を待つ。
pub async fn run_lease_watcher(
    ifname: &str,
    tx: watch::Sender<Option<(Ipv6Addr, u8)>>,
) -> Result<(), MapEError> {
    use netlink_sys::{AsyncSocket, AsyncSocketExt};
    use nix::net::if_::if_nametoindex;
    use tracing::{debug, info, warn};

    let ifindex = if_nametoindex(ifname)
        .map_err(|e| MapEError::NetlinkError(format!("if_nametoindex({ifname}): {e}")))?;

    let conn = zbus::Connection::system()
        .await
        .map_err(|e| MapEError::NetlinkError(format!("D-Bus system bus connect failed: {e}")))?;

    let events = subscribe_netlink()?;
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        match query_prefix(&conn, ifindex).await {
            Ok(prefix) => {
                tx.send_if_modified(|cur| {
                    if *cur == prefix {
                        return false;
                    }
                    match prefix {
                        Some((addr, len)) => info!("delegated prefix on {ifname}: {addr}/{len}"),
                        None => info!("delegated prefix on {ifname} lost"),
                    }
                    *cur = prefix;
                    true
                });
            }
            Err(e) => warn!("{e}"),
        }

        tokio::select! {
            _ = ticker.tick() => {}
            received = events.recv_from_full() => {
                if let Err(e) = received {
                    return Err(MapEError::NetlinkError(format!("netlink receive failed: {e}")));
                }
                // 連続するイベントをまとめる（ソケットは非ブロッキングなので、空になるまで読み捨てる）
                tokio::time::sleep(DEBOUNCE).await;
                let mut drained = 0usize;
                while events.socket_ref().recv_from_full().is_ok() {
                    drained += 1;
                }
                debug!("netlink change detected ({} more queued)", drained);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_prefix() {
        // networkctl status --json=short の DHCPv6Client 部分と同形式
        let json = r#"{"Index":2,"Name":"eth0","DHCPv6Client":{"Prefixes":[{"Prefix":[32,1,13,184,0,1,2,0,0,0,0,0,0,0,0,0],"PrefixLength":56,"PreferredLifetimeUSec":1,"ValidLifetimeUSec":2}],"DUID":[0,3,0,1]}}"#;
        assert_eq!(
            parse_describe_link(json).unwrap(),
            Some(("2001:db8:1:200::".parse().unwrap(), 56))
        );
    }

    #[test]
    fn test_parse_skips_too_long_prefix() {
        let json = r#"{"DHCPv6Client":{"Prefixes":[
            {"Prefix":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1],"PrefixLength":128},
            {"Prefix":[32,1,13,184,0,2,0,0,0,0,0,0,0,0,0,0],"PrefixLength":48}]}}"#;
        assert_eq!(
            parse_describe_link(json).unwrap(),
            Some(("2001:db8:2::".parse().unwrap(), 48))
        );
    }

    #[test]
    fn test_parse_no_dhcpv6_client() {
        let json = r#"{"Index":2,"Name":"eth0"}"#;
        assert_eq!(parse_describe_link(json).unwrap(), None);
    }

    #[test]
    fn test_parse_no_prefixes() {
        let json = r#"{"DHCPv6Client":{"Lease":{"Timeout1USec":1},"DUID":[0,3]}}"#;
        assert_eq!(parse_describe_link(json).unwrap(), None);
    }

    #[test]
    fn test_parse_invalid_prefix_bytes() {
        let json = r#"{"DHCPv6Client":{"Prefixes":[{"Prefix":[32,1],"PrefixLength":56}]}}"#;
        assert_eq!(parse_describe_link(json).unwrap(), None);
    }

    #[test]
    fn test_parse_invalid_json() {
        assert!(parse_describe_link("not json").is_err());
    }
}
