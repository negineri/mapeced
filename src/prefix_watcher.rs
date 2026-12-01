//! systemd-networkd が取得した WAN 側 IPv6 プレフィックス（DHCPv6-PD / RA）の監視。
//!
//! systemd-networkd の D-Bus `org.freedesktop.network1.Manager.DescribeLink(ifindex)` が返す
//! JSON から、以下の情報源を用いてグローバル IPv6 プレフィックス候補を抽出する。
//!
//! - **DHCPv6-PD（IA_PD）**: `DHCPv6Client.Prefixes`
//! - **RA（NDisc）**:
//!   - `Addresses` の `ConfigSource == "NDisc"`（`UseAutonomousPrefix=yes` 時。
//!     `UseOnLinkPrefix=no` を指定していても networkd は `IFA_F_NOPREFIXROUTE` 付きで
//!     SLAAC アドレスを管理するため取得できる）
//!   - `Routes` の `ConfigSource == "NDisc"` かつゲートウェイなしオンリンク経路
//!     （`UseAutonomousPrefix=no` かつ `UseOnLinkPrefix=yes` 時のフォールバック）
//!
//! ※ systemd-networkd の `DescribeLink` JSON の `NDisc` フィールドには `PREF64` のみが
//! 含まれ、RA の Prefix Information Option（PIO）自体は出力されない。また、
//! `UseOnLinkPrefix=no` と `UseAutonomousPrefix=no` を両方同時に指定すると networkd が
//! PIO を破棄するため、`DescribeLink` からは取得できない。
//!
//! 再取得の契機:
//! - netlink の IPv6 ルート / アドレス / リンク変化イベント
//! - 取りこぼし・ライフタイム切れ対策の定期ポーリング

use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv6Addr;

use serde::Deserialize;

use crate::config::{Ipv6PrefixFilter, PrefixSource};
use crate::error::MapEError;

/// Linux の `AF_INET6`
const AF_INET6: i32 = 10;
/// Linux の `RT_SCOPE_UNIVERSE`（グローバルスコープ）
const RT_SCOPE_UNIVERSE: u8 = 0;
/// Linux の `RTN_UNICAST`
const RTN_UNICAST: u8 = 1;
/// Linux の `IFA_F_TEMPORARY`（`IFA_F_SECONDARY`）
const IFA_F_TEMPORARY: u32 = 0x01;
/// Linux の `IFA_F_DADFAILED`
const IFA_F_DADFAILED: u32 = 0x08;
/// Linux の `IFA_F_DEPRECATED`
const IFA_F_DEPRECATED: u32 = 0x20;
/// Linux の `IFA_F_TENTATIVE`
const IFA_F_TENTATIVE: u32 = 0x40;

/// IPv6 プレフィックスの取得元
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrefixOrigin {
    /// DHCPv6 IA_PD（`DHCPv6Client.Prefixes`）
    Dhcpv6Pd,
    /// Router Advertisement / NDisc（`Addresses` / `Routes` の `ConfigSource == "NDisc"`）
    Ra,
}

impl fmt::Display for PrefixOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dhcpv6Pd => f.write_str("dhcpv6_pd"),
            Self::Ra => f.write_str("ra"),
        }
    }
}

/// 監視対象インターフェースから取得された IPv6 プレフィックス候補
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrefixCandidate {
    /// ホストビットを 0 に正規化したプレフィックスアドレス
    pub addr: Ipv6Addr,
    /// プレフィックス長（1..=64）
    pub len: u8,
    /// プレフィックスの取得元
    pub origin: PrefixOrigin,
    /// Preferred lifetime 切れまたは `IFA_F_DEPRECATED`（valid lifetime は残存）
    pub deprecated: bool,
}

impl fmt::Display for PrefixCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.deprecated {
            write!(
                f,
                "{}/{} ({}, deprecated)",
                self.addr, self.len, self.origin
            )
        } else {
            write!(f, "{}/{} ({})", self.addr, self.len, self.origin)
        }
    }
}

/// `DescribeLink` JSON から抽出した有効な IPv6 プレフィックス候補（取得元別）
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LinkPrefixes {
    /// DHCPv6 IA_PD 由来の有効なプレフィックス候補（非 deprecated 優先、決定的にソート済み）
    pub dhcpv6_pd: Vec<PrefixCandidate>,
    /// RA（NDisc）由来の有効なプレフィックス候補（非 deprecated 優先、決定的にソート済み）
    pub ra: Vec<PrefixCandidate>,
}

impl LinkPrefixes {
    /// [`PrefixSource`] と任意の [`Ipv6PrefixFilter`] に従って候補リストを優先順に返す。
    ///
    /// - `Auto`: DHCPv6-PD 候補を先頭、RA 候補を後続に並べる（同一 `(addr, len)` の重複は除外）
    /// - `Dhcpv6Pd`: DHCPv6-PD 候補のみ
    /// - `Ra`: RA 候補のみ
    ///
    /// 各取得元内では非 deprecated が先頭、deprecated（valid lifetime 残存）が後続となる。
    pub fn select(
        &self,
        source: PrefixSource,
        filter: Option<Ipv6PrefixFilter>,
    ) -> Vec<PrefixCandidate> {
        let mut result = match source {
            PrefixSource::Dhcpv6Pd => self.dhcpv6_pd.clone(),
            PrefixSource::Ra => self.ra.clone(),
            PrefixSource::Auto => {
                let mut combined = self.dhcpv6_pd.clone();
                for candidate in &self.ra {
                    if !combined
                        .iter()
                        .any(|c| c.addr == candidate.addr && c.len == candidate.len)
                    {
                        combined.push(*candidate);
                    }
                }
                combined
            }
        };
        if let Some(f) = filter {
            result.retain(|c| f.matches(c.addr, c.len));
        }
        result
    }
}

#[derive(Debug, Deserialize)]
struct DescribeLink {
    #[serde(rename = "DHCPv6Client")]
    dhcpv6_client: Option<Dhcpv6Client>,
    #[serde(rename = "Addresses", default)]
    addresses: Vec<LinkAddress>,
    #[serde(rename = "Routes", default)]
    routes: Vec<LinkRoute>,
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
    #[serde(rename = "PreferredLifetimeUSec")]
    preferred_lifetime_usec: Option<u64>,
    #[serde(rename = "ValidLifetimeUSec")]
    valid_lifetime_usec: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct LinkAddress {
    #[serde(rename = "Family")]
    family: Option<i32>,
    #[serde(rename = "Address", default)]
    address: Vec<u8>,
    #[serde(rename = "PrefixLength", default)]
    prefix_length: u8,
    #[serde(rename = "Scope")]
    scope: Option<u8>,
    #[serde(rename = "Flags")]
    flags: Option<u32>,
    #[serde(rename = "FlagsString")]
    flags_string: Option<String>,
    #[serde(rename = "PreferredLifetimeUSec")]
    preferred_lifetime_usec: Option<u64>,
    #[serde(rename = "PreferredLifetimeUsec")]
    preferred_lifetime_usec_compat: Option<u64>,
    #[serde(rename = "ValidLifetimeUSec")]
    valid_lifetime_usec: Option<u64>,
    #[serde(rename = "ValidLifetimeUsec")]
    valid_lifetime_usec_compat: Option<u64>,
    #[serde(rename = "ConfigSource")]
    config_source: Option<String>,
    #[serde(rename = "ConfigState")]
    config_state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LinkRoute {
    #[serde(rename = "Family")]
    family: Option<i32>,
    #[serde(rename = "Destination", default)]
    destination: Vec<u8>,
    #[serde(rename = "DestinationPrefixLength", default)]
    destination_prefix_length: u8,
    #[serde(rename = "Gateway")]
    gateway: Option<Vec<u8>>,
    #[serde(rename = "Type")]
    route_type: Option<u8>,
    #[serde(rename = "LifetimeUSec")]
    lifetime_usec: Option<u64>,
    #[serde(rename = "ConfigSource")]
    config_source: Option<String>,
    #[serde(rename = "ConfigState")]
    config_state: Option<String>,
}

/// ホストビットを 0 に落として正規化した IPv6 プレフィックスを返す。
pub fn mask_ipv6_prefix(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    if prefix_len >= 128 {
        return addr;
    }
    let mask = !0u128 << (128 - u32::from(prefix_len));
    Ipv6Addr::from(u128::from_be_bytes(addr.octets()) & mask)
}

/// グローバルユニキャスト IPv6 プレフィックスとして利用可能か判定する。
///
/// リンクローカル（`fe80::/10`）、ULA（`fc00::/7`）、サイトローカル（`fec0::/10`）、
/// マルチキャスト（`ff00::/8`）、未指定（`::`）、ループバック（`::1`）、
/// IPv4 射影アドレス（`::ffff:0:0/96`）を除外する。
fn is_routable_global_prefix(addr: Ipv6Addr) -> bool {
    if addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.is_unicast_link_local()
        || addr.is_unique_local()
        || addr.to_ipv4_mapped().is_some()
    {
        return false;
    }
    // 廃止されたサイトローカル（fec0::/10）を除外
    if (addr.segments()[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    true
}

/// systemd の `CLOCK_BOOTTIME` タイムスタンプ（μs）が失効・0 かどうかを判定する。
///
/// - `None`: systemd は無限大（`USEC_INFINITY`）時にフィールドを省略するため有効
/// - `Some(0)`: ライフタイム 0（失効 / deprecated）
/// - `Some(t)`: `now_boottime_usec` が与えられていれば `t <= now` で失効
fn is_expired(timestamp_usec: Option<u64>, now_boottime_usec: Option<u64>) -> bool {
    match timestamp_usec {
        None => false,
        Some(0) => true,
        Some(t) => now_boottime_usec.is_some_and(|now| t <= now),
    }
}

fn is_removing(config_state: Option<&str>) -> bool {
    config_state.is_some_and(|s| s.split(',').any(|part| part == "removing"))
}

fn has_flag(flags: Option<u32>, flags_string: Option<&str>, bit: u32, name: &str) -> bool {
    flags.is_some_and(|f| (f & bit) != 0)
        || flags_string.is_some_and(|s| s.split(',').any(|part| part == name))
}

fn has_gateway(gateway: Option<&[u8]>) -> bool {
    gateway.is_some_and(|bytes| bytes.iter().any(|&b| b != 0))
}

fn parse_ipv6_bytes(bytes: &[u8]) -> Option<Ipv6Addr> {
    <[u8; 16]>::try_from(bytes).ok().map(Ipv6Addr::from)
}

/// DS-Lite のトンネル `local` として利用する WAN 側グローバル IPv6 アドレス候補
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WanIpv6Candidate {
    /// WAN インターフェースに付与されている IPv6 アドレス
    pub addr: Ipv6Addr,
    /// アドレスのプレフィックス長（例: 64, 128）
    pub prefix_len: u8,
    /// Preferred lifetime 切れまたは `IFA_F_DEPRECATED`（valid lifetime は残存）
    pub deprecated: bool,
    /// 一時プライバシーアドレス（`IFA_F_TEMPORARY`）かどうか
    pub temporary: bool,
    /// systemd-networkd 管理外（`ConfigSource == "foreign"`）かどうか
    pub foreign: bool,
}

impl fmt::Display for WanIpv6Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)?;
        let mut tags = Vec::new();
        if self.deprecated {
            tags.push("deprecated");
        }
        if self.temporary {
            tags.push("temporary");
        }
        if self.foreign {
            tags.push("foreign");
        }
        if !tags.is_empty() {
            write!(f, " ({})", tags.join(", "))?;
        }
        Ok(())
    }
}

/// `DescribeLink` が返す JSON から、DS-Lite 用の有効な WAN 側グローバル IPv6 アドレス候補を取り出す。
///
/// 時刻比較を含める場合は [`parse_describe_link_wan_addrs_at`] を使用する。
pub fn parse_describe_link_wan_addrs(
    json: &str,
    filter: Option<Ipv6PrefixFilter>,
) -> Result<Vec<WanIpv6Candidate>, MapEError> {
    parse_describe_link_wan_addrs_at(json, None, filter)
}

/// `DescribeLink` が返す JSON から、`now_boottime_usec` 時点で有効な WAN 側グローバル IPv6 アドレス候補を
/// 優先順（非 deprecated → 非 temporary → networkd 管理優先 → アドレス昇順）で返す。
///
/// リンクローカル・ULA・`dadfailed`・`tentative`・`removing`・valid lifetime 失効のアドレスは除外する。
pub fn parse_describe_link_wan_addrs_at(
    json: &str,
    now_boottime_usec: Option<u64>,
    filter: Option<Ipv6PrefixFilter>,
) -> Result<Vec<WanIpv6Candidate>, MapEError> {
    let desc: DescribeLink = serde_json::from_str(json)
        .map_err(|e| MapEError::DbusError(format!("DescribeLink JSON parse failed: {e}")))?;

    let mut candidates: Vec<WanIpv6Candidate> = Vec::new();

    for entry in &desc.addresses {
        if entry.family != Some(AF_INET6) {
            continue;
        }
        if is_removing(entry.config_state.as_deref()) {
            continue;
        }
        if entry.scope.is_some_and(|s| s != RT_SCOPE_UNIVERSE) {
            continue;
        }
        if has_flag(
            entry.flags,
            entry.flags_string.as_deref(),
            IFA_F_DADFAILED,
            "dadfailed",
        ) || has_flag(
            entry.flags,
            entry.flags_string.as_deref(),
            IFA_F_TENTATIVE,
            "tentative",
        ) {
            continue;
        }
        let valid_lt = entry
            .valid_lifetime_usec
            .or(entry.valid_lifetime_usec_compat);
        if is_expired(valid_lt, now_boottime_usec) {
            continue;
        }
        let Some(addr) = parse_ipv6_bytes(&entry.address) else {
            continue;
        };
        if !is_routable_global_prefix(addr) {
            continue;
        }
        if let Some(f) = filter
            && !f.matches(addr, 128)
        {
            continue;
        }

        let pref_lt = entry
            .preferred_lifetime_usec
            .or(entry.preferred_lifetime_usec_compat);
        let deprecated = has_flag(
            entry.flags,
            entry.flags_string.as_deref(),
            IFA_F_DEPRECATED,
            "deprecated",
        ) || is_expired(pref_lt, now_boottime_usec);
        let temporary = has_flag(
            entry.flags,
            entry.flags_string.as_deref(),
            IFA_F_TEMPORARY,
            "temporary",
        );
        let foreign = entry.config_source.as_deref() == Some("foreign");

        candidates.push(WanIpv6Candidate {
            addr,
            prefix_len: entry.prefix_length,
            deprecated,
            temporary,
            foreign,
        });
    }

    candidates.sort_by_key(|c| (c.deprecated, c.temporary, c.foreign, c.addr));
    // 同一アドレスが重複している場合は優先度の高い先頭のみ残す
    let mut seen = BTreeSet::new();
    candidates.retain(|c| seen.insert(c.addr));

    Ok(candidates)
}

/// `DescribeLink` が返す JSON から有効な DHCPv6-PD および RA プレフィックス候補を取り出す。
///
/// `CLOCK_BOOTTIME` の現在時刻比較は行わず、`0` ライフタイムおよびフラグのみで失効・deprecated を判定する。
/// 時刻比較を含める場合は [`parse_describe_link_at`] を使用する。
pub fn parse_describe_link(json: &str) -> Result<LinkPrefixes, MapEError> {
    parse_describe_link_at(json, None)
}

/// `DescribeLink` が返す JSON から、`now_boottime_usec` 時点で有効なプレフィックス候補を取り出す。
pub fn parse_describe_link_at(
    json: &str,
    now_boottime_usec: Option<u64>,
) -> Result<LinkPrefixes, MapEError> {
    let desc: DescribeLink = serde_json::from_str(json)
        .map_err(|e| MapEError::DbusError(format!("DescribeLink JSON parse failed: {e}")))?;

    // 1. DHCPv6-PD (IA_PD)
    //    ValidLifetime 失効のみ除外し、PreferredLifetime 切れ（valid 残存）は
    //    deprecated=true として低優先度で保持する（一時的な Renew 失敗時の不要な撤去を防ぐ）。
    let mut pd_active: BTreeSet<(u8, Ipv6Addr)> = BTreeSet::new();
    let mut pd_deprecated: BTreeSet<(u8, Ipv6Addr)> = BTreeSet::new();
    if let Some(client) = desc.dhcpv6_client {
        for p in client.prefixes {
            if p.prefix_length == 0 || p.prefix_length > 64 {
                continue;
            }
            if is_expired(p.valid_lifetime_usec, now_boottime_usec) {
                continue;
            }
            let Some(addr) = parse_ipv6_bytes(&p.prefix) else {
                continue;
            };
            let masked = mask_ipv6_prefix(addr, p.prefix_length);
            if !is_routable_global_prefix(masked) {
                continue;
            }
            if is_expired(p.preferred_lifetime_usec, now_boottime_usec) {
                pd_deprecated.insert((p.prefix_length, masked));
            } else {
                pd_active.insert((p.prefix_length, masked));
            }
        }
    }
    let pd_deprecated_only: BTreeSet<(u8, Ipv6Addr)> =
        pd_deprecated.difference(&pd_active).copied().collect();

    // 2. RA (NDisc) — Addresses（UseAutonomousPrefix=yes 時）
    //    ValidLifetime 失効のみ除外する。同一プレフィックスに複数の SLAAC アドレス
    //    （通常 + 一時アドレス等）がある場合、1 つでも非 deprecated ならプレフィックス自体は
    //    preferred（deprecated=false）とみなす。全アドレスが deprecated なプレフィックスは
    //    ra_deprecated_only に記録し、Routes のオンリンク経路から非 deprecated へ昇格させない
    //    （valid lifetime が残っている間は deprecated=true の低優先度候補として保持する）。
    let mut ra_addr_active: BTreeSet<(u8, Ipv6Addr)> = BTreeSet::new();
    let mut ra_addr_deprecated: BTreeSet<(u8, Ipv6Addr)> = BTreeSet::new();

    for entry in &desc.addresses {
        if entry.family != Some(AF_INET6) {
            continue;
        }
        if entry.config_source.as_deref() != Some("NDisc") {
            continue;
        }
        if is_removing(entry.config_state.as_deref()) {
            continue;
        }
        if entry.prefix_length == 0 || entry.prefix_length > 64 {
            continue;
        }
        if entry.scope.is_some_and(|s| s != RT_SCOPE_UNIVERSE) {
            continue;
        }
        if has_flag(
            entry.flags,
            entry.flags_string.as_deref(),
            IFA_F_DADFAILED,
            "dadfailed",
        ) {
            continue;
        }
        let valid_lt = entry
            .valid_lifetime_usec
            .or(entry.valid_lifetime_usec_compat);
        if is_expired(valid_lt, now_boottime_usec) {
            continue;
        }
        let Some(addr) = parse_ipv6_bytes(&entry.address) else {
            continue;
        };
        let masked = mask_ipv6_prefix(addr, entry.prefix_length);
        if !is_routable_global_prefix(masked) {
            continue;
        }

        let pref_lt = entry
            .preferred_lifetime_usec
            .or(entry.preferred_lifetime_usec_compat);
        let deprecated = has_flag(
            entry.flags,
            entry.flags_string.as_deref(),
            IFA_F_DEPRECATED,
            "deprecated",
        ) || is_expired(pref_lt, now_boottime_usec);

        if deprecated {
            ra_addr_deprecated.insert((entry.prefix_length, masked));
        } else {
            ra_addr_active.insert((entry.prefix_length, masked));
        }
    }

    let ra_deprecated_only: BTreeSet<(u8, Ipv6Addr)> = ra_addr_deprecated
        .difference(&ra_addr_active)
        .copied()
        .collect();

    // 3. RA (NDisc) — オンリンク Routes（UseAutonomousPrefix=no かつ UseOnLinkPrefix=yes 時）
    //    Gateway が付いている経路（デフォルト経路や RFC 4191 RIO）は除外する。
    let mut ra_active = ra_addr_active;
    for route in &desc.routes {
        if route.family != Some(AF_INET6) {
            continue;
        }
        if route.config_source.as_deref() != Some("NDisc") {
            continue;
        }
        if is_removing(route.config_state.as_deref()) {
            continue;
        }
        if has_gateway(route.gateway.as_deref()) {
            continue;
        }
        if route.route_type.is_some_and(|t| t != RTN_UNICAST) {
            continue;
        }
        if route.destination_prefix_length == 0 || route.destination_prefix_length > 64 {
            continue;
        }
        if is_expired(route.lifetime_usec, now_boottime_usec) {
            continue;
        }
        let Some(dst) = parse_ipv6_bytes(&route.destination) else {
            continue;
        };
        let masked = mask_ipv6_prefix(dst, route.destination_prefix_length);
        if !is_routable_global_prefix(masked) {
            continue;
        }
        let key = (route.destination_prefix_length, masked);
        if !ra_deprecated_only.contains(&key) {
            ra_active.insert(key);
        }
    }

    let dhcpv6_pd = pd_active
        .into_iter()
        .map(|(len, addr)| PrefixCandidate {
            addr,
            len,
            origin: PrefixOrigin::Dhcpv6Pd,
            deprecated: false,
        })
        .chain(
            pd_deprecated_only
                .into_iter()
                .map(|(len, addr)| PrefixCandidate {
                    addr,
                    len,
                    origin: PrefixOrigin::Dhcpv6Pd,
                    deprecated: true,
                }),
        )
        .collect();
    let ra = ra_active
        .into_iter()
        .map(|(len, addr)| PrefixCandidate {
            addr,
            len,
            origin: PrefixOrigin::Ra,
            deprecated: false,
        })
        .chain(
            ra_deprecated_only
                .into_iter()
                .map(|(len, addr)| PrefixCandidate {
                    addr,
                    len,
                    origin: PrefixOrigin::Ra,
                    deprecated: true,
                }),
        )
        .collect();

    Ok(LinkPrefixes { dhcpv6_pd, ra })
}

#[cfg(target_os = "linux")]
mod linux {
    use std::time::Duration;

    use tokio::sync::watch;

    use super::{
        PrefixCandidate, WanIpv6Candidate, parse_describe_link_at, parse_describe_link_wan_addrs_at,
    };
    use crate::config::{Ipv6PrefixFilter, PrefixSource};
    use crate::error::MapEError;

    /// networkd の D-Bus 名・オブジェクトパス・インターフェース
    const NETWORKD_BUS_NAME: &str = "org.freedesktop.network1";
    const NETWORKD_OBJECT_PATH: &str = "/org/freedesktop/network1";
    const NETWORKD_MANAGER_IFACE: &str = "org.freedesktop.network1.Manager";

    /// 定期ポーリング間隔（netlink イベント取りこぼし・ライフタイム切れ対策）
    const POLL_INTERVAL: Duration = Duration::from_secs(30);

    /// netlink イベントが連続した場合にまとめるための待ち時間
    const DEBOUNCE: Duration = Duration::from_millis(500);

    /// 現在の `CLOCK_BOOTTIME`（μs）を取得する（systemd の `*LifetimeUSec` と同じ基準）。
    fn now_boottime_usec() -> Option<u64> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts は有効な timespec 構造体への可変ポインタ
        let ret = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        if ret != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return None;
        }
        let secs = u64::try_from(ts.tv_sec).ok()?;
        let nsecs = u64::try_from(ts.tv_nsec).ok()?;
        secs.checked_mul(1_000_000)?.checked_add(nsecs / 1_000)
    }

    async fn describe_link_json(
        conn: &zbus::Connection,
        ifindex: u32,
    ) -> Result<String, MapEError> {
        let ifindex_i32 = i32::try_from(ifindex)
            .map_err(|_| MapEError::DbusError(format!("ifindex out of range: {ifindex}")))?;

        let reply = conn
            .call_method(
                Some(NETWORKD_BUS_NAME),
                NETWORKD_OBJECT_PATH,
                Some(NETWORKD_MANAGER_IFACE),
                "DescribeLink",
                &(ifindex_i32,),
            )
            .await
            .map_err(|e| MapEError::DbusError(format!("networkd DescribeLink failed: {e}")))?;

        reply
            .body()
            .deserialize()
            .map_err(|e| MapEError::DbusError(format!("DescribeLink reply decode failed: {e}")))
    }

    /// D-Bus 経由で networkd に問い合わせ、現在の有効な IPv6 プレフィックス候補を返す。
    async fn query_prefixes(
        conn: &zbus::Connection,
        ifindex: u32,
        source: PrefixSource,
        filter: Option<Ipv6PrefixFilter>,
    ) -> Result<Vec<PrefixCandidate>, MapEError> {
        let json = describe_link_json(conn, ifindex).await?;
        let prefixes = parse_describe_link_at(&json, now_boottime_usec())?;
        Ok(prefixes.select(source, filter))
    }

    /// D-Bus 経由で networkd に問い合わせ、現在の有効な WAN 側グローバル IPv6 アドレス候補を返す。
    async fn query_wan_addrs(
        conn: &zbus::Connection,
        ifindex: u32,
        filter: Option<Ipv6PrefixFilter>,
    ) -> Result<Vec<WanIpv6Candidate>, MapEError> {
        let json = describe_link_json(conn, ifindex).await?;
        parse_describe_link_wan_addrs_at(&json, now_boottime_usec(), filter)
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

    /// 指定インターフェースの IPv6 プレフィックス候補（DHCPv6-PD / RA）を監視し、
    /// 変化があれば `tx` に送る。
    ///
    /// プレフィックスがすべて失われた場合は空の `Vec` を送る。
    /// D-Bus 問い合わせに失敗した場合は状態を変えずにログを出して次の契機を待つ。
    pub async fn run_prefix_watcher(
        ifname: &str,
        source: PrefixSource,
        filter: Option<Ipv6PrefixFilter>,
        tx: watch::Sender<Vec<PrefixCandidate>>,
    ) -> Result<(), MapEError> {
        use netlink_sys::{AsyncSocket, AsyncSocketExt};
        use tracing::{debug, info, warn};

        let ifindex = crate::netlink::ifindex(ifname)?;

        let conn = zbus::Connection::system()
            .await
            .map_err(|e| MapEError::DbusError(format!("D-Bus system bus connect failed: {e}")))?;

        let events = subscribe_netlink()?;
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            match query_prefixes(&conn, ifindex, source, filter).await {
                Ok(candidates) => {
                    tx.send_if_modified(|cur| {
                        if *cur == candidates {
                            return false;
                        }
                        if candidates.is_empty() {
                            info!("IPv6 prefix on {ifname} lost");
                        } else {
                            let list: Vec<String> =
                                candidates.iter().map(ToString::to_string).collect();
                            info!("IPv6 prefixes on {ifname}: {}", list.join(", "));
                        }
                        *cur = candidates;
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

    /// 指定インターフェースの WAN 側グローバル IPv6 アドレス候補（DS-Lite 用）を監視し、
    /// 変化があれば `tx` に送る。
    pub async fn run_wan_addr_watcher(
        ifname: &str,
        filter: Option<Ipv6PrefixFilter>,
        tx: watch::Sender<Vec<WanIpv6Candidate>>,
    ) -> Result<(), MapEError> {
        use netlink_sys::{AsyncSocket, AsyncSocketExt};
        use tracing::{debug, info, warn};

        let ifindex = crate::netlink::ifindex(ifname)?;

        let conn = zbus::Connection::system()
            .await
            .map_err(|e| MapEError::DbusError(format!("D-Bus system bus connect failed: {e}")))?;

        let events = subscribe_netlink()?;
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            match query_wan_addrs(&conn, ifindex, filter).await {
                Ok(candidates) => {
                    tx.send_if_modified(|cur| {
                        if *cur == candidates {
                            return false;
                        }
                        if candidates.is_empty() {
                            info!("WAN IPv6 address on {ifname} lost");
                        } else {
                            let list: Vec<String> =
                                candidates.iter().map(ToString::to_string).collect();
                            info!("WAN IPv6 addresses on {ifname}: {}", list.join(", "));
                        }
                        *cur = candidates;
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
}

#[cfg(target_os = "linux")]
pub use linux::{run_prefix_watcher, run_wan_addr_watcher};

#[cfg(test)]
mod tests {
    use super::*;

    fn octets_json(addr: &str) -> String {
        let octets = addr.parse::<Ipv6Addr>().unwrap().octets();
        serde_json::to_string(&octets).unwrap()
    }

    fn pd_candidate(addr: &str, len: u8) -> PrefixCandidate {
        PrefixCandidate {
            addr: addr.parse().unwrap(),
            len,
            origin: PrefixOrigin::Dhcpv6Pd,
            deprecated: false,
        }
    }

    fn pd_deprecated(addr: &str, len: u8) -> PrefixCandidate {
        PrefixCandidate {
            addr: addr.parse().unwrap(),
            len,
            origin: PrefixOrigin::Dhcpv6Pd,
            deprecated: true,
        }
    }

    fn ra_candidate(addr: &str, len: u8) -> PrefixCandidate {
        PrefixCandidate {
            addr: addr.parse().unwrap(),
            len,
            origin: PrefixOrigin::Ra,
            deprecated: false,
        }
    }

    fn ra_deprecated(addr: &str, len: u8) -> PrefixCandidate {
        PrefixCandidate {
            addr: addr.parse().unwrap(),
            len,
            origin: PrefixOrigin::Ra,
            deprecated: true,
        }
    }

    #[test]
    fn test_parse_dhcpv6_pd_prefix() {
        let json = r#"{"Index":2,"Name":"eth0","DHCPv6Client":{"Prefixes":[{"Prefix":[32,1,13,184,0,1,2,0,0,0,0,0,0,0,0,0],"PrefixLength":56,"PreferredLifetimeUSec":1,"ValidLifetimeUSec":2}],"DUID":[0,3,0,1]}}"#;
        let parsed = parse_describe_link(json).unwrap();
        assert_eq!(parsed.dhcpv6_pd, vec![pd_candidate("2001:db8:1:200::", 56)]);
        assert!(parsed.ra.is_empty());
    }

    #[test]
    fn test_parse_skips_too_long_or_zero_pd_prefix() {
        let json = r#"{"DHCPv6Client":{"Prefixes":[
            {"Prefix":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1],"PrefixLength":128},
            {"Prefix":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,0],"PrefixLength":0},
            {"Prefix":[32,1,13,184,0,2,0,0,0,0,0,0,0,0,0,0],"PrefixLength":48}]}}"#;
        let parsed = parse_describe_link(json).unwrap();
        assert_eq!(parsed.dhcpv6_pd, vec![pd_candidate("2001:db8:2::", 48)]);
    }

    #[test]
    fn test_parse_empty_and_invalid_json() {
        let empty = parse_describe_link(r#"{"Index":2,"Name":"eth0"}"#).unwrap();
        assert!(empty.dhcpv6_pd.is_empty());
        assert!(empty.ra.is_empty());

        let no_prefixes =
            parse_describe_link(r#"{"DHCPv6Client":{"Lease":{"Timeout1USec":1},"DUID":[0,3]}}"#)
                .unwrap();
        assert!(no_prefixes.dhcpv6_pd.is_empty());

        let bad_bytes = parse_describe_link(
            r#"{"DHCPv6Client":{"Prefixes":[{"Prefix":[32,1],"PrefixLength":56}]}}"#,
        )
        .unwrap();
        assert!(bad_bytes.dhcpv6_pd.is_empty());

        assert!(parse_describe_link("not json").is_err());
    }

    #[test]
    fn test_parse_ra_from_ndisc_address_masks_host_bits() {
        // UseOnLinkPrefix=no, UseAutonomousPrefix=yes 相当:
        // Routes にオンリンク経路がなくても Addresses (ConfigSource=NDisc) から /64 を取得できる
        let addr = octets_json("240b:250:1234:5600:1234:56ff:fe78:9abc");
        let json = format!(
            r#"{{
                "Index": 2,
                "Name": "eth0",
                "Addresses": [
                    {{
                        "Family": 10,
                        "Address": {addr},
                        "PrefixLength": 64,
                        "Scope": 0,
                        "Flags": 768,
                        "FlagsString": "manage-temporary-address,no-prefixroute",
                        "PreferredLifetimeUSec": 5000000,
                        "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }}
                ]
            }}"#
        );
        let parsed = parse_describe_link_at(&json, Some(1_000_000)).unwrap();
        assert!(parsed.dhcpv6_pd.is_empty());
        assert_eq!(parsed.ra, vec![ra_candidate("240b:250:1234:5600::", 64)]);
    }

    #[test]
    fn test_parse_ra_from_ndisc_onlink_route_when_no_slaac_address() {
        // UseAutonomousPrefix=no, UseOnLinkPrefix=yes 相当:
        // Addresses に SLAAC アドレスがなくても、オンリンク NDisc Route から /64 を取得できる
        let dst = octets_json("240b:250:1234:5600::");
        let rio_dst = octets_json("2404:1a8::");
        let gw = octets_json("fe80::1");
        let json = format!(
            r#"{{
                "Index": 2,
                "Name": "eth0",
                "Routes": [
                    {{
                        "Family": 10,
                        "Destination": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
                        "DestinationPrefixLength": 0,
                        "Gateway": {gw},
                        "Type": 1,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10,
                        "Destination": {rio_dst},
                        "DestinationPrefixLength": 32,
                        "Gateway": {gw},
                        "Type": 1,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10,
                        "Destination": {dst},
                        "DestinationPrefixLength": 64,
                        "Type": 1,
                        "LifetimeUSec": 8000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }}
                ]
            }}"#
        );
        let parsed = parse_describe_link_at(&json, Some(1_000_000)).unwrap();
        // デフォルトルート (::/0) および Gateway 付き RIO (2404:1a8::/32) は除外される
        assert_eq!(parsed.ra, vec![ra_candidate("240b:250:1234:5600::", 64)]);
    }

    #[test]
    fn test_parse_ra_demotes_deprecated_even_if_onlink_route_remains() {
        // PreferredLifetime=0 になった旧プレフィックスは Routes に ValidLifetime が残っていても
        // 非 deprecated には昇格せず、新プレフィックスより低優先度の deprecated 候補として残る
        let old_addr = octets_json("240b:250:1234:5600::1234");
        let old_pfx = octets_json("240b:250:1234:5600::");
        let new_addr = octets_json("240b:250:1234:5700::1234");
        let new_pfx = octets_json("240b:250:1234:5700::");
        let json = format!(
            r#"{{
                "Addresses": [
                    {{
                        "Family": 10,
                        "Address": {old_addr},
                        "PrefixLength": 64,
                        "Scope": 0,
                        "Flags": 32,
                        "FlagsString": "deprecated",
                        "PreferredLifetimeUSec": 0,
                        "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10,
                        "Address": {new_addr},
                        "PrefixLength": 64,
                        "Scope": 0,
                        "Flags": 0,
                        "PreferredLifetimeUSec": 5000000,
                        "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }}
                ],
                "Routes": [
                    {{
                        "Family": 10,
                        "Destination": {old_pfx},
                        "DestinationPrefixLength": 64,
                        "Type": 1,
                        "LifetimeUSec": 9000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10,
                        "Destination": {new_pfx},
                        "DestinationPrefixLength": 64,
                        "Type": 1,
                        "LifetimeUSec": 9000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }}
                ]
            }}"#
        );
        let parsed = parse_describe_link_at(&json, Some(1_000_000)).unwrap();
        assert_eq!(
            parsed.ra,
            vec![
                ra_candidate("240b:250:1234:5700::", 64),
                ra_deprecated("240b:250:1234:5600::", 64),
            ]
        );
    }

    #[test]
    fn test_parse_ra_keeps_prefix_when_only_temp_address_is_deprecated() {
        // 同一 /64 で旧プライバシーアドレスが deprecated でも、主アドレスが有効なら残す
        let temp_addr = octets_json("240b:250:1234:5600::aaaa");
        let primary_addr = octets_json("240b:250:1234:5600::1111");
        let json = format!(
            r#"{{
                "Addresses": [
                    {{
                        "Family": 10,
                        "Address": {temp_addr},
                        "PrefixLength": 64,
                        "Scope": 0,
                        "Flags": 33,
                        "FlagsString": "temporary,deprecated",
                        "PreferredLifetimeUSec": 0,
                        "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10,
                        "Address": {primary_addr},
                        "PrefixLength": 64,
                        "Scope": 0,
                        "Flags": 0,
                        "PreferredLifetimeUSec": 5000000,
                        "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "NDisc",
                        "ConfigState": "configured"
                    }}
                ]
            }}"#
        );
        let parsed = parse_describe_link_at(&json, Some(1_000_000)).unwrap();
        assert_eq!(parsed.ra, vec![ra_candidate("240b:250:1234:5600::", 64)]);
    }

    #[test]
    fn test_parse_filters_non_global_non_ndisc_and_ce_128() {
        let link_local = octets_json("fe80::1");
        let ula = octets_json("fd12:3456:789a::1");
        let ce_128 = octets_json("240b:250:1234:5600:e:a12:3400:5600");
        let static_64 = octets_json("2001:db8:9999::1");
        let dadfailed = octets_json("2001:db8:dead::1");
        let removing = octets_json("2001:db8:beef::1");
        let valid_ra = octets_json("240b:250:1234:5600::1");
        let json = format!(
            r#"{{
                "Addresses": [
                    {{"Family": 2, "Address": [192,0,2,1], "PrefixLength": 24, "ConfigSource": "DHCPv4"}},
                    {{"Family": 10, "Address": {link_local}, "PrefixLength": 64, "Scope": 253, "ConfigSource": "NDisc"}},
                    {{"Family": 10, "Address": {ula}, "PrefixLength": 64, "Scope": 0, "ConfigSource": "NDisc"}},
                    {{"Family": 10, "Address": {ce_128}, "PrefixLength": 128, "Scope": 0, "ConfigSource": "foreign"}},
                    {{"Family": 10, "Address": {static_64}, "PrefixLength": 64, "Scope": 0, "ConfigSource": "static"}},
                    {{"Family": 10, "Address": {dadfailed}, "PrefixLength": 64, "Scope": 0, "Flags": 8, "ConfigSource": "NDisc"}},
                    {{"Family": 10, "Address": {removing}, "PrefixLength": 64, "Scope": 0, "ConfigSource": "NDisc", "ConfigState": "configured,removing"}},
                    {{"Family": 10, "Address": {valid_ra}, "PrefixLength": 64, "Scope": 0, "ConfigSource": "NDisc", "ConfigState": "configured"}}
                ]
            }}"#
        );
        let parsed = parse_describe_link(&json).unwrap();
        assert_eq!(parsed.ra, vec![ra_candidate("240b:250:1234:5600::", 64)]);
    }

    #[test]
    fn test_parse_boottime_lifetimes_demotes_preferred_and_excludes_valid() {
        let pd_valid_exp = octets_json("240b:250:0000:1000::");
        let pd_pref_exp = octets_json("240b:250:1111:1100::");
        let pd_ok = octets_json("240b:250:2222:2200::");
        let ra_valid_exp = octets_json("240b:250:2222:3000::1");
        let ra_pref_exp = octets_json("240b:250:3333:3300::1");
        let ra_ok = octets_json("240b:250:4444:4400::1");
        let json = format!(
            r#"{{
                "DHCPv6Client": {{
                    "Prefixes": [
                        {{"Prefix": {pd_valid_exp}, "PrefixLength": 56, "PreferredLifetimeUSec": 1000, "ValidLifetimeUSec": 2000}},
                        {{"Prefix": {pd_pref_exp}, "PrefixLength": 56, "PreferredLifetimeUSec": 1000, "ValidLifetimeUSec": 5000}},
                        {{"Prefix": {pd_ok}, "PrefixLength": 56, "PreferredLifetimeUSec": 3000, "ValidLifetimeUSec": 5000}}
                    ]
                }},
                "Addresses": [
                    {{"Family": 10, "Address": {ra_valid_exp}, "PrefixLength": 64, "Scope": 0, "PreferredLifetimeUSec": 1000, "ValidLifetimeUSec": 2000, "ConfigSource": "NDisc"}},
                    {{"Family": 10, "Address": {ra_pref_exp}, "PrefixLength": 64, "Scope": 0, "PreferredLifetimeUSec": 2000, "ValidLifetimeUSec": 5000, "ConfigSource": "NDisc"}},
                    {{"Family": 10, "Address": {ra_ok}, "PrefixLength": 64, "Scope": 0, "PreferredLifetimeUSec": 4000, "ValidLifetimeUSec": 5000, "ConfigSource": "NDisc"}}
                ]
            }}"#
        );
        let parsed = parse_describe_link_at(&json, Some(2000)).unwrap();
        // ValidLifetime 失効は除外され、PreferredLifetime のみ失効は deprecated=true で後置される
        assert_eq!(
            parsed.dhcpv6_pd,
            vec![
                pd_candidate("240b:250:2222:2200::", 56),
                pd_deprecated("240b:250:1111:1100::", 56),
            ]
        );
        assert_eq!(
            parsed.ra,
            vec![
                ra_candidate("240b:250:4444:4400::", 64),
                ra_deprecated("240b:250:3333:3300::", 64),
            ]
        );
    }

    #[test]
    fn test_parse_multiple_ra_prefixes_is_deterministic() {
        let p1 = octets_json("240b:250:1234:5600::1");
        let p2 = octets_json("2408:1234:5678:9abc::1");
        let json_a = format!(
            r#"{{"Addresses":[
                {{"Family":10,"Address":{p1},"PrefixLength":64,"Scope":0,"ConfigSource":"NDisc"}},
                {{"Family":10,"Address":{p2},"PrefixLength":64,"Scope":0,"ConfigSource":"NDisc"}}
            ]}}"#
        );
        let json_b = format!(
            r#"{{"Addresses":[
                {{"Family":10,"Address":{p2},"PrefixLength":64,"Scope":0,"ConfigSource":"NDisc"}},
                {{"Family":10,"Address":{p1},"PrefixLength":64,"Scope":0,"ConfigSource":"NDisc"}}
            ]}}"#
        );
        let a = parse_describe_link(&json_a).unwrap();
        let b = parse_describe_link(&json_b).unwrap();
        assert_eq!(a, b);
        assert_eq!(
            a.ra,
            vec![
                ra_candidate("2408:1234:5678:9abc::", 64),
                ra_candidate("240b:250:1234:5600::", 64),
            ]
        );
    }

    #[test]
    fn test_select_prefix_source_modes_and_filter() {
        let lp = LinkPrefixes {
            dhcpv6_pd: vec![pd_candidate("240b:250:1234:5600::", 56)],
            ra: vec![
                ra_candidate("2408:1234:5678:9abc::", 64),
                ra_candidate("240b:250:1234:5600::", 64),
            ],
        };

        // Auto: PD 優先、RA が後続
        assert_eq!(
            lp.select(PrefixSource::Auto, None),
            vec![
                pd_candidate("240b:250:1234:5600::", 56),
                ra_candidate("2408:1234:5678:9abc::", 64),
                ra_candidate("240b:250:1234:5600::", 64),
            ]
        );
        // Dhcpv6Pd: PD のみ
        assert_eq!(
            lp.select(PrefixSource::Dhcpv6Pd, None),
            vec![pd_candidate("240b:250:1234:5600::", 56)]
        );
        // Ra: RA のみ
        assert_eq!(
            lp.select(PrefixSource::Ra, None),
            vec![
                ra_candidate("2408:1234:5678:9abc::", 64),
                ra_candidate("240b:250:1234:5600::", 64),
            ]
        );
        // prefix_filter で NGN 閉域網プレフィックス (2408:...) を除外
        let filter: Ipv6PrefixFilter = "240b:250::/31".parse().unwrap();
        assert_eq!(
            lp.select(PrefixSource::Ra, Some(filter)),
            vec![ra_candidate("240b:250:1234:5600::", 64)]
        );

        // Auto で PD が deprecated でも valid 残存中は RA より優先される
        let dep_pd = LinkPrefixes {
            dhcpv6_pd: vec![pd_deprecated("240b:250:1234:5600::", 56)],
            ra: vec![ra_candidate("240b:250:9999:8800::", 64)],
        };
        assert_eq!(
            dep_pd.select(PrefixSource::Auto, None),
            vec![
                pd_deprecated("240b:250:1234:5600::", 56),
                ra_candidate("240b:250:9999:8800::", 64),
            ]
        );

        // Auto で同一 (addr, len) が PD と RA の両方にある場合は PD 側のみ残す
        let dup = LinkPrefixes {
            dhcpv6_pd: vec![pd_candidate("240b:250:1234:5600::", 64)],
            ra: vec![ra_candidate("240b:250:1234:5600::", 64)],
        };
        assert_eq!(
            dup.select(PrefixSource::Auto, None),
            vec![pd_candidate("240b:250:1234:5600::", 64)]
        );
    }

    #[test]
    fn test_parse_wan_addrs_priority_and_filtering() {
        let stable = octets_json("2404:8e00:1234:5600::100");
        let temp = octets_json("2404:8e00:1234:5600::999");
        let dep = octets_json("2404:8e00:1234:5600::50");
        let foreign = octets_json("2404:8e00:1234:5600::200");
        let tentative = octets_json("2404:8e00:1234:5600::300");
        let dadfailed = octets_json("2404:8e00:1234:5600::400");
        let linklocal = octets_json("fe80::1");
        let ula = octets_json("fd00::1");
        let other = octets_json("2408:1234:5678:9abc::1");

        let json = format!(
            r#"{{
                "Addresses": [
                    {{
                        "Family": 10, "Address": {temp}, "PrefixLength": 64, "Scope": 0,
                        "Flags": 1, "FlagsString": "temporary",
                        "PreferredLifetimeUSec": 5000000, "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "NDisc", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {dep}, "PrefixLength": 64, "Scope": 0,
                        "Flags": 32, "FlagsString": "deprecated",
                        "PreferredLifetimeUSec": 0, "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "NDisc", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {foreign}, "PrefixLength": 64, "Scope": 0,
                        "Flags": 0, "ConfigSource": "foreign", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {stable}, "PrefixLength": 128, "Scope": 0,
                        "Flags": 0, "PreferredLifetimeUSec": 5000000, "ValidLifetimeUSec": 9000000,
                        "ConfigSource": "DHCPv6", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {tentative}, "PrefixLength": 64, "Scope": 0,
                        "Flags": 64, "FlagsString": "tentative",
                        "ConfigSource": "NDisc", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {dadfailed}, "PrefixLength": 64, "Scope": 0,
                        "Flags": 8, "FlagsString": "dadfailed",
                        "ConfigSource": "NDisc", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {linklocal}, "PrefixLength": 64, "Scope": 253,
                        "Flags": 0, "ConfigSource": "static", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {ula}, "PrefixLength": 64, "Scope": 0,
                        "Flags": 0, "ConfigSource": "NDisc", "ConfigState": "configured"
                    }},
                    {{
                        "Family": 10, "Address": {other}, "PrefixLength": 64, "Scope": 0,
                        "Flags": 0, "ConfigSource": "NDisc", "ConfigState": "configured"
                    }}
                ]
            }}"#
        );

        let all = parse_describe_link_wan_addrs_at(&json, Some(1_000_000), None).unwrap();
        let addrs: Vec<Ipv6Addr> = all.iter().map(|c| c.addr).collect();
        // 優先順: 非deprecated・非temporary・非foreign (stable, other) → foreign → temporary → deprecated
        assert_eq!(
            addrs,
            vec![
                "2404:8e00:1234:5600::100".parse::<Ipv6Addr>().unwrap(),
                "2408:1234:5678:9abc::1".parse::<Ipv6Addr>().unwrap(),
                "2404:8e00:1234:5600::200".parse::<Ipv6Addr>().unwrap(),
                "2404:8e00:1234:5600::999".parse::<Ipv6Addr>().unwrap(),
                "2404:8e00:1234:5600::50".parse::<Ipv6Addr>().unwrap(),
            ]
        );

        // prefix_filter で 2404:8e00::/32 に絞り込むと other (2408:...) が除外される
        let filter: Ipv6PrefixFilter = "2404:8e00::/32".parse().unwrap();
        let filtered =
            parse_describe_link_wan_addrs_at(&json, Some(1_000_000), Some(filter)).unwrap();
        assert!(
            !filtered
                .iter()
                .any(|c| c.addr == "2408:1234:5678:9abc::1".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(
            filtered[0].addr,
            "2404:8e00:1234:5600::100".parse::<Ipv6Addr>().unwrap()
        );
    }
}
