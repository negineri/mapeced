//! nftables（SNAT・fwmark 付与）と tc（ポート変換）の設定。
//!
//! - [`ruleset`]: `table ip mapeced` の生成・適用・削除
//! - [`tc`]: tc フィルタの生成・適用・削除
//! - [`mark`]: 両者が共有する fwmark の定義

mod command;
pub mod ruleset;
pub mod tc;

/// nftables と tc で共有するパケットマーク（fwmark の下位 8 ビット）
///
/// egress は nftables の `mapeced-mark` チェインで、ingress は tc の `skbedit` で付与する。
/// TCP と UDP は最下位ビットだけが異なるため、[`mark::TCP_UDP_MASK`] で両方にマッチできる。
pub mod mark {
    /// egress TCP（C 空間 → S 空間変換対象）
    pub const EGRESS_TCP: u32 = 0x54;
    /// egress UDP（C 空間 → S 空間変換対象）
    pub const EGRESS_UDP: u32 = 0x55;
    /// egress ICMP echo request
    pub const EGRESS_ICMP_ECHO_REQUEST: u32 = 0x59;
    /// ingress TCP（S 空間 → C 空間変換対象）
    pub const INGRESS_TCP: u32 = 0x64;
    /// ingress UDP（S 空間 → C 空間変換対象）
    pub const INGRESS_UDP: u32 = 0x65;
    /// ingress ICMP echo reply
    pub const INGRESS_ICMP_ECHO_REPLY: u32 = 0x69;
    /// ingress ICMP destination unreachable（type 3）
    pub const INGRESS_ICMP_DEST_UNREACH: u32 = 0x79;
    /// ingress ICMP time exceeded（type 11）
    pub const INGRESS_ICMP_TIME_EXCEEDED: u32 = 0x89;

    /// TCP / UDP のマークを 1 つのフィルタでまとめてマッチするマスク
    pub const TCP_UDP_MASK: u32 = 0xfe;
    /// 1 種類のマークだけにマッチするマスク
    pub const EXACT_MASK: u32 = 0xff;

    const _: () = assert!(EGRESS_TCP & TCP_UDP_MASK == EGRESS_UDP & TCP_UDP_MASK);
    const _: () = assert!(INGRESS_TCP & TCP_UDP_MASK == INGRESS_UDP & TCP_UDP_MASK);
}

/// `ruleset` と `tc` のテストで共有するパラメータ
#[cfg(test)]
mod test_params {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::map::rule::MapeParams;

    pub(super) fn make_v6plus_params(psid: u16, a_min: u16) -> MapeParams {
        // v6プラス固定パラメータ: psid_offset=4, psid_len=8, M=4
        // port_start/port_end は calc_continuous_range に準拠
        // PORT_START = (1<<15) + (a_min<<4)
        let port_start = (1u16 << 15) + (a_min << 4);
        // PORT_END = PORT_START + (16 - a_min) * 16 - 1
        let num_blocks = 16u32 - a_min as u32;
        let port_end = (port_start as u32 + num_blocks * 16 - 1) as u16;

        MapeParams {
            ipv4_addr: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ce_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            br_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            psid_offset: 4,
            psid_len: 8,
            psid,
            port_start,
            port_end,
            manage_wan_ipv6: true,
        }
    }

    pub(super) fn make_psid_offset_zero_params() -> MapeParams {
        MapeParams {
            ipv4_addr: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ce_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            br_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            psid_offset: 0,
            psid_len: 8,
            psid: 5,
            port_start: 1280,
            port_end: 1535,
            manage_wan_ipv6: true,
        }
    }
}
