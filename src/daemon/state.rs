use std::collections::BTreeMap;

use crate::map::rule::{MapRule, MapeParams};

/// カーネルに適用済みの 1 トンネル分の構成。
/// `params` と `tunnel_ifindex` は常に組で存在するため 1 つの型にまとめる。
#[derive(Clone, Debug, PartialEq)]
pub struct AppliedTunnel {
    /// 現在適用中のパラメータ
    pub params: MapeParams,
    /// 作成済みトンネルの ifindex
    pub tunnel_ifindex: u32,
}

pub struct DaemonState {
    /// トンネルインターフェース名 → 現在適用中の構成（空 = 未適用）
    pub applied: BTreeMap<String, AppliedTunnel>,
    /// DHCPv6 capture または静的ルールから受け取った MAP Rule
    pub pending_map_rules: Vec<MapRule>,
    /// WAN インターフェースの ifindex（起動時に取得）
    pub wan_ifindex: u32,
    /// `table ip mapeced` が `applied` と一致していない可能性がある（直前の nftables 適用が失敗した）。
    /// `true` の間は次回の `reconcile` でトンネル差分の有無にかかわらず nftables を再適用する。
    pub nft_out_of_sync: bool,
}
