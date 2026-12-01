use crate::map::rule::{MapRule, MapeParams};

/// カーネルに適用済みの MAP-E 構成。
/// `params` と `tunnel_ifindex` は常に組で存在するため 1 つの型にまとめる。
#[derive(Clone, Debug, PartialEq)]
pub struct AppliedState {
    /// 現在適用中のパラメータ
    pub params: MapeParams,
    /// 作成済みトンネルの ifindex
    pub tunnel_ifindex: u32,
}

pub struct DaemonState {
    /// 現在適用中の構成（None = 未適用）
    pub applied: Option<AppliedState>,
    /// DHCPv6 capture または静的ルールから受け取った MAP Rule
    pub pending_map_rules: Vec<MapRule>,
    /// WAN インターフェースの ifindex（起動時に取得）
    pub wan_ifindex: u32,
}
