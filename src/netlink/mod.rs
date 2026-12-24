#[cfg(target_os = "linux")]
pub mod addr;
#[cfg(target_os = "linux")]
pub mod tunnel;

use crate::error::MapEError;

/// インターフェース名から ifindex を引く
///
/// RTM_GETLINK は使わない。応答のリンクメッセージを netlink-packet-route が解析すると、
/// クレートが知らない新しいカーネルの属性（IFLA_INET6_CONF の拡張など）で警告が出るため。
pub fn ifindex(name: &str) -> Result<u32, MapEError> {
    nix::net::if_::if_nametoindex(name).map_err(|e| MapEError::InterfaceNotFound {
        name: name.to_string(),
        reason: e.to_string(),
    })
}

/// rtnetlink の失敗を [`MapEError::NetlinkError`] に変換する（`map_err` 用）
pub(crate) fn netlink_error(e: impl std::fmt::Display) -> MapEError {
    MapEError::NetlinkError(e.to_string())
}
