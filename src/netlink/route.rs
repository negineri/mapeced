use std::net::Ipv4Addr;

use futures::TryStreamExt;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteType,
};
use rtnetlink::{Handle, RouteMessageBuilder};

use crate::error::MapEError;

/// `RT_TABLE_MAIN` のユニキャスト経路かどうかを判定する。
///
/// 拡張テーブル属性 `RTA_TABLE` が存在する場合はその値を、存在しない場合は
/// ヘッダの `table` フィールドを確認する。
fn is_main_unicast_route(route: &RouteMessage) -> bool {
    if route.header.kind != RouteType::Unicast {
        return false;
    }
    let table_id = route
        .attributes
        .iter()
        .find_map(|attr| match attr {
            RouteAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(u32::from(route.header.table));
    table_id == u32::from(RouteHeader::RT_TABLE_MAIN)
}

/// デフォルトルート（0.0.0.0/0）を tunnel インターフェース経由に設定する（既存時は置換し冪等）
pub async fn add_default_route(handle: &Handle, tunnel_ifindex: u32) -> Result<(), MapEError> {
    handle
        .route()
        .add(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .output_interface(tunnel_ifindex)
                .build(),
        )
        .replace()
        .execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))
}

/// デフォルトルート（0.0.0.0/0）を tunnel インターフェース経由から削除する（存在しない場合は無視）
pub async fn del_default_route(handle: &Handle, tunnel_ifindex: u32) -> Result<(), MapEError> {
    let mut routes = handle
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
        .execute();

    while let Some(route) = routes
        .try_next()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))?
    {
        if !is_main_unicast_route(&route) || route.header.destination_prefix_length != 0 {
            continue;
        }
        let has_oif = route
            .attributes
            .iter()
            .any(|attr| matches!(attr, RouteAttribute::Oif(oif) if *oif == tunnel_ifindex));
        if has_oif {
            handle
                .route()
                .del(route)
                .execute()
                .await
                .map_err(|e| MapEError::NetlinkError(e.to_string()))?;
            return Ok(());
        }
    }
    Ok(())
}

/// FMR ルート（MAP Rule の IPv4 プレフィックス宛）を追加する（既存時は置換し冪等）
pub async fn add_fmr_route(
    handle: &Handle,
    prefix: Ipv4Addr,
    prefix_len: u8,
    tunnel_ifindex: u32,
) -> Result<(), MapEError> {
    handle
        .route()
        .add(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(prefix, prefix_len)
                .output_interface(tunnel_ifindex)
                .build(),
        )
        .replace()
        .execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))
}

/// FMR ルート（MAP Rule の IPv4 プレフィックス宛）を削除する（存在しない場合は無視）
pub async fn del_fmr_route(
    handle: &Handle,
    prefix: Ipv4Addr,
    prefix_len: u8,
    tunnel_ifindex: u32,
) -> Result<(), MapEError> {
    let mut routes = handle
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
        .execute();

    while let Some(route) = routes
        .try_next()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))?
    {
        if !is_main_unicast_route(&route) || route.header.destination_prefix_length != prefix_len {
            continue;
        }
        let has_dest = route.attributes.iter().any(|attr| {
            matches!(
                attr,
                RouteAttribute::Destination(RouteAddress::Inet(dest)) if *dest == prefix
            )
        });
        let has_oif = route
            .attributes
            .iter()
            .any(|attr| matches!(attr, RouteAttribute::Oif(oif) if *oif == tunnel_ifindex));
        if has_dest && has_oif {
            handle
                .route()
                .del(route)
                .execute()
                .await
                .map_err(|e| MapEError::NetlinkError(e.to_string()))?;
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_main_unicast_route() {
        let mut msg = RouteMessageBuilder::<Ipv4Addr>::new().build();
        msg.header.kind = RouteType::Unicast;
        msg.header.table = RouteHeader::RT_TABLE_MAIN;
        assert!(is_main_unicast_route(&msg));

        // 別テーブル（RTA_TABLE = 100）は対象外
        let mut custom_table = msg.clone();
        custom_table.attributes.push(RouteAttribute::Table(100));
        assert!(!is_main_unicast_route(&custom_table));

        // RTN_UNREACHABLE / RTN_LOCAL 等は対象外
        let mut unreachable = msg.clone();
        unreachable.header.kind = RouteType::Unreachable;
        assert!(!is_main_unicast_route(&unreachable));
    }
}
