use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::TryStreamExt;
use netlink_packet_route::address::{AddressAttribute, AddressFlags};
use rtnetlink::Handle;

use crate::error::MapEError;

/// WAN または tunnel インターフェースに IPv6 /128 アドレスを追加する（既存時は置換し冪等）
///
/// CE アドレスは委任プレフィックスから一意に決まり重複し得ないため、
/// `IFA_F_NODAD` を付けて DAD（約 1 秒の tentative 期間）を省略する。
/// tentative の間はトンネルの送信元に使えず、起動直後に通信できないため。
pub async fn add_ipv6_addr(handle: &Handle, ifindex: u32, addr: Ipv6Addr) -> Result<(), MapEError> {
    let mut req = handle
        .address()
        .add(ifindex, IpAddr::V6(addr), 128)
        .replace();
    req.message_mut()
        .attributes
        .push(AddressAttribute::Flags(AddressFlags::Nodad));
    req.execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))
}

/// WAN または tunnel インターフェースから IPv6 /128 アドレスを削除する（存在しない場合は無視）
pub async fn del_ipv6_addr(handle: &Handle, ifindex: u32, addr: Ipv6Addr) -> Result<(), MapEError> {
    let target = IpAddr::V6(addr);
    let mut addrs = handle
        .address()
        .get()
        .set_link_index_filter(ifindex)
        .execute();

    while let Some(msg) = addrs
        .try_next()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))?
    {
        if msg.header.prefix_len != 128 {
            continue;
        }
        for attr in &msg.attributes {
            if let AddressAttribute::Address(a) = attr
                && *a == target
            {
                handle
                    .address()
                    .del(msg)
                    .execute()
                    .await
                    .map_err(|e| MapEError::NetlinkError(e.to_string()))?;
                return Ok(());
            }
        }
    }
    Ok(())
}

/// tunnel インターフェースに IPv4 /32 アドレスを追加する（CE IPv4、既存時は置換し冪等）
pub async fn add_ipv4_addr(handle: &Handle, ifindex: u32, addr: Ipv4Addr) -> Result<(), MapEError> {
    handle
        .address()
        .add(ifindex, IpAddr::V4(addr), 32)
        .replace()
        .execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))
}

/// tunnel インターフェースから IPv4 /32 アドレスを削除する（存在しない場合は無視）
pub async fn del_ipv4_addr(handle: &Handle, ifindex: u32, addr: Ipv4Addr) -> Result<(), MapEError> {
    let target = IpAddr::V4(addr);
    let mut addrs = handle
        .address()
        .get()
        .set_link_index_filter(ifindex)
        .execute();

    while let Some(msg) = addrs
        .try_next()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))?
    {
        if msg.header.prefix_len != 32 {
            continue;
        }
        for attr in &msg.attributes {
            if let AddressAttribute::Address(a) = attr
                && *a == target
            {
                handle
                    .address()
                    .del(msg)
                    .execute()
                    .await
                    .map_err(|e| MapEError::NetlinkError(e.to_string()))?;
                return Ok(());
            }
        }
    }
    Ok(())
}
