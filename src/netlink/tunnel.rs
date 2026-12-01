use std::net::Ipv6Addr;

use netlink_packet_route::IpProtocol;
use netlink_packet_route::link::{InfoData, InfoIpTunnel, InfoKind, Ip6TunnelFlags, LinkMessage};
use rtnetlink::{Handle, LinkMessageBuilder, LinkUnspec};

use crate::error::MapEError;

/// IFLA_IPTUN_DATA の中身（トンネル作成・changelink 共通）
///
/// `Ip6TunnelFlags::IgnEncapLimit`（IP6_TNL_F_IGN_ENCAP_LIMIT）を必ず立て、
/// IFLA_IPTUN_ENCAP_LIMIT は送らない。Tunnel Encapsulation Limit オプション
/// （Destination Options ヘッダー）を付けないため。
/// v6プラスの BR は IPv6 ヘッダー直後に IPv4 が続くパケットのみ受け付ける。
fn build_iptun_data(local: Ipv6Addr, remote: Ipv6Addr, link_ifindex: u32) -> Vec<InfoIpTunnel> {
    vec![
        InfoIpTunnel::Link(link_ifindex),
        InfoIpTunnel::Local(local.into()),
        InfoIpTunnel::Remote(remote.into()),
        InfoIpTunnel::Ttl(64),
        InfoIpTunnel::Protocol(IpProtocol::Ipip),
        InfoIpTunnel::Ipv6Flags(Ip6TunnelFlags::IgnEncapLimit),
    ]
}

/// ip6tnl の IFLA_LINKINFO を持つリンクメッセージを組み立てる
///
/// rtnetlink の `LinkIp6Tnl` は名前必須のため使わず、名前指定（作成）と
/// ifindex 指定（changelink）の両方で同じ属性を送れるようにする。
fn build_ip6tnl_message(
    builder: LinkMessageBuilder<LinkUnspec>,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    link_ifindex: u32,
) -> LinkMessage {
    builder
        .set_info_data(InfoData::IpTunnel(build_iptun_data(
            local,
            remote,
            link_ifindex,
        )))
        .build()
}

fn ip6tnl_builder() -> LinkMessageBuilder<LinkUnspec> {
    LinkMessageBuilder::<LinkUnspec>::new_with_info_kind(InfoKind::Ip6Tnl)
}

/// 名前のインターフェースが存在すれば削除する
async fn delete_link_if_exists(handle: &Handle, name: &str) -> Result<(), MapEError> {
    let ifindex = match nix::net::if_::if_nametoindex(name) {
        Ok(idx) => idx,
        Err(nix::errno::Errno::ENODEV | nix::errno::Errno::ENXIO) => return Ok(()),
        Err(e) => {
            return Err(MapEError::NetlinkError(format!(
                "if_nametoindex({name}) failed: {e}"
            )));
        }
    };
    handle
        .link()
        .del(ifindex)
        .execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))
}

/// ip6tnl トンネルインターフェースを DOWN 状態で作成する
///
/// MTU は作成時属性に含め、作成後の ifindex 取得に失敗した場合は
/// 作成したトンネルを削除してロールバックする。
/// `systemd-networkd` 側で `[Link] ActivationPolicy=manual` かつ
/// `ConfigureWithoutCarrier` 無効（既定）を設定しておく前提のもと、
/// トンネルの UP（キャリア確立）を契機にルートが設定されるよう、
/// アドレス・nftables・tc の適用が完了した後に [`set_tunnel_up`] で UP にする。
/// 戻り値: 作成したインターフェースの ifindex
pub async fn create_tunnel(
    handle: &Handle,
    name: &str,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    link_ifindex: u32,
    mtu: Option<u32>,
) -> Result<u32, MapEError> {
    let mut builder = ip6tnl_builder().name(name);
    if let Some(mtu_val) = mtu {
        builder = builder.mtu(mtu_val);
    }
    let message = build_ip6tnl_message(builder, local, remote, link_ifindex);
    handle
        .link()
        .add(message)
        .execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))?;

    let ifindex = match super::ifindex(name) {
        Ok(idx) => idx,
        Err(e) => {
            let _ = delete_link_if_exists(handle, name).await;
            return Err(e);
        }
    };

    Ok(ifindex)
}

/// トンネルインターフェースを UP にする（アドレス・nftables・tc 適用後に呼ぶ）
pub async fn set_tunnel_up(handle: &Handle, ifindex: u32) -> Result<(), MapEError> {
    handle
        .link()
        .set(LinkUnspec::new_with_index(ifindex).up().build())
        .execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))
}

/// ip6tnl トンネルインターフェースを削除する（存在しない場合は成功を返す）
pub async fn delete_tunnel(handle: &Handle, name: &str) -> Result<(), MapEError> {
    delete_link_if_exists(handle, name).await
}

/// トンネルが既に存在する場合は削除して再作成する（初回 apply・CE IPv6 変化時に使用）
pub async fn ensure_tunnel(
    handle: &Handle,
    name: &str,
    local: Ipv6Addr,
    remote: Ipv6Addr,
    link_ifindex: u32,
    mtu: Option<u32>,
) -> Result<u32, MapEError> {
    // 既存トンネルがあれば削除
    delete_link_if_exists(handle, name).await?;

    create_tunnel(handle, name, local, remote, link_ifindex, mtu).await
}

/// BR アドレス（remote エンドポイント）を in-place 更新する
/// トンネルを再作成せずに済むため、BR 変化時の通信断を最小化する
///
/// カーネルの ip6tnl changelink は渡されなかったパラメータを 0 で上書きするため、
/// remote だけでなく作成時と同じ全パラメータを送る。
pub async fn update_tunnel_remote(
    handle: &Handle,
    ifindex: u32,
    local: Ipv6Addr,
    new_remote: Ipv6Addr,
    link_ifindex: u32,
) -> Result<(), MapEError> {
    let message = build_ip6tnl_message(
        ip6tnl_builder().index(ifindex),
        local,
        new_remote,
        link_ifindex,
    );
    handle
        .link()
        .set(message)
        .execute()
        .await
        .map_err(|e| MapEError::NetlinkError(e.to_string()))
}

#[cfg(test)]
mod tests {
    use netlink_packet_route::link::{LinkAttribute, LinkInfo};
    use rtnetlink::packet_core::Emitable;

    use super::*;

    // linux/if_tunnel.h
    const IFLA_IPTUN_LINK: u16 = 1;
    const IFLA_IPTUN_LOCAL: u16 = 2;
    const IFLA_IPTUN_REMOTE: u16 = 3;
    const IFLA_IPTUN_TTL: u16 = 4;
    const IFLA_IPTUN_ENCAP_LIMIT: u16 = 6;
    const IFLA_IPTUN_FLAGS: u16 = 8;
    const IFLA_IPTUN_PROTO: u16 = 9;
    /// linux/ip6_tunnel.h
    const IP6_TNL_F_IGN_ENCAP_LIMIT: u32 = 0x1;
    const IPPROTO_IPIP: u8 = 4;

    /// カーネルへ送られる IFLA_IPTUN_* NLA 列のバイト表現
    fn emit_iptun_data(local: Ipv6Addr, remote: Ipv6Addr, link_ifindex: u32) -> Vec<u8> {
        let nlas = build_iptun_data(local, remote, link_ifindex);
        let nlas = nlas.as_slice();
        let mut buf = vec![0u8; nlas.buffer_len()];
        nlas.emit(&mut buf);
        buf
    }

    /// NLA 列から指定 type のペイロードを取り出す
    fn find_nla(data: &[u8], nla_type: u16) -> Option<&[u8]> {
        let mut off = 0;
        while off + 4 <= data.len() {
            let len = u16::from_ne_bytes([data[off], data[off + 1]]) as usize;
            let ty = u16::from_ne_bytes([data[off + 2], data[off + 3]]);
            if ty == nla_type {
                return Some(&data[off + 4..off + len]);
            }
            off += (len + 3) & !3;
        }
        None
    }

    #[test]
    fn build_iptun_data_has_required_nlas() {
        let local = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let remote = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let data = emit_iptun_data(local, remote, 3);

        assert_eq!(
            find_nla(&data, IFLA_IPTUN_LINK),
            Some(&3u32.to_ne_bytes()[..])
        );
        assert_eq!(find_nla(&data, IFLA_IPTUN_LOCAL), Some(&local.octets()[..]));
        assert_eq!(
            find_nla(&data, IFLA_IPTUN_REMOTE),
            Some(&remote.octets()[..])
        );
        assert_eq!(find_nla(&data, IFLA_IPTUN_TTL), Some(&[64u8][..]));
        assert_eq!(find_nla(&data, IFLA_IPTUN_PROTO), Some(&[IPPROTO_IPIP][..]));
    }

    #[test]
    fn build_iptun_data_ignores_encap_limit() {
        // v6プラス BR は Destination Options ヘッダー付きパケットを受け付けないため
        // IP6_TNL_F_IGN_ENCAP_LIMIT が必須で、ENCAP_LIMIT 属性も送らない
        let data = emit_iptun_data(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, 1);
        let flags = find_nla(&data, IFLA_IPTUN_FLAGS).expect("IFLA_IPTUN_FLAGS missing");
        let flags = u32::from_ne_bytes(flags.try_into().unwrap());
        assert_eq!(flags & IP6_TNL_F_IGN_ENCAP_LIMIT, IP6_TNL_F_IGN_ENCAP_LIMIT);
        assert_eq!(find_nla(&data, IFLA_IPTUN_ENCAP_LIMIT), None);
    }

    fn link_info(msg: &LinkMessage) -> &[LinkInfo] {
        msg.attributes
            .iter()
            .find_map(|a| match a {
                LinkAttribute::LinkInfo(infos) => Some(infos.as_slice()),
                _ => None,
            })
            .expect("IFLA_LINKINFO missing")
    }

    #[test]
    fn ip6tnl_messages_carry_kind_and_iptun_data() {
        let local = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let remote = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let expected = build_iptun_data(local, remote, 3);

        let create =
            build_ip6tnl_message(ip6tnl_builder().name("ip6tnl1").mtu(1460), local, remote, 3);
        assert!(
            create
                .attributes
                .contains(&LinkAttribute::IfName("ip6tnl1".to_string()))
        );
        assert!(create.attributes.contains(&LinkAttribute::Mtu(1460)));
        let update = build_ip6tnl_message(ip6tnl_builder().index(7), local, remote, 3);
        assert_eq!(update.header.index, 7);

        for msg in [&create, &update] {
            assert_eq!(
                link_info(msg),
                &[
                    LinkInfo::Kind(InfoKind::Ip6Tnl),
                    LinkInfo::Data(InfoData::IpTunnel(expected.clone())),
                ]
            );
        }
    }
}
