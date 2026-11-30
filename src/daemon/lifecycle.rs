use tracing::info;

use crate::config::Config;
use crate::error::MapEError;
use crate::map::rule::MapeParams;
use crate::netlink::{addr, route, tunnel};
use crate::nftables::manager::{NftManager, TcManager};

use super::state::DaemonState;

/// 初回適用: トンネル作成 → アドレス付与 → ルート設定 → nftables + tc 適用
pub async fn apply(
    state: &mut DaemonState,
    new_params: MapeParams,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
    nft: &NftManager,
    tc: &TcManager,
) -> Result<(), MapEError> {
    ensure_port_ranges(&new_params)?;

    // トンネル作成（既存があれば削除して再作成）
    let tunnel_ifindex = tunnel::ensure_tunnel(
        rtnetlink,
        &config.tunnel_interface,
        new_params.ce_ipv6_addr,
        new_params.br_ipv6_addr,
        state.wan_ifindex,
        config.tunnel_mtu,
    )
    .await?;
    state.tunnel_ifindex = Some(tunnel_ifindex);

    // CE IPv6 を WAN、CE IPv4 をトンネルに付与
    addr::add_ipv6_addr(rtnetlink, state.wan_ifindex, new_params.ce_ipv6_addr).await?;
    addr::add_ipv4_addr(rtnetlink, tunnel_ifindex, new_params.ipv4_addr).await?;

    // デフォルトルート + FMR ルート
    route::add_default_route(rtnetlink, tunnel_ifindex).await?;
    add_fmr_route(rtnetlink, &new_params, tunnel_ifindex).await?;

    // nftables + tc
    nft.apply(&new_params, &config.tunnel_interface).await?;
    tc.apply(&new_params, &config.tunnel_interface).await?;

    state.params = Some(new_params);
    info!("MAP-E configuration applied");
    Ok(())
}

/// 差分更新: 変化した項目のみ更新する
///
/// 未適用（`state.params` が `None`）の場合は [`apply`] と同じ動作になる。
pub async fn update(
    state: &mut DaemonState,
    new_params: MapeParams,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
    nft: &NftManager,
    tc: &TcManager,
) -> Result<(), MapEError> {
    let (Some(old_params), Some(tunnel_ifindex)) = (state.params.as_ref(), state.tunnel_ifindex)
    else {
        return apply(state, new_params, config, rtnetlink, nft, tc).await;
    };

    match params_diff(old_params, &new_params) {
        ParamsDiff::NoChange => {
            info!("MAP-E params unchanged, skipping update");
        }
        ParamsDiff::FmrChanged => {
            del_fmr_route(rtnetlink, old_params, tunnel_ifindex).await;
            add_fmr_route(rtnetlink, &new_params, tunnel_ifindex).await?;
            state.params = Some(new_params);
            info!("MAP-E FMR route updated");
        }
        ParamsDiff::BrChanged => {
            tunnel::update_tunnel_remote(
                rtnetlink,
                tunnel_ifindex,
                new_params.ce_ipv6_addr,
                new_params.br_ipv6_addr,
                state.wan_ifindex,
            )
            .await?;
            state.params = Some(new_params);
            info!("MAP-E BR address updated");
        }
        ParamsDiff::CeIpv6Changed => {
            // IPv4・PSID・ポートセットも連動して変わるため、全撤去して再適用する。
            // 撤去前に検証し、適用できないパラメータで既存設定を消さないようにする。
            ensure_port_ranges(&new_params)?;
            cleanup(state, config, rtnetlink, nft, tc).await?;
            apply(state, new_params, config, rtnetlink, nft, tc).await?;
            info!("MAP-E configuration updated (CE IPv6 changed)");
        }
    }

    Ok(())
}

/// クリーンアップ: tc → nftables → ルート → アドレス → トンネル の順に削除
pub async fn cleanup(
    state: &mut DaemonState,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
    nft: &NftManager,
    tc: &TcManager,
) -> Result<(), MapEError> {
    let Some(params) = state.params.take() else {
        return Ok(());
    };
    let tunnel_ifindex = state.tunnel_ifindex.take();

    tc.cleanup(&config.tunnel_interface).await;
    nft.delete_table().await?;

    if let Some(idx) = tunnel_ifindex {
        let _ = route::del_default_route(rtnetlink, idx).await;
        del_fmr_route(rtnetlink, &params, idx).await;
        let _ = addr::del_ipv4_addr(rtnetlink, idx, params.ipv4_addr).await;
    }

    let _ = addr::del_ipv6_addr(rtnetlink, state.wan_ifindex, params.ce_ipv6_addr).await;
    let _ = tunnel::delete_tunnel(rtnetlink, &config.tunnel_interface).await;

    info!("MAP-E configuration cleaned up");
    Ok(())
}

/// ポートレンジが空のパラメータは適用しない（EmptyPortRanges ガード）
fn ensure_port_ranges(params: &MapeParams) -> Result<(), MapEError> {
    if params.port_ranges.is_empty() {
        return Err(MapEError::EmptyPortRanges);
    }
    Ok(())
}

/// FMR ルートを追加する（`is_fmr` でなければ何もしない）
async fn add_fmr_route(
    rtnetlink: &rtnetlink::Handle,
    params: &MapeParams,
    tunnel_ifindex: u32,
) -> Result<(), MapEError> {
    if !params.is_fmr {
        return Ok(());
    }
    route::add_fmr_route(
        rtnetlink,
        params.fmr_ipv4_prefix,
        params.fmr_prefix4_len,
        tunnel_ifindex,
    )
    .await
}

/// FMR ルートを削除する（`is_fmr` でなければ何もしない。失敗は無視）
async fn del_fmr_route(rtnetlink: &rtnetlink::Handle, params: &MapeParams, tunnel_ifindex: u32) {
    if !params.is_fmr {
        return;
    }
    let _ = route::del_fmr_route(
        rtnetlink,
        params.fmr_ipv4_prefix,
        params.fmr_prefix4_len,
        tunnel_ifindex,
    )
    .await;
}

/// 起動時クリーンアップ: 既存の MAP-E 由来設定を削除する
///
/// デーモン再起動時に前回の残存設定を除去して冪等性を確保する。
/// nft テーブルの不在や tc・トンネル削除の失敗はエラーとしない。
pub async fn startup_cleanup(
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
    nft: &NftManager,
    tc: &TcManager,
) -> Result<(), MapEError> {
    use nix::net::if_::if_nametoindex;

    nft.delete_table().await?;

    // 既存トンネルがあれば tc + トンネル削除
    if if_nametoindex(config.tunnel_interface.as_str()).is_ok() {
        tc.cleanup(&config.tunnel_interface).await;
        let _ = tunnel::delete_tunnel(rtnetlink, &config.tunnel_interface).await;
    }

    Ok(())
}

/// params の差分種別
#[derive(Debug, PartialEq)]
pub enum ParamsDiff {
    /// 変化なし
    NoChange,
    /// FMR フラグのみ変化（CE IPv6・BR は変化なし）
    FmrChanged,
    /// BR アドレスのみ変化（CE IPv6 は変化なし）
    BrChanged,
    /// CE IPv6 アドレス変化（最優先: IPv4・PSID・ポートセットも連動変化）
    CeIpv6Changed,
}

/// 旧パラメータと新パラメータを比較して差分種別を返す
pub fn params_diff(old: &MapeParams, new: &MapeParams) -> ParamsDiff {
    if old.ce_ipv6_addr != new.ce_ipv6_addr {
        ParamsDiff::CeIpv6Changed
    } else if old.br_ipv6_addr != new.br_ipv6_addr {
        ParamsDiff::BrChanged
    } else if old.is_fmr != new.is_fmr {
        ParamsDiff::FmrChanged
    } else {
        ParamsDiff::NoChange
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::map::rule::{MapeParams, PortParams};

    use super::{ParamsDiff, params_diff};

    fn make_params(ce_ipv6: Ipv6Addr, br_ipv6: Ipv6Addr) -> MapeParams {
        MapeParams {
            ipv4_addr: Ipv4Addr::new(192, 0, 2, 1),
            ce_ipv6_addr: ce_ipv6,
            br_ipv6_addr: br_ipv6,
            psid: 5,
            port_params: PortParams {
                psid_offset: 4,
                psid_len: 8,
                psid: Some(5),
            },
            port_ranges: vec![(32784, 32799)],
            port_start: 32784,
            port_end: 33023,
            is_fmr: false,
            fmr_ipv4_prefix: Ipv4Addr::UNSPECIFIED,
            fmr_prefix4_len: 0,
        }
    }

    #[test]
    fn test_params_diff_no_change() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br);
        let new = make_params(ce, br);
        assert_eq!(params_diff(&old, &new), ParamsDiff::NoChange);
    }

    #[test]
    fn test_params_diff_br_changed() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br_old = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let br_new = "2001:db8::3".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br_old);
        let new = make_params(ce, br_new);
        assert_eq!(params_diff(&old, &new), ParamsDiff::BrChanged);
    }

    #[test]
    fn test_params_diff_ce_ipv6_changed() {
        let ce_old = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let ce_new = "2001:db8::9".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce_old, br);
        let new = make_params(ce_new, br);
        assert_eq!(params_diff(&old, &new), ParamsDiff::CeIpv6Changed);
    }

    #[test]
    fn test_params_diff_ce_ipv6_changed_takes_priority_over_br() {
        let ce_old = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let ce_new = "2001:db8::9".parse::<Ipv6Addr>().unwrap();
        let br_old = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let br_new = "2001:db8::3".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce_old, br_old);
        let new = make_params(ce_new, br_new);
        // CE IPv6 変化が最優先
        assert_eq!(params_diff(&old, &new), ParamsDiff::CeIpv6Changed);
    }

    #[test]
    fn test_params_diff_fmr_changed() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br);
        let mut new = make_params(ce, br);
        new.is_fmr = true;
        assert_eq!(params_diff(&old, &new), ParamsDiff::FmrChanged);
    }

    #[test]
    fn test_params_diff_ce_ipv6_takes_priority_over_fmr() {
        let ce_old = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let ce_new = "2001:db8::9".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce_old, br);
        let mut new = make_params(ce_new, br);
        new.is_fmr = true;
        // CE IPv6 変化が最優先
        assert_eq!(params_diff(&old, &new), ParamsDiff::CeIpv6Changed);
    }
}
