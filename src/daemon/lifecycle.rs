use tracing::{error, info, warn};

use crate::config::Config;
use crate::error::MapEError;
use crate::map::rule::MapeParams;
use crate::netlink::{addr, route, tunnel};
use crate::nftables::manager as nftables;

use super::state::{AppliedState, DaemonState};

/// 初回適用: トンネル作成 → アドレス付与 → ルート設定 → nftables + tc 適用
///
/// 途中で失敗した場合は作成済みリソースをロールバックし、`state.applied` を `None` のまま保つ。
pub async fn apply(
    state: &mut DaemonState,
    new_params: MapeParams,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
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

    let result = apply_after_tunnel(
        state.wan_ifindex,
        tunnel_ifindex,
        &new_params,
        config,
        rtnetlink,
    )
    .await;

    if let Err(err) = result {
        warn!("apply failed partway ({err}), rolling back created resources");
        let _ = teardown_resources(
            state.wan_ifindex,
            tunnel_ifindex,
            &new_params,
            config,
            rtnetlink,
        )
        .await;
        return Err(err);
    }

    state.applied = Some(AppliedState {
        params: new_params,
        tunnel_ifindex,
    });
    info!("MAP-E configuration applied");
    Ok(())
}

/// トンネル作成後のアドレス・ルート・nftables・tc の適用
async fn apply_after_tunnel(
    wan_ifindex: u32,
    tunnel_ifindex: u32,
    params: &MapeParams,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    // CE IPv6 を WAN、CE IPv4 をトンネルに付与
    addr::add_ipv6_addr(rtnetlink, wan_ifindex, params.ce_ipv6_addr).await?;
    addr::add_ipv4_addr(rtnetlink, tunnel_ifindex, params.ipv4_addr).await?;

    // デフォルトルート + FMR ルート
    route::add_default_route(rtnetlink, tunnel_ifindex).await?;
    add_fmr_route(rtnetlink, params, tunnel_ifindex).await?;

    // nftables + tc
    nftables::apply_ruleset(params, &config.tunnel_interface).await?;
    nftables::apply_tc(params, &config.tunnel_interface).await?;

    Ok(())
}

/// 差分更新: 変化した項目を漏れなく更新する
///
/// 未適用（`state.applied` が `None`）の場合は [`apply`] と同じ動作になる。
pub async fn update(
    state: &mut DaemonState,
    new_params: MapeParams,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    let Some(applied) = state.applied.as_ref() else {
        return apply(state, new_params, config, rtnetlink).await;
    };

    let diff = params_diff(&applied.params, &new_params);
    if diff.is_empty() {
        info!("MAP-E params unchanged, skipping update");
        return Ok(());
    }

    if diff.recreate_all {
        // CE IPv6 または IPv4 が変化した場合は全撤去して再適用する
        cleanup(state, config, rtnetlink).await?;
        apply(state, new_params, config, rtnetlink).await?;
        info!("MAP-E configuration updated (tunnel recreated)");
        return Ok(());
    }

    let tunnel_ifindex = applied.tunnel_ifindex;
    let old_params = applied.params.clone();

    if diff.br_changed {
        tunnel::update_tunnel_remote(
            rtnetlink,
            tunnel_ifindex,
            new_params.ce_ipv6_addr,
            new_params.br_ipv6_addr,
            state.wan_ifindex,
        )
        .await?;
        if let Some(a) = state.applied.as_mut() {
            a.params.br_ipv6_addr = new_params.br_ipv6_addr;
        }
        info!("MAP-E BR address updated");
    }

    if diff.fmr_changed {
        del_fmr_route(rtnetlink, &old_params, tunnel_ifindex).await;
        if let Err(err) = add_fmr_route(rtnetlink, &new_params, tunnel_ifindex).await {
            // 新 FMR ルート追加に失敗した場合は旧 FMR の再設定を試みる
            let _ = add_fmr_route(rtnetlink, &old_params, tunnel_ifindex).await;
            return Err(err);
        }
        if let Some(a) = state.applied.as_mut() {
            a.params.fmr = new_params.fmr;
        }
        info!("MAP-E FMR route updated");
    }

    if diff.ports_changed {
        nftables::apply_ruleset(&new_params, &config.tunnel_interface).await?;
        if let Err(err) = nftables::apply_tc(&new_params, &config.tunnel_interface).await {
            // tc 適用に失敗した場合は旧 nftables / tc を復元する
            let _ = nftables::apply_ruleset(&old_params, &config.tunnel_interface).await;
            let _ = nftables::apply_tc(&old_params, &config.tunnel_interface).await;
            return Err(err);
        }
        if let Some(a) = state.applied.as_mut() {
            a.params.psid_offset = new_params.psid_offset;
            a.params.psid_len = new_params.psid_len;
            a.params.psid = new_params.psid;
            a.params.port_start = new_params.port_start;
            a.params.port_end = new_params.port_end;
        }
        info!("MAP-E port configuration (nftables/tc) updated");
    }

    Ok(())
}

/// クリーンアップ: tc → nftables → ルート → アドレス → トンネル の順に全リソースの削除を試みる。
///
/// 途中のステップが失敗しても中断せず残りのリソース削除を継続し、最後に最初のエラーを返す。
pub async fn cleanup(
    state: &mut DaemonState,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    let Some(applied) = state.applied.take() else {
        return Ok(());
    };

    let result = teardown_resources(
        state.wan_ifindex,
        applied.tunnel_ifindex,
        &applied.params,
        config,
        rtnetlink,
    )
    .await;

    info!("MAP-E configuration cleaned up");
    result
}

/// 適用済みリソースを逆順に全削除する（途中失敗しても中断せず最後まで試行する）
async fn teardown_resources(
    wan_ifindex: u32,
    tunnel_ifindex: u32,
    params: &MapeParams,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    let mut first_err: Option<MapEError> = None;
    let mut record = |step: &str, res: Result<(), MapEError>| {
        if let Err(e) = res {
            error!("cleanup step '{step}' failed: {e}");
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    };

    nftables::cleanup_tc(&config.tunnel_interface).await;
    record("nftables::delete_table", nftables::delete_table().await);

    record(
        "route::del_default_route",
        route::del_default_route(rtnetlink, tunnel_ifindex).await,
    );
    if let Some(fmr) = params.fmr {
        record(
            "route::del_fmr_route",
            route::del_fmr_route(rtnetlink, fmr.addr, fmr.len, tunnel_ifindex).await,
        );
    }
    record(
        "addr::del_ipv4_addr",
        addr::del_ipv4_addr(rtnetlink, tunnel_ifindex, params.ipv4_addr).await,
    );
    record(
        "addr::del_ipv6_addr",
        addr::del_ipv6_addr(rtnetlink, wan_ifindex, params.ce_ipv6_addr).await,
    );
    record(
        "tunnel::delete_tunnel",
        tunnel::delete_tunnel(rtnetlink, &config.tunnel_interface).await,
    );

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// FMR ルートを追加する（FMR でなければ何もしない）
async fn add_fmr_route(
    rtnetlink: &rtnetlink::Handle,
    params: &MapeParams,
    tunnel_ifindex: u32,
) -> Result<(), MapEError> {
    let Some(fmr) = params.fmr else {
        return Ok(());
    };
    route::add_fmr_route(rtnetlink, fmr.addr, fmr.len, tunnel_ifindex).await
}

/// FMR ルートを削除する（FMR でなければ何もしない。失敗は無視）
async fn del_fmr_route(rtnetlink: &rtnetlink::Handle, params: &MapeParams, tunnel_ifindex: u32) {
    let Some(fmr) = params.fmr else {
        return;
    };
    let _ = route::del_fmr_route(rtnetlink, fmr.addr, fmr.len, tunnel_ifindex).await;
}

/// 起動時クリーンアップ: 既存の MAP-E 由来設定を削除する
///
/// デーモン再起動時に前回の残存設定を除去して冪等性を確保する。
/// nft テーブルの不在や tc・トンネル削除の失敗はエラーとしない。
pub async fn startup_cleanup(
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    nftables::delete_table().await?;

    // 既存トンネルがあれば tc + トンネル削除
    if crate::netlink::ifindex(&config.tunnel_interface).is_ok() {
        nftables::cleanup_tc(&config.tunnel_interface).await;
        let _ = tunnel::delete_tunnel(rtnetlink, &config.tunnel_interface).await;
    }

    Ok(())
}

/// 旧パラメータと新パラメータの差分（各項目を独立に検出する）
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParamsDiff {
    /// CE IPv6 または IPv4 アドレスが変化（全撤去・再適用が必要）
    pub recreate_all: bool,
    /// BR アドレスが変化（トンネルの remote を in-place 更新）
    pub br_changed: bool,
    /// FMR ルート（有無またはプレフィックス）が変化
    pub fmr_changed: bool,
    /// ポート設定（psid_offset / psid_len / psid / port_start / port_end）が変化
    pub ports_changed: bool,
}

impl ParamsDiff {
    /// すべての項目に差分がないか
    pub fn is_empty(&self) -> bool {
        !self.recreate_all && !self.br_changed && !self.fmr_changed && !self.ports_changed
    }
}

/// 旧パラメータと新パラメータを比較して差分を返す
pub fn params_diff(old: &MapeParams, new: &MapeParams) -> ParamsDiff {
    if old.ce_ipv6_addr != new.ce_ipv6_addr || old.ipv4_addr != new.ipv4_addr {
        return ParamsDiff {
            recreate_all: true,
            ..Default::default()
        };
    }

    let ports_changed = old.psid_offset != new.psid_offset
        || old.psid_len != new.psid_len
        || old.psid != new.psid
        || old.port_start != new.port_start
        || old.port_end != new.port_end;

    ParamsDiff {
        recreate_all: false,
        br_changed: old.br_ipv6_addr != new.br_ipv6_addr,
        fmr_changed: old.fmr != new.fmr,
        ports_changed,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::map::rule::{Ipv4Prefix, MapeParams};

    use super::{ParamsDiff, params_diff};

    fn make_params(ce_ipv6: Ipv6Addr, br_ipv6: Ipv6Addr) -> MapeParams {
        MapeParams {
            ipv4_addr: Ipv4Addr::new(192, 0, 2, 1),
            ce_ipv6_addr: ce_ipv6,
            br_ipv6_addr: br_ipv6,
            psid_offset: 4,
            psid_len: 8,
            psid: 5,
            port_start: 32784,
            port_end: 33023,
            fmr: None,
        }
    }

    #[test]
    fn test_params_diff_no_change() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br);
        let new = make_params(ce, br);
        let diff = params_diff(&old, &new);
        assert!(diff.is_empty());
        assert_eq!(diff, ParamsDiff::default());
    }

    #[test]
    fn test_params_diff_br_changed() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br_old = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let br_new = "2001:db8::3".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br_old);
        let new = make_params(ce, br_new);
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                br_changed: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_ce_ipv6_changed() {
        let ce_old = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let ce_new = "2001:db8::9".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce_old, br);
        let new = make_params(ce_new, br);
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                recreate_all: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_ipv4_changed_triggers_recreate() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br);
        let mut new = make_params(ce, br);
        new.ipv4_addr = Ipv4Addr::new(192, 0, 2, 2);
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                recreate_all: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_ce_ipv6_changed_takes_priority_over_br_and_fmr() {
        let ce_old = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let ce_new = "2001:db8::9".parse::<Ipv6Addr>().unwrap();
        let br_old = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let br_new = "2001:db8::3".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce_old, br_old);
        let mut new = make_params(ce_new, br_new);
        new.fmr = Some(Ipv4Prefix::new(Ipv4Addr::new(106, 72, 0, 0), 15));
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                recreate_all: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_fmr_changed() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br);
        let mut new = make_params(ce, br);
        new.fmr = Some(Ipv4Prefix::new(Ipv4Addr::new(106, 72, 0, 0), 15));
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                fmr_changed: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_fmr_prefix_changed() {
        // FMR のままでもプレフィックスが変わればルートを張り替える
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let mut old = make_params(ce, br);
        old.fmr = Some(Ipv4Prefix::new(Ipv4Addr::new(106, 72, 0, 0), 15));
        let mut new = make_params(ce, br);
        new.fmr = Some(Ipv4Prefix::new(Ipv4Addr::new(14, 8, 0, 0), 15));
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                fmr_changed: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_br_and_fmr_simultaneous_change() {
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br_old = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let br_new = "2001:db8::3".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br_old);
        let mut new = make_params(ce, br_new);
        new.fmr = Some(Ipv4Prefix::new(Ipv4Addr::new(106, 72, 0, 0), 15));
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                br_changed: true,
                fmr_changed: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_port_params_changed_with_same_ce_ipv6() {
        // CE IPv6 の IID に psid_offset は含まれないため、psid_offset 変化時は
        // ce_ipv6_addr が同じでも ports_changed が立つこと
        let ce = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let br = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce, br);
        let mut new = make_params(ce, br);
        new.psid_offset = 6;
        new.port_start = 32780;
        new.port_end = 33019;
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                ports_changed: true,
                ..Default::default()
            }
        );
    }
}
