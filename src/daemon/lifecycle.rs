use std::collections::BTreeMap;

use tracing::{error, info, warn};

use crate::config::Config;
use crate::error::MapEError;
use crate::map::rule::MapeParams;
use crate::netlink::{addr, tunnel};
use crate::nftables::manager::{self as nftables, TunnelNftRule};

use super::state::{AppliedTunnel, DaemonState};

/// 1 トンネル分の目標構成（`reconcile` への入力）
#[derive(Clone, Debug, PartialEq)]
pub struct DesiredTunnel {
    pub tunnel_interface: String,
    pub tunnel_mtu: Option<u32>,
    pub params: MapeParams,
}

/// 複数トンネルの目標構成 `desired` と現在状態 `state.applied` を突き合わせて差分適用する。
///
/// 手順:
/// 1. 目標から消えたトンネル、または `recreate_all` が必要なトンネルを撤去する（tc・アドレス・リンク削除）
/// 2. 新規・再作成トンネルを **DOWN 状態**で作成し、アドレス付与と `tc` 適用を行う
/// 3. 既存トンネルのうち `br_changed` / `ports_changed` のみを in-place 更新する
/// 4. 変更があった場合、適用中の全トンネル一覧から `table ip mapeced` を 1 回だけ原子置換する
/// 5. 最後に新規・再作成トンネルを **UP** にする（`systemd-networkd` がルートを張った瞬間から
///    SNAT・`tc` が有効であることを保証するため）
pub async fn reconcile(
    state: &mut DaemonState,
    desired: Vec<DesiredTunnel>,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    let desired_map: BTreeMap<String, DesiredTunnel> = desired
        .into_iter()
        .map(|d| (d.tunnel_interface.clone(), d))
        .collect();

    let mut errors = FirstError::default();

    let removed = remove_stale_tunnels(state, &desired_map, rtnetlink, &mut errors).await;

    let mut nft_dirty = removed || state.nft_out_of_sync;
    let mut newly_created: Vec<String> = Vec::new();
    for (iface, d) in &desired_map {
        if let Some(applied) = state.applied.get_mut(iface) {
            match update_tunnel_in_place(state.wan_ifindex, applied, d, rtnetlink).await {
                Ok(ports_updated) => nft_dirty |= ports_updated,
                Err(e) => errors.record(e),
            }
        } else {
            match create_tunnel_down_and_configure(state.wan_ifindex, d, rtnetlink).await {
                Ok(applied) => {
                    state.applied.insert(iface.clone(), applied);
                    newly_created.push(iface.clone());
                    nft_dirty = true;
                }
                Err(e) => {
                    error!("failed to configure tunnel '{iface}': {e}");
                    errors.record(e);
                }
            }
        }
    }

    if nft_dirty && let Err(e) = sync_nftables(state).await {
        warn!("nftables apply failed ({e}), rolling back newly created tunnels");
        for iface in newly_created {
            rollback_tunnel(state, &iface, rtnetlink).await;
        }
        return Err(e);
    }

    for iface in newly_created {
        let Some(tunnel_ifindex) = state.applied.get(&iface).map(|a| a.tunnel_ifindex) else {
            continue;
        };
        if let Err(e) = tunnel::set_tunnel_up(rtnetlink, tunnel_ifindex).await {
            warn!("failed to bring tunnel '{iface}' UP ({e}), rolling back");
            rollback_tunnel(state, &iface, rtnetlink).await;
            // nftables からも該当トンネルを除去する
            if let Err(nft_err) = sync_nftables(state).await {
                error!("failed to remove nftables rules for '{iface}': {nft_err}");
            }
            errors.record(e);
        } else {
            info!("tunnel '{iface}': configuration applied");
        }
    }

    errors.into_result()
}

/// 途中で失敗しても残りの処理を続けるために、最初に発生したエラーだけを保持する。
#[derive(Default)]
struct FirstError(Option<MapEError>);

impl FirstError {
    fn record(&mut self, e: MapEError) {
        self.0.get_or_insert(e);
    }

    fn into_result(self) -> Result<(), MapEError> {
        self.0.map_or(Ok(()), Err)
    }
}

/// 目標から消えたトンネル、および `recreate_all` が必要なトンネルを撤去する。
///
/// 1 つ以上撤去した（nftables の更新が必要な）場合に `true` を返す。
async fn remove_stale_tunnels(
    state: &mut DaemonState,
    desired: &BTreeMap<String, DesiredTunnel>,
    rtnetlink: &rtnetlink::Handle,
    errors: &mut FirstError,
) -> bool {
    let stale: Vec<String> = state
        .applied
        .iter()
        .filter(|(iface, applied)| {
            desired
                .get(*iface)
                .is_none_or(|d| params_diff(&applied.params, &d.params).recreate_all)
        })
        .map(|(iface, _)| iface.clone())
        .collect();

    for iface in &stale {
        if let Some(applied) = state.applied.remove(iface)
            && let Err(e) =
                teardown_single_tunnel(state.wan_ifindex, iface, &applied, rtnetlink).await
        {
            error!("failed to tear down tunnel '{iface}': {e}");
            errors.record(e);
        }
    }

    !stale.is_empty()
}

/// 既存トンネルの BR アドレスとポート設定のうち、変化したものだけを in-place 更新する。
///
/// `applied.params` は成功した項目だけ更新する。ポート設定を更新した（nftables の更新が必要な）
/// 場合に `true` を返す。
async fn update_tunnel_in_place(
    wan_ifindex: u32,
    applied: &mut AppliedTunnel,
    desired: &DesiredTunnel,
    rtnetlink: &rtnetlink::Handle,
) -> Result<bool, MapEError> {
    let iface = &desired.tunnel_interface;
    let params = &desired.params;
    let diff = params_diff(&applied.params, params);

    if diff.br_changed {
        tunnel::update_tunnel_remote(
            rtnetlink,
            applied.tunnel_ifindex,
            params.ce_ipv6_addr,
            params.br_ipv6_addr,
            wan_ifindex,
        )
        .await
        .inspect_err(|e| error!("failed to update BR address for '{iface}': {e}"))?;
        applied.params.br_ipv6_addr = params.br_ipv6_addr;
        info!("tunnel '{iface}': BR address updated");
    }

    if diff.ports_changed {
        if let Err(e) = nftables::apply_tc(params, iface).await {
            // tc はポート設定だけに依存するため、更新前の params で元に戻せる
            let _ = nftables::apply_tc(&applied.params, iface).await;
            error!("failed to update tc for '{iface}': {e}");
            return Err(e);
        }
        // CE アドレスは同一（変化時は再作成）で BR も更新済みのため、残る差分はポート設定だけ
        applied.params = params.clone();
        info!("tunnel '{iface}': port configuration updated");
    }

    Ok(diff.ports_changed)
}

/// 適用中の全トンネル分の nftables ルールを 1 回で原子置換し、結果を `nft_out_of_sync` に反映する。
///
/// 失敗した場合は、次回の `reconcile` で差分がなくても nftables を再適用させる
/// （in-place 更新・撤去済みトンネルの分は `state.applied` が先行しているため）。
async fn sync_nftables(state: &mut DaemonState) -> Result<(), MapEError> {
    let rules: Vec<TunnelNftRule<'_>> = state
        .applied
        .iter()
        .map(|(iface, applied)| TunnelNftRule {
            tunnel_iface: iface,
            params: &applied.params,
        })
        .collect();
    let result = nftables::apply_ruleset_multi(&rules).await;
    state.nft_out_of_sync = result.is_err();
    result
}

/// 作成したばかりのトンネルを取り消す（削除の失敗は `teardown_single_tunnel` がログに残す）。
async fn rollback_tunnel(state: &mut DaemonState, iface: &str, rtnetlink: &rtnetlink::Handle) {
    if let Some(applied) = state.applied.remove(iface) {
        let _ = teardown_single_tunnel(state.wan_ifindex, iface, &applied, rtnetlink).await;
    }
}

/// 単一トンネルを DOWN 状態で作成し、アドレスと `tc` を適用する（失敗時はロールバック）。
async fn create_tunnel_down_and_configure(
    wan_ifindex: u32,
    desired: &DesiredTunnel,
    rtnetlink: &rtnetlink::Handle,
) -> Result<AppliedTunnel, MapEError> {
    let iface = &desired.tunnel_interface;
    let params = &desired.params;

    let tunnel_ifindex = tunnel::ensure_tunnel(
        rtnetlink,
        iface,
        params.ce_ipv6_addr,
        params.br_ipv6_addr,
        wan_ifindex,
        desired.tunnel_mtu,
    )
    .await?;
    let applied = AppliedTunnel {
        params: params.clone(),
        tunnel_ifindex,
    };

    let res = async {
        if params.manage_wan_ipv6 {
            addr::add_ipv6_addr(rtnetlink, wan_ifindex, params.ce_ipv6_addr).await?;
        }
        if let Some(ipv4_addr) = params.ipv4_addr {
            addr::add_ipv4_addr(rtnetlink, tunnel_ifindex, ipv4_addr).await?;
        }
        nftables::apply_tc(params, iface).await
    }
    .await;

    if let Err(e) = res {
        let _ = teardown_single_tunnel(wan_ifindex, iface, &applied, rtnetlink).await;
        return Err(e);
    }

    Ok(applied)
}

/// 単一トンネルのリソース（tc・アドレス・リンク）を削除する（nftables テーブル全体は触らない）。
///
/// 途中のステップが失敗しても残りの削除を続け、最初のエラーを返す。
async fn teardown_single_tunnel(
    wan_ifindex: u32,
    tunnel_iface: &str,
    applied: &AppliedTunnel,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    let AppliedTunnel {
        params,
        tunnel_ifindex,
    } = applied;
    let mut errors = FirstError::default();
    let mut record = |step: &str, res: Result<(), MapEError>| {
        if let Err(e) = res {
            error!("cleanup step '{step}' for '{tunnel_iface}' failed: {e}");
            errors.record(e);
        }
    };

    nftables::cleanup_tc(tunnel_iface).await;
    if let Some(ipv4_addr) = params.ipv4_addr {
        record(
            "addr::del_ipv4_addr",
            addr::del_ipv4_addr(rtnetlink, *tunnel_ifindex, ipv4_addr).await,
        );
    }
    if params.manage_wan_ipv6 {
        record(
            "addr::del_ipv6_addr",
            addr::del_ipv6_addr(rtnetlink, wan_ifindex, params.ce_ipv6_addr).await,
        );
    }
    record(
        "tunnel::delete_tunnel",
        tunnel::delete_tunnel(rtnetlink, tunnel_iface).await,
    );

    errors.into_result()
}

/// 全適用済みトンネルと nftables テーブルを削除する。
///
/// 途中のステップが失敗しても中断せず残りのリソース削除を継続し、最後に最初のエラーを返す。
pub async fn cleanup(
    state: &mut DaemonState,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    if state.applied.is_empty() && !state.nft_out_of_sync {
        return Ok(());
    }

    let mut errors = FirstError::default();

    for (iface, applied) in &std::mem::take(&mut state.applied) {
        if let Err(e) = teardown_single_tunnel(state.wan_ifindex, iface, applied, rtnetlink).await {
            errors.record(e);
        }
    }

    let deleted = nftables::delete_table().await;
    state.nft_out_of_sync = deleted.is_err();
    if let Err(e) = deleted {
        error!("cleanup step 'nftables::delete_table' failed: {e}");
        errors.record(e);
    }

    info!("all tunnel configurations cleaned up");
    errors.into_result()
}

/// 起動時クリーンアップ: 既存の MAP-E 由来設定（nft テーブルおよび設定上の全トンネル）を削除する。
///
/// デーモン再起動時に前回の残存設定を除去して冪等性を確保する。
/// nft テーブルの不在や tc・トンネル削除の失敗はエラーとしない。
pub async fn startup_cleanup(
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    nftables::delete_table().await?;

    for iface in config.all_tunnel_interfaces() {
        if crate::netlink::ifindex(iface).is_ok() {
            nftables::cleanup_tc(iface).await;
            let _ = tunnel::delete_tunnel(rtnetlink, iface).await;
        }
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
    /// ポート設定（psid_offset / psid_len / psid / port_start / port_end）が変化
    pub ports_changed: bool,
}

impl ParamsDiff {
    /// すべての項目に差分がないか
    pub fn is_empty(&self) -> bool {
        !self.recreate_all && !self.br_changed && !self.ports_changed
    }
}

/// 旧パラメータと新パラメータを比較して差分を返す
pub fn params_diff(old: &MapeParams, new: &MapeParams) -> ParamsDiff {
    if old.ce_ipv6_addr != new.ce_ipv6_addr
        || old.ipv4_addr != new.ipv4_addr
        || old.manage_wan_ipv6 != new.manage_wan_ipv6
    {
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
        ports_changed,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::map::rule::MapeParams;

    use super::{ParamsDiff, params_diff};

    fn make_params(ce_ipv6: Ipv6Addr, br_ipv6: Ipv6Addr) -> MapeParams {
        MapeParams {
            ipv4_addr: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ce_ipv6_addr: ce_ipv6,
            br_ipv6_addr: br_ipv6,
            psid_offset: 4,
            psid_len: 8,
            psid: 5,
            port_start: 32784,
            port_end: 33023,
            manage_wan_ipv6: true,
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
        new.ipv4_addr = Some(Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                recreate_all: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_ce_ipv6_changed_takes_priority_over_br() {
        let ce_old = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let ce_new = "2001:db8::9".parse::<Ipv6Addr>().unwrap();
        let br_old = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let br_new = "2001:db8::3".parse::<Ipv6Addr>().unwrap();
        let old = make_params(ce_old, br_old);
        let new = make_params(ce_new, br_new);
        assert_eq!(
            params_diff(&old, &new),
            ParamsDiff {
                recreate_all: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_params_diff_port_params_changed_with_same_ce_ipv6() {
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
