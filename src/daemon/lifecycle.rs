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

    let mut nft_dirty = false;
    let mut newly_created: Vec<(String, u32)> = Vec::new();
    let mut first_err: Option<MapEError> = None;

    // 1. 目標から消えたトンネル、および recreate_all が必要なトンネルを先に撤去
    let to_remove: Vec<String> = state
        .applied
        .iter()
        .filter_map(|(iface, applied)| match desired_map.get(iface) {
            None => Some(iface.clone()),
            Some(d) if params_diff(&applied.params, &d.params).recreate_all => Some(iface.clone()),
            Some(_) => None,
        })
        .collect();

    for iface in to_remove {
        if let Some(applied) = state.applied.remove(&iface) {
            if let Err(e) = teardown_single_tunnel(
                state.wan_ifindex,
                &iface,
                applied.tunnel_ifindex,
                &applied.params,
                rtnetlink,
            )
            .await
            {
                error!("failed to tear down tunnel '{iface}': {e}");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            nft_dirty = true;
        }
    }

    // 2 & 3. 各目標トンネルを新規作成（DOWN）または in-place 更新
    for (iface, d) in &desired_map {
        if let Some(applied) = state.applied.get_mut(iface) {
            let diff = params_diff(&applied.params, &d.params);
            if diff.is_empty() {
                continue;
            }
            let tunnel_ifindex = applied.tunnel_ifindex;
            let old_params = applied.params.clone();

            if diff.br_changed {
                if let Err(e) = tunnel::update_tunnel_remote(
                    rtnetlink,
                    tunnel_ifindex,
                    d.params.ce_ipv6_addr,
                    d.params.br_ipv6_addr,
                    state.wan_ifindex,
                )
                .await
                {
                    error!("failed to update BR address for '{iface}': {e}");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
                applied.params.br_ipv6_addr = d.params.br_ipv6_addr;
                info!("tunnel '{iface}': BR address updated");
            }

            if diff.ports_changed {
                if let Err(e) = nftables::apply_tc(&d.params, iface).await {
                    let _ = nftables::apply_tc(&old_params, iface).await;
                    error!("failed to update tc for '{iface}': {e}");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
                applied.params.psid_offset = d.params.psid_offset;
                applied.params.psid_len = d.params.psid_len;
                applied.params.psid = d.params.psid;
                applied.params.port_start = d.params.port_start;
                applied.params.port_end = d.params.port_end;
                nft_dirty = true;
                info!("tunnel '{iface}': port configuration updated");
            }
        } else {
            // 新規または再作成: DOWN で作成 → アドレス付与 → tc 適用
            match create_tunnel_down_and_configure(state.wan_ifindex, d, rtnetlink).await {
                Ok(tunnel_ifindex) => {
                    state.applied.insert(
                        iface.clone(),
                        AppliedTunnel {
                            params: d.params.clone(),
                            tunnel_ifindex,
                        },
                    );
                    newly_created.push((iface.clone(), tunnel_ifindex));
                    nft_dirty = true;
                }
                Err(e) => {
                    error!("failed to configure tunnel '{iface}': {e}");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
    }

    // 4. 変更があった場合（または前回の nftables 適用が失敗していた場合）、
    //    適用中の全トンネル分の nftables ルールを 1 回だけ原子置換
    if nft_dirty || state.nft_out_of_sync {
        let nft_rules: Vec<TunnelNftRule<'_>> = state
            .applied
            .iter()
            .map(|(iface, applied)| TunnelNftRule {
                tunnel_iface: iface.as_str(),
                params: &applied.params,
            })
            .collect();

        if let Err(e) = nftables::apply_ruleset_multi(&nft_rules).await {
            // in-place 更新・撤去済みトンネルの分は `state.applied` が先行しているため、
            // 次回の reconcile で差分がなくても nftables を再適用させる
            state.nft_out_of_sync = true;
            warn!("nftables apply failed ({e}), rolling back newly created tunnels");
            for (iface, tunnel_ifindex) in newly_created {
                if let Some(applied) = state.applied.remove(&iface) {
                    let _ = teardown_single_tunnel(
                        state.wan_ifindex,
                        &iface,
                        tunnel_ifindex,
                        &applied.params,
                        rtnetlink,
                    )
                    .await;
                }
            }
            return Err(e);
        }
        state.nft_out_of_sync = false;
    }

    // 5. nftables 適用後に新規・再作成トンネルを UP にする
    for (iface, tunnel_ifindex) in newly_created {
        if let Err(e) = tunnel::set_tunnel_up(rtnetlink, tunnel_ifindex).await {
            warn!("failed to bring tunnel '{iface}' UP ({e}), rolling back");
            if let Some(applied) = state.applied.remove(&iface) {
                let _ = teardown_single_tunnel(
                    state.wan_ifindex,
                    &iface,
                    tunnel_ifindex,
                    &applied.params,
                    rtnetlink,
                )
                .await;
                // nftables からも該当トンネルを除去する
                let remaining: Vec<TunnelNftRule<'_>> = state
                    .applied
                    .iter()
                    .map(|(name, a)| TunnelNftRule {
                        tunnel_iface: name.as_str(),
                        params: &a.params,
                    })
                    .collect();
                if let Err(nft_err) = nftables::apply_ruleset_multi(&remaining).await {
                    error!("failed to remove nftables rules for '{iface}': {nft_err}");
                    state.nft_out_of_sync = true;
                }
            }
            if first_err.is_none() {
                first_err = Some(e);
            }
        } else {
            info!("tunnel '{iface}': configuration applied");
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// 単一トンネルを DOWN 状態で作成し、アドレスと `tc` を適用する（失敗時はロールバック）。
async fn create_tunnel_down_and_configure(
    wan_ifindex: u32,
    desired: &DesiredTunnel,
    rtnetlink: &rtnetlink::Handle,
) -> Result<u32, MapEError> {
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

    let res = async {
        if params.manage_wan_ipv6 {
            addr::add_ipv6_addr(rtnetlink, wan_ifindex, params.ce_ipv6_addr).await?;
        }
        if let Some(ipv4_addr) = params.ipv4_addr {
            addr::add_ipv4_addr(rtnetlink, tunnel_ifindex, ipv4_addr).await?;
        }
        nftables::apply_tc(params, iface).await?;
        Ok(())
    }
    .await;

    if let Err(e) = res {
        let _ = teardown_single_tunnel(wan_ifindex, iface, tunnel_ifindex, params, rtnetlink).await;
        return Err(e);
    }

    Ok(tunnel_ifindex)
}

/// 単一トンネルのリソース（tc・アドレス・リンク）を削除する（nftables テーブル全体は触らない）。
async fn teardown_single_tunnel(
    wan_ifindex: u32,
    tunnel_iface: &str,
    tunnel_ifindex: u32,
    params: &MapeParams,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    let mut first_err: Option<MapEError> = None;
    let mut record = |step: &str, res: Result<(), MapEError>| {
        if let Err(e) = res {
            error!("cleanup step '{step}' for '{tunnel_iface}' failed: {e}");
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    };

    nftables::cleanup_tc(tunnel_iface).await;
    if let Some(ipv4_addr) = params.ipv4_addr {
        record(
            "addr::del_ipv4_addr",
            addr::del_ipv4_addr(rtnetlink, tunnel_ifindex, ipv4_addr).await,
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

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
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

    let applied = std::mem::take(&mut state.applied);
    let mut first_err: Option<MapEError> = None;

    for (iface, t) in &applied {
        if let Err(e) = teardown_single_tunnel(
            state.wan_ifindex,
            iface,
            t.tunnel_ifindex,
            &t.params,
            rtnetlink,
        )
        .await
            && first_err.is_none()
        {
            first_err = Some(e);
        }
    }

    match nftables::delete_table().await {
        Ok(()) => state.nft_out_of_sync = false,
        Err(e) => {
            error!("cleanup step 'nftables::delete_table' failed: {e}");
            state.nft_out_of_sync = true;
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }

    info!("all tunnel configurations cleaned up");
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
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
