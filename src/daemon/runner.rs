use std::net::Ipv6Addr;
use std::path::Path;

use nix::net::if_::if_nametoindex;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::config::{Config, RuleSource};
use crate::dhcpv6::{capture, lease_watcher};
use crate::error::MapEError;
use crate::map::rule::{MapRule, MapeParams};
use crate::nftables::manager::{NftManager, TcManager};

use super::{lifecycle, state::DaemonState};

/// IA_PD プレフィックス（アドレスとプレフィックス長）
type Prefix = (Ipv6Addr, u8);

/// デーモンが使う netlink ハンドルと nft / tc マネージャ
struct Backends {
    rtnetlink: rtnetlink::Handle,
    nft: NftManager,
    tc: TcManager,
}

pub async fn run(config: Config) -> Result<(), MapEError> {
    let wan_ifindex = if_nametoindex(config.upstream_interface.as_str()).map_err(|e| {
        MapEError::NetlinkError(format!(
            "if_nametoindex({}): {e}",
            config.upstream_interface
        ))
    })?;

    let (connection, rtnetlink, _) =
        rtnetlink::new_connection().map_err(|e| MapEError::NetlinkError(e.to_string()))?;
    tokio::spawn(connection);
    let backends = Backends {
        rtnetlink,
        nft: NftManager::new(),
        tc: TcManager,
    };

    let mut state = DaemonState {
        params: None,
        pending_map_rules: initial_rules(&config),
        tunnel_ifindex: None,
        wan_ifindex,
    };

    let mut lease_rx = spawn_lease_watcher(&config);
    let mut capture_rx = match config.rule_source() {
        RuleSource::Dhcpv6 { .. } => Some(spawn_capture(&config)),
        RuleSource::FixedIp(_) | RuleSource::StaticRules => None,
    };

    // 起動時クリーンアップ（再起動時の冪等性確保）
    lifecycle::startup_cleanup(&config, &backends.rtnetlink, &backends.nft, &backends.tc).await?;

    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| MapEError::NetlinkError(format!("failed to install SIGTERM handler: {e}")))?;

    loop {
        tokio::select! {
            // IA_PD プレフィックス変化
            result = lease_rx.changed() => {
                if result.is_err() {
                    break;
                }
                let prefix = *lease_rx.borrow_and_update();
                handle_lease_change(&mut state, prefix, &config, &backends).await;
            }

            // DHCPv6 capture から MAP Rule 受信（capture していなければ永遠に待つ）
            Some(rules) = recv_or_pending(capture_rx.as_mut()) => {
                if rules == state.pending_map_rules {
                    debug!("received unchanged MAP rules from DHCPv6 capture");
                } else {
                    info!("received {} MAP rules from DHCPv6 capture", rules.len());
                    if let RuleSource::Dhcpv6 { cache_file: Some(path) } = config.rule_source() {
                        save_cached_rules(path, &rules);
                    }
                    state.pending_map_rules = rules;

                    // プレフィックスが先に届いていた場合に備え、新しいルールで計算し直す
                    // （lease_watcher はプレフィックスが変化したときしか通知しない）
                    let prefix = *lease_rx.borrow();
                    if prefix.is_some() {
                        handle_lease_change(&mut state, prefix, &config, &backends).await;
                    }
                }
            }

            _ = tokio::signal::ctrl_c() => {
                info!("received SIGINT, shutting down");
                break;
            }

            _ = sigterm.recv() => {
                info!("received SIGTERM, shutting down");
                break;
            }
        }
    }

    if let Err(e) = cleanup(&mut state, &config, &backends).await {
        error!("cleanup error: {e}");
    }

    Ok(())
}

/// 起動時点で使える MAP Rule を用意する
fn initial_rules(config: &Config) -> Vec<MapRule> {
    match config.rule_source() {
        RuleSource::FixedIp(fixed) => {
            info!(
                "fixed IP mode: ipv4={} br={} (MAP-E disabled)",
                fixed.ipv4_addr, fixed.br_addr
            );
            Vec::new()
        }
        RuleSource::StaticRules => {
            let rules = crate::map::static_rules::static_rules().to_vec();
            info!("using {} static MAP rules", rules.len());
            rules
        }
        RuleSource::Dhcpv6 {
            cache_file: Some(path),
        } => load_cached_rules(path),
        RuleSource::Dhcpv6 { cache_file: None } => Vec::new(),
    }
}

/// キャッシュファイルから MAP Rule を読み込む（存在しない・壊れている場合は空）
fn load_cached_rules(path: &Path) -> Vec<MapRule> {
    if !path.exists() {
        return Vec::new();
    }
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            warn!("failed to read cache file: {e}");
            return Vec::new();
        }
    };
    match serde_json::from_str::<Vec<MapRule>>(&content) {
        Ok(rules) => {
            info!("loaded {} MAP rules from cache", rules.len());
            rules
        }
        Err(e) => {
            warn!("failed to parse cache file: {e}");
            Vec::new()
        }
    }
}

/// MAP Rule をキャッシュファイルに保存する（失敗は警告のみ）
///
/// 書き込み途中で落ちても壊れたファイルが残らないよう、一時ファイルに書いてから rename する。
fn save_cached_rules(path: &Path, rules: &[MapRule]) {
    let json = match serde_json::to_string(rules) {
        Ok(j) => j,
        Err(e) => {
            warn!("failed to serialize MAP rules for cache: {e}");
            return;
        }
    };
    let tmp = path.with_extension("tmp");
    match std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, path)) {
        Ok(()) => debug!("saved {} MAP rules to {}", rules.len(), path.display()),
        Err(e) => {
            warn!("failed to write cache file {}: {e}", path.display());
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// IA_PD プレフィックスを監視するタスクを起動する
fn spawn_lease_watcher(config: &Config) -> watch::Receiver<Option<Prefix>> {
    let (tx, rx) = watch::channel(None);
    let upstream = config.upstream_interface.clone();
    tokio::spawn(async move {
        if let Err(e) = lease_watcher::run_lease_watcher(&upstream, tx).await {
            error!("lease_watcher error: {e}");
        }
    });
    rx
}

/// DHCPv6 から MAP Rule を取り出すキャプチャタスクを起動する
fn spawn_capture(config: &Config) -> mpsc::Receiver<Vec<MapRule>> {
    let (tx, rx) = mpsc::channel(16);
    let upstream = config.upstream_interface.clone();
    tokio::spawn(async move {
        if let Err(e) = capture::run_capture(&upstream, tx).await {
            error!("capture error: {e}");
        }
    });
    rx
}

/// 受信側があれば受信を待ち、なければ永遠に待つ（`select!` 用）
async fn recv_or_pending<T>(rx: Option<&mut mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// IA_PD プレフィックス変化イベントの処理
async fn handle_lease_change(
    state: &mut DaemonState,
    prefix: Option<Prefix>,
    config: &Config,
    backends: &Backends,
) {
    let Some((ce_prefix, ce_prefix_len)) = prefix else {
        // リース削除 → クリーンアップ
        if state.params.is_some() {
            info!("IA_PD lease removed, cleaning up MAP-E configuration");
            if let Err(e) = cleanup(state, config, backends).await {
                error!("cleanup error: {e}");
            }
        }
        return;
    };

    let Some(new_params) = compute_params(state, config, ce_prefix, ce_prefix_len) else {
        return;
    };
    info!(
        "computed MAP-E params: ce_ipv6={} ipv4={}",
        new_params.ce_ipv6_addr, new_params.ipv4_addr
    );

    // 未適用なら apply、適用済みなら差分更新
    let Backends { rtnetlink, nft, tc } = backends;
    if let Err(e) = lifecycle::update(state, new_params, config, rtnetlink, nft, tc).await {
        error!("failed to apply MAP-E configuration: {e}");
    }
}

/// 委任プレフィックスから MapeParams を計算する（計算できなければ警告して None）
fn compute_params(
    state: &DaemonState,
    config: &Config,
    ce_prefix: Ipv6Addr,
    ce_prefix_len: u8,
) -> Option<MapeParams> {
    if let RuleSource::FixedIp(fixed) = config.rule_source() {
        return MapeParams::fixed_ip(
            ce_prefix,
            ce_prefix_len,
            fixed.ipv4_addr,
            fixed.br_addr,
            fixed.interface_id_bits(),
        )
        .inspect_err(|e| {
            warn!("cannot build fixed IP params from {ce_prefix}/{ce_prefix_len}: {e}")
        })
        .ok();
    }

    let params = select_and_compute(
        &state.pending_map_rules,
        ce_prefix,
        ce_prefix_len,
        config.p_exclude_max,
        config.ce_calc.use_v6plus(),
    );
    if params.is_none() {
        warn!("no usable MAP rule for the IA_PD prefix {ce_prefix}/{ce_prefix_len}");
    }
    params
}

async fn cleanup(
    state: &mut DaemonState,
    config: &Config,
    backends: &Backends,
) -> Result<(), MapEError> {
    let Backends { rtnetlink, nft, tc } = backends;
    lifecycle::cleanup(state, config, rtnetlink, nft, tc).await
}

/// 最長プレフィックスマッチで MAP Rule を選択し、MapeParams を計算する
fn select_and_compute(
    rules: &[MapRule],
    ce_prefix: Ipv6Addr,
    ce_prefix_len: u8,
    p_exclude_max: u16,
    use_v6plus: bool,
) -> Option<MapeParams> {
    // prefix6_len 降順でソートした後、マッチするルールを試す
    let mut candidates: Vec<&MapRule> = rules
        .iter()
        .filter(|r| ipv6_prefix_matches(ce_prefix, r.ipv6_prefix, r.prefix6_len))
        .collect();
    candidates.sort_by_key(|r| std::cmp::Reverse(r.prefix6_len));

    for rule in candidates {
        match rule.try_compute(ce_prefix, ce_prefix_len, p_exclude_max, use_v6plus) {
            Ok(params) => return Some(params),
            Err(e) => debug!(
                "MAP rule {}/{} cannot be used: {e}",
                rule.ipv6_prefix, rule.prefix6_len
            ),
        }
    }
    None
}

/// IPv6 プレフィックスマッチ: `addr` の上位 `prefix_len` ビットが `prefix` と一致するか
fn ipv6_prefix_matches(addr: Ipv6Addr, prefix: Ipv6Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    let addr_bits = u128::from_be_bytes(addr.octets());
    let prefix_bits = u128::from_be_bytes(prefix.octets());
    let shift = 128u32.saturating_sub(prefix_len as u32);
    let mask = if shift >= 128 { 0u128 } else { !0u128 << shift };
    (addr_bits & mask) == (prefix_bits & mask)
}

#[cfg(test)]
mod tests {
    use super::{ipv6_prefix_matches, load_cached_rules, save_cached_rules};
    use crate::map::rule::{MapRule, PortParams};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_rule() -> MapRule {
        MapRule {
            ipv4_prefix: Ipv4Addr::new(106, 73, 0, 0),
            prefix4_len: 15,
            ipv6_prefix: "2404:9200:225:100::".parse().unwrap(),
            prefix6_len: 64,
            ea_len: 16,
            port_params: PortParams {
                psid_offset: 4,
                psid_len: 8,
                psid: None,
            },
            br_addr: "2404:9200:225:100::64".parse().unwrap(),
            is_fmr: true,
        }
    }

    #[test]
    fn test_cached_rules_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.cache");
        let rules = vec![sample_rule()];

        save_cached_rules(&path, &rules);

        assert_eq!(load_cached_rules(&path), rules);
        assert!(
            !path.with_extension("tmp").exists(),
            "temp file should be renamed"
        );
    }

    #[test]
    fn test_load_cached_rules_missing_or_broken() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.cache");
        assert!(load_cached_rules(&path).is_empty());

        std::fs::write(&path, "not json").unwrap();
        assert!(load_cached_rules(&path).is_empty());
    }

    #[test]
    fn test_save_cached_rules_unwritable_dir_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no-such-dir").join("rules.cache");
        save_cached_rules(&path, &[sample_rule()]);
        assert!(!path.exists());
    }

    #[test]
    fn test_ipv6_prefix_matches_exact() {
        let addr: Ipv6Addr = "2400:4050:1234:5678::".parse().unwrap();
        let prefix: Ipv6Addr = "2400:4050::".parse().unwrap();
        assert!(ipv6_prefix_matches(addr, prefix, 32));
    }

    #[test]
    fn test_ipv6_prefix_no_match() {
        let addr: Ipv6Addr = "2401:4050:1234:5678::".parse().unwrap();
        let prefix: Ipv6Addr = "2400:4050::".parse().unwrap();
        assert!(!ipv6_prefix_matches(addr, prefix, 32));
    }

    #[test]
    fn test_ipv6_prefix_zero_len_always_matches() {
        let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let prefix: Ipv6Addr = "::".parse().unwrap();
        assert!(ipv6_prefix_matches(addr, prefix, 0));
    }
}
