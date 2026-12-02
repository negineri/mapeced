use std::collections::{BTreeMap, HashSet};
use std::net::Ipv6Addr;
use std::path::Path;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::config::{Config, MapeRuleSource};
use crate::dhcpv6::capture;
use crate::error::MapEError;
use crate::map::rule::{MapRule, MapeParams};
use crate::prefix_watcher::{self, PrefixCandidate};

use super::{
    lifecycle::{self, DesiredTunnel},
    state::DaemonState,
};

pub async fn run(config: Config) -> Result<(), MapEError> {
    let wan_ifindex = crate::netlink::ifindex(&config.upstream_interface)?;

    let (connection, rtnetlink, _) =
        rtnetlink::new_connection().map_err(|e| MapEError::NetlinkError(e.to_string()))?;
    tokio::spawn(connection);

    let mut state = DaemonState {
        applied: BTreeMap::new(),
        pending_map_rules: initial_rules(&config),
        wan_ifindex,
        nft_out_of_sync: false,
    };

    let (mut prefix_rx, prefix_handle) = spawn_prefix_watcher(&config);
    let (mut capture_rx, mut capture_handle) = match config.mape.as_ref().map(|m| m.rule_source()) {
        Some(MapeRuleSource::Dhcpv6 { .. }) => {
            let (rx, handle) = spawn_capture(&config);
            (Some(rx), Some(handle))
        }
        Some(MapeRuleSource::StaticRules) | None => (None, None),
    };

    // 起動時クリーンアップ（再起動時の冪等性確保）
    lifecycle::startup_cleanup(&config, &rtnetlink).await?;

    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| MapEError::SignalError(format!("failed to install SIGTERM handler: {e}")))?;

    let mut exit_err: Option<MapEError> = None;

    loop {
        tokio::select! {
            // IPv6 プレフィックス変化（DHCPv6-PD / RA）
            result = prefix_rx.changed() => {
                if result.is_err() {
                    exit_err = Some(resolve_task_failure(prefix_handle, "prefix_watcher").await);
                    break;
                }
                let prefixes = prefix_rx.borrow_and_update().clone();
                handle_prefix_change(&mut state, &prefixes, &config, &rtnetlink).await;
            }

            // DHCPv6 capture から MAP Rule 受信（capture していなければ永遠に待つ）
            capture_msg = recv_or_pending(capture_rx.as_mut()) => {
                match capture_msg {
                    Some(rules) if rules.is_empty() => {
                        warn!("ignoring empty MAP rules from DHCPv6 capture");
                    }
                    Some(rules) => {
                        if rules == state.pending_map_rules {
                            debug!("received unchanged MAP rules from DHCPv6 capture");
                        } else {
                            info!("received {} MAP rules from DHCPv6 capture", rules.len());
                            if let Some(MapeRuleSource::Dhcpv6 { cache_file: Some(path) }) =
                                config.mape.as_ref().map(|m| m.rule_source())
                            {
                                save_cached_rules(path, &rules);
                            }
                            state.pending_map_rules = rules;

                            // プレフィックスが先に届いていた場合に備え、新しいルールで計算し直す
                            let prefixes = prefix_rx.borrow().clone();
                            if !prefixes.is_empty() {
                                handle_prefix_change(&mut state, &prefixes, &config, &rtnetlink).await;
                            }
                        }
                    }
                    None => {
                        // capture タスク終了: 受信チャンネルを無効化してビジースピンを防ぐ
                        capture_rx = None;
                        let err = match capture_handle.take() {
                            Some(handle) => resolve_task_failure(handle, "dhcpv6 capture").await,
                            None => MapEError::CaptureError(
                                "dhcpv6 capture task exited unexpectedly".to_string(),
                            ),
                        };
                        if state.pending_map_rules.is_empty() && config.fixed_ip.is_empty() {
                            error!("dhcpv6 capture failed with no cached rules: {err}");
                            exit_err = Some(err);
                            break;
                        }
                        error!("dhcpv6 capture stopped (continuing with existing rules/tunnels): {err}");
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

    if let Err(e) = lifecycle::cleanup(&mut state, &rtnetlink).await {
        error!("cleanup error: {e}");
    }

    match exit_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// 起動時点で使える MAP Rule を用意する
fn initial_rules(config: &Config) -> Vec<MapRule> {
    for fixed in &config.fixed_ip {
        match fixed.ipv4_addr {
            Some(ipv4) => info!(
                "fixed IP tunnel '{}': ipv4={ipv4} br={}",
                fixed.tunnel_interface, fixed.br_addr
            ),
            None => info!(
                "fixed IP tunnel '{}' (unnumbered / routed): br={}",
                fixed.tunnel_interface, fixed.br_addr
            ),
        }
    }

    let Some(ref mape) = config.mape else {
        return Vec::new();
    };

    match mape.rule_source() {
        MapeRuleSource::StaticRules => {
            let rules = crate::map::static_rules::static_rules().to_vec();
            info!("using {} static MAP rules", rules.len());
            rules
        }
        MapeRuleSource::Dhcpv6 {
            cache_file: Some(path),
        } => load_cached_rules(path),
        MapeRuleSource::Dhcpv6 { cache_file: None } => Vec::new(),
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

/// WAN 側 IPv6 プレフィックス（DHCPv6-PD / RA）を監視するタスクを起動する
fn spawn_prefix_watcher(
    config: &Config,
) -> (
    watch::Receiver<Vec<PrefixCandidate>>,
    JoinHandle<Result<(), MapEError>>,
) {
    let (tx, rx) = watch::channel(Vec::new());
    let upstream = config.upstream_interface.clone();
    let source = config.prefix_source;
    let filter = config.prefix_filter;
    let handle = tokio::spawn(async move {
        let res = prefix_watcher::run_prefix_watcher(&upstream, source, filter, tx).await;
        if let Err(ref e) = res {
            error!("prefix_watcher error: {e}");
        }
        res
    });
    (rx, handle)
}

/// DHCPv6 から MAP Rule を取り出すキャプチャタスクを起動する
fn spawn_capture(
    config: &Config,
) -> (
    mpsc::Receiver<Vec<MapRule>>,
    JoinHandle<Result<(), MapEError>>,
) {
    let (tx, rx) = mpsc::channel(16);
    let upstream = config.upstream_interface.clone();
    let handle = tokio::spawn(async move {
        let res = capture::run_capture(&upstream, tx).await;
        if let Err(ref e) = res {
            error!("capture error: {e}");
        }
        res
    });
    (rx, handle)
}

/// 終了したバックグラウンドタスクからエラー原因を取り出す
async fn resolve_task_failure(
    handle: JoinHandle<Result<(), MapEError>>,
    task_name: &str,
) -> MapEError {
    match handle.await {
        Ok(Err(e)) => e,
        Ok(Ok(())) => MapEError::DbusError(format!("{task_name} exited unexpectedly")),
        Err(join_err) => MapEError::DbusError(format!("{task_name} task panicked: {join_err}")),
    }
}

/// 受信側があれば受信を待ち、なければ永遠に待つ（`select!` 用）
async fn recv_or_pending<T>(rx: Option<&mut mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

fn format_candidates(prefixes: &[PrefixCandidate]) -> String {
    prefixes
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// IPv6 プレフィックス変化イベントの処理
async fn handle_prefix_change(
    state: &mut DaemonState,
    prefixes: &[PrefixCandidate],
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) {
    if prefixes.is_empty() {
        if !state.applied.is_empty() || state.nft_out_of_sync {
            info!("IPv6 prefix removed, cleaning up all tunnel configurations");
            if let Err(e) = lifecycle::cleanup(state, rtnetlink).await {
                error!("cleanup error: {e}");
            }
        }
        return;
    }

    let desired = compute_desired_tunnels(state, config, prefixes);
    if desired.is_empty() {
        if !state.applied.is_empty() || state.nft_out_of_sync {
            warn!(
                "cleaning up stale tunnel configurations because no usable params exist for [{}]",
                format_candidates(prefixes)
            );
            if let Err(e) = lifecycle::cleanup(state, rtnetlink).await {
                error!("cleanup error: {e}");
            }
        }
        return;
    }

    if let Err(e) = lifecycle::reconcile(state, desired, rtnetlink).await {
        error!("failed to reconcile tunnel configurations: {e}");
    }
}

/// 全トンネル（`[mape]` および `[[fixed_ip]]`）の目標構成を独立に計算し、
/// ランタイムでの CE IPv6 アドレス衝突を検査して返す。
pub(crate) fn compute_desired_tunnels(
    state: &DaemonState,
    config: &Config,
    prefixes: &[PrefixCandidate],
) -> Vec<DesiredTunnel> {
    let mut desired: Vec<DesiredTunnel> = Vec::new();
    let mut used_ce_ipv6: HashSet<Ipv6Addr> = HashSet::new();

    if let Some(ref mape) = config.mape {
        if let Some((selected, params)) = select_from_candidates(
            &state.pending_map_rules,
            prefixes,
            mape.p_exclude_max,
            mape.ce_calc.use_v6plus(),
        ) {
            info!(
                "computed MAP-E params for '{}' from {selected}: ce_ipv6={} ipv4={:?}",
                mape.tunnel_interface, params.ce_ipv6_addr, params.ipv4_addr
            );
            used_ce_ipv6.insert(params.ce_ipv6_addr);
            desired.push(DesiredTunnel {
                tunnel_interface: mape.tunnel_interface.clone(),
                tunnel_mtu: mape.tunnel_mtu,
                params,
            });
        } else {
            warn!(
                "no MAP rule matches the IPv6 prefixes for '{}': [{}]",
                mape.tunnel_interface,
                format_candidates(prefixes)
            );
        }
    }

    for fixed in &config.fixed_ip {
        let mut computed = None;
        for candidate in prefixes {
            match MapeParams::fixed_ip(
                candidate.addr,
                candidate.len,
                fixed.ipv4_addr,
                fixed.br_addr,
                fixed.interface_id_bits(),
            ) {
                Ok(params) => {
                    let same_tier_count = prefixes
                        .iter()
                        .filter(|c| {
                            c.origin == candidate.origin && c.deprecated == candidate.deprecated
                        })
                        .count();
                    if same_tier_count > 1 {
                        warn!(
                            "multiple {} IPv6 prefixes available for fixed_ip '{}' [{}], selecting {}; set prefix_filter to select a specific prefix",
                            candidate.origin,
                            fixed.tunnel_interface,
                            format_candidates(prefixes),
                            candidate
                        );
                    } else if prefixes.len() > 1 {
                        debug!(
                            "multiple IPv6 prefixes present for fixed_ip '{}' [{}], selected {}",
                            fixed.tunnel_interface,
                            format_candidates(prefixes),
                            candidate
                        );
                    }
                    computed = Some((*candidate, params));
                    break;
                }
                Err(e) => warn!(
                    "cannot build fixed IP params for '{}' from {candidate}: {e}",
                    fixed.tunnel_interface
                ),
            }
        }

        if let Some((selected, params)) = computed {
            if !used_ce_ipv6.insert(params.ce_ipv6_addr) {
                error!(
                    "skipping fixed_ip tunnel '{}': CE IPv6 {} collides with another tunnel",
                    fixed.tunnel_interface, params.ce_ipv6_addr
                );
                continue;
            }
            info!(
                "computed fixed IP params for '{}' from {selected}: ce_ipv6={} ipv4={:?}",
                fixed.tunnel_interface, params.ce_ipv6_addr, params.ipv4_addr
            );
            desired.push(DesiredTunnel {
                tunnel_interface: fixed.tunnel_interface.clone(),
                tunnel_mtu: fixed.tunnel_mtu,
                params,
            });
        }
    }

    desired
}

/// 複数プレフィックス候補から MAP Rule に一致し、計算された CE IPv6 アドレスが受信プレフィックス内に収まるものを選択する。
fn select_from_candidates(
    rules: &[MapRule],
    prefixes: &[PrefixCandidate],
    p_exclude_max: u16,
    use_v6plus: bool,
) -> Option<(PrefixCandidate, MapeParams)> {
    for candidate in prefixes {
        let Some(params) = select_and_compute(
            rules,
            candidate.addr,
            candidate.len,
            p_exclude_max,
            use_v6plus,
        ) else {
            continue;
        };

        if !ipv6_prefix_matches(params.ce_ipv6_addr, candidate.addr, candidate.len) {
            warn!(
                "skipping prefix {candidate}: computed CE IPv6 {} is outside the received prefix (subnet ID bits below rule_prefix_len + ea_len must be 0 per RFC 7597)",
                params.ce_ipv6_addr
            );
            continue;
        }

        return Some((*candidate, params));
    }

    None
}

/// 最長プレフィックスマッチで MAP Rule を選択し、MapeParams を計算する
fn select_and_compute(
    rules: &[MapRule],
    ce_prefix: Ipv6Addr,
    ce_prefix_len: u8,
    p_exclude_max: u16,
    use_v6plus: bool,
) -> Option<MapeParams> {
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
    use super::{
        compute_desired_tunnels, ipv6_prefix_matches, load_cached_rules, save_cached_rules,
        select_from_candidates,
    };
    use crate::config::{Config, FixedIpConfig, MapeConfig, PrefixSource};
    use crate::daemon::state::DaemonState;
    use crate::error::MapEError;
    use crate::map::rule::{MapRule, PortParams};
    use crate::map::static_rules::CeCalcMethod;
    use crate::prefix_watcher::{PrefixCandidate, PrefixOrigin};
    use std::collections::BTreeMap;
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

    fn v6plus_rule() -> MapRule {
        MapRule {
            ipv4_prefix: Ipv4Addr::new(14, 10, 0, 0),
            prefix4_len: 15,
            ipv6_prefix: "240b:250::".parse().unwrap(),
            prefix6_len: 31,
            ea_len: 25,
            port_params: PortParams {
                psid_offset: 4,
                psid_len: 8,
                psid: None,
            },
            br_addr: "2404:9200:225:100::64".parse().unwrap(),
            is_fmr: false,
        }
    }

    fn candidate(addr: &str, len: u8, origin: PrefixOrigin) -> PrefixCandidate {
        PrefixCandidate {
            addr: addr.parse().unwrap(),
            len,
            origin,
            deprecated: false,
        }
    }

    fn deprecated_candidate(addr: &str, len: u8, origin: PrefixOrigin) -> PrefixCandidate {
        PrefixCandidate {
            addr: addr.parse().unwrap(),
            len,
            origin,
            deprecated: true,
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
    fn test_ipv6_prefix_matches() {
        let addr: Ipv6Addr = "2400:4050:1234:5678::".parse().unwrap();
        let prefix: Ipv6Addr = "2400:4050::".parse().unwrap();
        assert!(ipv6_prefix_matches(addr, prefix, 32));
        assert!(!ipv6_prefix_matches(
            "2401:4050:1234:5678::".parse().unwrap(),
            prefix,
            32
        ));
        assert!(ipv6_prefix_matches(addr, Ipv6Addr::UNSPECIFIED, 0));
    }

    #[tokio::test]
    async fn test_resolve_task_failure() {
        let handle = tokio::spawn(async { Err(MapEError::DbusError("bus closed".to_string())) });
        let err = super::resolve_task_failure(handle, "prefix_watcher").await;
        assert!(matches!(err, MapEError::DbusError(ref msg) if msg == "bus closed"));

        let handle = tokio::spawn(async { Ok(()) });
        let err = super::resolve_task_failure(handle, "prefix_watcher").await;
        assert!(matches!(err, MapEError::DbusError(ref msg) if msg.contains("prefix_watcher")));
    }

    #[tokio::test]
    async fn test_recv_or_pending_returns_none_when_sender_dropped() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<MapRule>>(1);
        drop(tx);
        let mut rx_opt = Some(&mut rx);
        assert_eq!(super::recv_or_pending(rx_opt.take()).await, None);
    }

    #[test]
    fn test_select_from_candidates_rules_and_priority() {
        let rules = vec![v6plus_rule()];
        let prefixes = vec![
            candidate("2408:1234:5678:9abc::", 64, PrefixOrigin::Ra),
            candidate("240b:250:1234:5600::", 64, PrefixOrigin::Ra),
        ];

        let (selected, params) = select_from_candidates(&rules, &prefixes, 4095, true).unwrap();
        assert_eq!(selected, prefixes[1]);
        assert_eq!(params.ipv4_addr, Some(Ipv4Addr::new(14, 10, 18, 52)));
        assert_eq!(
            params.ce_ipv6_addr,
            "240b:250:1234:5600:e:a12:3400:5600"
                .parse::<Ipv6Addr>()
                .unwrap()
        );

        let only_deprecated = vec![deprecated_candidate(
            "240b:250:1234:5600::",
            56,
            PrefixOrigin::Dhcpv6Pd,
        )];
        let (selected, _) = select_from_candidates(&rules, &only_deprecated, 4095, true).unwrap();
        assert_eq!(selected, only_deprecated[0]);
    }

    #[test]
    fn test_compute_desired_tunnels_mape_and_fixed_ip_independent_and_collision_check() {
        let config = Config {
            upstream_interface: "eth0".to_string(),
            prefix_source: PrefixSource::Auto,
            prefix_filter: None,
            mape: Some(MapeConfig {
                tunnel_interface: "mape0".to_string(),
                tunnel_mtu: Some(1460),
                map_rules_cache_file: None,
                static_rule: false,
                ce_calc: CeCalcMethod::Draft,
                p_exclude_max: 4095,
            }),
            fixed_ip: vec![
                FixedIpConfig {
                    tunnel_interface: "fixip0".to_string(),
                    tunnel_mtu: Some(1460),
                    ipv4_addr: Some(Ipv4Addr::new(203, 0, 113, 10)),
                    br_addr: "2404:9200:225:100::65".parse().unwrap(),
                    interface_id: "::12:3456:789a:bc00".parse().unwrap(),
                },
                // MAP-E が算出する IID (:e:a12:3400:5600) と意図的に衝突する固定 IP
                FixedIpConfig {
                    tunnel_interface: "fixip_collide".to_string(),
                    tunnel_mtu: Some(1460),
                    ipv4_addr: Some(Ipv4Addr::new(203, 0, 113, 11)),
                    br_addr: "2404:9200:225:100::65".parse().unwrap(),
                    interface_id: "::e:a12:3400:5600".parse().unwrap(),
                },
            ],
        };

        let prefixes = vec![candidate(
            "240b:250:1234:5600::",
            56,
            PrefixOrigin::Dhcpv6Pd,
        )];

        // MAP ルール未着でも fixed_ip は独立に計算される
        let state_no_rules = DaemonState {
            applied: BTreeMap::new(),
            pending_map_rules: Vec::new(),
            wan_ifindex: 1,
            nft_out_of_sync: false,
        };
        let desired_no_rules = compute_desired_tunnels(&state_no_rules, &config, &prefixes);
        assert_eq!(desired_no_rules.len(), 2);
        assert_eq!(desired_no_rules[0].tunnel_interface, "fixip0");

        // MAP ルール到着後は mape0 + fixip0 が計算され、CE IPv6 が衝突する fixip_collide はスキップされる
        let state_with_rules = DaemonState {
            applied: BTreeMap::new(),
            pending_map_rules: vec![v6plus_rule()],
            wan_ifindex: 1,
            nft_out_of_sync: false,
        };
        let desired = compute_desired_tunnels(&state_with_rules, &config, &prefixes);
        let names: Vec<&str> = desired
            .iter()
            .map(|d| d.tunnel_interface.as_str())
            .collect();
        assert_eq!(names, vec!["mape0", "fixip0"]);
    }
}
