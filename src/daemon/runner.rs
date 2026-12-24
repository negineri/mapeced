use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::net::Ipv6Addr;
use std::path::Path;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::config::{
    AftrEndpoint, Config, DsLiteConfig, FixedIpConfig, MapeConfig, MapeRuleSource,
};
use crate::dhcpv6::capture;
use crate::dslite;
use crate::error::MapEError;
use crate::map::calc::ipv6_prefix_matches;
use crate::map::rule::{MapRule, MapeParams};
use crate::prefix_watcher::{self, PrefixCandidate, WanIpv6Candidate, format_candidates};

use super::{
    lifecycle::{self, DesiredTunnel},
    state::DaemonState,
};

pub async fn run(config: Config) -> Result<(), MapEError> {
    let wan_ifindex = crate::netlink::ifindex(&config.upstream_interface)?;

    let (connection, rtnetlink, _) =
        rtnetlink::new_connection().map_err(|e| MapEError::NetlinkError(e.to_string()))?;
    tokio::spawn(connection);

    log_fixed_ip_tunnels(&config);

    let mut state = DaemonState {
        applied: BTreeMap::new(),
        pending_map_rules: initial_rules(&config),
        wan_ifindex,
        nft_out_of_sync: false,
    };

    let mut inputs = Inputs::start(&config);

    // 起動時クリーンアップ（再起動時の冪等性確保）
    lifecycle::startup_cleanup(&config, &rtnetlink).await?;

    let result = event_loop(&mut state, &mut inputs, &config, &rtnetlink).await;

    if let Err(e) = lifecycle::cleanup(&mut state, &rtnetlink).await {
        error!("cleanup error: {e}");
    }

    result
}

/// 入力の変化を待ち、変化のたびに全トンネルを差分適用する。
///
/// SIGINT / SIGTERM を受けると `Ok` を、継続できないタスク停止が起きるとその原因を `Err` で返す。
async fn event_loop(
    state: &mut DaemonState,
    inputs: &mut Inputs,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) -> Result<(), MapEError> {
    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| MapEError::SignalError(format!("failed to install SIGTERM handler: {e}")))?;

    loop {
        // 再計算が不要なイベントは `continue` し、それ以外は select! の後でまとめて差分適用する
        tokio::select! {
            result = watch_changed_or_pending(inputs.prefixes.as_mut().map(|t| &mut t.rx)) => {
                if result.is_err() {
                    return Err(take_failure(&mut inputs.prefixes).await);
                }
            }

            result = watch_changed_or_pending(inputs.wan_addrs.as_mut().map(|t| &mut t.rx)) => {
                if result.is_err() {
                    return Err(take_failure(&mut inputs.wan_addrs).await);
                }
            }

            result = watch_changed_or_pending(inputs.aftr.as_mut().map(|a| &mut a.addr_rx)) => {
                if result.is_err() {
                    // 解決タスクは target 送信側（`inputs` が保持）が生きている限り終了しないため、
                    // ここに来るのはパニック等の異常終了。systemd に再起動させるためエラー終了する
                    return Err(MapEError::AftrResolutionError(
                        "AFTR resolver task exited unexpectedly".to_string(),
                    ));
                }
            }

            rules = recv_or_pending(inputs.map_rules.as_mut().map(|t| &mut t.rx)) => {
                let Some(rules) = rules else {
                    let err = take_failure(&mut inputs.map_rules).await;
                    if state.pending_map_rules.is_empty()
                        && config.fixed_ip.is_empty()
                        && config.dslite.is_none()
                    {
                        error!("dhcpv6 capture failed with no cached rules: {err}");
                        return Err(err);
                    }
                    error!("dhcpv6 capture stopped (continuing with existing rules/tunnels): {err}");
                    continue;
                };
                if !accept_map_rules(state, config, rules) || inputs.current_prefixes().is_empty() {
                    continue;
                }
            }

            fqdn = recv_or_pending(inputs.aftr_name.as_mut().map(|t| &mut t.rx)) => {
                if let Some(fqdn) = fqdn {
                    // 解決結果は aftr.addr_rx の変化として届く
                    inputs.set_aftr_fqdn(fqdn);
                    continue;
                }
                let err = take_failure(&mut inputs.aftr_name).await;
                if inputs.current_aftr_addr().is_none()
                    && config.mape.is_none()
                    && config.fixed_ip.is_empty()
                {
                    error!("dhcpv6 aftr capture failed with no resolved AFTR: {err}");
                    return Err(err);
                }
                error!("dhcpv6 aftr capture stopped (continuing with existing tunnels): {err}");
                continue;
            }

            _ = tokio::signal::ctrl_c() => {
                info!("received SIGINT, shutting down");
                return Ok(());
            }

            _ = sigterm.recv() => {
                info!("received SIGTERM, shutting down");
                return Ok(());
            }
        }

        reconcile_all(
            state,
            &inputs.current_prefixes(),
            &inputs.current_wan_addrs(),
            inputs.current_aftr_addr(),
            config,
            rtnetlink,
        )
        .await;
    }
}

/// バックグラウンドタスクと、その結果の受信側
struct BackgroundTask<R> {
    name: &'static str,
    rx: R,
    handle: JoinHandle<Result<(), MapEError>>,
}

impl<R> BackgroundTask<R> {
    /// `future` をタスクとして起動する。エラー終了はその時点でログに残す。
    fn spawn(
        name: &'static str,
        rx: R,
        future: impl Future<Output = Result<(), MapEError>> + Send + 'static,
    ) -> Self {
        let handle = tokio::spawn(async move {
            let res = future.await;
            if let Err(ref e) = res {
                error!("{name} error: {e}");
            }
            res
        });
        Self { name, rx, handle }
    }
}

/// AFTR 名前解決タスクとの接続（DS-Lite 用）
struct AftrResolver {
    /// 解決対象（設定ファイルの値または DHCPv6 の `OPTION_AFTR_NAME`）の送信側
    target_tx: watch::Sender<Option<AftrEndpoint>>,
    /// 解決済み AFTR IPv6 アドレスの受信側
    addr_rx: watch::Receiver<Option<Ipv6Addr>>,
}

/// トンネル構成の計算に使う入力。設定上必要なものだけタスクを起動し、不要なものは `None` とする。
#[derive(Default)]
struct Inputs {
    /// WAN 側 IPv6 プレフィックス（DHCPv6-PD / RA、MAP-E / 固定 IP 用）
    prefixes: Option<BackgroundTask<watch::Receiver<Vec<PrefixCandidate>>>>,
    /// DHCPv6 から取り出した MAP Rule（静的ルールを使わない MAP-E 用）
    map_rules: Option<BackgroundTask<mpsc::Receiver<Vec<MapRule>>>>,
    /// WAN 側グローバル IPv6 アドレス（DS-Lite 用）
    wan_addrs: Option<BackgroundTask<watch::Receiver<Vec<WanIpv6Candidate>>>>,
    /// AFTR の名前解決（DS-Lite 用）
    aftr: Option<AftrResolver>,
    /// DHCPv6 から取り出した `OPTION_AFTR_NAME`（`dslite.aftr` を省略した DS-Lite 用）
    aftr_name: Option<BackgroundTask<mpsc::Receiver<String>>>,
}

impl Inputs {
    /// 設定に応じて必要なタスクを起動する
    fn start(config: &Config) -> Self {
        let mut inputs = Self::default();

        if config.mape.is_some() || !config.fixed_ip.is_empty() {
            inputs.prefixes = Some(spawn_prefix_watcher(config));
        }
        if let Some(ref mape) = config.mape
            && matches!(mape.rule_source(), MapeRuleSource::Dhcpv6 { .. })
        {
            inputs.map_rules = Some(spawn_capture(config));
        }
        if let Some(ref dslite_cfg) = config.dslite {
            let aftr = match &dslite_cfg.aftr {
                Some(aftr) => aftr.to_string(),
                None => "DHCPv6(OPTION_AFTR_NAME)".to_string(),
            };
            info!(
                "DS-Lite tunnel '{}': aftr={aftr} b4_ipv4={}",
                dslite_cfg.tunnel_interface, dslite_cfg.b4_ipv4_addr
            );
            inputs.wan_addrs = Some(spawn_wan_addr_watcher(config));
            inputs.aftr = Some(spawn_aftr_resolver(dslite_cfg));
            if dslite_cfg.aftr.is_none() {
                inputs.aftr_name = Some(spawn_aftr_capture(config));
            }
        }

        inputs
    }

    fn current_prefixes(&self) -> Vec<PrefixCandidate> {
        self.prefixes
            .as_ref()
            .map(|t| t.rx.borrow().clone())
            .unwrap_or_default()
    }

    fn current_wan_addrs(&self) -> Vec<WanIpv6Candidate> {
        self.wan_addrs
            .as_ref()
            .map(|t| t.rx.borrow().clone())
            .unwrap_or_default()
    }

    fn current_aftr_addr(&self) -> Option<Ipv6Addr> {
        self.aftr.as_ref().and_then(|a| *a.addr_rx.borrow())
    }

    /// DHCPv6 で受信した AFTR 名を名前解決の対象に設定する（変化がなければ何もしない）
    fn set_aftr_fqdn(&self, fqdn: String) {
        let Some(ref aftr) = self.aftr else {
            return;
        };
        aftr.target_tx.send_if_modified(|cur| {
            if matches!(cur, Some(AftrEndpoint::Fqdn(current)) if *current == fqdn) {
                debug!("received unchanged AFTR name '{fqdn}' from DHCPv6 capture");
                return false;
            }
            info!("received AFTR name '{fqdn}' from DHCPv6 capture");
            *cur = Some(AftrEndpoint::Fqdn(fqdn));
            true
        });
    }
}

/// DHCPv6 で受信した MAP Rule を `state` に取り込む。
///
/// 変化があればキャッシュにも保存して `true` を返す。空または変化なしの場合は無視して `false` を返す。
fn accept_map_rules(state: &mut DaemonState, config: &Config, rules: Vec<MapRule>) -> bool {
    if rules.is_empty() {
        warn!("ignoring empty MAP rules from DHCPv6 capture");
        return false;
    }
    if rules == state.pending_map_rules {
        debug!("received unchanged MAP rules from DHCPv6 capture");
        return false;
    }
    info!("received {} MAP rules from DHCPv6 capture", rules.len());
    if let Some(MapeRuleSource::Dhcpv6 {
        cache_file: Some(path),
    }) = config.mape.as_ref().map(MapeConfig::rule_source)
    {
        save_cached_rules(path, &rules);
    }
    state.pending_map_rules = rules;
    true
}

/// 固定 IP トンネルの設定内容をログに出す
fn log_fixed_ip_tunnels(config: &Config) {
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
}

/// 起動時点で使える MAP Rule を用意する
fn initial_rules(config: &Config) -> Vec<MapRule> {
    match config.mape.as_ref().map(MapeConfig::rule_source) {
        Some(MapeRuleSource::StaticRules) => {
            let rules = crate::map::static_rules::static_rules().to_vec();
            info!("using {} static MAP rules", rules.len());
            rules
        }
        Some(MapeRuleSource::Dhcpv6 {
            cache_file: Some(path),
        }) => load_cached_rules(path),
        Some(MapeRuleSource::Dhcpv6 { cache_file: None }) | None => Vec::new(),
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
fn spawn_prefix_watcher(config: &Config) -> BackgroundTask<watch::Receiver<Vec<PrefixCandidate>>> {
    let (tx, rx) = watch::channel(Vec::new());
    let upstream = config.upstream_interface.clone();
    let source = config.prefix_source;
    let filter = config.prefix_filter;
    BackgroundTask::spawn("prefix_watcher", rx, async move {
        prefix_watcher::run_prefix_watcher(&upstream, source, filter, tx).await
    })
}

/// WAN 側グローバル IPv6 アドレスを監視するタスクを起動する（DS-Lite 用）
fn spawn_wan_addr_watcher(
    config: &Config,
) -> BackgroundTask<watch::Receiver<Vec<WanIpv6Candidate>>> {
    let (tx, rx) = watch::channel(Vec::new());
    let upstream = config.upstream_interface.clone();
    let filter = config.prefix_filter;
    BackgroundTask::spawn("wan_addr_watcher", rx, async move {
        prefix_watcher::run_wan_addr_watcher(&upstream, filter, tx).await
    })
}

/// DHCPv6 から MAP Rule を取り出すキャプチャタスクを起動する
fn spawn_capture(config: &Config) -> BackgroundTask<mpsc::Receiver<Vec<MapRule>>> {
    let (tx, rx) = mpsc::channel(16);
    let upstream = config.upstream_interface.clone();
    BackgroundTask::spawn("dhcpv6 capture", rx, async move {
        capture::run_capture(&upstream, tx).await
    })
}

/// DHCPv6 から OPTION_AFTR_NAME を取り出すキャプチャタスクを起動する（DS-Lite 用）
fn spawn_aftr_capture(config: &Config) -> BackgroundTask<mpsc::Receiver<String>> {
    let (tx, rx) = mpsc::channel(16);
    let upstream = config.upstream_interface.clone();
    BackgroundTask::spawn("dhcpv6 aftr capture", rx, async move {
        capture::run_aftr_capture(&upstream, tx).await
    })
}

/// AFTR の名前解決タスクを起動する（DS-Lite 用）
fn spawn_aftr_resolver(dslite_cfg: &DsLiteConfig) -> AftrResolver {
    let (target_tx, target_rx) = watch::channel(dslite_cfg.aftr.clone());
    let (addr_tx, addr_rx) = watch::channel(None);
    let resolve_interval = Duration::from_secs(dslite_cfg.aftr_resolve_interval_secs);
    tokio::spawn(dslite::run_aftr_resolver(
        target_rx,
        resolve_interval,
        addr_tx,
    ));
    AftrResolver { target_tx, addr_rx }
}

/// 受信側が閉じたタスクを取り除き、その停止原因を返す
async fn take_failure<R>(task: &mut Option<BackgroundTask<R>>) -> MapEError {
    match task.take() {
        Some(task) => resolve_task_failure(task.handle, task.name).await,
        None => unreachable!("a disabled task never reports termination"),
    }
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

/// watch 受信側があれば変化を待ち、なければ永遠に待つ（`select!` 用）
async fn watch_changed_or_pending<T>(
    rx: Option<&mut watch::Receiver<T>>,
) -> Result<(), watch::error::RecvError> {
    match rx {
        Some(rx) => rx.changed().await,
        None => std::future::pending().await,
    }
}

/// DS-Lite の `local` 候補から、mapeced 自身が MAP-E / 固定 IP 用に WAN へ付与する
/// CE IPv6 アドレス（`manage_wan_ipv6 = true`）を除外する（優先順は維持）。
///
/// これらは対応するトンネルの撤去・再作成で WAN から削除されるため、DS-Lite の `local` に流用すると
/// 他トンネルのライフサイクルに巻き込まれて DS-Lite トンネルが通信不能になる。
fn exclude_managed_wan_addrs(
    wan_addrs: &[WanIpv6Candidate],
    state: &DaemonState,
    desired: &[DesiredTunnel],
) -> Vec<WanIpv6Candidate> {
    let managed: HashSet<Ipv6Addr> = state
        .applied
        .values()
        .map(|a| &a.params)
        .chain(desired.iter().map(|d| &d.params))
        .filter(|p| p.manage_wan_ipv6)
        .map(|p| p.ce_ipv6_addr)
        .collect();
    wan_addrs
        .iter()
        .filter(|c| !managed.contains(&c.addr))
        .copied()
        .collect()
}

/// WAN IPv6 アドレス候補から DS-Lite トンネルの `local` アドレスを選ぶ。
fn select_wan_ipv6(
    current: Option<Ipv6Addr>,
    candidates: &[WanIpv6Candidate],
) -> Option<WanIpv6Candidate> {
    let best = candidates.first()?;
    let best_tier = (best.deprecated, best.temporary, best.foreign);
    if let Some(cur) = current
        && let Some(existing) = candidates
            .iter()
            .find(|c| c.addr == cur && (c.deprecated, c.temporary, c.foreign) == best_tier)
    {
        return Some(*existing);
    }
    Some(*best)
}

/// 全トンネル（MAP-E / 固定 IP / DS-Lite）を再計算して差分適用する
async fn reconcile_all(
    state: &mut DaemonState,
    prefixes: &[PrefixCandidate],
    wan_addrs: &[WanIpv6Candidate],
    aftr_ipv6: Option<Ipv6Addr>,
    config: &Config,
    rtnetlink: &rtnetlink::Handle,
) {
    let mut desired = if prefixes.is_empty() {
        Vec::new()
    } else {
        compute_desired_tunnels(state, config, prefixes)
    };

    if let Some(ref dslite_cfg) = config.dslite {
        let wan_addrs = exclude_managed_wan_addrs(wan_addrs, state, &desired);
        desired.extend(compute_dslite(state, dslite_cfg, &wan_addrs, aftr_ipv6));
    }

    if desired.is_empty() {
        if !state.applied.is_empty() || state.nft_out_of_sync {
            info!("no active tunnels remain, cleaning up all tunnel configurations");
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

/// DS-Lite トンネルの目標構成を計算する（WAN アドレスまたは AFTR が未確定なら `None`）。
fn compute_dslite(
    state: &DaemonState,
    dslite_cfg: &DsLiteConfig,
    wan_addrs: &[WanIpv6Candidate],
    aftr_ipv6: Option<Ipv6Addr>,
) -> Option<DesiredTunnel> {
    let iface = &dslite_cfg.tunnel_interface;
    let current_wan = state.applied.get(iface).map(|a| a.params.ce_ipv6_addr);
    let selected_wan = select_wan_ipv6(current_wan, wan_addrs)?;
    let Some(aftr_addr) = aftr_ipv6 else {
        debug!("WAN IPv6 {selected_wan} ready for '{iface}', waiting for AFTR address resolution");
        return None;
    };

    let params = MapeParams::dslite(selected_wan.addr, aftr_addr, dslite_cfg.b4_ipv4_addr);
    info!(
        "computed DS-Lite params for '{iface}': local={} aftr={} b4_ipv4={}",
        params.ce_ipv6_addr, params.br_ipv6_addr, dslite_cfg.b4_ipv4_addr
    );
    Some(DesiredTunnel {
        tunnel_interface: iface.clone(),
        tunnel_mtu: dslite_cfg.tunnel_mtu,
        params,
    })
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

    if let Some(ref mape) = config.mape
        && let Some(tunnel) = compute_mape(mape, &state.pending_map_rules, prefixes)
    {
        used_ce_ipv6.insert(tunnel.params.ce_ipv6_addr);
        desired.push(tunnel);
    }

    for fixed in &config.fixed_ip {
        let Some((selected, params)) = select_fixed_ip(fixed, prefixes) else {
            continue;
        };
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

    desired
}

/// MAP-E トンネルの目標構成を計算する（一致する MAP Rule がなければ `None`）。
fn compute_mape(
    mape: &MapeConfig,
    rules: &[MapRule],
    prefixes: &[PrefixCandidate],
) -> Option<DesiredTunnel> {
    let Some((selected, params)) = select_from_candidates(
        rules,
        prefixes,
        mape.p_exclude_max,
        mape.ce_calc.use_v6plus(),
    ) else {
        warn!(
            "no MAP rule matches the IPv6 prefixes for '{}': [{}]",
            mape.tunnel_interface,
            format_candidates(prefixes)
        );
        return None;
    };
    info!(
        "computed MAP-E params for '{}' from {selected}: ce_ipv6={} ipv4={:?}",
        mape.tunnel_interface, params.ce_ipv6_addr, params.ipv4_addr
    );
    Some(DesiredTunnel {
        tunnel_interface: mape.tunnel_interface.clone(),
        tunnel_mtu: mape.tunnel_mtu,
        params,
    })
}

/// 固定 IP トンネルに使うプレフィックスを優先順に試し、最初にパラメータを構成できたものを返す。
fn select_fixed_ip(
    fixed: &FixedIpConfig,
    prefixes: &[PrefixCandidate],
) -> Option<(PrefixCandidate, MapeParams)> {
    for candidate in prefixes {
        match MapeParams::fixed_ip(
            candidate.addr,
            candidate.len,
            fixed.ipv4_addr,
            fixed.br_addr,
            fixed.interface_id_bits(),
        ) {
            Ok(params) => {
                log_prefix_ambiguity(&fixed.tunnel_interface, candidate, prefixes);
                return Some((*candidate, params));
            }
            Err(e) => warn!(
                "cannot build fixed IP params for '{}' from {candidate}: {e}",
                fixed.tunnel_interface
            ),
        }
    }
    None
}

/// 固定 IP 用のプレフィックス候補が複数ある場合にログへ残す。
///
/// 選んだものと同じ優先度の候補が他にもあれば選択が恣意的になるため警告し、`prefix_filter` を促す。
fn log_prefix_ambiguity(iface: &str, selected: &PrefixCandidate, prefixes: &[PrefixCandidate]) {
    let same_tier_count = prefixes
        .iter()
        .filter(|c| c.origin == selected.origin && c.deprecated == selected.deprecated)
        .count();
    if same_tier_count > 1 {
        warn!(
            "multiple {} IPv6 prefixes available for fixed_ip '{iface}' [{}], selecting {selected}; set prefix_filter to select a specific prefix",
            selected.origin,
            format_candidates(prefixes),
        );
    } else if prefixes.len() > 1 {
        debug!(
            "multiple IPv6 prefixes present for fixed_ip '{iface}' [{}], selected {selected}",
            format_candidates(prefixes),
        );
    }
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

#[cfg(test)]
mod tests {
    use super::{
        compute_desired_tunnels, exclude_managed_wan_addrs, load_cached_rules, save_cached_rules,
        select_from_candidates,
    };
    use crate::config::{Config, FixedIpConfig, MapeConfig, PrefixSource};
    use crate::daemon::lifecycle::DesiredTunnel;
    use crate::daemon::state::AppliedTunnel;
    use crate::daemon::state::DaemonState;
    use crate::error::MapEError;
    use crate::map::rule::MapeParams;
    use crate::map::rule::{MapRule, PortParams};
    use crate::map::static_rules::CeCalcMethod;
    use crate::prefix_watcher::WanIpv6Candidate;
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
            dslite: None,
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

    #[test]
    fn test_exclude_managed_wan_addrs_skips_mapeced_ce_addresses() {
        let wan = |addr: &str, foreign: bool| WanIpv6Candidate {
            addr: addr.parse().unwrap(),
            prefix_len: if foreign { 128 } else { 64 },
            deprecated: false,
            temporary: false,
            foreign,
        };
        let slaac = wan("2404:8e00:1234:5600::100", false);
        let applied_ce = wan("2404:8e00:1234:5600:12:3456:789a:bc00", true);
        let desired_ce = wan("2404:8e00:1234:5600:12:3456:789a:bc01", true);
        let other_foreign = wan("2404:8e00:1234:5600::200", true);

        let fixed = |iid: u64| {
            MapeParams::fixed_ip(
                "2404:8e00:1234:5600::".parse().unwrap(),
                56,
                None,
                "2001:db8::65".parse().unwrap(),
                iid,
            )
            .unwrap()
        };
        let mut applied = BTreeMap::new();
        applied.insert(
            "fixip0".to_string(),
            AppliedTunnel {
                params: fixed(0x0012_3456_789a_bc00),
                tunnel_ifindex: 10,
            },
        );
        // DS-Lite 自身（manage_wan_ipv6 = false）の local は除外対象にしない
        applied.insert(
            "dslite0".to_string(),
            AppliedTunnel {
                params: MapeParams::dslite(
                    slaac.addr,
                    "2001:db8::1".parse().unwrap(),
                    Ipv4Addr::new(192, 0, 0, 2),
                ),
                tunnel_ifindex: 11,
            },
        );
        let state = DaemonState {
            applied,
            pending_map_rules: Vec::new(),
            wan_ifindex: 1,
            nft_out_of_sync: false,
        };
        let desired = vec![DesiredTunnel {
            tunnel_interface: "fixip1".to_string(),
            tunnel_mtu: None,
            params: fixed(0x0012_3456_789a_bc01),
        }];

        let filtered = exclude_managed_wan_addrs(
            &[applied_ce, slaac, desired_ce, other_foreign],
            &state,
            &desired,
        );
        assert_eq!(filtered, vec![slaac, other_foreign]);
    }
}
