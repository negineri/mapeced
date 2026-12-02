//! DS-Lite（RFC 6333 / RFC 6334）の AFTR アドレス解決・監視。
//!
//! - 設定ファイルで IPv6 アドレスが直接指定された場合はそのまま通知する。
//! - 設定ファイルまたは DHCPv6 `OPTION_AFTR_NAME` から FQDN が指定された場合は、
//!   AAAA レコードを名前解決して IPv6 アドレスを通知し、`resolve_interval` ごとに再解決する。
//! - 複数 AAAA レコード（DNS ラウンドロビン等）が返る環境での不要なトンネル切替を防ぐため、
//!   現在使用中の IPv6 アドレスが新しい解決結果に含まれている場合はそのまま維持する。
//! - 既に解決済みの状態で一時的な DNS 失敗が発生した場合は、既存の AFTR アドレスを保持したまま
//!   指数バックオフで再試行する。

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::config::{AftrEndpoint, is_valid_aftr_ipv6};
use crate::error::MapEError;

/// DNS 解決失敗時の初期リトライ間隔
const RETRY_BACKOFF_INITIAL: Duration = Duration::from_secs(2);
/// DNS 解決失敗時の最大リトライ間隔
const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// 解決された AAAA 候補一覧から AFTR IPv6 アドレスを選択する。
///
/// 1. [`is_valid_aftr_ipv6`] を満たすアドレスのみを候補とする。
/// 2. `current` が既に決まっており、有効な候補一覧に含まれていれば `current` を維持する
///    （DNS ラウンドロビンでの不要なトンネル remote 更新を防ぐ）。
/// 3. そうでなければ先頭の有効なアドレスを選択する。
pub fn select_aftr_addr(current: Option<Ipv6Addr>, candidates: &[Ipv6Addr]) -> Option<Ipv6Addr> {
    let valid: Vec<Ipv6Addr> = candidates
        .iter()
        .copied()
        .filter(|addr| is_valid_aftr_ipv6(*addr))
        .collect();
    if valid.is_empty() {
        return None;
    }
    if let Some(cur) = current
        && valid.contains(&cur)
    {
        return Some(cur);
    }
    Some(valid[0])
}

/// FQDN を AAAA レコードへ名前解決し、有効な IPv6 アドレス一覧を返す。
pub async fn resolve_aftr_fqdn(fqdn: &str) -> Result<Vec<Ipv6Addr>, MapEError> {
    let addrs = tokio::net::lookup_host((fqdn, 0))
        .await
        .map_err(|e| MapEError::AftrResolutionError(format!("lookup_host({fqdn}) failed: {e}")))?;

    let mut v6_addrs: Vec<Ipv6Addr> = Vec::new();
    for sock in addrs {
        if let SocketAddr::V6(v6) = sock {
            let ip = *v6.ip();
            if is_valid_aftr_ipv6(ip) && !v6_addrs.contains(&ip) {
                v6_addrs.push(ip);
            }
        }
    }

    if v6_addrs.is_empty() {
        return Err(MapEError::AftrResolutionError(format!(
            "no valid AAAA record found for '{fqdn}'"
        )));
    }

    Ok(v6_addrs)
}

fn retry_backoff(consecutive_failures: u32, resolve_interval: Duration) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    let backoff = RETRY_BACKOFF_INITIAL
        .saturating_mul(1u32 << shift)
        .min(RETRY_BACKOFF_MAX);
    backoff.min(resolve_interval)
}

/// `target_rx` で与えられる [`AftrEndpoint`]（静的設定または DHCPv6 `OPTION_AFTR_NAME`）を監視し、
/// 解決済み AFTR IPv6 アドレスを `resolved_tx` へ通知する。
pub async fn run_aftr_resolver(
    mut target_rx: watch::Receiver<Option<AftrEndpoint>>,
    resolve_interval: Duration,
    resolved_tx: watch::Sender<Option<Ipv6Addr>>,
) {
    let mut consecutive_failures: u32 = 0;

    loop {
        let endpoint = target_rx.borrow_and_update().clone();

        match endpoint {
            None => {
                // DHCPv6 から OPTION_AFTR_NAME が届くまで待機する
                consecutive_failures = 0;
                if target_rx.changed().await.is_err() {
                    break;
                }
            }
            Some(AftrEndpoint::Ipv6(addr)) => {
                consecutive_failures = 0;
                resolved_tx.send_if_modified(|cur| {
                    if *cur == Some(addr) {
                        return false;
                    }
                    info!("DS-Lite AFTR IPv6 configured: {addr}");
                    *cur = Some(addr);
                    true
                });
                // 静的 IPv6 は再解決不要。target が変わるまで待機する
                if target_rx.changed().await.is_err() {
                    break;
                }
            }
            Some(AftrEndpoint::Fqdn(fqdn)) => {
                let current = *resolved_tx.borrow();
                let wait = match resolve_aftr_fqdn(&fqdn).await {
                    Ok(candidates) => {
                        consecutive_failures = 0;
                        if let Some(selected) = select_aftr_addr(current, &candidates) {
                            resolved_tx.send_if_modified(|cur| {
                                if *cur == Some(selected) {
                                    debug!("AFTR '{fqdn}' still resolves to {selected}");
                                    return false;
                                }
                                info!("resolved AFTR '{fqdn}' -> {selected}");
                                *cur = Some(selected);
                                true
                            });
                        }
                        resolve_interval
                    }
                    Err(e) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        let backoff = retry_backoff(consecutive_failures, resolve_interval);
                        warn!(
                            "AFTR DNS resolution failed for '{fqdn}' (attempt {consecutive_failures}, retrying in {:?}): {e}",
                            backoff
                        );
                        backoff
                    }
                };

                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    changed = target_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        consecutive_failures = 0;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_aftr_addr_keeps_current_on_round_robin() {
        let a1: Ipv6Addr = "2404:8e00::feed:100".parse().unwrap();
        let a2: Ipv6Addr = "2404:8e00::feed:101".parse().unwrap();

        // 初回は先頭を選ぶ
        assert_eq!(select_aftr_addr(None, &[a1, a2]), Some(a1));
        // ラウンドロビンで順序が入れ替わっても現在値を維持する
        assert_eq!(select_aftr_addr(Some(a1), &[a2, a1]), Some(a1));
        // 現在値が候補から消えたら新しい先頭へ切り替える
        assert_eq!(select_aftr_addr(Some(a1), &[a2]), Some(a2));
    }

    #[test]
    fn test_select_aftr_addr_filters_invalid_addresses() {
        let valid: Ipv6Addr = "2404:8e00::feed:100".parse().unwrap();
        let candidates = [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            "fe80::1".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            "::ffff:192.0.2.1".parse().unwrap(),
            valid,
        ];
        assert_eq!(select_aftr_addr(None, &candidates), Some(valid));
        assert_eq!(
            select_aftr_addr(None, &[Ipv6Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST]),
            None
        );
    }

    #[test]
    fn test_retry_backoff_caps_at_max_and_interval() {
        let interval = Duration::from_secs(300);
        assert_eq!(retry_backoff(1, interval), Duration::from_secs(2));
        assert_eq!(retry_backoff(2, interval), Duration::from_secs(4));
        assert_eq!(retry_backoff(3, interval), Duration::from_secs(8));
        assert_eq!(retry_backoff(10, interval), Duration::from_secs(60));
        // resolve_interval が 60 秒未満ならそちらで頭打ち
        assert_eq!(
            retry_backoff(10, Duration::from_secs(15)),
            Duration::from_secs(15)
        );
    }

    #[tokio::test]
    async fn test_run_aftr_resolver_static_ipv6_and_update() {
        let addr1: Ipv6Addr = "2404:8e00::feed:100".parse().unwrap();
        let addr2: Ipv6Addr = "2404:8e00::feed:101".parse().unwrap();

        let (target_tx, target_rx) = watch::channel(Some(AftrEndpoint::Ipv6(addr1)));
        let (resolved_tx, mut resolved_rx) = watch::channel(None);

        let handle = tokio::spawn(run_aftr_resolver(
            target_rx,
            Duration::from_secs(300),
            resolved_tx,
        ));

        resolved_rx.changed().await.unwrap();
        assert_eq!(*resolved_rx.borrow(), Some(addr1));

        target_tx.send(Some(AftrEndpoint::Ipv6(addr2))).unwrap();
        resolved_rx.changed().await.unwrap();
        assert_eq!(*resolved_rx.borrow(), Some(addr2));

        drop(target_tx);
        handle.await.unwrap();
    }
}
