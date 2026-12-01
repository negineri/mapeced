//! ライフサイクル統合テスト（CAP_NET_ADMIN 必要）
//!
//! `sudo -E cargo test --test lifecycle -- --test-threads=1` で実行する。

#![cfg(target_os = "linux")]

mod common;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use mapeced::config::{Config, FixedIpConfig, MapeConfig, PrefixSource};
use mapeced::daemon::lifecycle::{DesiredTunnel, cleanup, reconcile, startup_cleanup};
use mapeced::daemon::state::DaemonState;
use mapeced::map::rule::{MapRule, MapeParams, PortParams};
use mapeced::map::static_rules::CeCalcMethod;

use common::{
    TestNetns, default_route_exists, ipv4_addr_exists, ipv6_addr_exists, link_exists, link_is_up,
};

// ── テスト定数 ────────────────────────────────────────────────────────────────

const TNL_NAME: &str = "mapeced-lc";
const FIXIP_NAME: &str = "mapeced-fx";
const WAN_NAME: &str = "lo";
const LO_IFINDEX: u32 = 1;

// ── ヘルパー ──────────────────────────────────────────────────────────────────

fn test_config() -> Config {
    Config {
        upstream_interface: WAN_NAME.to_string(),
        prefix_source: PrefixSource::Auto,
        prefix_filter: None,
        mape: Some(MapeConfig {
            tunnel_interface: TNL_NAME.to_string(),
            tunnel_mtu: None,
            map_rules_cache_file: None,
            static_rule: false,
            ce_calc: CeCalcMethod::Rfc7597,
            p_exclude_max: 1023,
        }),
        fixed_ip: vec![],
        dslite: None,
    }
}

fn empty_state() -> DaemonState {
    DaemonState {
        applied: BTreeMap::new(),
        pending_map_rules: vec![],
        wan_ifindex: LO_IFINDEX,
        nft_out_of_sync: false,
    }
}

fn desired(iface: &str, params: MapeParams) -> DesiredTunnel {
    DesiredTunnel {
        tunnel_interface: iface.to_string(),
        tunnel_mtu: None,
        params,
    }
}

fn rfc_params() -> MapeParams {
    MapRule {
        ipv4_prefix: Ipv4Addr::new(106, 72, 0, 0),
        prefix4_len: 15,
        ipv6_prefix: "2404:9200:225::".parse::<Ipv6Addr>().unwrap(),
        prefix6_len: 48,
        ea_len: 16,
        port_params: PortParams {
            psid_offset: 4,
            psid_len: 8,
            psid: Some(5),
        },
        br_addr: "2404:9200:225:100::64".parse::<Ipv6Addr>().unwrap(),
        is_fmr: false,
    }
    .try_compute("2404:9200:225:100::".parse().unwrap(), 64, 1023, false)
    .expect("rfc_params: try_compute failed")
}

fn v6plus_params() -> MapeParams {
    MapRule {
        ipv4_prefix: Ipv4Addr::new(106, 72, 0, 0),
        prefix4_len: 15,
        ipv6_prefix: "2404:9200:225::".parse::<Ipv6Addr>().unwrap(),
        prefix6_len: 48,
        ea_len: 16,
        port_params: PortParams {
            psid_offset: 4,
            psid_len: 8,
            psid: Some(5),
        },
        br_addr: "2404:9200:225:100::64".parse::<Ipv6Addr>().unwrap(),
        is_fmr: false,
    }
    .try_compute("2404:9200:225:100::".parse().unwrap(), 64, 1023, true)
    .expect("v6plus_params: try_compute failed")
}

fn fixed_ip_params() -> MapeParams {
    MapeParams::fixed_ip(
        "2404:9200:225:100::".parse().unwrap(),
        56,
        Some(Ipv4Addr::new(203, 0, 113, 10)),
        "2404:9200:225:100::65".parse().unwrap(),
        0x0012_3456_789a_bc00,
    )
    .expect("fixed_ip params")
}

async fn assert_tunnel_applied(
    handle: &rtnetlink::Handle,
    iface: &str,
    params: &MapeParams,
    tunnel_ifindex: u32,
) {
    assert!(link_exists(handle, iface).await, "{iface} should exist");
    assert!(link_is_up(handle, iface).await, "{iface} should be UP");
    assert!(
        ipv6_addr_exists(handle, LO_IFINDEX, params.ce_ipv6_addr).await,
        "CE IPv6 for {iface} should be on WAN"
    );
    if let Some(ipv4_addr) = params.ipv4_addr {
        assert!(
            ipv4_addr_exists(handle, tunnel_ifindex, ipv4_addr).await,
            "CE IPv4 for {iface} should be on tunnel"
        );
    }
    assert!(
        !default_route_exists(handle, tunnel_ifindex).await,
        "mapeced must not add default route for {iface}"
    );
}

async fn assert_tunnel_cleaned(handle: &rtnetlink::Handle, iface: &str, params: &MapeParams) {
    assert!(
        !link_exists(handle, iface).await,
        "{iface} should be removed"
    );
    assert!(
        !ipv6_addr_exists(handle, LO_IFINDEX, params.ce_ipv6_addr).await,
        "CE IPv6 for {iface} should be removed"
    );
}

// ── テストケース ────────────────────────────────────────────────────────────

#[tokio::test(flavor = "current_thread")]
async fn lc_01_reconcile_rfc7597() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let params = rfc_params();
    let mut state = empty_state();

    reconcile(&mut state, vec![desired(TNL_NAME, params.clone())], &handle)
        .await
        .expect("reconcile failed");

    let idx = state.applied[TNL_NAME].tunnel_ifindex;
    assert_tunnel_applied(&handle, TNL_NAME, &params, idx).await;
}

#[tokio::test(flavor = "current_thread")]
async fn lc_02_reconcile_v6plus_ce_addr() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let params = v6plus_params();
    let mut state = empty_state();

    reconcile(&mut state, vec![desired(TNL_NAME, params.clone())], &handle)
        .await
        .expect("reconcile failed");

    assert!(ipv6_addr_exists(&handle, LO_IFINDEX, params.ce_ipv6_addr).await);
    assert_ne!(params.ce_ipv6_addr, rfc_params().ce_ipv6_addr);
}

#[tokio::test(flavor = "current_thread")]
async fn lc_03_reconcile_br_change_in_place() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let params1 = rfc_params();
    let mut state = empty_state();

    reconcile(
        &mut state,
        vec![desired(TNL_NAME, params1.clone())],
        &handle,
    )
    .await
    .expect("apply failed");
    let idx_before = state.applied[TNL_NAME].tunnel_ifindex;

    let mut params2 = params1;
    params2.br_ipv6_addr = "2404:9200:225:100::65".parse().unwrap();
    reconcile(&mut state, vec![desired(TNL_NAME, params2)], &handle)
        .await
        .expect("update BR failed");

    assert_eq!(state.applied[TNL_NAME].tunnel_ifindex, idx_before);
    assert!(link_exists(&handle, TNL_NAME).await);
}

#[tokio::test(flavor = "current_thread")]
async fn lc_04_reconcile_ce_ipv6_change_recreates() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let params1 = rfc_params();
    let old_ce_ipv6 = params1.ce_ipv6_addr;
    let mut state = empty_state();

    reconcile(&mut state, vec![desired(TNL_NAME, params1)], &handle)
        .await
        .expect("apply failed");

    let params2 = MapRule {
        ipv4_prefix: Ipv4Addr::new(106, 72, 0, 0),
        prefix4_len: 15,
        ipv6_prefix: "2404:9200:225::".parse::<Ipv6Addr>().unwrap(),
        prefix6_len: 48,
        ea_len: 16,
        port_params: PortParams {
            psid_offset: 4,
            psid_len: 8,
            psid: Some(10),
        },
        br_addr: "2404:9200:225:100::64".parse::<Ipv6Addr>().unwrap(),
        is_fmr: false,
    }
    .try_compute("2404:9200:225:100::".parse().unwrap(), 64, 1023, false)
    .expect("params2 failed");

    reconcile(
        &mut state,
        vec![desired(TNL_NAME, params2.clone())],
        &handle,
    )
    .await
    .expect("update CE IPv6 failed");

    assert!(!ipv6_addr_exists(&handle, LO_IFINDEX, old_ce_ipv6).await);
    let new_idx = state.applied[TNL_NAME].tunnel_ifindex;
    assert_tunnel_applied(&handle, TNL_NAME, &params2, new_idx).await;
}

#[tokio::test(flavor = "current_thread")]
async fn lc_05_reconcile_no_change_is_noop() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let params = rfc_params();
    let mut state = empty_state();

    reconcile(&mut state, vec![desired(TNL_NAME, params.clone())], &handle)
        .await
        .expect("apply failed");
    let idx_before = state.applied[TNL_NAME].tunnel_ifindex;

    reconcile(&mut state, vec![desired(TNL_NAME, params)], &handle)
        .await
        .expect("noop update failed");
    assert_eq!(state.applied[TNL_NAME].tunnel_ifindex, idx_before);
}

#[tokio::test(flavor = "current_thread")]
async fn lc_06_cleanup_and_startup_cleanup() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let config = test_config();
    let params = rfc_params();
    let mut state = empty_state();

    // 未適用時の cleanup は冪等
    cleanup(&mut state, &handle)
        .await
        .expect("cleanup without apply should succeed");

    // apply → cleanup → apply → startup_cleanup
    reconcile(&mut state, vec![desired(TNL_NAME, params.clone())], &handle)
        .await
        .expect("1st apply failed");
    cleanup(&mut state, &handle).await.expect("cleanup failed");
    assert_tunnel_cleaned(&handle, TNL_NAME, &params).await;

    reconcile(&mut state, vec![desired(TNL_NAME, params.clone())], &handle)
        .await
        .expect("2nd apply failed");
    startup_cleanup(&config, &handle)
        .await
        .expect("startup_cleanup failed");
    assert!(!link_exists(&handle, TNL_NAME).await);

    let nft_result = std::process::Command::new("nft")
        .args(["list", "table", "ip", "mapeced"])
        .output()
        .expect("nft command failed");
    assert!(!nft_result.status.success());
}

#[tokio::test(flavor = "current_thread")]
async fn lc_07_multi_tunnel_mape_and_fixed_ip() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let mape = rfc_params();
    let fixed = fixed_ip_params();
    let mut state = empty_state();

    // 1. まず fixed_ip のみ先行適用（DHCPv6 で MAP ルール未着のシナリオ）
    reconcile(
        &mut state,
        vec![desired(FIXIP_NAME, fixed.clone())],
        &handle,
    )
    .await
    .expect("fixed_ip apply failed");
    let fixip_idx = state.applied[FIXIP_NAME].tunnel_ifindex;
    assert_tunnel_applied(&handle, FIXIP_NAME, &fixed, fixip_idx).await;

    // 2. MAP-E ルール到着後に mape + fixed_ip の 2 本を同時に維持
    reconcile(
        &mut state,
        vec![
            desired(TNL_NAME, mape.clone()),
            desired(FIXIP_NAME, fixed.clone()),
        ],
        &handle,
    )
    .await
    .expect("dual reconcile failed");

    // fixip0 は再作成されていないこと
    assert_eq!(state.applied[FIXIP_NAME].tunnel_ifindex, fixip_idx);
    let mape_idx = state.applied[TNL_NAME].tunnel_ifindex;
    assert_tunnel_applied(&handle, TNL_NAME, &mape, mape_idx).await;
    assert_tunnel_applied(&handle, FIXIP_NAME, &fixed, fixip_idx).await;

    // nftables: ポート制限ありの mape のみが table ip mapeced に含まれ、fixip は含まれない
    let ruleset = std::process::Command::new("nft")
        .args(["list", "table", "ip", "mapeced"])
        .output()
        .expect("nft list failed");
    let ruleset = String::from_utf8_lossy(&ruleset.stdout);
    assert!(ruleset.contains(&format!("oifname \"{TNL_NAME}\"")));
    assert!(!ruleset.contains(&format!("oifname \"{FIXIP_NAME}\"")));
    assert!(!ruleset.contains("mapeced-clamp"));

    // tc: mape には clsact あり、fixip には clsact なし
    let tc_mape = std::process::Command::new("tc")
        .args(["qdisc", "show", "dev", TNL_NAME])
        .output()
        .expect("tc mape failed");
    assert!(String::from_utf8_lossy(&tc_mape.stdout).contains("clsact"));

    let tc_fixip = std::process::Command::new("tc")
        .args(["qdisc", "show", "dev", FIXIP_NAME])
        .output()
        .expect("tc fixip failed");
    assert!(!String::from_utf8_lossy(&tc_fixip.stdout).contains("clsact"));

    // 3. startup_cleanup で両トンネルを消去できること
    let multi_cfg = Config {
        upstream_interface: WAN_NAME.to_string(),
        prefix_source: PrefixSource::Auto,
        prefix_filter: None,
        mape: Some(MapeConfig {
            tunnel_interface: TNL_NAME.to_string(),
            tunnel_mtu: None,
            map_rules_cache_file: None,
            static_rule: false,
            ce_calc: CeCalcMethod::Rfc7597,
            p_exclude_max: 1023,
        }),
        fixed_ip: vec![FixedIpConfig {
            tunnel_interface: FIXIP_NAME.to_string(),
            tunnel_mtu: None,
            ipv4_addr: fixed.ipv4_addr,
            br_addr: fixed.br_ipv6_addr,
            interface_id: "::12:3456:789a:bc00".parse().unwrap(),
        }],
        dslite: None,
    };
    cleanup(&mut state, &handle).await.expect("cleanup failed");
    assert_tunnel_cleaned(&handle, TNL_NAME, &mape).await;
    assert_tunnel_cleaned(&handle, FIXIP_NAME, &fixed).await;

    // 念のため startup_cleanup も成功すること
    startup_cleanup(&multi_cfg, &handle)
        .await
        .expect("startup_cleanup failed");
}

#[tokio::test(flavor = "current_thread")]
async fn lc_08_reconcile_dslite_preserves_wan_ipv6() {
    require_cap_net_admin!();
    let _ns = TestNetns::new().expect("TestNetns::new failed");
    let (handle, conn) = _ns.rtnetlink_handle().expect("rtnetlink_handle failed");
    tokio::spawn(conn);

    let wan_ipv6: Ipv6Addr = "2404:8e00:1234:5600::100".parse().unwrap();
    let aftr1: Ipv6Addr = "2404:8e00::feed:100".parse().unwrap();
    let aftr2: Ipv6Addr = "2404:8e00::feed:200".parse().unwrap();
    let b4_ipv4 = Ipv4Addr::new(192, 0, 0, 2);

    handle
        .address()
        .add(LO_IFINDEX, std::net::IpAddr::V6(wan_ipv6), 64)
        .execute()
        .await
        .expect("add pre-existing WAN IPv6 failed");

    let mut state = empty_state();
    let params1 = MapeParams::dslite(wan_ipv6, aftr1, b4_ipv4);

    reconcile(&mut state, vec![desired(TNL_NAME, params1)], &handle)
        .await
        .expect("DS-Lite reconcile failed");
    let idx1 = state.applied[TNL_NAME].tunnel_ifindex;
    assert!(link_exists(&handle, TNL_NAME).await);
    assert!(link_is_up(&handle, TNL_NAME).await);
    assert!(ipv4_addr_exists(&handle, idx1, b4_ipv4).await);
    assert!(!default_route_exists(&handle, idx1).await);

    // AFTR 更新は in-place（ifindex 不変）
    let params2 = MapeParams::dslite(wan_ipv6, aftr2, b4_ipv4);
    reconcile(&mut state, vec![desired(TNL_NAME, params2)], &handle)
        .await
        .expect("DS-Lite AFTR update failed");
    assert_eq!(state.applied[TNL_NAME].tunnel_ifindex, idx1);

    // cleanup でトンネルは消えるが既存 WAN IPv6 は削除されない
    cleanup(&mut state, &handle).await.expect("cleanup failed");
    assert!(!link_exists(&handle, TNL_NAME).await);
    assert!(ipv6_addr_exists(&handle, LO_IFINDEX, wan_ipv6).await);
}
