//! `table ip mapeced`（fwmark 付与とポート制限付き SNAT）の生成・適用・削除。

use crate::error::MapEError;
use crate::map::rule::MapeParams;

use super::command::{CmdError, run_cmd};
use super::mark;

/// mapeced が管理する nftables テーブル名（`ip` ファミリ）
pub const TABLE_NAME: &str = "mapeced";

/// `nft delete table` の stderr が「テーブルが存在しない」ことを示すか
fn is_table_missing(stderr: &str) -> bool {
    stderr.contains("No such file or directory") || stderr.contains("No such table")
}

/// `generate_ruleset_multi` / `apply_ruleset_multi` に渡す 1 トンネル分の定義
pub struct TunnelNftRule<'a> {
    pub tunnel_iface: &'a str,
    pub params: &'a MapeParams,
}

/// 複数トンネル分の nftables ルールセット文字列を生成する（副作用なし・テスト可能）。
///
/// 静的設定で済む TCP MSS クランプおよびポート制限のない SNAT（固定 IP / DS-Lite）は
/// 利用者の `nftables` 設定に委ね、`mapeced` はポート制限付き MAP-E トンネル（`psid_len > 0`）
/// に必要な動的ルールのみを `table ip mapeced` として生成する。
///
/// - `mapeced-mark`: `psid_offset > 0`（tc 使用）のトンネルが 1 つ以上ある場合のみ生成し、
///   該当トンネルの `oifname` のみに fwmark 下位 8 bit を付与する
/// - `mapeced-snat`: ポート制限付き MAP-E トンネル（`psid_len > 0`）の `oifname` に対して
///   動的に算出した `<CE IPv4>:<port_start>-<port_end>` への SNAT を生成する
///
/// 対象となるポート制限付きトンネルが無い場合は空文字列を返す（[`apply_ruleset_multi`] はテーブルを削除する）。
pub fn generate_ruleset_multi(tunnels: &[TunnelNftRule<'_>]) -> String {
    let table = TABLE_NAME;
    let mut mark_rules = String::new();
    let mut snat_rules = String::new();

    let (tcp, udp, icmp) = (
        mark::EGRESS_TCP,
        mark::EGRESS_UDP,
        mark::EGRESS_ICMP_ECHO_REQUEST,
    );

    for t in tunnels {
        let iface = t.tunnel_iface;
        let params = t.params;

        if params.is_unrestricted() {
            continue;
        }

        if params.psid_offset > 0 {
            // IHL == 5（IP オプションなし・20 バイト）かつ非フラグメント（offset == 0）のみマークする。
            // 2 番目以降のフラグメントや IP オプション付きパケットを tc pedit が offset 20/24 で誤書き換えしないため。
            mark_rules.push_str(&format!(
                "\t\toifname \"{iface}\" ip hdrlength 5 ip frag-off & 0x1fff == 0 meta l4proto tcp mark set mark & 0xffffff00 | {tcp:#04x} counter\n\
                \t\toifname \"{iface}\" ip hdrlength 5 ip frag-off & 0x1fff == 0 meta l4proto udp mark set mark & 0xffffff00 | {udp:#04x} counter\n\
                \t\toifname \"{iface}\" ip hdrlength 5 ip frag-off & 0x1fff == 0 ip protocol icmp icmp type {{ echo-request }} mark set mark & 0xffffff00 | {icmp:#04x} counter\n"
            ));
        }

        if let Some(ipv4_addr) = params.ipv4_addr {
            snat_rules.push_str(&format!(
                "\t\toifname \"{iface}\" meta l4proto {{ tcp, udp, icmp }} counter snat to {ipv4_addr}:{}-{}\n",
                params.port_start, params.port_end
            ));
        }
    }

    if mark_rules.is_empty() && snat_rules.is_empty() {
        return String::new();
    }

    let mark_chain = if mark_rules.is_empty() {
        String::new()
    } else {
        format!(
            "\tchain {table}-mark {{\n\
            \t\ttype filter hook postrouting priority filter - 5; policy accept;\n\
            {mark_rules}\
            \t}}\n"
        )
    };

    let snat_chain = if snat_rules.is_empty() {
        String::new()
    } else {
        format!(
            "\tchain {table}-snat {{\n\
            \t\ttype nat hook postrouting priority srcnat - 5; policy accept;\n\
            {snat_rules}\
            \t}}\n"
        )
    };

    format!(
        "table ip {table}\n\
        flush table ip {table}\n\
        table ip {table} {{\n\
        {mark_chain}\
        {snat_chain}\
        }}\n"
    )
}

/// 単一トンネル用のルールセット文字列を生成する（[`generate_ruleset_multi`] のラッパー）。
pub fn generate_ruleset(params: &MapeParams, tunnel_iface: &str) -> String {
    generate_ruleset_multi(&[TunnelNftRule {
        tunnel_iface,
        params,
    }])
}

/// 複数トンネル分のルールセットを `nft -f -` で原子的に適用する。
/// ポート制限付きトンネルが無い場合は `table ip mapeced` を削除する。
pub async fn apply_ruleset_multi(tunnels: &[TunnelNftRule<'_>]) -> Result<(), MapEError> {
    let ruleset = generate_ruleset_multi(tunnels);
    if ruleset.is_empty() {
        return delete_table().await;
    }
    run_cmd("nft", &["-f", "-"], Some(ruleset.as_bytes()))
        .await
        .map_err(|e| MapEError::NftError(format!("nft -f failed: {e}")))
}

/// 単一トンネル用のルールセットを `nft -f -` で原子的に適用する。
pub async fn apply_ruleset(params: &MapeParams, tunnel_iface: &str) -> Result<(), MapEError> {
    apply_ruleset_multi(&[TunnelNftRule {
        tunnel_iface,
        params,
    }])
    .await
}

/// テーブルを削除する。テーブルが存在しない場合は成功とみなす。
pub async fn delete_table() -> Result<(), MapEError> {
    match run_cmd("nft", &["delete", "table", "ip", TABLE_NAME], None).await {
        Ok(()) => Ok(()),
        Err(CmdError::Failed(stderr)) if is_table_missing(&stderr) => Ok(()),
        Err(e) => Err(MapEError::NftError(format!("nft delete table failed: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::nftables::test_params::{make_psid_offset_zero_params, make_v6plus_params};

    #[test]
    fn test_is_table_missing() {
        assert!(is_table_missing(
            "Error: Could not process rule: No such file or directory\ndelete table ip mapeced\n"
        ));
        // 権限不足など、テーブル不在以外の失敗は無視しない
        assert!(!is_table_missing(
            "Error: Could not process rule: Operation not permitted\n"
        ));
    }

    #[test]
    fn test_generate_ruleset_v6plus() {
        let params = make_v6plus_params(5, 1);
        let ruleset = generate_ruleset(&params, "ip6tnl0");

        // 単一トランザクションで原子置換するヘッダーが先頭にあること
        assert!(
            ruleset.starts_with("table ip mapeced\nflush table ip mapeced\ntable ip mapeced {\n"),
            "ruleset = {ruleset}"
        );
        // テーブル名・チェーン・フックが含まれること（MSS クランプは利用者 nftables の責務のため含まない）
        assert!(!ruleset.contains("chain mapeced-clamp"));
        assert!(ruleset.contains("chain mapeced-mark"));
        assert!(ruleset.contains("type nat hook postrouting priority srcnat"));

        // mapeced-mark に IHL == 5 および非フラグメント条件が含まれること
        assert!(
            ruleset.contains(
                "oifname \"ip6tnl0\" ip hdrlength 5 ip frag-off & 0x1fff == 0 meta l4proto tcp"
            ),
            "ruleset = {ruleset}"
        );
        assert!(
            ruleset.contains(
                "oifname \"ip6tnl0\" ip hdrlength 5 ip frag-off & 0x1fff == 0 meta l4proto udp"
            ),
            "ruleset = {ruleset}"
        );
        assert!(
            ruleset.contains(
                "oifname \"ip6tnl0\" ip hdrlength 5 ip frag-off & 0x1fff == 0 ip protocol icmp"
            ),
            "ruleset = {ruleset}"
        );

        // SNAT ルール: ce_ipv4 と port_start-port_end
        // port_start = 32784, port_end = 33023
        assert!(
            ruleset.contains("snat to 192.0.2.1:32784-33023"),
            "ruleset = {ruleset}"
        );

        // tunnel_iface が正しく埋め込まれること
        assert!(ruleset.contains("oifname \"ip6tnl0\""));
    }

    #[test]
    fn test_generate_ruleset_fixed_ip_generates_empty_ruleset() {
        // 固定 IP（ポート制限なし）は利用者の nftables（masquerade / snat / MSS クランプ）に委ねるため空
        for ipv4 in [Some(Ipv4Addr::new(203, 0, 113, 10)), None] {
            let params = MapeParams::fixed_ip(
                "2001:db8:1:2300::".parse().unwrap(),
                56,
                ipv4,
                "2001:db8:ffff::65".parse().unwrap(),
                0x0012_3456_789a_bc00,
            )
            .unwrap();
            assert!(generate_ruleset(&params, "fixip0").is_empty());
        }
    }

    #[test]
    fn test_generate_ruleset_dslite_generates_empty_ruleset() {
        let params = MapeParams::dslite(
            "2404:8e00:1234:5600::100".parse().unwrap(),
            "2404:8e00::feed:100".parse().unwrap(),
            Ipv4Addr::new(192, 0, 0, 2),
        );
        assert!(generate_ruleset(&params, "dslite0").is_empty());
    }

    #[test]
    fn test_generate_ruleset_psid_offset_zero_omits_mark_chain() {
        let params = make_psid_offset_zero_params();
        let ruleset = generate_ruleset(&params, "ip6tnl1");

        assert!(ruleset.contains("table ip mapeced"));
        assert!(ruleset.contains("snat to 192.0.2.1:1280-1535"));
        assert!(ruleset.contains("oifname \"ip6tnl1\""));
        assert!(
            !ruleset.contains("mapeced-mark"),
            "psid_offset == 0 should not generate mapeced-mark chain:\n{ruleset}"
        );
    }

    #[test]
    fn test_generate_ruleset_multi_mape_and_fixed_ip() {
        let mape = make_v6plus_params(5, 1);
        let fixed = MapeParams::fixed_ip(
            "2001:db8:1:2300::".parse().unwrap(),
            56,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
            "2001:db8:ffff::65".parse().unwrap(),
            0x0012_3456_789a_bc00,
        )
        .unwrap();

        let ruleset = generate_ruleset_multi(&[
            TunnelNftRule {
                tunnel_iface: "mape0",
                params: &mape,
            },
            TunnelNftRule {
                tunnel_iface: "fixip0",
                params: &fixed,
            },
        ]);

        // MAP-E（ポート制限あり）の mark と SNAT のみが生成され、固定 IP（fixip0）および MSS clamp は含まれない
        assert!(!ruleset.contains("chain mapeced-clamp"));
        assert!(ruleset.contains("chain mapeced-mark"));
        assert!(ruleset.contains("oifname \"mape0\" ip hdrlength 5"));
        assert!(ruleset.contains(
            "oifname \"mape0\" meta l4proto { tcp, udp, icmp } counter snat to 192.0.2.1:32784-33023\n"
        ));
        assert!(!ruleset.contains("fixip0"));

        // 空の場合は空文字列
        assert!(generate_ruleset_multi(&[]).is_empty());
    }

    #[test]
    fn test_generate_ruleset_uses_shared_marks() {
        let ruleset = generate_ruleset(&make_v6plus_params(5, 1), "ip6tnl0");
        assert!(ruleset.contains("meta l4proto tcp mark set mark & 0xffffff00 | 0x54 counter"));
        assert!(ruleset.contains("meta l4proto udp mark set mark & 0xffffff00 | 0x55 counter"));
        assert!(ruleset.contains("mark set mark & 0xffffff00 | 0x59 counter"));
    }
}
