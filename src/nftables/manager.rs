use std::fmt;
use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::MapEError;
use crate::map::rule::MapeParams;

/// mapeced が管理する nftables テーブル名（`ip` ファミリ）
pub const TABLE_NAME: &str = "mapeced";

/// 外部コマンド実行の失敗
#[derive(Debug)]
enum CmdError {
    /// 起動・入出力に失敗した
    Io(std::io::Error),
    /// 非 0 で終了した（stderr を保持）
    Failed(String),
}

impl fmt::Display for CmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CmdError::Io(e) => write!(f, "{e}"),
            CmdError::Failed(stderr) => write!(f, "{}", stderr.trim_end()),
        }
    }
}

/// 外部コマンドを実行する。`stdin` を渡した場合は標準入力に書き込む。
async fn run_cmd(program: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<(), CmdError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(CmdError::Io)?;

    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(input).await.map_err(CmdError::Io)?;
        // drop で EOF を送る
    }

    let output = child.wait_with_output().await.map_err(CmdError::Io)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(CmdError::Failed(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }
}

/// `nft delete table` の stderr が「テーブルが存在しない」ことを示すか
fn is_table_missing(stderr: &str) -> bool {
    stderr.contains("No such file or directory") || stderr.contains("No such table")
}

#[derive(Default)]
pub struct NftManager;

impl NftManager {
    pub fn new() -> Self {
        Self
    }

    /// ルールセット文字列を生成する（副作用なし・テスト可能）。
    ///
    /// `psid_offset > 0` の場合も `psid_offset == 0` の場合も同一テンプレートを使用する。
    /// nftables は SNAT で連続ポートレンジを指定するのみで、ポート変換の詳細は tc が担当する。
    pub fn generate_ruleset(&self, params: &MapeParams, tunnel_iface: &str) -> String {
        let ce_ipv4 = params.ipv4_addr;
        let table = TABLE_NAME;
        let (tcp, udp, icmp) = (
            mark::EGRESS_TCP,
            mark::EGRESS_UDP,
            mark::EGRESS_ICMP_ECHO_REQUEST,
        );
        // 固定 IP（ポート制限なし）では送信元ポートをできるだけ保つためポート範囲を付けない
        let snat_to = if params.is_unrestricted() {
            format!("{ce_ipv4}")
        } else {
            format!("{ce_ipv4}:{}-{}", params.port_start, params.port_end)
        };

        format!(
            "table ip {table} {{\n\
            \tchain {table}-clamp {{\n\
            \t\ttype filter hook forward priority mangle - 5; policy accept;\n\
            \t\tiifname \"{tunnel_iface}\" counter tcp flags syn tcp option maxseg size set rt mtu\n\
            \t\toifname \"{tunnel_iface}\" counter tcp flags syn tcp option maxseg size set rt mtu\n\
            \t}}\n\
            \tchain {table}-mark {{\n\
            \t\ttype filter hook postrouting priority filter - 5; policy accept;\n\
            \t\toifname \"{tunnel_iface}\" meta l4proto tcp mark set mark & 0xffffff00 | {tcp:#04x} counter\n\
            \t\toifname \"{tunnel_iface}\" meta l4proto udp mark set mark & 0xffffff00 | {udp:#04x} counter\n\
            \t\toifname \"{tunnel_iface}\" ip protocol icmp icmp type {{ echo-request }} mark set mark & 0xffffff00 | {icmp:#04x} counter\n\
            \t}}\n\
            \tchain {table}-snat {{\n\
            \t\ttype nat hook postrouting priority srcnat - 5; policy accept;\n\
            \t\toifname \"{tunnel_iface}\" meta l4proto {{ tcp, udp, icmp }} counter snat to {snat_to}\n\
            \t}}\n\
            }}\n"
        )
    }

    /// nft -f - でルールセットを適用する（既存テーブルは置き換える）。
    pub async fn apply(&self, params: &MapeParams, tunnel_iface: &str) -> Result<(), MapEError> {
        self.delete_table().await?;

        let ruleset = self.generate_ruleset(params, tunnel_iface);
        run_cmd("nft", &["-f", "-"], Some(ruleset.as_bytes()))
            .await
            .map_err(|e| MapEError::NftError(format!("nft -f failed: {e}")))
    }

    /// テーブルを削除する。テーブルが存在しない場合は成功とみなす。
    pub async fn delete_table(&self) -> Result<(), MapEError> {
        match run_cmd("nft", &["delete", "table", "ip", TABLE_NAME], None).await {
            Ok(()) => Ok(()),
            Err(CmdError::Failed(stderr)) if is_table_missing(&stderr) => Ok(()),
            Err(e) => Err(MapEError::NftError(format!("nft delete table failed: {e}"))),
        }
    }
}

/// nftables と tc で共有するパケットマーク（fwmark の下位 8 ビット）
///
/// egress は nftables の `mapeced-mark` チェインで、ingress は tc の `skbedit` で付与する。
/// TCP と UDP は最下位ビットだけが異なるため、[`TCP_UDP_MASK`] で両方にマッチできる。
pub mod mark {
    /// egress TCP（C 空間 → S 空間変換対象）
    pub const EGRESS_TCP: u32 = 0x54;
    /// egress UDP（C 空間 → S 空間変換対象）
    pub const EGRESS_UDP: u32 = 0x55;
    /// egress ICMP echo request
    pub const EGRESS_ICMP_ECHO_REQUEST: u32 = 0x59;
    /// ingress TCP（S 空間 → C 空間変換対象）
    pub const INGRESS_TCP: u32 = 0x64;
    /// ingress UDP（S 空間 → C 空間変換対象）
    pub const INGRESS_UDP: u32 = 0x65;
    /// ingress ICMP echo reply
    pub const INGRESS_ICMP_ECHO_REPLY: u32 = 0x69;
    /// ingress ICMP destination unreachable（type 3）
    pub const INGRESS_ICMP_DEST_UNREACH: u32 = 0x79;
    /// ingress ICMP time exceeded（type 11）
    pub const INGRESS_ICMP_TIME_EXCEEDED: u32 = 0x89;

    /// TCP / UDP のマークを 1 つのフィルタでまとめてマッチするマスク
    pub const TCP_UDP_MASK: u32 = 0xfe;
    /// 1 種類のマークだけにマッチするマスク
    pub const EXACT_MASK: u32 = 0xff;

    const _: () = assert!(EGRESS_TCP & TCP_UDP_MASK == EGRESS_UDP & TCP_UDP_MASK);
    const _: () = assert!(INGRESS_TCP & TCP_UDP_MASK == INGRESS_UDP & TCP_UDP_MASK);
}

/// tc フィルタの方向
#[derive(Clone, Copy)]
enum Direction {
    Egress,
    Ingress,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Direction::Egress => "egress",
            Direction::Ingress => "ingress",
        }
    }
}

/// 1 本の tc コマンド（`tc` に渡す引数リスト）
///
/// インターフェース名は 1 つの引数として保持するため、空白で分割して壊れることはない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcCommand {
    args: Vec<String>,
}

impl TcCommand {
    /// `tc qdisc add dev <iface> clsact`
    fn add_clsact(iface: &str) -> Self {
        Self {
            args: ["qdisc", "add", "dev", iface, "clsact"]
                .map(String::from)
                .to_vec(),
        }
    }

    /// `tc filter add dev <iface> <direction> <spec...>`
    ///
    /// `spec` は数値とキーワードだけからなるフィルタ定義で、空白区切りで引数に分割する。
    fn filter(iface: &str, direction: Direction, spec: &str) -> Self {
        let mut args: Vec<String> = ["filter", "add", "dev", iface, direction.as_str()]
            .map(String::from)
            .to_vec();
        args.extend(spec.split_whitespace().map(String::from));
        Self { args }
    }

    /// `tc` に渡す引数（プログラム名を含まない）
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

impl fmt::Display for TcCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tc {}", self.args.join(" "))
    }
}

/// ポートフィールド 16 ビットのビット配置
///
/// MAP-E のポート（S 空間）は上位から `A`（R ビット, a 個）・PSID（k ビット）・`M`（m ビット）
/// の順に並ぶ。nftables が SNAT に使う連続レンジ（C 空間）では、R ビットが PSID の位置
/// （bits[m+a-1:m]）に寄せられ、bit15 が常に立つ。
#[derive(Clone, Copy)]
struct PortLayout {
    /// m: suffix ビット数
    m: u32,
    /// a: R ビット数（= psid_offset）
    a: u32,
    /// k: PSID ビット数（= psid_len）
    k: u32,
    /// PSID をポートフィールドの位置に置いた値
    psid_val: u32,
    /// ポートフィールド上の PSID のマスク
    psid_mask: u32,
}

impl PortLayout {
    fn new(params: &MapeParams) -> Self {
        let a = params.port_params.psid_offset as u32;
        let k = params.port_params.psid_len as u32;
        let m = 16 - a - k;
        Self {
            m,
            a,
            k,
            psid_val: (params.psid as u32) << m,
            psid_mask: ((1u32 << k) - 1) << m,
        }
    }

    /// R ビット `j`（0 = 最下位）の C 空間・S 空間でのビット `(c_bit, s_bit)`
    fn r_bit(&self, j: u32) -> (u32, u32) {
        (1 << (self.m + j), 1 << (self.m + self.k + j))
    }

    /// C 空間における最上位 R ビット
    fn top_c_bit(&self) -> u32 {
        self.r_bit(self.a - 1).0
    }

    /// egress で C → S にコピーする R ビット（最上位を除く、下位から順）
    fn egress_r_bits(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        (0..self.a - 1).map(|j| self.r_bit(j))
    }

    /// ingress で S → C にコピーする R ビット（全ビット、上位から順）
    fn ingress_r_bits(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        (0..self.a).rev().map(|j| self.r_bit(j))
    }
}

/// ingress で変換対象にする ICMP エラーメッセージ（type, mark）
const ICMP_ERRORS: [(u8, u32); 2] = [
    (3, mark::INGRESS_ICMP_DEST_UNREACH),
    (11, mark::INGRESS_ICMP_TIME_EXCEEDED),
];

pub struct TcManager;

impl TcManager {
    /// tc 設定全体を適用する（qdisc + filter + pedit）。
    /// `psid_offset == 0` の場合は何もしない。
    pub async fn apply(&self, params: &MapeParams, tunnel_iface: &str) -> Result<(), MapEError> {
        if params.port_params.psid_offset == 0 {
            return Ok(());
        }

        // 既存 qdisc を削除（存在しない場合は無視）
        self.cleanup(tunnel_iface).await;

        for cmd in Self::generate_tc_commands(params, tunnel_iface) {
            let args: Vec<&str> = cmd.args().iter().map(String::as_str).collect();
            run_cmd("tc", &args, None)
                .await
                .map_err(|e| MapEError::TcError(format!("[{cmd}]: {e}")))?;
        }

        Ok(())
    }

    /// tc 設定を削除する（clsact qdisc 削除で filter も連動削除される）。
    /// qdisc が存在しない場合を含め、失敗は無視する。
    pub async fn cleanup(&self, tunnel_iface: &str) {
        let _ = run_cmd("tc", &["qdisc", "del", "dev", tunnel_iface, "clsact"], None).await;
    }

    /// tc コマンド列を生成する（副作用なし・テスト可能）。
    ///
    /// `psid_offset == 0` の場合は空ベクタを返す。
    ///
    /// ## 設計: マーク + ビット単位ルール（fw handle / u32 分類）
    ///
    /// nftables でマーク付け → tc fw handle / u32 フィルタでポート変換 → チェックサム更新
    /// の順で処理する。R ビット数 `a = psid_offset` に比例した固定ルール数（6a + 20）を生成する。
    ///
    /// フィルタは優先度を指定せずに追加するため、カーネルは後から追加したものほど高い優先度を
    /// 割り当てる。つまり**実行順は追加順の逆**になる。以下は実行順に記す。
    ///
    /// ### egress (C 空間 → S 空間)
    ///
    /// ```text
    /// u32 match mark 0x54/0xfe: 最上位 R ビット (top_c_bit) = 0 のとき bit15 をクリア
    /// u32 match mark 0x54/0xfe: R ビットを C 空間 bits[M+i] → S 空間 bits[M+psid_len+i] へコピー (a-1 個)
    /// fw 0x54/0xfe: PSID をポートフィールドに挿入 (TCP + UDP 共通)
    /// fw 0x54/0xff: TCP チェックサム更新
    /// fw 0x55/0xff: UDP チェックサム更新
    /// ```
    ///
    /// ### ingress (S 空間 → C 空間)
    ///
    /// ```text
    /// u32 match ip protocol + PSID: マーク付け (TCP=0x64, UDP=0x65, ICMP=0x69/0x79/0x89)
    /// u32 match mark 0x64/0xfe: PSID フィールドをゼロクリア
    /// u32 match mark 0x64/0xfe: R ビットを S 空間 bits[M+psid_len+i] → C 空間 bits[M+i] へコピー (a 個)
    /// fw 0x64/0xfe: bit15 セット (C 空間ポートの最上位ビット確立、retain 0xf000)
    /// fw 0x64/0xff: TCP チェックサム更新
    /// fw 0x65/0xff: UDP チェックサム更新
    /// ```
    ///
    /// ### オフセット
    ///
    /// | フィールド | `pedit offset` / `u32 at` |
    /// |-----------|--------------------------|
    /// | TCP/UDP src port | `ip sport` |
    /// | TCP/UDP dst port | `ip dport` |
    /// | ICMP identifier | `offset 24` (= nexthdr+4) |
    /// | ICMP error inner src port | `offset 48` (= nexthdr+28) |
    pub fn generate_tc_commands(params: &MapeParams, tunnel_iface: &str) -> Vec<TcCommand> {
        if params.port_params.psid_offset == 0 {
            return vec![];
        }

        let layout = PortLayout::new(params);
        let mut cmds = vec![TcCommand::add_clsact(tunnel_iface)];
        let mut egress =
            |spec: String| cmds.push(TcCommand::filter(tunnel_iface, Direction::Egress, &spec));
        egress_tcp_udp(&layout, &mut egress);
        egress_icmp_echo_request(&layout, &mut egress);

        let mut ingress =
            |spec: String| cmds.push(TcCommand::filter(tunnel_iface, Direction::Ingress, &spec));
        ingress_tcp_udp(&layout, &mut ingress);
        ingress_icmp_echo_reply(&layout, &mut ingress);
        for (icmp_type, mark) in ICMP_ERRORS {
            ingress_icmp_error(&layout, icmp_type, mark, &mut ingress);
        }

        cmds
    }
}

/// egress TCP/UDP: C 空間の送信元ポートを S 空間へ変換する（offset 20 = sport）
fn egress_tcp_udp(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EGRESS_TCP as TCP, EGRESS_UDP as UDP, EXACT_MASK as X, TCP_UDP_MASK as TU};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;

    push(format!(
        "handle {UDP:#04x}/{X:#04x} fw action csum ip4h udp continue"
    ));
    push(format!(
        "handle {TCP:#04x}/{X:#04x} fw action csum ip4h tcp continue"
    ));
    push(format!(
        "handle {TCP:#04x}/{TU:#04x} fw action pedit pedit munge offset 20 u16 set 0x{psid_val:04x} retain 0x{psid_mask:04x} continue"
    ));
    for (c_bit, s_bit) in l.egress_r_bits() {
        push(format!(
            "u32 match mark {TCP:#04x} 0x{TU:08x} match ip sport 0x{c_bit:04x} 0x{c_bit:04x} \
            action pedit pedit munge offset 20 u16 set 0x{s_bit:04x} retain 0x{s_bit:04x} continue"
        ));
    }
    let top_c_bit = l.top_c_bit();
    push(format!(
        "u32 match mark {TCP:#04x} 0x{TU:08x} match ip sport 0x0000 0x{top_c_bit:04x} \
        action pedit pedit munge offset 20 u16 set 0x0000 retain 0x8000 continue"
    ));
}

/// egress ICMP echo request: identifier（offset 24 = nexthdr+4）を S 空間へ変換する
fn egress_icmp_echo_request(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EGRESS_ICMP_ECHO_REQUEST as MARK, EXACT_MASK as X};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;

    push(format!(
        "u32 match mark {MARK:#04x} 0x{X:08x} action pedit pedit munge offset 24 u16 set 0x{psid_val:04x} retain 0x{psid_mask:04x} pipe action csum ip4h icmp continue"
    ));
    for (c_bit, s_bit) in l.egress_r_bits() {
        push(format!(
            "u32 match mark {MARK:#04x} 0x{X:08x} match u16 0x{c_bit:04x} 0x{c_bit:04x} at 24 \
            action pedit pedit munge offset 24 u16 set 0x{s_bit:04x} retain 0x{s_bit:04x} continue"
        ));
    }
    let top_c_bit = l.top_c_bit();
    push(format!(
        "u32 match mark {MARK:#04x} 0x{X:08x} match u16 0x0000 0x{top_c_bit:04x} at 24 \
        action pedit pedit munge offset 24 u16 set 0x0000 retain 0x8000 continue"
    ));
}

/// ingress TCP/UDP: S 空間の宛先ポートを C 空間へ変換する（offset 22 = dport）
fn ingress_tcp_udp(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EXACT_MASK as X, INGRESS_TCP as TCP, INGRESS_UDP as UDP, TCP_UDP_MASK as TU};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;

    push(format!(
        "handle {UDP:#04x}/{X:#04x} fw action csum ip4h udp continue"
    ));
    push(format!(
        "handle {TCP:#04x}/{X:#04x} fw action csum ip4h tcp continue"
    ));
    push(format!(
        "handle {TCP:#04x}/{TU:#04x} fw action pedit pedit munge offset 22 u16 set 0x8000 retain 0xf000 continue"
    ));
    for (c_bit, s_bit) in l.ingress_r_bits() {
        push(format!(
            "u32 match mark {TCP:#04x} 0x{TU:08x} match ip dport 0x{s_bit:04x} 0x{s_bit:04x} \
            action pedit pedit munge offset 22 u16 set 0x{c_bit:04x} retain 0x{c_bit:04x} continue"
        ));
    }
    push(format!(
        "u32 match mark {TCP:#04x} 0x{TU:08x} action pedit pedit munge offset 22 u16 set 0 retain 0x{psid_mask:04x} continue"
    ));
    for (proto, mark) in [(17, UDP), (6, TCP)] {
        push(format!(
            "u32 match ip protocol {proto} 0xff match u16 0 1fff at 6 \
            match ip dport 0x{psid_val:04x} 0x{psid_mask:04x} action skbedit mark {mark:#04x}/{X:#04x} continue"
        ));
    }
}

/// ingress ICMP echo reply: identifier（offset 24 = nexthdr+4）を C 空間へ変換する
fn ingress_icmp_echo_reply(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EXACT_MASK as X, INGRESS_ICMP_ECHO_REPLY as MARK};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;

    push(format!(
        "handle {MARK:#04x}/{X:#04x} fw action pedit pedit munge offset 24 u16 set 0x8000 retain 0xf000 pipe action csum ip4h icmp continue"
    ));
    for (c_bit, s_bit) in l.ingress_r_bits() {
        push(format!(
            "u32 match mark {MARK:#04x} 0x{X:08x} match u16 0x{s_bit:04x} 0x{s_bit:04x} at 24 \
            action pedit pedit munge offset 24 u16 set 0x{c_bit:04x} retain 0x{c_bit:04x} continue"
        ));
    }
    push(format!(
        "u32 match mark {MARK:#04x} 0x{X:08x} action pedit pedit munge offset 24 u16 set 0 retain 0x{psid_mask:04x} continue"
    ));
    push(format!(
        "u32 match ip protocol 1 0xff match ip icmp_type 0 0xff match ip ihl 0x5 0xf match u16 0 1fff at 6 \
        match u16 0x{psid_val:04x} 0x{psid_mask:04x} at 24 action skbedit mark {MARK:#04x}/{X:#04x} continue"
    ));
}

/// ingress ICMP エラー: 埋め込まれた元パケットの送信元ポート（offset 48 = nexthdr+28）を
/// C 空間へ変換する
fn ingress_icmp_error(l: &PortLayout, icmp_type: u8, mark: u32, push: &mut impl FnMut(String)) {
    use mark::EXACT_MASK as X;
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;

    push(format!(
        "handle {mark:#04x}/{X:#04x} fw action pedit pedit munge offset 48 u16 set 0x8000 retain 0xf000 pipe action csum ip4h and icmp continue"
    ));
    for (c_bit, s_bit) in l.ingress_r_bits() {
        push(format!(
            "u32 match mark {mark:#04x} 0x{X:08x} match ip dport 0x{s_bit:04x} 0x{s_bit:04x} at 48 \
            action pedit pedit munge offset 48 u16 set 0x{c_bit:04x} retain 0x{c_bit:04x} continue"
        ));
    }
    push(format!(
        "handle {mark:#04x}/{X:#04x} fw action pedit pedit munge offset 48 u16 set 0 retain 0x{psid_mask:04x} continue"
    ));
    push(format!(
        "u32 match ip protocol 1 0xff match ip icmp_type {icmp_type} 0xff match ip ihl 0x5 0xf match ip ihl 0x5 0xf at 28 \
        match u16 0 1fff at 6 match ip sport 0x{psid_val:04x} 0x{psid_mask:04x} at 48 action skbedit mark {mark:#04x}/{X:#04x} continue"
    ));
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::map::rule::{MapeParams, PortParams};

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

    fn make_v6plus_params(psid: u16, a_min: u16) -> MapeParams {
        // v6プラス固定パラメータ: psid_offset=4, psid_len=8, M=4
        // port_start/port_end は calc_continuous_range に準拠
        // PORT_START = (1<<15) + (a_min<<4)
        let port_start = (1u16 << 15) + (a_min << 4);
        // PORT_END = PORT_START + (16 - a_min) * 16 - 1
        let num_blocks = 16u32 - a_min as u32;
        let port_end = (port_start as u32 + num_blocks * 16 - 1) as u16;

        // port_ranges は省略（テストでは使用しない）
        let port_ranges = vec![];

        MapeParams {
            ipv4_addr: Ipv4Addr::new(192, 0, 2, 1),
            ce_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            br_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            psid,
            port_params: PortParams {
                psid_offset: 4,
                psid_len: 8,
                psid: Some(psid),
            },
            port_ranges,
            port_start,
            port_end,
            is_fmr: false,
            fmr_ipv4_prefix: Ipv4Addr::UNSPECIFIED,
            fmr_prefix4_len: 0,
        }
    }

    fn make_psid_offset_zero_params() -> MapeParams {
        MapeParams {
            ipv4_addr: Ipv4Addr::new(192, 0, 2, 1),
            ce_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            br_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            psid: 5,
            port_params: PortParams {
                psid_offset: 0,
                psid_len: 8,
                psid: Some(5),
            },
            port_ranges: vec![],
            port_start: 1280,
            port_end: 1535,
            is_fmr: false,
            fmr_ipv4_prefix: Ipv4Addr::UNSPECIFIED,
            fmr_prefix4_len: 0,
        }
    }

    // ─── NftManager テスト ────────────────────────────────────────────────────

    #[test]
    fn test_generate_ruleset_v6plus() {
        let mgr = NftManager::new();
        let params = make_v6plus_params(5, 1);
        let ruleset = mgr.generate_ruleset(&params, "ip6tnl0");

        // テーブル名・チェーン・フックが含まれること
        assert!(ruleset.contains("table ip mapeced"));
        assert!(ruleset.contains("chain mapeced-clamp"));
        assert!(ruleset.contains("type nat hook postrouting priority srcnat"));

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
    fn test_generate_ruleset_fixed_ip_has_no_port_range() {
        let nft = NftManager::new();
        let params = MapeParams::fixed_ip(
            "2001:db8:1:2300::".parse().unwrap(),
            56,
            Ipv4Addr::new(203, 0, 113, 10),
            "2001:db8:ffff::65".parse().unwrap(),
            0x0012_3456_789a_bc00,
        )
        .unwrap();
        let ruleset = nft.generate_ruleset(&params, "ip6tnl0");
        assert!(
            ruleset.contains("snat to 203.0.113.10\n"),
            "ruleset:\n{ruleset}"
        );
        assert!(TcManager::generate_tc_commands(&params, "ip6tnl0").is_empty());
    }

    #[test]
    fn test_generate_ruleset_psid_offset_zero() {
        let mgr = NftManager::new();
        let params = make_psid_offset_zero_params();
        let ruleset = mgr.generate_ruleset(&params, "ip6tnl1");

        assert!(ruleset.contains("table ip mapeced"));
        assert!(ruleset.contains("snat to 192.0.2.1:1280-1535"));
        assert!(ruleset.contains("oifname \"ip6tnl1\""));
    }

    // ─── TcManager テスト ─────────────────────────────────────────────────────
    //
    // v6プラス固定値: psid_offset=4, psid_len=8, M=4
    //   psid_val  = psid << 4
    //   psid_mask = 0x0ff0
    //   top_c_bit = 0x0080  (bit7, C 空間最上位 R ビット)
    //
    // ルール数の公式: 6a + 20  (a = psid_offset, qdisc 1 個含む)
    // a=4 → 44 ルール（qdisc 1 + egress TCP/UDP 7 + egress ICMP echo req 5
    //                 + ingress TCP/UDP 10 + ingress ICMP echo reply 7
    //                 + ingress ICMP type3 7 + ingress ICMP type11 7）
    //
    // インデックス早見表（psid=5, v6plus）:
    //   [0]  qdisc clsact
    //   --- egress TCP/UDP ---
    //   [1]  UDP csum fw 0x55/0xff
    //   [2]  TCP csum fw 0x54/0xff
    //   [3]  PSID 挿入 fw 0x54/0xfe
    //   [4]  R-bit i=0: ip sport 0x0010 → 0x1000
    //   [5]  R-bit i=1: ip sport 0x0020 → 0x2000
    //   [6]  R-bit i=2: ip sport 0x0040 → 0x4000
    //   [7]  R-bit top: ip sport 0x0000/0x0080 → bit15 クリア
    //   --- egress ICMP echo request (mark 0x59) ---
    //   [8]  PSID 挿入 + csum: match mark 0x59, offset 24
    //   [9]  R-bit i=0: u16 0x0010 → 0x1000 at 24
    //   [10] R-bit i=1: u16 0x0020 → 0x2000 at 24
    //   [11] R-bit i=2: u16 0x0040 → 0x4000 at 24
    //   [12] R-bit top: u16 0x0000/0x0080 → bit15 クリア at 24
    //   --- ingress TCP/UDP ---
    //   [13] UDP csum fw 0x65/0xff
    //   [14] TCP csum fw 0x64/0xff
    //   [15] bit15 セット fw 0x64/0xfe (ip dport set 0x8000 retain 0xf000)
    //   [16] R-bit i=0: ip dport 0x8000 → 0x0080
    //   [17] R-bit i=1: ip dport 0x4000 → 0x0040
    //   [18] R-bit i=2: ip dport 0x2000 → 0x0020
    //   [19] R-bit i=3: ip dport 0x1000 → 0x0010
    //   [20] PSID クリア: ip dport set 0 retain 0x0ff0
    //   [21] UDP マーク: protocol 17 + PSID match → skbedit 0x65
    //   [22] TCP マーク: protocol 6 + PSID match → skbedit 0x64
    //   --- ingress ICMP echo reply (mark 0x69) ---
    //   [23] bit15 セット + csum fw 0x69/0xff (offset 24)
    //   [24] R-bit i=0: u16 0x8000 → 0x0080 at 24
    //   [25] R-bit i=1: u16 0x4000 → 0x0040 at 24
    //   [26] R-bit i=2: u16 0x2000 → 0x0020 at 24
    //   [27] R-bit i=3: u16 0x1000 → 0x0010 at 24
    //   [28] PSID クリア: offset 24, set 0 retain 0x0ff0
    //   [29] echo reply マーク: icmp_type 0 + PSID match → skbedit 0x69
    //   --- ingress ICMP dest unreachable (type 3, mark 0x79) ---
    //   [30] bit15 セット + csum fw 0x79/0xff (inner src, offset 48)
    //   [31] R-bit i=0: ip dport 0x8000 → 0x0080 at 48
    //   [32] R-bit i=1: ip dport 0x4000 → 0x0040 at 48
    //   [33] R-bit i=2: ip dport 0x2000 → 0x0020 at 48
    //   [34] R-bit i=3: ip dport 0x1000 → 0x0010 at 48
    //   [35] PSID クリア fw 0x79/0xff (offset 48)
    //   [36] type 3 マーク: icmp_type 3 + PSID match → skbedit 0x79
    //   --- ingress ICMP time exceeded (type 11, mark 0x89) ---
    //   [37] bit15 セット + csum fw 0x89/0xff (inner src, offset 48)
    //   [38] R-bit i=0: ip dport 0x8000 → 0x0080 at 48
    //   [39] R-bit i=1: ip dport 0x4000 → 0x0040 at 48
    //   [40] R-bit i=2: ip dport 0x2000 → 0x0020 at 48
    //   [41] R-bit i=3: ip dport 0x1000 → 0x0010 at 48
    //   [42] PSID クリア fw 0x89/0xff (offset 48)
    //   [43] type 11 マーク: icmp_type 11 + PSID match → skbedit 0x89

    #[test]
    fn test_generate_tc_commands_psid_offset_zero_returns_empty() {
        let params = make_psid_offset_zero_params();
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        assert!(cmds.is_empty());
    }

    #[test]
    fn test_generate_tc_commands_v6plus_qdisc() {
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        assert!(
            cmds[0]
                .to_string()
                .contains("tc qdisc add dev ip6tnl0 clsact")
        );
    }

    #[test]
    fn test_generate_tc_commands_v6plus_rule_count() {
        // a=4 → 6*4+20 = 44
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        assert_eq!(cmds.len(), 44, "cmd count = {}", cmds.len());
    }

    #[test]
    fn test_generate_tc_commands_a_min_does_not_change_count() {
        // a_min は tc ルール数に影響しない（nftables 側で制御）
        let params = make_v6plus_params(5, 2);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        assert_eq!(cmds.len(), 44, "cmd count = {}", cmds.len());
    }

    // ── egress TCP/UDP ────────────────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_egress_tcp_mark() {
        // [2]: egress TCP チェックサム更新 (fw handle 0x54/0xff)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[2].to_string();
        assert!(cmd.contains("egress"), "cmd = {cmd}");
        assert!(cmd.contains("handle 0x54/0xff fw"), "cmd = {cmd}");
        assert!(cmd.contains("csum ip4h tcp"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_egress_rbit_i0() {
        // [4]: egress R-bit i=0 — C 空間 bit4(0x0010) → S 空間 bit12(0x1000)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[4].to_string();
        assert!(cmd.contains("match mark 0x54 0x000000fe"), "cmd = {cmd}");
        assert!(cmd.contains("match ip sport 0x0010 0x0010"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 20 u16 set 0x1000 retain 0x1000"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_egress_rbit_top() {
        // [7]: egress 最上位 R ビット — bit7=0 のとき bit15 をクリア
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[7].to_string();
        assert!(cmd.contains("match mark 0x54 0x000000fe"), "cmd = {cmd}");
        assert!(cmd.contains("match ip sport 0x0000 0x0080"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 20 u16 set 0x0000 retain 0x8000"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_egress_psid_insert() {
        // [3]: egress PSID 挿入 (fw handle 0x54/0xfe, TCP + UDP 共通)
        // psid=5, M=4 → psid_val=0x0050, psid_mask=0x0ff0
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[3].to_string();
        assert!(cmd.contains("handle 0x54/0xfe fw"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 20 u16 set 0x0050 retain 0x0ff0"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_egress_psid_zero() {
        // psid=0 → psid_val=0x0000
        let params = make_v6plus_params(0, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        assert!(
            cmds[3]
                .to_string()
                .contains("pedit munge offset 20 u16 set 0x0000 retain 0x0ff0"),
            "cmd = {}",
            cmds[3]
        );
    }

    // ── ingress TCP/UDP ───────────────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_ingress_tcp_mark() {
        // [22]: ingress TCP マーク付け (protocol 6, PSID match in dport)
        // psid=5, M=4 → psid_val=0x0050, psid_mask=0x0ff0
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[22].to_string();
        assert!(cmd.contains("ingress"), "cmd = {cmd}");
        assert!(cmd.contains("match ip protocol 6 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("match u16 0 1fff at 6"), "cmd = {cmd}");
        assert!(cmd.contains("0x0050 0x0ff0"), "cmd = {cmd}");
        assert!(cmd.contains("skbedit mark 0x64/0xff"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_ingress_clear_r_area() {
        // [15]: ingress bit15 セット (fw handle 0x64/0xfe, ip dport set 0x8000 retain 0xf000)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[15].to_string();
        assert!(cmd.contains("handle 0x64/0xfe fw"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 22 u16 set 0x8000 retain 0xf000"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_ingress_rbit_i0() {
        // [19]: ingress R-bit i=3 — S 空間 bit12(0x1000) → C 空間 bit4(0x0010)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[19].to_string();
        assert!(cmd.contains("match mark 0x64 0x000000fe"), "cmd = {cmd}");
        assert!(cmd.contains("match ip dport 0x1000 0x1000"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 22 u16 set 0x0010 retain 0x0010"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_ingress_set_bit15() {
        // [15]: ingress bit15 セット (fw handle 0x64/0xfe, retain 0xf000)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[15].to_string();
        assert!(cmd.contains("handle 0x64/0xfe fw"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 22 u16 set 0x8000 retain 0xf000"),
            "cmd = {cmd}"
        );
    }

    // ── egress ICMP echo request ──────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_icmp_echo_req_mark() {
        // [8]: egress ICMP echo request PSID 挿入 (match mark 0x59, offset 24)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[8].to_string();
        assert!(cmd.contains("egress"), "cmd = {cmd}");
        assert!(cmd.contains("match mark 0x59 0x000000ff"), "cmd = {cmd}");
        assert!(cmd.contains("pedit munge offset 24 u16 set"), "cmd = {cmd}");
        assert!(cmd.contains("csum ip4h icmp"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_icmp_echo_req_psid_insert() {
        // [8]: egress ICMP echo request PSID 挿入 + csum (offset 24)
        // psid=5, M=4 → psid_val=0x0050, psid_mask=0x0ff0
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[8].to_string();
        assert!(cmd.contains("match mark 0x59 0x000000ff"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 24 u16 set 0x0050 retain 0x0ff0"),
            "cmd = {cmd}"
        );
        assert!(cmd.contains("csum ip4h icmp"), "cmd = {cmd}");
    }

    // ── ingress ICMP echo reply ───────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_icmp_echo_reply_mark() {
        // [29]: ingress ICMP echo reply マーク付け (icmp_type 0, PSID match at offset 24)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[29].to_string();
        assert!(cmd.contains("ingress"), "cmd = {cmd}");
        assert!(cmd.contains("match ip protocol 1 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("match ip icmp_type 0 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("0x0050 0x0ff0 at 24"), "cmd = {cmd}");
        assert!(cmd.contains("skbedit mark 0x69/0xff"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_icmp_echo_reply_set_bit15() {
        // [23]: ingress ICMP echo reply bit15 セット + csum (fw handle 0x69/0xff, offset 24)
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[23].to_string();
        assert!(cmd.contains("handle 0x69/0xff fw"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 24 u16 set 0x8000 retain 0xf000"),
            "cmd = {cmd}"
        );
        assert!(cmd.contains("csum ip4h icmp"), "cmd = {cmd}");
    }

    // ── ingress ICMP error messages ───────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_icmp_dest_unreach_mark() {
        // [36]: ingress ICMP dest unreachable (type 3) マーク付け
        // inner src port at offset 48, PSID match
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[36].to_string();
        assert!(cmd.contains("match ip icmp_type 3 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("0x0050 0x0ff0 at 48"), "cmd = {cmd}");
        assert!(cmd.contains("skbedit mark 0x79/0xff"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_icmp_dest_unreach_rbit_i0() {
        // [34]: ingress ICMP type 3 R-bit i=3 — S 空間 bit12 → C 空間 bit4, offset 48
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[34].to_string();
        assert!(cmd.contains("match mark 0x79 0x000000ff"), "cmd = {cmd}");
        assert!(
            cmd.contains("match ip dport 0x1000 0x1000 at 48"),
            "cmd = {cmd}"
        );
        assert!(
            cmd.contains("pedit munge offset 48 u16 set 0x0010 retain 0x0010"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_icmp_time_exceeded_mark() {
        // [43]: ingress ICMP time exceeded (type 11) マーク付け
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[43].to_string();
        assert!(cmd.contains("match ip icmp_type 11 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("0x0050 0x0ff0 at 48"), "cmd = {cmd}");
        // type 3 (0x79) と区別し、0x89 用のフィルタ群 [37]-[42] で処理させる
        assert!(cmd.contains("skbedit mark 0x89/0xff"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_marks_have_consumers() {
        // skbedit で付けたマークごとに、それを処理する fw / u32 match mark フィルタがあること
        let params = make_v6plus_params(5, 1);
        let cmds: Vec<String> = TcManager::generate_tc_commands(&params, "ip6tnl0")
            .iter()
            .map(ToString::to_string)
            .collect();
        for cmd in &cmds {
            let Some(rest) = cmd.split("skbedit mark ").nth(1) else {
                continue;
            };
            let mark = rest.split('/').next().unwrap();
            assert!(
                cmds.iter().any(|c| c.contains(&format!("handle {mark}/"))),
                "no fw filter consumes mark {mark}"
            );
        }
    }

    #[test]
    fn test_tc_command_keeps_iface_as_single_arg() {
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        assert_eq!(cmds[0].args(), ["qdisc", "add", "dev", "ip6tnl0", "clsact"]);
        assert_eq!(
            &cmds[1].args()[..5],
            ["filter", "add", "dev", "ip6tnl0", "egress"]
        );
        assert_eq!(cmds[0].to_string(), "tc qdisc add dev ip6tnl0 clsact");
    }

    #[test]
    fn test_generate_ruleset_uses_shared_marks() {
        let ruleset = NftManager::new().generate_ruleset(&make_v6plus_params(5, 1), "ip6tnl0");
        assert!(ruleset.contains("meta l4proto tcp mark set mark & 0xffffff00 | 0x54 counter"));
        assert!(ruleset.contains("meta l4proto udp mark set mark & 0xffffff00 | 0x55 counter"));
        assert!(ruleset.contains("mark set mark & 0xffffff00 | 0x59 counter"));
    }

    // ── PSID 埋め込み確認 ────────────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_includes_ce_ipv4() {
        let params = make_v6plus_params(5, 1);
        let cmds = TcManager::generate_tc_commands(&params, "ip6tnl0");
        // egress PSID 挿入ルールに psid_val (0x0050) が含まれること
        assert!(cmds[3].to_string().contains("0x0050"), "cmd = {}", cmds[3]);
        // ingress TCP マーク付けルールに psid_val (0x0050) が含まれること
        assert!(
            cmds[22].to_string().contains("0x0050"),
            "cmd = {}",
            cmds[22]
        );
    }
}
