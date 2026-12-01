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

/// `generate_ruleset_multi` / `apply_ruleset_multi` に渡す 1 トンネル分の定義
pub struct TunnelNftRule<'a> {
    pub tunnel_iface: &'a str,
    pub params: &'a MapeParams,
}

/// 複数トンネル分の nftables ルールセット文字列を生成する（副作用なし・テスト可能）。
///
/// 先頭に `table ip mapeced` と `flush table ip mapeced` を含め、`nft -f -` の
/// 単一トランザクションでテーブル作成・置換を原子的に行う。
/// - `mapeced-clamp`: 全トンネルの `iifname` / `oifname` に対する TCP MSS クランプ
/// - `mapeced-mark`: `psid_offset > 0`（tc 使用）のトンネルが 1 つ以上ある場合のみ生成し、
///   該当トンネルの `oifname` のみに fwmark 下位 8 bit を付与する
/// - `mapeced-snat`: トンネルごとに `oifname` 単位で SNAT（MAP-E はポート範囲つき、固定 IP 等はポート範囲なし）
///
/// `tunnels` が空の場合は空文字列を返す（[`apply_ruleset_multi`] はテーブルを削除する）。
pub fn generate_ruleset_multi(tunnels: &[TunnelNftRule<'_>]) -> String {
    if tunnels.is_empty() {
        return String::new();
    }

    let table = TABLE_NAME;
    let mut clamp_rules = String::new();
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

        clamp_rules.push_str(&format!(
            "\t\tiifname \"{iface}\" counter tcp flags syn tcp option maxseg size set rt mtu\n\
            \t\toifname \"{iface}\" counter tcp flags syn tcp option maxseg size set rt mtu\n"
        ));

        if params.psid_offset > 0 {
            // IHL == 5（IP オプションなし・20 バイト）かつ非フラグメント（offset == 0）のみマークする。
            // 2 番目以降のフラグメントや IP オプション付きパケットを tc pedit が offset 20/24 で誤書き換えしないため。
            mark_rules.push_str(&format!(
                "\t\toifname \"{iface}\" ip hdrlength 5 ip frag-off & 0x1fff == 0 meta l4proto tcp mark set mark & 0xffffff00 | {tcp:#04x} counter\n\
                \t\toifname \"{iface}\" ip hdrlength 5 ip frag-off & 0x1fff == 0 meta l4proto udp mark set mark & 0xffffff00 | {udp:#04x} counter\n\
                \t\toifname \"{iface}\" ip hdrlength 5 ip frag-off & 0x1fff == 0 ip protocol icmp icmp type {{ echo-request }} mark set mark & 0xffffff00 | {icmp:#04x} counter\n"
            ));
        }

        // ipv4_addr が None（IP8〜IP64 アンナンバード固定 IP 等）の場合は SNAT ルールを生成しない
        if let Some(ipv4_addr) = params.ipv4_addr {
            // 固定 IP 等（ポート制限なし）では送信元ポートをできるだけ保つためポート範囲を付けない
            let snat_to = if params.is_unrestricted() {
                format!("{ipv4_addr}")
            } else {
                format!("{ipv4_addr}:{}-{}", params.port_start, params.port_end)
            };
            snat_rules.push_str(&format!(
                "\t\toifname \"{iface}\" meta l4proto {{ tcp, udp, icmp }} counter snat to {snat_to}\n"
            ));
        }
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
        \tchain {table}-clamp {{\n\
        \t\ttype filter hook forward priority mangle - 5; policy accept;\n\
        {clamp_rules}\
        \t}}\n\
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
/// `tunnels` が空の場合は `table ip mapeced` を削除する。
pub async fn apply_ruleset_multi(tunnels: &[TunnelNftRule<'_>]) -> Result<(), MapEError> {
    if tunnels.is_empty() {
        return delete_table().await;
    }
    let ruleset = generate_ruleset_multi(tunnels);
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

/// nftables と tc で共有するパケットマーク（fwmark の下位 8 ビット）
///
/// egress は nftables の `mapeced-mark` チェインで、ingress は tc の `skbedit` で付与する。
/// TCP と UDP は最下位ビットだけが異なるため、[`mark::TCP_UDP_MASK`] で両方にマッチできる。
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

    /// `tc filter add dev <iface> <direction> pref <pref> <spec...>`
    ///
    /// `spec` は数値とキーワードだけからなるフィルタ定義で、空白区切りで引数に分割する。
    fn filter(iface: &str, direction: Direction, pref: u16, spec: &str) -> Self {
        let pref_str = pref.to_string();
        let mut args: Vec<String> = [
            "filter",
            "add",
            "dev",
            iface,
            direction.as_str(),
            "pref",
            pref_str.as_str(),
        ]
        .map(String::from)
        .to_vec();
        args.extend(spec.split_whitespace().map(String::from));
        Self { args }
    }

    /// `tc -batch -` に渡す 1 行（先頭の `tc ` を含まない）
    pub fn to_batch_line(&self) -> String {
        self.args.join(" ")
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
/// R ビットを PSID の位置に置くため `a <= k` が前提（`MapRule::try_compute` で検証済み）。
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
        let a = params.psid_offset as u32;
        let k = params.psid_len as u32;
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

    /// S 空間で R ビットが占める上位 a ビットのマスク（bit15 を含む）
    ///
    /// ingress で R ビットを C 空間へコピーした後、この領域をクリアして bit15 だけを立てる。
    fn s_r_area_mask(&self) -> u32 {
        ((1 << self.a) - 1) << (self.m + self.k)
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

/// tc 設定全体を適用する（qdisc + filter + pedit）。
///
/// まず既存の `clsact` qdisc を削除する（`psid_offset == 0` のときも残存 qdisc を確実に消す）。
/// `psid_offset > 0` のときは `tc -batch -` で一括投入し、途中失敗時は `cleanup_tc` でロールバックする。
pub async fn apply_tc(params: &MapeParams, tunnel_iface: &str) -> Result<(), MapEError> {
    // 既存 qdisc を削除（存在しない場合は無視。psid_offset == 0 への変更時も残存させない）
    cleanup_tc(tunnel_iface).await;

    if params.psid_offset == 0 {
        return Ok(());
    }

    let batch = generate_tc_batch(params, tunnel_iface);
    if let Err(e) = run_cmd("tc", &["-batch", "-"], Some(batch.as_bytes())).await {
        cleanup_tc(tunnel_iface).await;
        return Err(MapEError::TcError(format!("tc -batch failed: {e}")));
    }

    Ok(())
}

/// `tc -batch -` に渡すバッチスクリプト文字列を生成する（副作用なし・テスト可能）。
pub fn generate_tc_batch(params: &MapeParams, tunnel_iface: &str) -> String {
    let cmds = generate_tc_commands(params, tunnel_iface);
    let mut batch = String::new();
    for cmd in cmds {
        batch.push_str(&cmd.to_batch_line());
        batch.push('\n');
    }
    batch
}

/// tc 設定を削除する（clsact qdisc 削除で filter も連動削除される）。
/// qdisc が存在しない場合を含め、失敗は無視する。
pub async fn cleanup_tc(tunnel_iface: &str) {
    let _ = run_cmd("tc", &["qdisc", "del", "dev", tunnel_iface, "clsact"], None).await;
}

/// tc コマンド列を生成する（副作用なし・テスト可能）。
///
/// `psid_offset == 0` の場合は空ベクタを返す。
///
/// ## 設計: マーク + ビット単位ルール（fw handle / u32 分類）
///
/// nftables でマーク付け → tc fw handle / u32 フィルタでポート変換 → チェックサム更新
/// の順で処理する。R ビット数 `a = psid_offset` に比例した固定ルール数（6a + 22）を生成する。
///
/// 各フィルタには方向ごとに昇順の明示的な `pref`（100, 101, ...）を割り当てるため、
/// **生成順と実行順が一致**し、かつ `u32` と `fw` の混在による優先度衝突も起きない。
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
/// u32 match ip protocol + IHL=5 + 非フラグメント + PSID: マーク付け (TCP=0x64, UDP=0x65, ICMP=0x69/0x79/0x89)
/// u32/fw match mark: PSID フィールドをゼロクリア
/// u32 match mark: R ビットを S 空間 bits[M+psid_len+i] → C 空間 bits[M+i] へコピー (a 個)
/// fw match mark: S 空間の R ビット領域をクリアして bit15 をセット (C 空間ポートの最上位ビット確立)
/// fw match mark: チェックサム更新
/// ```
///
/// ### オフセット
///
/// | フィールド | `pedit offset` / `u32 at` |
/// |-----------|--------------------------|
/// | TCP/UDP src port | `ip sport` |
/// | TCP/UDP dst port | `ip dport` |
/// | ICMP identifier | `offset 24` (= nexthdr+4) |
/// | ICMP error inner protocol | `offset 37` (= 20+8+9) |
/// | ICMP error inner src port | `offset 48` (= nexthdr+28) |
pub fn generate_tc_commands(params: &MapeParams, tunnel_iface: &str) -> Vec<TcCommand> {
    if params.psid_offset == 0 {
        return vec![];
    }

    let layout = PortLayout::new(params);
    let mut cmds = vec![TcCommand::add_clsact(tunnel_iface)];

    let mut egress_pref = 100u16;
    let mut egress = |spec: String| {
        cmds.push(TcCommand::filter(
            tunnel_iface,
            Direction::Egress,
            egress_pref,
            &spec,
        ));
        egress_pref += 1;
    };
    egress_tcp_udp(&layout, &mut egress);
    egress_icmp_echo_request(&layout, &mut egress);

    let mut ingress_pref = 100u16;
    let mut ingress = |spec: String| {
        cmds.push(TcCommand::filter(
            tunnel_iface,
            Direction::Ingress,
            ingress_pref,
            &spec,
        ));
        ingress_pref += 1;
    };
    ingress_tcp_udp(&layout, &mut ingress);
    ingress_icmp_echo_reply(&layout, &mut ingress);
    for (icmp_type, mark) in ICMP_ERRORS {
        ingress_icmp_error(&layout, icmp_type, mark, &mut ingress);
    }

    cmds
}

/// egress TCP/UDP: C 空間の送信元ポートを S 空間へ変換する（offset 20 = sport、実行順）
fn egress_tcp_udp(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EGRESS_TCP as TCP, EGRESS_UDP as UDP, EXACT_MASK as X, TCP_UDP_MASK as TU};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;

    let top_c_bit = l.top_c_bit();
    push(format!(
        "u32 match mark {TCP:#04x} 0x{TU:08x} match ip sport 0x0000 0x{top_c_bit:04x} \
        action pedit pedit munge offset 20 u16 set 0x0000 retain 0x8000 continue"
    ));
    for (c_bit, s_bit) in l.egress_r_bits() {
        push(format!(
            "u32 match mark {TCP:#04x} 0x{TU:08x} match ip sport 0x{c_bit:04x} 0x{c_bit:04x} \
            action pedit pedit munge offset 20 u16 set 0x{s_bit:04x} retain 0x{s_bit:04x} continue"
        ));
    }
    push(format!(
        "handle {TCP:#04x}/{TU:#04x} fw action pedit pedit munge offset 20 u16 set 0x{psid_val:04x} retain 0x{psid_mask:04x} continue"
    ));
    push(format!(
        "handle {TCP:#04x}/{X:#04x} fw action csum ip4h tcp continue"
    ));
    push(format!(
        "handle {UDP:#04x}/{X:#04x} fw action csum ip4h udp continue"
    ));
}

/// egress ICMP echo request: identifier（offset 24 = nexthdr+4）を S 空間へ変換する（実行順）
fn egress_icmp_echo_request(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EGRESS_ICMP_ECHO_REQUEST as MARK, EXACT_MASK as X};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;

    let top_c_bit = l.top_c_bit();
    push(format!(
        "u32 match mark {MARK:#04x} 0x{X:08x} match u16 0x0000 0x{top_c_bit:04x} at 24 \
        action pedit pedit munge offset 24 u16 set 0x0000 retain 0x8000 continue"
    ));
    for (c_bit, s_bit) in l.egress_r_bits() {
        push(format!(
            "u32 match mark {MARK:#04x} 0x{X:08x} match u16 0x{c_bit:04x} 0x{c_bit:04x} at 24 \
            action pedit pedit munge offset 24 u16 set 0x{s_bit:04x} retain 0x{s_bit:04x} continue"
        ));
    }
    push(format!(
        "u32 match mark {MARK:#04x} 0x{X:08x} action pedit pedit munge offset 24 u16 set 0x{psid_val:04x} retain 0x{psid_mask:04x} pipe action csum ip4h icmp continue"
    ));
}

/// ingress TCP/UDP: S 空間の宛先ポートを C 空間へ変換する（offset 22 = dport、実行順）
fn ingress_tcp_udp(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EXACT_MASK as X, INGRESS_TCP as TCP, INGRESS_UDP as UDP, TCP_UDP_MASK as TU};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;
    let r_area = l.s_r_area_mask();

    for (proto, mark) in [(6, TCP), (17, UDP)] {
        push(format!(
            "u32 match ip protocol {proto} 0xff match ip ihl 0x5 0xf match u16 0 1fff at 6 \
            match ip dport 0x{psid_val:04x} 0x{psid_mask:04x} action skbedit mark {mark:#04x}/{X:#04x} continue"
        ));
    }
    push(format!(
        "u32 match mark {TCP:#04x} 0x{TU:08x} action pedit pedit munge offset 22 u16 set 0 retain 0x{psid_mask:04x} continue"
    ));
    for (c_bit, s_bit) in l.ingress_r_bits() {
        push(format!(
            "u32 match mark {TCP:#04x} 0x{TU:08x} match ip dport 0x{s_bit:04x} 0x{s_bit:04x} \
            action pedit pedit munge offset 22 u16 set 0x{c_bit:04x} retain 0x{c_bit:04x} continue"
        ));
    }
    push(format!(
        "handle {TCP:#04x}/{TU:#04x} fw action pedit pedit munge offset 22 u16 set 0x8000 retain 0x{r_area:04x} continue"
    ));
    push(format!(
        "handle {TCP:#04x}/{X:#04x} fw action csum ip4h tcp continue"
    ));
    push(format!(
        "handle {UDP:#04x}/{X:#04x} fw action csum ip4h udp continue"
    ));
}

/// ingress ICMP echo reply: identifier（offset 24 = nexthdr+4）を C 空間へ変換する（実行順）
fn ingress_icmp_echo_reply(l: &PortLayout, push: &mut impl FnMut(String)) {
    use mark::{EXACT_MASK as X, INGRESS_ICMP_ECHO_REPLY as MARK};
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;
    let r_area = l.s_r_area_mask();

    push(format!(
        "u32 match ip protocol 1 0xff match ip icmp_type 0 0xff match ip ihl 0x5 0xf match u16 0 1fff at 6 \
        match u16 0x{psid_val:04x} 0x{psid_mask:04x} at 24 action skbedit mark {MARK:#04x}/{X:#04x} continue"
    ));
    push(format!(
        "u32 match mark {MARK:#04x} 0x{X:08x} action pedit pedit munge offset 24 u16 set 0 retain 0x{psid_mask:04x} continue"
    ));
    for (c_bit, s_bit) in l.ingress_r_bits() {
        push(format!(
            "u32 match mark {MARK:#04x} 0x{X:08x} match u16 0x{s_bit:04x} 0x{s_bit:04x} at 24 \
            action pedit pedit munge offset 24 u16 set 0x{c_bit:04x} retain 0x{c_bit:04x} continue"
        ));
    }
    push(format!(
        "handle {MARK:#04x}/{X:#04x} fw action pedit pedit munge offset 24 u16 set 0x8000 retain 0x{r_area:04x} pipe action csum ip4h icmp continue"
    ));
}

/// ingress ICMP エラー: 埋め込まれた元 TCP/UDP パケットの送信元ポート（offset 48 = nexthdr+28）を
/// C 空間へ変換する（実行順）
fn ingress_icmp_error(l: &PortLayout, icmp_type: u8, mark: u32, push: &mut impl FnMut(String)) {
    use mark::EXACT_MASK as X;
    let PortLayout {
        psid_val,
        psid_mask,
        ..
    } = *l;
    let r_area = l.s_r_area_mask();

    // 内包 IPv4 のプロトコル（offset 28 + 9 = 37）が TCP (6) または UDP (17) かつ
    // 非フラグメント（offset 28 + 6 = 34）のパケットのみマークする
    for inner_proto in [6u8, 17u8] {
        push(format!(
            "u32 match ip protocol 1 0xff match ip icmp_type {icmp_type} 0xff \
            match ip ihl 0x5 0xf match ip ihl 0x5 0xf at 28 \
            match u16 0 1fff at 6 match u16 0 1fff at 34 \
            match u8 {inner_proto} 0xff at 37 \
            match u16 0x{psid_val:04x} 0x{psid_mask:04x} at 48 \
            action skbedit mark {mark:#04x}/{X:#04x} continue"
        ));
    }
    push(format!(
        "handle {mark:#04x}/{X:#04x} fw action pedit pedit munge offset 48 u16 set 0 retain 0x{psid_mask:04x} continue"
    ));
    for (c_bit, s_bit) in l.ingress_r_bits() {
        push(format!(
            "u32 match mark {mark:#04x} 0x{X:08x} match u16 0x{s_bit:04x} 0x{s_bit:04x} at 48 \
            action pedit pedit munge offset 48 u16 set 0x{c_bit:04x} retain 0x{c_bit:04x} continue"
        ));
    }
    push(format!(
        "handle {mark:#04x}/{X:#04x} fw action pedit pedit munge offset 48 u16 set 0x8000 retain 0x{r_area:04x} pipe action csum ip4h and icmp continue"
    ));
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::map::rule::MapeParams;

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

        MapeParams {
            ipv4_addr: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ce_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            br_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            psid_offset: 4,
            psid_len: 8,
            psid,
            port_start,
            port_end,
        }
    }

    fn make_psid_offset_zero_params() -> MapeParams {
        MapeParams {
            ipv4_addr: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ce_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            br_ipv6_addr: Ipv6Addr::UNSPECIFIED,
            psid_offset: 0,
            psid_len: 8,
            psid: 5,
            port_start: 1280,
            port_end: 1535,
        }
    }

    // ─── nftables テスト ────────────────────────────────────────────────────

    #[test]
    fn test_generate_ruleset_v6plus() {
        let params = make_v6plus_params(5, 1);
        let ruleset = generate_ruleset(&params, "ip6tnl0");

        // 単一トランザクションで原子置換するヘッダーが先頭にあること
        assert!(
            ruleset.starts_with("table ip mapeced\nflush table ip mapeced\ntable ip mapeced {\n"),
            "ruleset = {ruleset}"
        );
        // テーブル名・チェーン・フックが含まれること
        assert!(ruleset.contains("chain mapeced-clamp"));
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
    fn test_generate_ruleset_fixed_ip_has_no_port_range_or_mark_chain() {
        let params = MapeParams::fixed_ip(
            "2001:db8:1:2300::".parse().unwrap(),
            56,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
            "2001:db8:ffff::65".parse().unwrap(),
            0x0012_3456_789a_bc00,
        )
        .unwrap();
        let ruleset = generate_ruleset(&params, "ip6tnl0");
        assert!(
            ruleset.contains("snat to 203.0.113.10\n"),
            "ruleset:\n{ruleset}"
        );
        assert!(
            !ruleset.contains("mapeced-mark"),
            "fixed_ip should not generate mapeced-mark chain:\n{ruleset}"
        );
        assert!(generate_tc_commands(&params, "ip6tnl0").is_empty());

        // アンナンバード固定 IP（/29〜/26）は SNAT チェインも生成せず MSS クランプのみ
        let unnumbered = MapeParams::fixed_ip(
            "2001:db8:1:2300::".parse().unwrap(),
            56,
            None,
            "2001:db8:ffff::65".parse().unwrap(),
            0x0012_3456_789a_bc00,
        )
        .unwrap();
        let ruleset_un = generate_ruleset(&unnumbered, "fixip0");
        assert!(ruleset_un.contains("chain mapeced-clamp"));
        assert!(!ruleset_un.contains("mapeced-snat"));
        assert!(!ruleset_un.contains("mapeced-mark"));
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

        // 両トンネルとも MSS clamp と SNAT がある
        assert!(ruleset.contains("iifname \"mape0\" counter tcp flags syn"));
        assert!(ruleset.contains("oifname \"mape0\" counter tcp flags syn"));
        assert!(ruleset.contains("iifname \"fixip0\" counter tcp flags syn"));
        assert!(ruleset.contains("oifname \"fixip0\" counter tcp flags syn"));
        assert!(ruleset.contains("oifname \"mape0\" meta l4proto { tcp, udp, icmp } counter snat to 192.0.2.1:32784-33023\n"));
        assert!(ruleset.contains(
            "oifname \"fixip0\" meta l4proto { tcp, udp, icmp } counter snat to 203.0.113.10\n"
        ));

        // mapeced-mark は mape0 にのみ生成され、fixip0 には生成されない
        assert!(ruleset.contains("chain mapeced-mark"));
        assert!(ruleset.contains("oifname \"mape0\" ip hdrlength 5"));
        assert!(!ruleset.contains("oifname \"fixip0\" ip hdrlength 5"));

        // 空の場合は空文字列
        assert!(generate_ruleset_multi(&[]).is_empty());
    }

    // ─── tc テスト ─────────────────────────────────────────────────────
    //
    // v6プラス固定値: psid_offset=4, psid_len=8, M=4
    //   psid_val  = psid << 4
    //   psid_mask = 0x0ff0
    //   top_c_bit = 0x0080  (bit7, C 空間最上位 R ビット)
    //
    // ルール数の公式: 6a + 22  (a = psid_offset, qdisc 1 個含む)
    // a=4 → 46 ルール（qdisc 1 + egress TCP/UDP 7 + egress ICMP echo req 5
    //                 + ingress TCP/UDP 10 + ingress ICMP echo reply 7
    //                 + ingress ICMP type3 8 + ingress ICMP type11 8）
    //
    // インデックス早見表（psid=5, v6plus、昇順 pref = 実行順）:
    //   [0]  qdisc clsact
    //   --- egress TCP/UDP (pref 100..=106) ---
    //   [1]  R-bit top: ip sport 0x0000/0x0080 → bit15 クリア
    //   [2]  R-bit j=0: ip sport 0x0010 → 0x1000
    //   [3]  R-bit j=1: ip sport 0x0020 → 0x2000
    //   [4]  R-bit j=2: ip sport 0x0040 → 0x4000
    //   [5]  PSID 挿入 fw 0x54/0xfe
    //   [6]  TCP csum fw 0x54/0xff
    //   [7]  UDP csum fw 0x55/0xff
    //   --- egress ICMP echo request (mark 0x59, pref 107..=111) ---
    //   [8]  R-bit top: u16 0x0000/0x0080 → bit15 クリア at 24
    //   [9]  R-bit j=0: u16 0x0010 → 0x1000 at 24
    //   [10] R-bit j=1: u16 0x0020 → 0x2000 at 24
    //   [11] R-bit j=2: u16 0x0040 → 0x4000 at 24
    //   [12] PSID 挿入 + csum: match mark 0x59, offset 24
    //   --- ingress TCP/UDP (pref 100..=109) ---
    //   [13] TCP マーク: protocol 6 + IHL=5 + 非フラグメント + PSID match → skbedit 0x64
    //   [14] UDP マーク: protocol 17 + IHL=5 + 非フラグメント + PSID match → skbedit 0x65
    //   [15] PSID クリア: offset 22, set 0 retain 0x0ff0
    //   [16] R-bit j=3: ip dport 0x8000 → 0x0080
    //   [17] R-bit j=2: ip dport 0x4000 → 0x0040
    //   [18] R-bit j=1: ip dport 0x2000 → 0x0020
    //   [19] R-bit j=0: ip dport 0x1000 → 0x0010
    //   [20] bit15 セット fw 0x64/0xfe (offset 22 set 0x8000 retain 0xf000)
    //   [21] TCP csum fw 0x64/0xff
    //   [22] UDP csum fw 0x65/0xff
    //   --- ingress ICMP echo reply (mark 0x69, pref 110..=116) ---
    //   [23] echo reply マーク: icmp_type 0 + PSID match → skbedit 0x69
    //   [24] PSID クリア: offset 24, set 0 retain 0x0ff0
    //   [25..=28] R-bit j=3..0 at 24
    //   [29] bit15 セット + csum fw 0x69/0xff (offset 24)
    //   --- ingress ICMP dest unreachable (type 3, mark 0x79, pref 117..=124) ---
    //   [30] type 3 内包 TCP マーク → skbedit 0x79
    //   [31] type 3 内包 UDP マーク → skbedit 0x79
    //   [32] PSID クリア fw 0x79/0xff (offset 48)
    //   [33..=36] R-bit j=3..0 at 48
    //   [37] bit15 セット + csum fw 0x79/0xff (offset 48)
    //   --- ingress ICMP time exceeded (type 11, mark 0x89, pref 125..=132) ---
    //   [38] type 11 内包 TCP マーク → skbedit 0x89
    //   [39] type 11 内包 UDP マーク → skbedit 0x89
    //   [40] PSID クリア fw 0x89/0xff (offset 48)
    //   [41..=44] R-bit j=3..0 at 48
    //   [45] bit15 セット + csum fw 0x89/0xff (offset 48)

    #[test]
    fn test_generate_tc_commands_psid_offset_zero_returns_empty() {
        let params = make_psid_offset_zero_params();
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        assert!(cmds.is_empty());
        assert!(generate_tc_batch(&params, "ip6tnl0").is_empty());
    }

    #[test]
    fn test_generate_tc_commands_v6plus_qdisc() {
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        assert!(
            cmds[0]
                .to_string()
                .contains("tc qdisc add dev ip6tnl0 clsact")
        );
    }

    #[test]
    fn test_generate_tc_commands_v6plus_rule_count() {
        // a=4 → 6*4+22 = 46
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        assert_eq!(cmds.len(), 46, "cmd count = {}", cmds.len());
    }

    #[test]
    fn test_generate_tc_commands_a_min_does_not_change_count() {
        // a_min は tc ルール数に影響しない（nftables 側で制御）
        let params = make_v6plus_params(5, 2);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        assert_eq!(cmds.len(), 46, "cmd count = {}", cmds.len());
    }

    #[test]
    fn test_generate_tc_commands_explicit_ascending_prefs() {
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");

        let mut last_egress_pref = 0u16;
        let mut last_ingress_pref = 0u16;
        for cmd in &cmds[1..] {
            let args = cmd.args();
            assert_eq!(args[5], "pref", "missing explicit pref: {cmd}");
            let pref: u16 = args[6].parse().expect("pref must be u16");
            match args[4].as_str() {
                "egress" => {
                    assert!(
                        pref > last_egress_pref,
                        "egress pref not strictly ascending: {pref} <= {last_egress_pref}"
                    );
                    last_egress_pref = pref;
                }
                "ingress" => {
                    assert!(
                        pref > last_ingress_pref,
                        "ingress pref not strictly ascending: {pref} <= {last_ingress_pref}"
                    );
                    last_ingress_pref = pref;
                }
                dir => panic!("unexpected direction: {dir}"),
            }
        }
    }

    #[test]
    fn test_generate_tc_batch_format() {
        let params = make_v6plus_params(5, 1);
        let batch = generate_tc_batch(&params, "ip6tnl0");
        let lines: Vec<&str> = batch.lines().collect();
        assert_eq!(lines.len(), 46);
        assert_eq!(lines[0], "qdisc add dev ip6tnl0 clsact");
        assert!(lines[1].starts_with("filter add dev ip6tnl0 egress pref 100 "));
        assert!(!lines.iter().any(|l| l.starts_with("tc ")));
    }

    // ── egress TCP/UDP ────────────────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_egress_tcp_mark() {
        // [6]: egress TCP チェックサム更新 (fw handle 0x54/0xff)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[6].to_string();
        assert!(cmd.contains("egress"), "cmd = {cmd}");
        assert!(cmd.contains("handle 0x54/0xff fw"), "cmd = {cmd}");
        assert!(cmd.contains("csum ip4h tcp"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_egress_rbit_i0() {
        // [2]: egress R-bit j=0 — C 空間 bit4(0x0010) → S 空間 bit12(0x1000)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[2].to_string();
        assert!(cmd.contains("match mark 0x54 0x000000fe"), "cmd = {cmd}");
        assert!(cmd.contains("match ip sport 0x0010 0x0010"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 20 u16 set 0x1000 retain 0x1000"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_egress_rbit_top() {
        // [1]: egress 最上位 R ビット — bit7=0 のとき bit15 をクリア
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[1].to_string();
        assert!(cmd.contains("match mark 0x54 0x000000fe"), "cmd = {cmd}");
        assert!(cmd.contains("match ip sport 0x0000 0x0080"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 20 u16 set 0x0000 retain 0x8000"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_egress_psid_insert() {
        // [5]: egress PSID 挿入 (fw handle 0x54/0xfe, TCP + UDP 共通)
        // psid=5, M=4 → psid_val=0x0050, psid_mask=0x0ff0
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[5].to_string();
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
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        assert!(
            cmds[5]
                .to_string()
                .contains("pedit munge offset 20 u16 set 0x0000 retain 0x0ff0"),
            "cmd = {}",
            cmds[5]
        );
    }

    // ── ingress TCP/UDP ───────────────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_ingress_tcp_mark() {
        // [13]: ingress TCP マーク付け (protocol 6, IHL=5, 非フラグメント, PSID match in dport)
        // psid=5, M=4 → psid_val=0x0050, psid_mask=0x0ff0
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[13].to_string();
        assert!(cmd.contains("ingress"), "cmd = {cmd}");
        assert!(cmd.contains("match ip protocol 6 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("match ip ihl 0x5 0xf"), "cmd = {cmd}");
        assert!(cmd.contains("match u16 0 1fff at 6"), "cmd = {cmd}");
        assert!(cmd.contains("0x0050 0x0ff0"), "cmd = {cmd}");
        assert!(cmd.contains("skbedit mark 0x64/0xff"), "cmd = {cmd}");

        // [14]: UDP も同様に IHL=5 と非フラグメントを確認
        let udp_cmd = cmds[14].to_string();
        assert!(
            udp_cmd.contains("match ip protocol 17 0xff"),
            "cmd = {udp_cmd}"
        );
        assert!(udp_cmd.contains("match ip ihl 0x5 0xf"), "cmd = {udp_cmd}");
        assert!(udp_cmd.contains("match u16 0 1fff at 6"), "cmd = {udp_cmd}");
        assert!(
            udp_cmd.contains("skbedit mark 0x65/0xff"),
            "cmd = {udp_cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_ingress_clear_r_area() {
        // [20]: ingress bit15 セット (fw handle 0x64/0xfe, ip dport set 0x8000 retain 0xf000 = R ビット領域)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[20].to_string();
        assert!(cmd.contains("handle 0x64/0xfe fw"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 22 u16 set 0x8000 retain 0xf000"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_ingress_rbit_i0() {
        // [19]: ingress R-bit j=0 — S 空間 bit12(0x1000) → C 空間 bit4(0x0010)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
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
        // [20]: ingress bit15 セット (fw handle 0x64/0xfe, retain 0xf000 = R ビット領域)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[20].to_string();
        assert!(cmd.contains("handle 0x64/0xfe fw"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 22 u16 set 0x8000 retain 0xf000"),
            "cmd = {cmd}"
        );
    }

    // ── egress ICMP echo request ──────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_icmp_echo_req_mark() {
        // [12]: egress ICMP echo request PSID 挿入 (match mark 0x59, offset 24)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[12].to_string();
        assert!(cmd.contains("egress"), "cmd = {cmd}");
        assert!(cmd.contains("match mark 0x59 0x000000ff"), "cmd = {cmd}");
        assert!(cmd.contains("pedit munge offset 24 u16 set"), "cmd = {cmd}");
        assert!(cmd.contains("csum ip4h icmp"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_icmp_echo_req_psid_insert() {
        // [12]: egress ICMP echo request PSID 挿入 + csum (offset 24)
        // psid=5, M=4 → psid_val=0x0050, psid_mask=0x0ff0
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[12].to_string();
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
        // [23]: ingress ICMP echo reply マーク付け (icmp_type 0, PSID match at offset 24)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[23].to_string();
        assert!(cmd.contains("ingress"), "cmd = {cmd}");
        assert!(cmd.contains("match ip protocol 1 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("match ip icmp_type 0 0xff"), "cmd = {cmd}");
        assert!(cmd.contains("0x0050 0x0ff0 at 24"), "cmd = {cmd}");
        assert!(cmd.contains("skbedit mark 0x69/0xff"), "cmd = {cmd}");
    }

    #[test]
    fn test_generate_tc_commands_icmp_echo_reply_set_bit15() {
        // [29]: ingress ICMP echo reply bit15 セット + csum (fw handle 0x69/0xff, offset 24)
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[29].to_string();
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
        // [30], [31]: ingress ICMP dest unreachable (type 3) 内包 TCP/UDP マーク付け
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let tcp_cmd = cmds[30].to_string();
        let udp_cmd = cmds[31].to_string();

        for (cmd, proto) in [(&tcp_cmd, 6u8), (&udp_cmd, 17u8)] {
            assert!(cmd.contains("match ip icmp_type 3 0xff"), "cmd = {cmd}");
            assert!(
                cmd.contains(&format!("match u8 {proto} 0xff at 37")),
                "cmd = {cmd}"
            );
            assert!(cmd.contains("match u16 0 1fff at 34"), "cmd = {cmd}");
            assert!(cmd.contains("match u16 0x0050 0x0ff0 at 48"), "cmd = {cmd}");
            assert!(cmd.contains("skbedit mark 0x79/0xff"), "cmd = {cmd}");
        }
    }

    #[test]
    fn test_generate_tc_commands_icmp_dest_unreach_rbit_i0() {
        // [36]: ingress ICMP type 3 R-bit j=0 — S 空間 bit12 → C 空間 bit4, offset 48
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        let cmd = cmds[36].to_string();
        assert!(cmd.contains("match mark 0x79 0x000000ff"), "cmd = {cmd}");
        assert!(cmd.contains("match u16 0x1000 0x1000 at 48"), "cmd = {cmd}");
        assert!(
            cmd.contains("pedit munge offset 48 u16 set 0x0010 retain 0x0010"),
            "cmd = {cmd}"
        );
    }

    #[test]
    fn test_generate_tc_commands_icmp_time_exceeded_mark() {
        // [38], [39]: ingress ICMP time exceeded (type 11) 内包 TCP/UDP マーク付け
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        for (idx, proto) in [(38, 6u8), (39, 17u8)] {
            let cmd = cmds[idx].to_string();
            assert!(cmd.contains("match ip icmp_type 11 0xff"), "cmd = {cmd}");
            assert!(
                cmd.contains(&format!("match u8 {proto} 0xff at 37")),
                "cmd = {cmd}"
            );
            assert!(cmd.contains("match u16 0x0050 0x0ff0 at 48"), "cmd = {cmd}");
            assert!(cmd.contains("skbedit mark 0x89/0xff"), "cmd = {cmd}");
        }
    }

    #[test]
    fn test_generate_tc_commands_offset48_uses_u16_not_sport_dport() {
        let params = make_v6plus_params(5, 1);
        for cmd in generate_tc_commands(&params, "ip6tnl0") {
            let s = cmd.to_string();
            if s.contains("at 48") {
                assert!(!s.contains("match ip sport"), "cmd = {s}");
                assert!(!s.contains("match ip dport"), "cmd = {s}");
                assert!(s.contains("match u16 "), "cmd = {s}");
            }
        }
    }

    #[test]
    fn test_generate_tc_commands_marks_have_consumers() {
        // skbedit で付けたマークごとに、それを処理する fw / u32 match mark フィルタがあること
        let params = make_v6plus_params(5, 1);
        let cmds: Vec<String> = generate_tc_commands(&params, "ip6tnl0")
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
    fn test_generate_tc_commands_ingress_clears_whole_r_area() {
        // psid_offset=6（OCN バーチャルコネクト）では S 空間の R ビットは上位 6 ビット
        let mut params = make_v6plus_params(5, 1);
        params.psid_offset = 6;
        params.psid_len = 6;
        let cmds: Vec<String> = generate_tc_commands(&params, "ip6tnl0")
            .iter()
            .map(ToString::to_string)
            .collect();
        for off in [22, 24, 48] {
            let set_bit15 = format!("offset {off} u16 set 0x8000 retain 0xfc00");
            assert!(
                cmds.iter().any(|c| c.contains(&set_bit15)),
                "missing `{set_bit15}`"
            );
        }
        assert!(!cmds.iter().any(|c| c.contains("retain 0xf000")));
    }

    #[test]
    fn test_tc_port_round_trip_v6plus_and_ocn() {
        // PortLayout の egress → ingress 変換が全 (R, m) で全単射往復できることを検証
        for (a, k, psid) in [(4u8, 8u8, 0xab_u16), (6, 6, 0x2a), (4, 6, 0x15)] {
            let m = 16 - a - k;
            let params = MapeParams {
                ipv4_addr: Some(Ipv4Addr::new(192, 0, 2, 1)),
                ce_ipv6_addr: Ipv6Addr::UNSPECIFIED,
                br_ipv6_addr: Ipv6Addr::UNSPECIFIED,
                psid_offset: a,
                psid_len: k,
                psid,
                port_start: 0,
                port_end: 0,
            };
            let l = PortLayout::new(&params);
            for r in 1u16..(1u16 << a) {
                for suffix in 0u16..(1u16 << m) {
                    let c_port: u16 = 0x8000 | (r << m) | suffix;
                    // Egress (昇順 pref の実行順):
                    let mut s_port = c_port;
                    if (s_port & (l.top_c_bit() as u16)) == 0 {
                        s_port &= !0x8000;
                    }
                    for (c_bit, s_bit) in l.egress_r_bits() {
                        if (s_port & (c_bit as u16)) != 0 {
                            s_port |= s_bit as u16;
                        }
                    }
                    s_port = (s_port & !(l.psid_mask as u16)) | (l.psid_val as u16);

                    let expected_s: u16 = (r << (k + m)) | (psid << m) | suffix;
                    assert_eq!(
                        s_port, expected_s,
                        "egress mismatch for a={a} k={k} r={r} m={suffix}"
                    );

                    // Ingress (昇順 pref の実行順):
                    let mut back = s_port;
                    assert_eq!(back & (l.psid_mask as u16), l.psid_val as u16);
                    back &= !(l.psid_mask as u16);
                    for (c_bit, s_bit) in l.ingress_r_bits() {
                        if (back & (s_bit as u16)) != 0 {
                            back |= c_bit as u16;
                        }
                    }
                    back = (back & !(l.s_r_area_mask() as u16)) | 0x8000;
                    assert_eq!(
                        back, c_port,
                        "ingress mismatch for a={a} k={k} r={r} m={suffix}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_tc_command_keeps_iface_as_single_arg() {
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        assert_eq!(cmds[0].args(), ["qdisc", "add", "dev", "ip6tnl0", "clsact"]);
        assert_eq!(
            &cmds[1].args()[..7],
            ["filter", "add", "dev", "ip6tnl0", "egress", "pref", "100"]
        );
        assert_eq!(cmds[0].to_string(), "tc qdisc add dev ip6tnl0 clsact");
    }

    #[test]
    fn test_generate_ruleset_uses_shared_marks() {
        let ruleset = generate_ruleset(&make_v6plus_params(5, 1), "ip6tnl0");
        assert!(ruleset.contains("meta l4proto tcp mark set mark & 0xffffff00 | 0x54 counter"));
        assert!(ruleset.contains("meta l4proto udp mark set mark & 0xffffff00 | 0x55 counter"));
        assert!(ruleset.contains("mark set mark & 0xffffff00 | 0x59 counter"));
    }

    // ── PSID 埋め込み確認 ────────────────────────────────────────────────────

    #[test]
    fn test_generate_tc_commands_includes_ce_ipv4() {
        let params = make_v6plus_params(5, 1);
        let cmds = generate_tc_commands(&params, "ip6tnl0");
        // egress PSID 挿入ルールに psid_val (0x0050) が含まれること
        assert!(cmds[5].to_string().contains("0x0050"), "cmd = {}", cmds[5]);
        // ingress TCP マーク付けルールに psid_val (0x0050) が含まれること
        assert!(
            cmds[13].to_string().contains("0x0050"),
            "cmd = {}",
            cmds[13]
        );
    }
}
