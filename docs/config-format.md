# 設定ファイル仕様

## ファイルパス

デフォルト: `/etc/mapeced/config.toml`

起動時に `--config <path>` オプションで変更できる。

---

## 完全なサンプル（MAP-E + 複数固定 IP 併用）

```toml
# ── WAN 共通設定 ──────────────────────────────────────────────────────────

# WAN 側インターフェース名（必須）
upstream_interface = "eth0"

# WAN インターフェースからの IPv6 プレフィックス取得方式（デフォルト: "auto"）
# "auto"      : DHCPv6-PD（IA_PD）を優先し、無ければ RA（NDisc）へフォールバック
# "dhcpv6_pd" : DHCPv6-PD（IA_PD）のみ使用
# "ra"        : RA（Router Advertisement / NDisc）のみ使用
# prefix_source = "auto"

# 監視対象 IPv6 プレフィックスの絞り込み CIDR（1〜64 bit、ホストビットは 0）
# NGN 閉域網プレフィックス等が同時に広告される環境（特に固定 IP モード）で対象を限定する
# prefix_filter = "240b:250::/31"

# ── MAP-E トンネル（[mape]）───────────────────────────────────────────────

[mape]
tunnel_interface     = "mape0"
static_rule          = true
ce_calc              = "draft"
p_exclude_max        = 1023
tunnel_mtu           = 1460
# map_rules_cache_file = "/var/lib/mapeced/rules.cache"

# ── 固定 IP トンネル（[[fixed_ip]]、0 本以上・[mape] と併用可能）──────────

[[fixed_ip]]
tunnel_interface = "fixip0"
ipv4_addr        = "203.0.113.10"
br_addr          = "2404:9200:225:100::65"
interface_id     = "::12:3456:789a:bc00"
tunnel_mtu       = 1460
```

---

## フィールド一覧

### トップレベル

| キー                 | 型     | 必須     | デフォルト           | 説明                                                                                                         |
| -------------------- | ------ | -------- | -------------------- | ------------------------------------------------------------------------------------------------------------ |
| `upstream_interface` | string | **はい** | なし                 | WAN 側インターフェース名。最大 15 文字、使用可能文字: 英数字・`-`・`_`・`.`                                  |
| `prefix_source`      | string | いいえ   | `"auto"`             | WAN からの IPv6 プレフィックス取得方式。`"auto"` / `"dhcpv6_pd"` / `"ra"`                                    |
| `prefix_filter`      | string | いいえ   | なし（絞り込みなし） | 監視対象プレフィックスの絞り込み CIDR（1〜64 bit、ホストビットは 0、グローバルユニキャスト）                 |
| `mape`               | table  | いいえ   | なし                 | MAP-E トンネル設定（下記）。`[[fixed_ip]]` と同時指定可能                                                    |
| `fixed_ip`           | array  | いいえ   | `[]`                 | 固定 IP トンネル設定の配列（下記）。任意の複数本を指定可能                                                   |
| `dslite`             | table  | いいえ   | なし                 | DS-Lite（RFC 6333 / RFC 6334）トンネル設定（下記）。単独でも `[mape]`・`[[fixed_ip]]` とも併用可能          |

最低 1 本以上のトンネル（`[mape]`・1 件以上の `[[fixed_ip]]`・`[dslite]` のいずれか）が必須。

### `[mape]` セクション

| キー                   | 型      | 必須     | デフォルト               | 説明                                                                                         |
| ---------------------- | ------- | -------- | ------------------------ | -------------------------------------------------------------------------------------------- |
| `tunnel_interface`     | string  | **はい** | なし                     | ip6tnl トンネルインターフェース名（全インターフェース間で一意）                              |
| `tunnel_mtu`           | integer | いいえ   | なし（システム依存）     | トンネル MTU（バイト、1280〜65535）                                                          |
| `static_rule`          | bool    | いいえ   | `false`                  | `true` で `assets/static_rules.json` を使用、`false` で DHCPv6 キャプチャを使用              |
| `ce_calc`              | string  | いいえ   | `"rfc7597"`              | CE IPv6 計算方式（`"rfc7597"` または `"draft"`）                                             |
| `p_exclude_max`        | integer | いいえ   | `1023`                   | 除外ポート上限値（[ポート割り当て](mape-port-allocation.md)）                                |
| `map_rules_cache_file` | string  | いいえ   | なし（キャッシュしない） | DHCPv6 モード時の MAP ルールキャッシュファイルパス（systemd では `/var/lib/mapeced/` 配下）  |

### `[[fixed_ip]]` セクション

| キー               | 型      | 必須     | デフォルト           | 説明                                                                                         |
| ------------------ | ------- | -------- | -------------------- | -------------------------------------------------------------------------------------------- |
| `tunnel_interface` | string  | **はい** | なし                 | ip6tnl トンネルインターフェース名（全インターフェース間で一意）                              |
| `tunnel_mtu`       | integer | いいえ   | なし（システム依存） | トンネル MTU（バイト、1280〜65535）                                                          |
| `ipv4_addr`        | string  | いいえ   | なし（アンナンバード） | IP1（`/32`）契約向けの固定 IPv4 アドレス（指定時はトンネル付与 + SNAT、重複不可）。IP8（`/29`）〜 IP64（`/26`）を LAN 側へ直接ルーティングする場合は省略する |
| `br_addr`          | string  | **はい** | なし                 | 固定 IP サービスの BR の IPv6 アドレス                                                       |
| `interface_id`     | string  | **はい** | なし                 | インターフェース ID（上位 64 bit は 0、`[[fixed_ip]]` 間で重複不可）                         |

CE の IPv6 アドレスは、委任プレフィックスの先頭 `/64` と `interface_id` を組み合わせたものになる。
ポート制限はなく、SNAT・TCP MSS クランプは利用者の `nftables`（[contrib/nftables-example.conf](../contrib/nftables-example.conf)）に委ねるため、`mapeced` は固定 IP トンネルに対して `nftables` / `tc` ルールを生成しない。

- **IP1（`/32`）契約**: `ipv4_addr` を指定するとトンネルに `/32` を付与する。LAN 側を NAT する場合は利用者側 `nftables` で `oifname "fixip0" masquerade`（または `snat to <ipv4_addr>`）を設定する。
- **IP8（`/29`）〜 IP64（`/26`）契約**: `ipv4_addr` を省略するとアンナンバードトンネルとして作成する。グローバル IPv4 サブネットの LAN 側割り当てと経路は `systemd-networkd` で構成する。

### `[dslite]` セクション

| キー                         | 型      | 必須     | デフォルト           | 説明                                                                                         |
| ---------------------------- | ------- | -------- | -------------------- | -------------------------------------------------------------------------------------------- |
| `tunnel_interface`           | string  | **はい** | なし                 | ip6tnl トンネルインターフェース名（全インターフェース間で一意）                              |
| `tunnel_mtu`                 | integer | いいえ   | なし（システム依存） | トンネル MTU（バイト、1280〜65535）                                                          |
| `aftr`                       | string  | いいえ   | なし（DHCPv6）       | AFTR の FQDN（例: `"gw.transix.jp"`、`"dgw.xpass.jp"`、`"dslite.v6connect.net"`）または IPv6 アドレス。省略時は DHCPv6 `OPTION_AFTR_NAME`（RFC 6334）から取得 |
| `b4_ipv4_addr`               | string  | いいえ   | `"192.0.0.2"`        | B4 トンネルインターフェースに付与する IPv4 アドレス（RFC 6333）                              |
| `aftr_resolve_interval_secs` | integer | いいえ   | `300`                | AFTR FQDN を定期再解決する間隔（秒、10〜86400）                                              |

DS-Lite ではトンネル `local` に WAN の既存グローバル IPv6 アドレスをそのまま使用する（WAN への `/128` 付与・削除は行わない）。`[mape]` / `[[fixed_ip]]` 用に `mapeced` が WAN へ付与する CE IPv6 アドレスは `local` の候補から除外する。ポート制限がないため `mapeced` は `nftables` / `tc` ルールを生成せず、経路設定は `systemd-networkd`（`KeepConfiguration=yes` + `[Route]`）、TCP MSS クランプは利用者の `nftables` で構成する。NAPT は AFTR 側で行われるため、B4 での LAN 側 NAT は不要である。

`aftr` を省略して DHCPv6 から取得する場合、RFC 6334 によりサーバーはクライアントが要求（ORO）した場合にのみ `OPTION_AFTR_NAME` を返すため、WAN 側 `.network` の `[DHCPv6]` に `RequestOptions=64` を追加する。

```ini
[DHCPv6]
RequestOptions=64
```

---

## バリデーション

- `upstream_interface` および全トンネルの `tunnel_interface` は 1〜15 文字（ASCII 英数字・`-`・`_`・`.`、`.` / `..` 不可）かつすべて一意であること
- `[[fixed_ip]]` 間で `interface_id` および `ipv4_addr` が重複していないこと
- ランタイムでも全トンネル間で CE IPv6 アドレスの衝突がないことを検証し、衝突時は該当トンネルをスキップしてエラーログを出力する
- 未知のキーが指定された場合はエラーになる（全セクション共通）

---

## systemd-networkd による経路設定（必須）

mapeced はルーティングテーブルに一切関与しないため、各トンネルの経路は `systemd-networkd` で設定する。

### 単一トンネル（`mape0` のみ）

`/etc/systemd/network/30-mape0.network`:

```ini
[Match]
Name=mape0

[Network]
KeepConfiguration=yes
LinkLocalAddressing=no

[Route]
Destination=0.0.0.0/0

[Link]
ActivationPolicy=manual
RequiredForOnline=no
```

### 複数トンネル（`mape0` + `fixip0`、ポリシールーティング）

`/etc/systemd/network/30-fixip0.network`（経路表 101）:

```ini
[Match]
Name=fixip0

[Network]
KeepConfiguration=yes
LinkLocalAddressing=no

[Route]
Destination=0.0.0.0/0
Table=101

[Link]
ActivationPolicy=manual
RequiredForOnline=no
```

LAN 側 `.network` に `[RoutingPolicyRule]`（`From=<サブネット>` + `Table=101` や `FirewallMark=0x100/0x100`）を設定することで、サブネットや fwmark ごとに出口トンネルを切り替えられる（mapeced の `mapeced-mark` は fwmark 下位 8 bit のみ使用するため上位ビットと衝突しない）。
