# 設定ファイル仕様

## ファイルパス

デフォルト: `/etc/mapecd/config.toml`

起動時に `--config <path>` オプションで変更できる。

---

## 完全なサンプル

```toml
# ── インターフェース設定 ───────────────────────────────────────────────────

# WAN 側インターフェース名（必須）
upstream_interface = "eth0"

# MAP-E トンネルインターフェース名（必須）
tunnel_interface = "mape0"

# 静的 MAP ルールを使用するか（デフォルト: false）
# true  : assets/static_rules.json の埋め込みルールを使用する（v6プラス・OCN VC 等）
# false : DHCPv6 キャプチャでルールを取得する（RFC 7598 準拠 ISP）
# static_rule = false

# CE IPv6 アドレスの計算方式（デフォルト: "rfc7597"）
# "rfc7597" : RFC 7597 標準方式
# "draft"   : Internet Draft 方式（v6プラス・OCN VC 等）
# ce_calc = "rfc7597"

# ── オプション設定 ────────────────────────────────────────────────────────

# MAP-Eで利用しないポートの最大値
# デフォルトはwell-knownポートを除外する1023、ISPによって4095などの可能性もある
# デフォルト: 1023
# p_exclude_max = 1023

# トンネルインターフェースの MTU（バイト）
# IPv6 ヘッダー 40 bytes 分を差し引いた値を推奨
# 省略時はシステムに依存（ip6tnl デフォルト MTU）
# 有効範囲: 1280〜65535
# tunnel_mtu = 1460

# ── 内部ファイルパス（通常変更不要）─────────────────────────────────────

# PID ファイルのパス
# デフォルト: "/run/mapecd.pid"
# pid_file = "/run/mapecd.pid"

# MAP ルールキャッシュファイルのパス（JSON 形式）
# static_rule = false（DHCPv6 モード）使用時に有効
# DHCPv6 で受信したルールを保存し、再起動直後はこのファイルから復元する
# デフォルト: なし（キャッシュしない）
# map_rules_cache_file = "/var/lib/mapeced/rules.cache"

# DHCPv6 DUID ファイルのパス
# デフォルト: "/var/lib/mapecd/duid"
# duid_file = "/var/lib/mapecd/duid"

# ── v6プラス 固定 IP サービス ─────────────────────────────────────────────

# 指定すると MAP-E を無効にし、固定 IPv4 アドレス用のトンネルを張る
# [fixed_ip]
# ipv4_addr    = "203.0.113.10"
# br_addr      = "2404:9200:225:100::65"
# interface_id = "::12:3456:789a:bc00"
```

---

## フィールド一覧

| キー                   | 型      | 必須     | デフォルト                  | 説明                                                                                                         |
| ---------------------- | ------- | -------- | --------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `upstream_interface`   | string  | **はい** | なし                        | WAN 側インターフェース名。最大 15 文字、使用可能文字: 英数字・`-`・`_`・`.`                                  |
| `tunnel_interface`     | string  | **はい** | なし                        | ip6tnl トンネルインターフェース名。最大 15 文字、`upstream_interface` と異なる名前であること                 |
| `static_rule`          | bool    | いいえ   | `false`                     | `true` のとき `assets/static_rules.json` の埋め込みルールを使用する。`false` のとき DHCPv6 キャプチャを使用 |
| `ce_calc`              | string  | いいえ   | `"rfc7597"`                 | CE IPv6 アドレスの計算方式。`"rfc7597"` または `"draft"`（Internet Draft 方式）                              |
| `p_exclude_max`        | integer | いいえ   | 1023                        | 除外ポート上限値                                                                                             |
| `tunnel_mtu`           | integer | いいえ   | なし（システム依存）        | トンネル MTU（バイト）。1280〜65535 の範囲                                                                   |
| `pid_file`             | string  | いいえ   | `"/run/mapecd.pid"`         | PID ファイルのパス                                                                                           |
| `map_rules_cache_file` | string  | いいえ   | なし（キャッシュしない）    | MAP ルールキャッシュファイルのパス。`static_rule = false`（DHCPv6 モード）使用時に有効。受信したルールを保存し、再起動時に復元する。systemd unit では、停止しても消えない `/var/lib/mapeced/`（StateDirectory）配下を指定する（`/run/mapeced/` は停止時に削除される） |
| `duid_file`            | string  | いいえ   | `"/var/lib/mapecd/duid"`    | DHCPv6 DUID ファイルのパス                                                                                   |
| `fixed_ip`             | table   | いいえ   | なし                        | v6プラス 固定 IP サービスの設定（下記）。指定すると MAP-E は無効になる。`static_rule = true` とは併用不可    |

### `[fixed_ip]` セクション

| キー        | 型     | 必須     | 説明                                     |
| ----------- | ------ | -------- | ---------------------------------------- |
| `ipv4_addr` | string | **はい** | ISP から割り当てられた固定 IPv4 アドレス |
| `br_addr`   | string | **はい** | 固定 IP サービスの BR の IPv6 アドレス   |
| `interface_id` | string | **はい** | ISP から通知されたインターフェース ID。IPv6 アドレス表記で、上位 64 bit は 0 にする（例: `"::12:3456:789a:bc00"`） |

CE の IPv6 アドレスは、委任プレフィックスの先頭 /64 と `interface_id` を組み合わせたものになる。IPv4 アドレスからは算出しない。
ポート制限はなく、nftables の SNAT はポート範囲を指定しない。tc によるポート変換も行わない。

---

## インターフェース名バリデーション

`upstream_interface` および `tunnel_interface` は起動時に以下の条件で検証される。

- 空文字列でないこと
- 15 文字以内（Linux の `IFNAMSIZ - 1`）
- 使用可能文字: 英数字・ハイフン（`-`）・アンダースコア（`_`）・ドット（`.`）
- `upstream_interface` と `tunnel_interface` が異なる名前であること

条件を満たさない場合はエラーで起動を中断する。

---

## ログレベルの設定

ログレベルは設定ファイルではなく CLI の `--log-level` オプションで指定する。

```bash
mapeced --log-level debug
mapeced --log-level "mapeced=debug,warn"
```

デフォルトは `"info"`。tracing の directive 構文（`クレート=レベル` 形式）も使用できる。

---

## 最小構成例

```toml
upstream_interface = "eth0"
tunnel_interface   = "mape0"
```

---

## v6プラス向け構成例

```toml
upstream_interface = "eth0"
tunnel_interface   = "mape0"
static_rule        = true
ce_calc            = "draft"
tunnel_mtu         = 1460
```

---

## v6プラス 固定 IP サービス向け構成例

```toml
upstream_interface = "eth0"
tunnel_interface   = "mape0"
tunnel_mtu         = 1460

[fixed_ip]
ipv4_addr    = "203.0.113.10"
br_addr      = "2404:9200:225:100::65"
interface_id = "::12:3456:789a:bc00"
```

## OCN バーチャルコネクト向け構成例（静的ルール）

```toml
upstream_interface = "eth0"
tunnel_interface   = "mape0"
static_rule        = true
ce_calc            = "draft"
tunnel_mtu         = 1460
```

---

## DHCPv6 キャプチャモード構成例（RFC 7598 準拠 ISP 向け）

```toml
upstream_interface      = "eth0"
tunnel_interface        = "mape0"
map_rules_cache_file    = "/var/lib/mapeced/rules.cache"
```
