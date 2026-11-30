# mapeced

MAP-E (Mapping of Address and Port with Encapsulation) クライアントデーモン。

RFC 7597 に準拠した MAP-E 設定を DHCPv6 経由で取得し、Linux ネットワークスタックを自動設定します。

## 概要

mapeced は、ISP が提供する MAP-E サービスに接続するためのデーモンです。以下の処理を自動化します。

1. DHCPv6 (RFC 7598 OPTION_S46_CONT_MAPE) で MAP-E ルールを受信（または v6プラス向け静的ルールを使用）
2. EA-bits・PSID・ポートセットを計算
3. Linux Netlink を通じて CE IPv6/IPv4 アドレス・ip6tnl トンネル・デフォルトルートを設定
4. nftables で PSID に従ったポート制限（NAPT）を設定

詳細な責務分担は [docs/responsibilities.md](docs/responsibilities.md) を参照してください。

## 必要条件

- Linux（Netlink / nftables を使用するため必須）
- nftables
- `CAP_NET_RAW` および `CAP_NET_ADMIN` 権限（または root）

## インストール

### 依存パッケージのインストール

```bash
# Debian / Ubuntu
sudo apt-get install nftables iproute2

# Fedora / RHEL
sudo dnf install nftables iproute
```

### バイナリのビルドとインストール

```bash
cargo build --release
sudo cp target/release/mapeced /usr/local/sbin/
sudo chmod 755 /usr/local/sbin/mapeced
```

### 設定ディレクトリの作成

```bash
sudo mkdir -p /etc/mapeced /run/mapeced
```

### WAN 側 systemd-networkd の設定

mapeced は IA_PD の取得を systemd-networkd に任せ、D-Bus（`org.freedesktop.network1`）経由で委任プレフィックスを参照する。
NTT 西日本 フレッツ光クロス + v6プラスで動作を確認した設定例:

`/etc/systemd/network/10-wan.network`:

```ini
[Match]
Name=eth0

[Network]
DHCP=ipv6
IPv6AcceptRA=yes
LinkLocalAddressing=ipv6
KeepConfiguration=dhcp-on-stop

[DHCPv6]
WithoutRA=solicit
PrefixDelegationHint=::/56
UseDelegatedPrefix=yes
UseAddress=no          # IA_NA を要求しない（NGN は IA_PD のみ応答）
SendHostname=no
RapidCommit=no
DUIDType=link-layer    # NGN は systemd 既定の DUID-EN では応答しなかった

[Link]
RequiredForOnline=no   # WAN にグローバルアドレスが付かないため
```

### systemd サービスの設定

`contrib/mapeced.service` は deb パッケージ用で、`ExecStart=/usr/sbin/mapeced` になっています。
上の手順で `/usr/local/sbin` にインストールした場合は、パスを書き換えて配置してください。

```bash
sed 's|^ExecStart=/usr/sbin/mapeced|ExecStart=/usr/local/sbin/mapeced|' contrib/mapeced.service \
  | sudo tee /etc/systemd/system/mapeced.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now mapeced
```

#### systemd unit ファイルサンプル

`/etc/systemd/system/mapeced.service`:

```ini
[Unit]
Description=MAP-E Client Daemon
Documentation=https://github.com/negineri/mapeced
After=network-online.target
Wants=network-online.target
# systemd-networkd の DHCPv6 リース取得後に起動する場合
After=systemd-networkd.service

[Service]
Type=simple
ExecStart=/usr/local/sbin/mapeced
Restart=on-failure
RestartSec=5s

# 必要な権限
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=yes

# セキュリティ強化（任意）
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
# /run/mapeced と /var/lib/mapeced は systemd が起動時に作成する（/run は tmpfs のため）
RuntimeDirectory=mapeced
StateDirectory=mapeced

[Install]
WantedBy=multi-user.target
```

## 使い方

```bash
# フォアグラウンドで起動（SIGTERM / SIGINT で終了し、設定をクリーンアップする）
sudo mapeced

# systemd 経由での起動・停止・状態確認
sudo systemctl start mapeced
sudo systemctl stop mapeced
systemctl status mapeced
journalctl -u mapeced
```

### グローバルオプション

| オプション    | デフォルト                 | 説明                                                |
| ------------- | -------------------------- | --------------------------------------------------- |
| `--config`    | `/etc/mapeced/config.toml` | 設定ファイルのパス                                  |
| `--log-level` | `info`                     | ログレベル（`trace`/`debug`/`info`/`warn`/`error`） |

## 設定ファイル

デフォルトパス: `/etc/mapeced/config.toml`

最小構成（WAN インターフェースとトンネル名のみ指定）:

```toml
upstream_interface = "eth0"
tunnel_interface   = "mape0"
```

v6プラス向け典型的な設定:

```toml
upstream_interface = "eth0"
tunnel_interface   = "mape0"
static_rule        = true
ce_calc            = "draft"
tunnel_mtu         = 1460
```

設定ファイルの全フィールドは [docs/config-format.md](docs/config-format.md) を参照してください。

## テスト

### ユニットテスト

一般ユーザーで実行できます。

```bash
cargo test --lib
```

### 統合テスト

Linux Network Namespace・nftables・Netlink を使用するため `CAP_NET_ADMIN`（または root）が必要です。

```bash
sudo -E cargo test --test '*_integration' -- --nocapture --test-threads=1
```

| テストファイル               | 対象                                  | 必要な権限       |
| ---------------------------- | ------------------------------------- | ---------------- |
| `netlink_integration`        | ip6tnl トンネル・アドレス・ルート操作 | `CAP_NET_ADMIN`  |
| `nftables_integration`       | nft ルールセット適用・構文検証        | `CAP_NET_ADMIN`  |
| `inotify_integration`        | リースファイル監視（inotify）         | 一般ユーザーで可 |
| `sysctl_integration`         | `/proc/sys/net/` 読み書き             | `CAP_NET_ADMIN`  |
| `full_lifecycle_integration` | apply/update/cleanup E2E              | `CAP_NET_ADMIN`  |

> **注意**: `sudo -E` で `CARGO_HOME` 等の環境変数を引き継ぐことで、既存のビルドキャッシュが再利用されます。`--test-threads=1` は Network Namespace の `setns` がスレッド単位で有効なため必須です。

### Docker を使ったテスト（root に Rust が不要）

ホストに Rust をインストールせずに統合テストを実行できます。

```bash
# ユニットテスト + 統合テストをまとめて実行
docker compose -f docker-compose.test.yml run --rm test

# ユニットテストのみ
docker compose -f docker-compose.test.yml run --rm test cargo test --lib

# 統合テストのみ
docker compose -f docker-compose.test.yml run --rm test \
  cargo test --test '*_integration' -- --nocapture --test-threads=1
```

Cargo のビルドキャッシュは Docker ボリュームに保持されるため、2 回目以降は高速に実行されます。

## ログ

`--log-level` オプションでログレベルを指定します。tracing の directive 構文も使用できます。

```bash
mapeced --log-level debug
mapeced --log-level "mapeced=debug,warn"
```

## v6プラス対応

v6プラスでは DHCPv6 で MAP ルールが配信されません。
`static_rule = true` および `ce_calc = "draft"` を設定すると、組み込みの静的 MAP ルールテーブルを使用します。
静的ルールは `assets/static_rules.json` に格納されています。

詳細は [docs/v6plus-spec.md](docs/v6plus-spec.md) を参照してください。

### v6プラス 固定 IP サービス

`[fixed_ip]` セクションを設定すると、MAP-E の代わりに固定 IPv4 アドレス用のトンネルを張ります（MAP-E は無効になります）。
ポート制限はなく、全ポートで送受信できます。

```toml
upstream_interface = "eth0"
tunnel_interface   = "mape0"
tunnel_mtu         = 1460

[fixed_ip]
ipv4_addr    = "203.0.113.10"           # 割り当てられた固定 IPv4 アドレス
br_addr      = "2404:9200:225:100::65"  # 固定 IP サービスの BR
interface_id = "::12:3456:789a:bc00"    # ISP から通知されたインターフェース ID
```

CE の IPv6 アドレスは、委任プレフィックスの先頭 /64 と `interface_id` を組み合わせたものになります。

固定 IPv4 アドレスは外部から全ポートに直接届くため、CE 自身のサービス（sshd など）を守るファイアウォールを別途設定してください（[ファイアウォール](#ファイアウォール)）。

## ファイアウォール

mapeced は受信フィルタを設定しません（責務外。[docs/responsibilities.md](docs/responsibilities.md)）。
mapeced が作る nftables のテーブル（`table ip mapeced`）は SNAT・マーク付け・MSS クランプ専用なので、受信フィルタは別のテーブルに書けば干渉しません。
例を [contrib/nftables-example.conf](contrib/nftables-example.conf) に置いています。

受信フィルタを書くときは、次の点に注意してください。

- **トンネルの外側のパケットも input フックを通ります。** BR から CE の IPv6 アドレス宛てに届く IPv4-in-IPv6 パケット（`meta l4proto ipip`）を WAN で許可しないと、トンネル越しの着信がすべて落ちます。
- **WAN では ICMPv6 の一部と DHCPv6 を許可してください。** 近隣探索（ND）・RA・Packet Too Big と、DHCPv6 クライアント宛ての UDP 546 番が必要です。
- **CE の IPv6 アドレスはグローバルアドレスです。** MAP-E のみの運用でも、WAN 側の IPv6 から CE 自身のサービス（sshd など）に届きます。
- **固定 IP サービスでは全ポートが外部から届きます。** 公開しないサービスはトンネル側（`tunnel_interface`）で受け付けないようにしてください。

## ディレクトリ構成

| パス                       | 用途                         |
| -------------------------- | ---------------------------- |
| `/etc/mapeced/config.toml` | 設定ファイル（デフォルト）   |
| `/run/mapeced.pid`         | PID ファイル                 |
| `/run/mapeced/rules.cache` | MAP ルールキャッシュ（JSON） |
| `/var/lib/mapeced/duid`    | DHCPv6 DUID ファイル         |

## 対応プラットフォーム

- Linux（Netlink / nftables を使用するため Linux 必須）

## 関連仕様・ドキュメント

- [RFC 7597](https://www.rfc-editor.org/rfc/rfc7597) — Mapping of Address and Port with Encapsulation (MAP-E)
- [RFC 7598](https://www.rfc-editor.org/rfc/rfc7598) — DHCPv6 Options for Configuration of Softwire Address and Port-Mapped Clients
- [docs/config-format.md](docs/config-format.md) — 設定ファイル仕様
- [docs/responsibilities.md](docs/responsibilities.md) — 責務定義・外部コンポーネントとの境界
- [docs/v6plus-spec.md](docs/v6plus-spec.md) — v6プラス技術仕様
