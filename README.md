# mapeced

[![CI](https://github.com/negineri/mapeced/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/negineri/mapeced/actions/workflows/ci.yml)
[![Release](https://github.com/negineri/mapeced/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/negineri/mapeced/actions/workflows/release.yml)

MAP-E (Mapping of Address and Port with Encapsulation) クライアントデーモン。

RFC 7597 に準拠した MAP-E 設定を DHCPv6 経由で取得し、Linux ネットワークスタックを自動設定します。

## 概要

mapeced は、Linux のネットワーク管理を **`systemd-networkd` に委ねたうえで、`systemd-networkd` 単体では実現できない IPv4 over IPv6 固有の処理だけを補う**ためのデーモンです。

リンク管理・DHCPv6-PD / RA 取得・**ルーティング（デフォルトルート・経路表・VRF・ポリシールーティング）** はすべて `systemd-networkd` が担い、mapeced は以下の処理に専念します。

1. DHCPv6（RFC 7598 `OPTION_S46_CONT_MAPE`）または組み込み静的ルールから MAP ルールを取得
2. 委任プレフィックス（DHCPv6-PD / RA）から EA-bits・PSID・ポートセット・CE IPv6/IPv4 アドレスを計算
3. Linux Netlink を通じて CE IPv6/IPv4 アドレスと `ip6tnl` トンネルを作成・更新・削除（経路テーブルには一切関与しない）
4. ポート制限付き MAP-E トンネルに対してのみ、動的ポート範囲の nftables（SNAT・マーク）と tc（非連続ポート集合の変換）を設定したうえでトンネルを UP にする（TCP MSS クランプや固定 IP 向けの通常 NAT は利用者の `nftables` に委譲。設定例: [contrib/nftables-example.conf](contrib/nftables-example.conf)）

詳細な責務分担は [docs/responsibilities.md](docs/responsibilities.md) を参照してください。

動作確認済みのサービスは v6プラス と v6プラス 固定 IP サービスです。
日本の主要な IPv4 over IPv6 サービスへの対応状況は [docs/supported-services.md](docs/supported-services.md) を参照してください。

## 必要条件

- Linux（Netlink / nftables を使用するため必須）
- nftables（`nft`）と iproute2（`tc`）
- systemd-networkd（委任プレフィックスの取得を任せ、D-Bus で参照するため）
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
sudo mkdir -p /etc/mapeced
```

### WAN 側 systemd-networkd の設定

mapeced は IPv6 プレフィックス（DHCPv6-PD または RA）の取得を systemd-networkd に任せ、D-Bus（`org.freedesktop.network1`）経由で参照する。

#### DHCPv6-PD（`/56`）環境（ひかり電話あり / 光クロス等）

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

#### RA（`/64`）環境（ひかり電話なし / ONU 直結等）

DHCPv6-PD が配布されない RA 環境でも、既定の `prefix_source = "auto"` のまま（または明示的に `prefix_source = "ra"` を指定して）動作する。

`/etc/systemd/network/10-wan.network`:

```ini
[Match]
Name=eth0

[Network]
DHCP=no
IPv6AcceptRA=yes
LinkLocalAddressing=ipv6

[IPv6AcceptRA]
# LAN 側へ同一 /64 を配布する NDP Proxy 構成（後述）を使う場合は
# UseOnLinkPrefix=no にして WAN 側のオンリンク /64 経路を抑止する。
# ※ UseAutonomousPrefix=no も同時に指定すると systemd-networkd が PIO を破棄するため、
#    UseAutonomousPrefix=yes（既定）は残すこと。
UseOnLinkPrefix=yes
UseAutonomousPrefix=yes
```

##### RA（`/64`）環境で LAN 側にも IPv6 を自動配布する場合の推奨構成

RA で `/64` が 1 つしか配布されない環境では、DHCPv6-PD のように LAN へ別の `/64` を切り出すことができない。また `systemd-networkd` 単体では RA リレーや動的 NDP Proxy が完結しないため、LAN 側への IPv6 自動設定は外部コンポーネントに委ね、L3 分離（WAN / LAN 間のファイアウォール制御）を維持した以下のいずれかの構成を推奨する。

1. **`odhcpd` の relay モード（推奨）**:
   - WAN（`eth0`）の `10-wan.network` で `UseOnLinkPrefix=no`（`UseAutonomousPrefix=yes` は維持）とする。
   - `odhcpd` で WAN を `master` かつ `ra=relay`・`ndp=relay`（必要に応じて `dhcpv6=relay`）、LAN 側インターフェースを `ra=relay`・`ndp=relay` に設定する。
   - `odhcpd` が LAN 側へ RA をリレーし、LAN ホストの近隣探索を動的にプロキシする。CE 自身の `/128` アドレスは Linux の `local` 経路表が最優先されるため干渉しない。
2. **`radvd` + `ndppd` 構成**:
   - WAN（`eth0`）の `10-wan.network` で `UseOnLinkPrefix=no`（または LAN 側の `/64` 経路を WAN の RA 経路より小さい metric に設定）とする。
   - LAN 側インターフェース（例: `lan0`）へ同一 `/64` の経路を向け、`radvd` で LAN へ `/64` を広告する。
   - `ndppd` の WAN 側プロキシルールでは **`static` ではなく `auto`（または `iface lan0`）を使用すること**。`static` を指定すると `/64` 内の全アドレス（mapeced が WAN に付与した CE IPv6 `/128` を含む）に対して `ndppd` が無条件に NS 応答してしまい、カーネル自身の NS 応答と競合する。

mapeced 自体は [docs/responsibilities.md](docs/responsibilities.md) のとおり WAN 側のプレフィックス監視と IPv4 over IPv6 トンネル管理に専念し、LAN 側の RA リレーや NDP Proxy には関与しない。

### トンネル側の systemd-networkd 設定（経路管理）

mapeced はルーティングテーブルに一切関与しないため、トンネルインターフェース（例: `mape0`）のデフォルトルートは `systemd-networkd` 側で設定する。
mapeced が付与した IPv4 `/32` アドレスを `systemd-networkd` が消さないよう `KeepConfiguration=yes` を指定し、さらに mapeced が nftables・tc 適用後にトンネルを UP にしてからルートが追加されるよう `[Link]` に `ActivationPolicy=manual` を指定する（`ConfigureWithoutCarrier=yes` は付けない）。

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

ポリシールーティングや VRF を使う場合も、`Table=` や `[RoutingPolicyRule]` を `systemd-networkd` 側だけで完結して設定できる。

### systemd サービスの設定

`contrib/mapeced.service` は deb パッケージ用で、`ExecStart=/usr/sbin/mapeced` になっています。
上の手順で `/usr/local/sbin` にインストールした場合は、パスを書き換えて配置してください。

```bash
sed 's|^ExecStart=/usr/sbin/mapeced|ExecStart=/usr/local/sbin/mapeced|' contrib/mapeced.service \
  | sudo tee /etc/systemd/system/mapeced.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now mapeced
```

ユニットファイルは [contrib/mapeced.service](contrib/mapeced.service) の 1 本だけで管理しています（deb パッケージも同じファイルを使います）。
必要なケーパビリティ（`CAP_NET_ADMIN` / `CAP_NET_RAW`）とサンドボックス設定（`ProtectSystem=strict` など）を含みます。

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

最小構成（DHCPv6 で MAP ルールを取得する単一 MAP-E トンネル）:

```toml
upstream_interface = "eth0"

[mape]
tunnel_interface = "mape0"
```

v6プラス向け典型的な設定（単一トンネル）:

```toml
upstream_interface = "eth0"

[mape]
tunnel_interface = "mape0"
static_rule      = true
ce_calc          = "draft"
tunnel_mtu       = 1460
```

v6プラス MAP-E と固定 IP サービスの複数トンネル同時併用:

```toml
upstream_interface = "eth0"

[mape]
tunnel_interface = "mape0"
static_rule      = true
ce_calc          = "draft"
tunnel_mtu       = 1460

[[fixed_ip]]
tunnel_interface = "fixip0"
ipv4_addr        = "203.0.113.10"
br_addr          = "2404:9200:225:100::65"
interface_id     = "::12:3456:789a:bc00"
tunnel_mtu       = 1460
```

設定ファイルの全フィールドは [docs/config-format.md](docs/config-format.md)、Debian 13（2 NIC HGW）向けの `systemd-networkd`・`nftables`・`mapeced` 一式の設定例集は [docs/examples/README.md](docs/examples/README.md) を参照してください。

## テスト

GitHub Actions（`.github/workflows/ci.yml`）が、pull request と main への push ごとに次を実行します。

| ジョブ | 内容 |
| ------ | ---- |
| `lint` | `cargo fmt --check`・`cargo clippy -D warnings`・`cargo doc`（警告をエラー扱い） |
| `test` | ユニットテストと非特権の統合テスト |
| `privileged` | root で netlink・nftables・lifecycle の統合テスト（権限不足でスキップせず失敗させる） |
| `lab` | 疑似 ISP 環境での E2E テスト（`./lab.sh test-all`） |

特権テストは、環境変数 `MAPECED_REQUIRE_PRIVILEGED` を設定すると、root でない場合にスキップせず失敗します。

### ユニットテスト

一般ユーザーで実行できます。

```bash
cargo test --lib
```

### 統合テスト

Network Namespace・nftables・tc・Netlink を使用するため root（`CAP_NET_ADMIN`）が必要です。

```bash
sudo -E env PATH="$PATH:/usr/sbin:/sbin" \
  cargo test --test lifecycle --test netlink --test nftables --test dhcpv6_e2e -- --test-threads=1
```

| テスト       | 対象                                         |
| ------------ | -------------------------------------------- |
| `netlink`    | ip6tnl トンネル・アドレス操作                |
| `nftables`   | nft ルールセット・tc フィルタの適用          |
| `lifecycle`  | apply / update / cleanup（MAP-E・固定 IP）   |
| `dhcpv6_e2e` | DHCPv6 MAP-E オプションの解析（一般ユーザー可） |

> **注意**: `sudo -E` で `CARGO_HOME` 等を引き継ぐとビルドキャッシュが再利用されます。一般ユーザーの `PATH` には `/usr/sbin` が含まれないことが多く、`nft` / `tc` が見つからずに失敗するため `PATH` を補っています。`--test-threads=1` は Network Namespace の `setns` がスレッド単位で有効なため必須です。

### Docker を使った統合テスト（root に Rust が不要）

```bash
./tools/docker-test/run-tests.sh            # すべて
./tools/docker-test/run-tests.sh lifecycle  # 種別を指定
```

詳細は [tools/docker-test/README.md](tools/docker-test/README.md) を参照してください。

### 疑似 ISP 環境での E2E テスト（ONU 不要）

NGN（RA + DHCPv6-PD）と v6プラスの BR を Docker で再現し、systemd-networkd と組み合わせた mapeced を端から端まで動かします。
疑似 BR は本物の BR と同じ検査（送信元ポートが PSID のポート集合に入っているか、Encapsulation Limit ヘッダーの有無など）を行います。

```bash
cargo build --release
cd tools/lab
./lab.sh up
./lab.sh test-all   # v6プラス・固定 IP・DHCPv6 配布・OCN バーチャルコネクト・RA /64 の各モードと ICMP エラーの変換を検査
./lab.sh down
```

詳細は [tools/lab/README.md](tools/lab/README.md) を参照してください。

## ログ

`--log-level` オプションでログレベルを指定します。tracing の directive 構文も使用できます。

```bash
mapeced --log-level debug
mapeced --log-level "mapeced=debug,warn"
```

## v6プラス対応

v6プラスでは DHCPv6 で MAP ルールが配信されません。
`static_rule = true` および `ce_calc = "draft"` を設定すると、組み込みの静的 MAP ルールテーブルを使用します。
静的ルールは `assets/static_rules.json` に格納されており、`tools/gen_v6plus_rules.py` で生成します（OCN バーチャルコネクトのルールも含みます）。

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
mapeced が作る nftables のテーブル（`table ip mapeced`）はポート制限付き MAP-E の SNAT・マーク付け専用なので、受信フィルタは別のテーブルに書けば干渉しません。
TCP MSS クランプと固定 IP 向けの SNAT/Masquerade も mapeced は設定しないため、利用者の nftables に記述してください。
例を [contrib/nftables-example.conf](contrib/nftables-example.conf) に置いています。

受信フィルタを書くときは、次の点に注意してください。

- **トンネルの外側のパケットも input フックを通ります。** BR から CE の IPv6 アドレス宛てに届く IPv4-in-IPv6 パケット（`meta l4proto ipip`）を WAN で許可しないと、トンネル越しの着信がすべて落ちます。
- **WAN では ICMPv6 の一部と DHCPv6 を許可してください。** 近隣探索（ND）・RA・Packet Too Big と、DHCPv6 クライアント宛ての UDP 546 番が必要です。
- **CE の IPv6 アドレスはグローバルアドレスです。** MAP-E のみの運用でも、WAN 側の IPv6 から CE 自身のサービス（sshd など）に届きます。
- **固定 IP サービスでは全ポートが外部から届きます。** 公開しないサービスはトンネル側（`tunnel_interface`）で受け付けないようにしてください。

## ディレクトリ構成

| パス                           | 用途                                                    |
| ------------------------------ | ------------------------------------------------------- |
| `/etc/mapeced/config.toml`     | 設定ファイル（デフォルト）                              |
| `/var/lib/mapeced/rules.cache` | MAP ルールキャッシュ（JSON、`map_rules_cache_file` で指定） |

## 対応プラットフォーム

- Linux（Netlink / nftables を使用するため Linux 必須）

## 関連仕様・ドキュメント

- [RFC 7597](https://www.rfc-editor.org/rfc/rfc7597) — Mapping of Address and Port with Encapsulation (MAP-E)
- [RFC 7598](https://www.rfc-editor.org/rfc/rfc7598) — DHCPv6 Options for Configuration of Softwire Address and Port-Mapped Clients
- [docs/supported-services.md](docs/supported-services.md) — 対応サービス・日本の主要な IPv4 over IPv6 サービスへの対応状況
- [docs/config-format.md](docs/config-format.md) — 設定ファイル仕様
- [docs/responsibilities.md](docs/responsibilities.md) — 責務定義・外部コンポーネントとの境界
- [docs/v6plus-spec.md](docs/v6plus-spec.md) — v6プラス技術仕様
