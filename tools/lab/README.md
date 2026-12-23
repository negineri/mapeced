# 疑似 ISP 環境（Docker）

ONU につながない Linux マシン（VM など）で、mapeced を端から端まで動かすための環境。
NGN（RA + DHCPv6-PD）、VNE 事業者の BR、インターネット側のホストを Docker コンテナで再現する。
isp はプロファイル（`isp/profile.sh`）を切り替えて、複数の VNE 事業者の方式を再現する。

| モード | 対象サービス | isp のプロファイル | 方式 |
|---|---|---|---|
| `v6plus` | v6プラス | `v6plus` | MAP-E（組み込みの静的ルール、PSID offset 4） |
| `fixed` | v6プラス 固定 IP サービス | `v6plus` | IPIP（固定 IPv4） |
| `dhcp` | DHCPv6 で MAP ルールを配る ISP | `v6plus` | MAP-E（RFC 7598） |
| `ocn` | OCN バーチャルコネクト | `ocn` | MAP-E（組み込みの静的ルール、PSID offset 6） |
| `ra` | v6プラス（RA /64 環境・DHCPv6-PD なし） | `ra-multi` | MAP-E（RA 複数プレフィックス環境での `auto` フォールバック） |
| `ra-fixed` | v6プラス 固定 IP（RA /64 環境・DHCPv6-PD なし） | `ra-multi` | IPIP（`prefix_source = "ra"` + `prefix_filter` による選定） |
| `dual` | v6プラス MAP-E + 固定 IP 同時併用 | `v6plus` | 複数トンネル（`mape0` + `fixip0`、経路表 101） |
| `dslite` | DS-Lite（transix / クロスパス / v6 コネクト等） | `dslite` | DS-Lite（静的 AFTR FQDN の名前解決） |
| `dslite-dhcp` | DS-Lite（RFC 6334） | `dslite` | DS-Lite（DHCPv6 `OPTION_AFTR_NAME` から AFTR FQDN 取得） |

```
 ce                          isp                                      inet
 ┌──────────────────┐        ┌───────────────────────────────────┐    ┌────────────────────┐
 │ systemd          │  eth0  │ radvd     RA（M / O フラグ）       │    │ HTTP サーバー       │
 │ systemd-networkd ├────────┤ Kea       DHCPv6-PD /56            ├────┤ 接続元の            │
 │ mapeced          │  wan0  │ 疑似 BR   プロファイルごとの ip6tnl │core│ <IPv4>:<port> を返す│
 └──────────────────┘        │ nft       本物の BR と同じ検査     │    └────────────────────┘
                             └───────────────────────────────────┘
```

## 前提

- Linux ホストで Docker と Docker Compose v2 が使えること（Docker Desktop は不可。配線にホストの `ip` / `nsenter` を使うため）
- `sudo` が使えること（veth の配線と `modprobe ip6_tunnel`）
- ホストで mapeced をビルド済みであること。バイナリはコンテナ（Debian trixie）にマウントして使うため、ホストと同じアーキテクチャで、glibc が trixie 以下のもの

Raspberry Pi（Debian trixie, arm64, Docker 26.1）で動作を確認している。

## 使い方

```bash
cargo build --release
cd tools/lab
./lab.sh up          # ビルド・起動・配線し、mapeced を v6plus モードで起動
./lab.sh test-all    # すべてのモードを検査
./lab.sh down
```

| コマンド | 内容 |
|---|---|
| `./lab.sh up` | イメージをビルドして起動し、veth で配線する。mapeced を v6plus モードで起動する |
| `./lab.sh mode <v6plus\|fixed\|dhcp\|ocn\|ra\|ra-fixed\|dual\|dslite\|dslite-dhcp>` | mapeced の設定を切り替えて再起動する。isp のプロファイルが変わる場合は切り替え、CE に新しいプレフィックス（DHCPv6-PD または RA）または WAN IPv6 アドレスを受け取らせる |
| `./lab.sh test` | 現在のモードを検査する |
| `./lab.sh test-dhcp` | DHCPv6 で MAP ルールを受け取るモード（dhcp）を検査する（下記） |
| `./lab.sh test-ra` | RA のみ（DHCPv6-PD なし）環境での MAP-E・固定 IP・LAN `/64` 経路共存を検査する（下記） |
| `./lab.sh test-dual` | MAP-E（`mape0`）と固定 IP（`fixip0`）の複数トンネル同時併用を検査する |
| `./lab.sh test-dslite` | DS-Lite（静的 AFTR FQDN・DHCPv6 `OPTION_AFTR_NAME`・停止時の WAN IPv6 保持）を検査する |
| `./lab.sh test-examples` | `docs/examples/configs/` の Debian 13 HGW 設定例（`v6plus-mape`・`v6plus-mape-ra64`・`v6plus-fixed-ip`・`multi-tunnel-vlan`・`dslite`）を実ファイルそのまま適用し、`lanclient` からの LAN / VLAN 転送（IPv4、および LAN に IPv6 を配るシナリオでは IPv6。委任プレフィックス、または `v6plus-mape-ra64` では WAN と共有する RA の `/64` を使う）と、ISP から通知された DNS サーバー（DHCPv6 / RA RDNSS）による LAN 側の名前解決（IPv4 の HGW アドレス・RA RDNSS で広告する HGW リンクローカルアドレス経由。UDP と TCP の両方）を検査する |
| `./lab.sh test-icmp` | ICMP Time Exceeded の埋め込みポートが変換されることを検査する（下記） |
| `./lab.sh test-group <basic\|fixed\|ocn\|ra\|dual\|dslite\|examples>` | テストグループを 1 つ実行する（下記）。各グループは `./lab.sh up` 直後の状態から単独で実行できる |
| `./lab.sh test-all` | すべてのテストグループを順番に実行する（v6plus・ocn・ra は ICMP を含む） |
| `./lab.sh logs [ce\|isp\|inet]` | ログを表示する（ce は mapeced と networkd の journal） |
| `./lab.sh shell <ce\|isp\|inet>` | コンテナに入る |
| `./lab.sh down` | 停止して削除する |

別の場所のバイナリを使う場合は `MAPECED_BIN=/path/to/mapeced ./lab.sh up`。
mapeced を作り直したときは、`./lab.sh mode v6plus`（または `fixed`）で再起動すれば新しいバイナリで動く。

### テストグループ

`./lab.sh test-all` は次のグループを順番に実行する。各グループは必要なモード切り替えを自分で行うため、`./lab.sh up` 直後の状態から `./lab.sh test-group <name>` で単独に実行できる。
CI の `lab` ジョブは、グループごとに別の runner で環境を立てて並列に実行する（`.github/workflows/ci.yml` の matrix）。

| グループ | 内容 |
| --- | --- |
| `basic` | 経路設定順序（`test-ordering`）、v6plus モードの `test` と `test-icmp` |
| `fixed` | fixed モードの `test`、dhcp モードの `test-dhcp` |
| `ocn` | ocn モードの `test` と `test-icmp` |
| `ra` | `test-ra` |
| `dual` | `test-dual` |
| `dslite` | `test-dslite` |
| `examples` | `test-examples`（`docs/examples/configs/` の Debian 13 HGW 設定例） |

グループを追加・変更したときは、`lab.sh` の `TEST_GROUPS` と `ci.yml` の matrix を揃える。

## 検査内容

`./lab.sh test` は次を確認する。

1. mapeced が設定を適用し終えたこと（journal の「configuration applied」）
2. CE の IPv6 アドレス（eth0）と IPv4 アドレス（mape0）が期待値と一致すること
3. inet に ping が通ること
4. inet への HTTP が 5 回とも成功し、接続元の IPv4 が期待値と一致すること。MAP-E のモードでは、接続元ポートが PSID のポート集合に入っていること

期待値は `lab.env` にあり、v6プラスの仕様（`docs/v6plus-spec.md`）から mapeced とは独立に計算した値。

### ocn モード

組み込みの静的ルールのうち OCN バーチャルコネクトのもの（PSID offset 6、PSID length 6、BR `2001:380:a120::9`）に当たる委任プレフィックスを isp が配る。
CE アドレスの形式は v6プラスと同じ Draft 方式とみなして期待値を計算している。実際の OCN バーチャルコネクトの回線では確認していない。

プロファイルを切り替えると、isp は前のプロファイルの BR・経路・検査ルールを消して作り直し、Kea の設定を読み直させる。
`lab.sh` は CE の systemd-networkd に DHCPv6 をやり直させ（`networkctl reconfigure eth0`）、新しい委任プレフィックスが届くのを待つ。

### dhcp モード

v6プラス自体は MAP ルールを DHCPv6 で配らないが、RFC 7598 で配る ISP 向けの経路を検査するため、
isp の Kea が `OPTION_S46_CONT_MAPE`（`lab.env` の `MAPE_RULE` / `MAPE_PORTPARAMS` / `BR_MAPE`）を常に配る。
ルールは組み込みの静的ルールと同じなので、期待値は v6plus モードと同じ。
なお、経路（`default dev mape0`）は `ce/30-mape0.network` により `systemd-networkd` が管理し、`mapeced` は Hub-and-Spoke モード専用のため FMR ルートは投入しない。

`./lab.sh test-dhcp` は次を確認する。

1. キャッシュを消して起動すると、networkd が保持している委任プレフィックスが先に届き、ルールがないため適用されないこと
2. networkd の Renew（Kea の T1 を 20 秒にしてある）に対する Reply で、委任プレフィックスは変わらないまま MAP ルールが届き、それを受け取って適用し、上記 1〜4 の検査に通ること
3. 受け取ったルールが `/var/lib/mapeced/rules.cache` に保存され、再起動後はキャッシュから適用されること

### RA のみ（DHCPv6-PD なし）環境

`./lab.sh test-ra` は、ひかり電話なし（ONU 直結）などの RA `/64` 環境を再現して次を確認する。

1. `ra` モード（`ra-multi` プロファイル）: Kea の PD プールを空にし、`radvd` で v6プラスの `/64` に加えて非マッチのグローバル `/64`（NGN 閉域網を模擬）と ULA `/64` を同時広告する。`prefix_source = "auto"`（既定）で RA にフォールバックし、ULA と非マッチプレフィックスを除外して MAP-E 通信および ICMP 変換が通ること
2. `ra-fixed` モード（`ra-multi` プロファイル）: 同一の複数プレフィックス環境で `prefix_source = "ra"` と `prefix_filter` により非マッチのグローバル `/64` を除外し、固定 IP サービスが動作すること
3. `UseOnLinkPrefix=no` + LAN `/64` 経路共存: WAN の drop-in に `UseOnLinkPrefix=no` を設定し、ダミーの `lan0` へ同一 `/64` 経路（metric 100）を向けた状態で MAP-E 通信が通ること、CE IPv6 `/128` が `local` テーブル優先で解決されること、`mapeced` 停止時に WAN の SLAAC `/64` アドレスが削除されないこと

### ICMP Time Exceeded

`./lab.sh test-icmp`（MAP-E のモード: v6plus・dhcp・ocn・ra）は、ICMP エラーに埋め込まれたポートの変換を検査する。

1. CE の nftables で inet 宛て UDP（ポート 33434）の TTL を 1 にして送り、isp に Time Exceeded を返させる
2. CE の tc がこの ICMP に mark 0x89 を付け、埋め込まれた送信元ポートを S 空間から C 空間へ戻していれば、conntrack は送った UDP の related と判定する
3. input フックで「mark 0x89 かつ related」の ICMP を数え、1 件以上あり、invalid が 0 件であることを確認する

検査用の nftables テーブル（`labicmp`）は終了時に削除する。

## 疑似 BR の検査

isp の nftables（プロファイルごとに `isp/br-v6plus.nft.in`・`isp/br-ocn.nft.in`）で、本物の BR と同じ条件のパケットを破棄する。mapeced に不具合があると通信できなくなる。

| ルール | 破棄するもの |
|---|---|
| `encap-limit` | Destination Options ヘッダー（Tunnel Encapsulation Limit）付きのトンネルパケット |
| `mape-bad-saddr` | MAP-E トンネルから来た、送信元が CE の IPv4 でないパケット |
| `mape-port-r0` | 送信元ポートが 0〜4095 のもの |
| `mape-port-psid` | 送信元ポートが PSID のポート集合に入っていないもの |
| `fixed-bad-saddr` | 固定 IP トンネルから来た、送信元が固定 IPv4 でないパケット |
| `ocn-bad-saddr` | OCN のトンネルから来た、送信元が CE の IPv4 でないパケット |
| `ocn-port-min` | 送信元ポートが 0〜1023 のもの（`p_exclude_max` の既定値 1023 に合わせている） |
| `ocn-port-psid` | 送信元ポートが PSID のポート集合に入っていないもの |

`encap-limit` は、v6プラスの BR の挙動を OCN のプロファイルにも当てはめている（OCN の BR の挙動は未確認）。

また BR のトンネルは、`lab.env` の期待値の CE アドレスを相手として張る。mapeced が CE アドレスを誤って計算すると、往復とも通らない。

どのルールで落ちたかは次で確認できる。

```bash
docker compose exec isp nft list table inet br
```

## 構成上の注意

- **Docker のネットワーク機能は使わない。** IP アドレスの自動割り当て、iptables、IPv6 の扱いが疑似 ISP と干渉するため、全コンテナを `network_mode: none` にし、`lab.sh` が veth でつなぐ。コンテナを作り直すと配線は消えるので、`./lab.sh up` からやり直す。
- **CE は systemd を PID 1 で動かす。** mapeced は委任プレフィックスを systemd-networkd の D-Bus から取得するため。
- **CE の `/sys` は読み取り専用にしている。** systemd-networkd は `/sys` に書き込めると udev の初期化完了を待つが、コンテナでは udev を動かさないため。
- **委任プレフィックスは各サービスの実アドレス範囲を使う。** 組み込みの静的ルールに当てるため。外部とはつながらない閉じた環境なので問題ない。
