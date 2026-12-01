# 疑似 ISP 環境（Docker）

ONU につながない Linux マシン（VM など）で、mapeced を端から端まで動かすための環境。
NGN（RA + DHCPv6-PD）、v6プラスの BR、インターネット側のホストを Docker コンテナで再現する。

```
 ce                          isp                                      inet
 ┌──────────────────┐        ┌───────────────────────────────────┐    ┌────────────────────┐
 │ systemd          │  eth0  │ radvd     RA（M / O フラグ）       │    │ HTTP サーバー       │
 │ systemd-networkd ├────────┤ Kea       DHCPv6-PD /56            ├────┤ 接続元の            │
 │ mapeced          │  wan0  │ 疑似 BR   ip6tnl ::64 / ::65       │core│ <IPv4>:<port> を返す│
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
./lab.sh test-all    # v6plus・固定 IP・DHCPv6 配布をすべて検査
./lab.sh down
```

| コマンド | 内容 |
|---|---|
| `./lab.sh up` | イメージをビルドして起動し、veth で配線する。mapeced を v6plus モードで起動する |
| `./lab.sh mode <v6plus\|fixed\|dhcp>` | mapeced の設定を切り替えて再起動する |
| `./lab.sh test` | 現在のモードを検査する |
| `./lab.sh test-dhcp` | DHCPv6 で MAP ルールを受け取るモード（dhcp）を検査する（下記） |
| `./lab.sh test-icmp` | ICMP Time Exceeded の埋め込みポートが変換されることを検査する（下記） |
| `./lab.sh test-all` | v6plus（ICMP を含む）・固定 IP・dhcp をすべて検査する |
| `./lab.sh logs [ce\|isp\|inet]` | ログを表示する（ce は mapeced と networkd の journal） |
| `./lab.sh shell <ce\|isp\|inet>` | コンテナに入る |
| `./lab.sh down` | 停止して削除する |

別の場所のバイナリを使う場合は `MAPECED_BIN=/path/to/mapeced ./lab.sh up`。
mapeced を作り直したときは、`./lab.sh mode v6plus`（または `fixed`）で再起動すれば新しいバイナリで動く。

## 検査内容

`./lab.sh test` は次を確認する。

1. mapeced が設定を適用し終えたこと（journal の「configuration applied」）
2. CE の IPv6 アドレス（eth0）と IPv4 アドレス（mape0）が期待値と一致すること
3. inet に ping が通ること
4. inet への HTTP が 5 回とも成功し、接続元の IPv4 が期待値と一致すること。v6plus モードでは、接続元ポートが PSID のポート集合に入っていること

期待値は `lab.env` にあり、v6プラスの仕様（`docs/v6plus-spec.md`）から mapeced とは独立に計算した値。

### dhcp モード

v6プラス自体は MAP ルールを DHCPv6 で配らないが、RFC 7598 で配る ISP 向けの経路を検査するため、
isp の Kea が `OPTION_S46_CONT_MAPE`（`lab.env` の `MAPE_RULE` / `MAPE_PORTPARAMS` / `BR_MAPE`）を常に配る。
ルールは組み込みの静的ルールと同じなので、期待値は v6plus モードと同じ。
ただし FMR フラグを立てて配るため、dhcp モードでは `lab.env` の `FMR_PREFIX` への FMR ルートが mape0 に張られていることも確認する。

`./lab.sh test-dhcp` は次を確認する。

1. キャッシュを消して起動すると、networkd が保持している委任プレフィックスが先に届き、ルールがないため適用されないこと
2. networkd の Renew（Kea の T1 を 20 秒にしてある）に対する Reply で、委任プレフィックスは変わらないまま MAP ルールが届き、それを受け取って適用し、上記 1〜4 の検査に通ること
3. 受け取ったルールが `/var/lib/mapeced/rules.cache` に保存され、再起動後はキャッシュから適用されること

### ICMP Time Exceeded

`./lab.sh test-icmp`（v6plus または dhcp モード）は、ICMP エラーに埋め込まれたポートの変換を検査する。

1. CE の nftables で inet 宛て UDP（ポート 33434）の TTL を 1 にして送り、isp に Time Exceeded を返させる
2. CE の tc がこの ICMP に mark 0x89 を付け、埋め込まれた送信元ポートを S 空間から C 空間へ戻していれば、conntrack は送った UDP の related と判定する
3. input フックで「mark 0x89 かつ related」の ICMP を数え、1 件以上あり、invalid が 0 件であることを確認する

検査用の nftables テーブル（`labicmp`）は終了時に削除する。

## 疑似 BR の検査

isp の nftables（`isp/br.nft.in`）で、本物の BR と同じ条件のパケットを破棄する。mapeced に不具合があると通信できなくなる。

| ルール | 破棄するもの |
|---|---|
| `encap-limit` | Destination Options ヘッダー（Tunnel Encapsulation Limit）付きのトンネルパケット |
| `mape-bad-saddr` | MAP-E トンネルから来た、送信元が CE の IPv4 でないパケット |
| `mape-port-r0` | 送信元ポートが 0〜4095 のもの |
| `mape-port-psid` | 送信元ポートが PSID のポート集合に入っていないもの |
| `fixed-bad-saddr` | 固定 IP トンネルから来た、送信元が固定 IPv4 でないパケット |

また BR のトンネルは、`lab.env` の期待値の CE アドレスを相手として張る。mapeced が CE アドレスを誤って計算すると、往復とも通らない。

どのルールで落ちたかは次で確認できる。

```bash
docker compose exec isp nft list table inet br
```

## 構成上の注意

- **Docker のネットワーク機能は使わない。** IP アドレスの自動割り当て、iptables、IPv6 の扱いが疑似 ISP と干渉するため、全コンテナを `network_mode: none` にし、`lab.sh` が veth でつなぐ。コンテナを作り直すと配線は消えるので、`./lab.sh up` からやり直す。
- **CE は systemd を PID 1 で動かす。** mapeced は委任プレフィックスを systemd-networkd の D-Bus から取得するため。
- **CE の `/sys` は読み取り専用にしている。** systemd-networkd は `/sys` に書き込めると udev の初期化完了を待つが、コンテナでは udev を動かさないため。
- **委任プレフィックスは v6プラスの実アドレス範囲を使う。** 組み込みの静的ルールに当てるため。外部とはつながらない閉じた環境なので問題ない。
