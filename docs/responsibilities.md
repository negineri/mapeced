# mapeced 責務定義

## 概要

本ドキュメントは、mapeced が担うべき責務と、systemd-networkd など外部コンポーネントとの境界を定義する。

**基本方針**: mapeced は **「`systemd-networkd` と静的な `nftables`（`/etc/nftables.conf`）だけでは実現できない、動的な IPv4 over IPv6 固有の処理だけを補う」** ためのデーモンとして位置づける。リンク管理・アドレス/プレフィックス取得・ルーティングは `systemd-networkd` へ、ファイアウォール・TCP MSS クランプ・ポート制限のない通常の SNAT/Masquerade は利用者の `nftables` へ委譲し、設定の二重管理を避ける。

---

## 責務の分担

### systemd-networkd が担う領域（mapeced は関与しない）

| 処理                                           | 備考                                    |
| ---------------------------------------------- | --------------------------------------- |
| WAN インターフェースの有効化・リンク管理       | `systemd.network` で設定                |
| WAN 側 IPv6 アドレス・RA / DHCPv6-PD の取得    | DHCPv6 IA_PD（`/56` 等）および RA（`/64`） |
| **トンネルの経路管理（デフォルトルート・経路表・VRF・`[RoutingPolicyRule]`）** | トンネル用 `.network` に `KeepConfiguration=yes`・`[Link] ActivationPolicy=manual` と `[Route]` を設定 |
| LAN インターフェースの IPv6 アドレス設定       | PD 環境は `systemd-networkd`、RA `/64` 環境は `odhcpd` リレーや `radvd` + `ndppd` 等の外部コンポーネントが担う |
| LAN 側 DHCPv4 / DHCPv6 サーバー                | `systemd-networkd` + `systemd-resolved` |
| DNS リゾルバ設定                               | `resolved` が担う                       |
| LAN 側インターフェースの作成・管理             | `systemd.netdev` で設定                 |

### mapeced が担う領域

#### 1. MAP Rule の取得

MAP Rule の取得元は設定によって次のいずれかになる。

- **DHCPv6**（既定）: WAN インターフェースを流れる DHCPv6 の Advertise / Reply を AF_PACKET ソケットで受信し、`OPTION_S46_CONT_MAPE`（RFC 7598）を解析する。systemd-networkd は MAP-E オプションを処理しないため、mapeced が独自に受信する。DHCPv6 のメッセージは送信しない。`map_rules_cache_file` を指定すると受信したルールを保存し、再起動直後はそこから復元する
- **静的ルール**（`static_rule = true`）: v6プラスなど DHCPv6 で配布しない ISP 向けに、埋め込みのルール（`assets/static_rules.json`）を使う
- **固定 IP サービス**（`[fixed_ip]`）: MAP Rule を使わず、設定の固定 IPv4 アドレス・BR・インターフェース ID を使う
- **DS-Lite**（`[dslite]`）: MAP Rule を使わず、設定または DHCPv6 `OPTION_AFTR_NAME`（RFC 6334）で取得した AFTR FQDN（または IPv6 アドレス）を名前解決し、WAN 側の既存 IPv6 アドレスと B4 アドレス（既定 `192.0.0.2`）でトンネルを張る

**入力**: DHCPv6 Advertise / Reply パケット、または設定
**出力**: MAP Rule (BMR/FMR)、Port Parameters (PSID offset, PSID length)

#### 2. MAP-E パラメータの計算

WAN で取得した有効な IPv6 プレフィックス候補（DHCPv6-PD または RA）と MAP Rule の中から、最長一致するものを選び、以下を計算する（NGN 閉域網プレフィックス等の複数グローバルプレフィックスが存在する場合は MAP ルールに一致するものを選択する）。

- **EA-bits の抽出**: IPv6 プレフィックスから Embedded Address bits を取り出す
- **IPv4 アドレスの決定**: IPv4 プレフィックスと EA-bits から CE の IPv4 アドレスを計算する
- **PSID の決定**: EA-bits から Port Set ID を導出する（EA-bits に PSID が含まれない場合は OPTION_S46_PORTPARAMS の値を使う）
- **SNAT 用ポートレンジの計算**: PSID offset・PSID length・PSID・`p_exclude_max` から、ポートセットと同数の連続ポートレンジを求める
- **IPv6 CE アドレスの構成**: MAP Rule の IPv6 プレフィックスに EA-bits を埋め込む

**入力**: MAP Rule、WAN IPv6 プレフィックス候補（DHCPv6-PD / RA）
**出力**: CE の IPv4 アドレス、CE の IPv6 アドレス、PSID、SNAT 用ポートレンジ

#### 3. WAN 側 IPv6 CE アドレスの設定

計算した CE の IPv6 アドレスを WAN インターフェースに付与する（重複アドレス検出は行わない: `IFA_F_NODAD`）。

- Netlink `RTM_NEWADDR` で IPv6 アドレスを追加する
- CE の IPv6 アドレスが変わった場合は、旧アドレスを削除してから付与し直す

**入力**: CE の IPv6 アドレス、WAN インターフェース名
**出力**: インターフェースへの IPv6 アドレス付与

#### 4. トンネルインターフェースの作成・管理

- `ip6tnl` タイプのトンネルインターフェースを Netlink 経由で **DOWN 状態**で作成する（`RTM_NEWLINK`）
- トンネルのローカルエンドポイントとして CE の IPv6 アドレスを設定する
- トンネルのリモートエンドポイントとして BR（Border Relay）の IPv6 アドレスを設定する
- Tunnel Encapsulation Limit オプションは付けない（v6プラスの BR はこれが付いたパケットを破棄する）
- CE の IPv4 アドレス（/32）をトンネルインターフェースに付与する
- nftables・tc の適用完了後にトンネルを **UP** にする（`systemd-networkd` 側で `[Link] ActivationPolicy=manual` を指定し `ConfigureWithoutCarrier` を無効（既定）にしておく前提で、トンネルの UP によりキャリアが確立しルートが設定された瞬間から SNAT・ポート変換が有効であることを保証するため）
- BR アドレスだけが変わった場合はトンネルのリモートエンドポイントのみ更新する
- 終了時・プレフィックス消失時にトンネルインターフェースを削除する（`RTM_DELLINK` によりカーネルが該当インターフェースのルートを全経路表から自動削除する）

※ MAP-E は Hub-and-Spoke モード（BR 経由）に対応し、FMR による CE 間直接通信（Mesh モード）およびルーティングテーブルの操作は行わない。

**入力**: CE IPv6 アドレス、BR IPv6 アドレス
**出力**: トンネルインターフェースの作成・UP

#### 5. SNAT ポート制限の設定

MAP-E では利用できるポート番号が PSID によって制限される。
nftables は SNAT に非連続なポートレンジを指定できないため、複数のブロックに分かれた MAP-E のポート集合をそのままでは指定できない。
そこで nftables で同数の連続ポートへ SNAT したのち、tc pedit で MAP-E のポート集合へ全単射に変換する。
nftables では SNAT と tc で使うパケットマークの付与のみを行う（TCP MSS クランプは静的設定で済むため利用者の `nftables` の責務）。
詳細は [mape-port-allocation.md](mape-port-allocation.md) を参照すること。

固定 IP サービスや DS-Lite などポート制限がないトンネルでは、必要な SNAT（固定 IP の `masquerade` / `snat`。DS-Lite は AFTR が NAPT を行うため B4 での NAT は不要）も利用者の `nftables` で静的に記述できるため、`mapeced` は `table ip mapeced` にも `tc` にもルールを生成しない（ポート制限付き MAP-E トンネルが 1 本もない場合、`table ip mapeced` 自体を作成しない）。また DS-Lite では WAN インターフェースへの IPv6 `/128` 付与・削除も行わず、systemd-networkd が管理する WAN 側 IPv6 アドレスの変化を `DescribeLink` で監視する。

**入力**: PSID offset、PSID length、PSID、`p_exclude_max`、トンネルインターフェース名、CE IPv4 アドレス
**出力**: nftables ルールセット（`table ip mapeced`）と tc フィルタ（トンネルインターフェースの clsact qdisc）

#### 6. WAN 側 IPv6 プレフィックスの監視（DHCPv6-PD / RA）

- systemd-networkd が取得した IPv6 プレフィックスを、D-Bus の `org.freedesktop.network1.Manager.DescribeLink` で問い合わせる
  - DHCPv6-PD: JSON の `DHCPv6Client.Prefixes`
  - RA（NDisc）: JSON の `Addresses`（`ConfigSource == "NDisc"`）およびオンリンク `Routes`（`ConfigSource == "NDisc"`、ゲートウェイなし）
- リンクローカル（`fe80::/10`）、ULA（`fc00::/7`）、valid lifetime 失効・`dadfailed`・`removing` のエントリを除外し、deprecated（`IFA_F_DEPRECATED` / `PreferredLifetime` 切れで valid lifetime 残存）な候補は優先度を下げて保持したうえで、`prefix_source`（`auto` / `dhcpv6_pd` / `ra`）および任意の `prefix_filter` に従って候補リストを組み立てる
- 問い合わせの契機は、netlink の IPv6 ルート・アドレス・リンクの変化イベントと、30 秒ごとの定期ポーリング
- プレフィックスが変化・失効した場合にパラメータ再計算・設定更新・クリーンアップを行う

**入力**: networkd の D-Bus 応答
**出力**: 再計算トリガー

#### 7. 設定のライフサイクル管理

- 起動時: 前回の残りの nftables テーブル・tc・トンネルを削除してから設定する
- プレフィックスや MAP Rule の変化時: 変化した項目だけを更新する（CE IPv6 アドレスが変わった場合は全体を作り直す）
- 委任プレフィックスが失われた場合: 設定を削除する
- 終了時（SIGTERM / SIGINT）: tc・nftables・アドレス・トンネルを削除してクリーンアップする（トンネル削除に伴い、カーネルが該当 `oif` のルートを自動削除する）

---

## 境界の整理

```
ISP
 │  DHCPv6 (IA_PD, OPTION_S46_CONT_MAPE) / RA (SLAAC /64)
 ▼
WAN インターフェース (例: eth0)
 │
 ├── systemd-networkd ─────────────────────────────────────────┐
 │    DHCPv6-PD / RA（NDisc）の受信                            │
 │    プレフィックス情報 → D-Bus (DescribeLink)                │
 │    トンネルのデフォルトルート・経路表・VRF・ip rule         │
 │                                                             │
 └── mapeced ──────────────────────────────────────────────────┤
      OPTION_S46_CONT_MAPE の受信・解析（AF_PACKET）           │
      IPv6 プレフィックスの監視（D-Bus + netlink イベント）    │
      EA-bits / PSID / ポートレンジ計算                        │
      CE IPv6 / IPv4 アドレス設定 (Netlink)                    │
      ip6tnl トンネル作成・管理 (Netlink)                      │
      nftables (MAP-E SNAT / マーク) + tc (ポート変換)         │
                                                               │
 ▼                                                             │
Linux ネットワークスタック ◄────────────────────────────────────┘
 │
 ├── LAN インターフェース (systemd-networkd / odhcpd / radvd+ndppd 等が管理)
 │    IPv6 RA 配布・NDP Proxy、DHCPv4/v6 サーバー
 │
 └── WAN トンネル経由で IPv4 通信
```

---

## mapeced が扱わない事項（明示的除外）

| 項目                                       | 理由                                                               |
| ------------------------------------------ | ------------------------------------------------------------------ |
| ルーティングテーブル・デフォルトルート・FMR ルート・`ip rule`・VRF | systemd-networkd の責務（設定の一元化・ポリシールーティング対応） |
| LAN 側インターフェースの作成・設定         | systemd-networkd の責務                                            |
| IPv4 アドレスの LAN 側への割り当て         | systemd-networkd の責務                                            |
| DHCPv4 / DHCPv6 サーバー                   | systemd-networkd の責務                                            |
| DNS / mDNS                                 | systemd-resolved の責務                                            |
| WAN 側リンクの物理管理                     | systemd-networkd の責務                                            |
| ファイアウォール・TCP MSS クランプ・通常 NAT（固定 IP） | 利用者の `nftables`（`/etc/nftables.conf`）で静的に記述可能（[nftables-example.conf](../contrib/nftables-example.conf)） |
| IPv6 RA 送出・RA リレー・NDP Proxy（LAN）  | systemd-networkd / odhcpd / radvd + ndppd 等外部コンポーネントの責務 |

---

## 関連仕様

- [RFC 7597](https://www.rfc-editor.org/rfc/rfc7597) — MAP-E アーキテクチャ
- [RFC 7598](https://www.rfc-editor.org/rfc/rfc7598) — DHCPv6 Options for MAP-E
- [RFC 7599](https://www.rfc-editor.org/rfc/rfc7599) — MAP-E のアドレスマッピングルール
- [RFC 6333](https://www.rfc-editor.org/rfc/rfc6333) — Dual-Stack Lite (DS-Lite)
- [RFC 6334](https://www.rfc-editor.org/rfc/rfc6334) — DHCPv6 Option for Dual-Stack Lite (`OPTION_AFTR_NAME`)
