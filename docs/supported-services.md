# 対応サービス

mapeced が対応している IPv4 over IPv6 の方式と、日本の主要な IPv4 over IPv6 サービス（IPv4 as a Service）への対応状況をまとめる。

## 対応状況の区分

| 区分 | 意味 |
|---|---|
| **動作確認済み** | 実際の回線で通信できることを確認した |
| **実装済み・未確認** | 必要な処理は実装しているが、実際の回線では確認していない |
| **未対応** | 必要な処理が実装されていない |

## 動作確認済みのサービス

| サービス | 確認した回線 | 設定 |
|---|---|---|
| v6プラス | NTT 西日本 フレッツ光クロス | `static_rule = true`、`ce_calc = "draft"` |
| v6プラス 固定 IP サービス | NTT 西日本 フレッツ光クロス | `[fixed_ip]` |

設定例は [config-format.md](config-format.md)、v6プラスの仕様は [v6plus-spec.md](v6plus-spec.md) を参照。

## mapeced が実装している方式

| 方式 | 設定の取得元 | 設定 | 状況 |
|---|---|---|---|
| MAP-E（静的ルール） | 組み込みのルール（`assets/static_rules.json`） | `static_rule = true` | v6プラスで動作確認済み |
| MAP-E（DHCPv6） | DHCPv6 の `OPTION_S46_CONT_MAPE`（RFC 7598） | 既定 | 実装済み・未確認（疑似 ISP 環境のみで確認） |
| IPIP（固定 IPv4 アドレス） | 設定ファイル（IPv4 アドレス・トンネル終端・インターフェース ID） | `[fixed_ip]` | v6プラス 固定 IP で動作確認済み |
| DS-Lite（RFC 6333 / RFC 6334） | 設定ファイル（AFTR FQDN / IPv6）または DHCPv6 `OPTION_AFTR_NAME` | `[dslite]` | 実装済み・未確認（疑似 ISP 環境で確認） |

いずれも IPv6 プレフィックスは systemd-networkd の DHCPv6-PD（`/56` 等）または RA（`/64`、ひかり電話なし / ONU 直結環境）から取得する（既定の `prefix_source = "auto"` では DHCPv6-PD を優先し、無ければ RA へフォールバックする。RA 環境は疑似 ISP 環境で確認済み、実回線での確認は未実施）。

組み込みの静的ルールには、v6プラス系のルール（PSID offset 4、`ruleprefix38` / `ruleprefix31`）と、OCN バーチャルコネクト系のルール（PSID offset 6、`ruleprefix38_20`、BR `2001:380:a120::9`）が含まれる。生成元は `tools/gen_v6plus_rules.py` を参照。

## 日本の主要な IPv4 over IPv6 サービス

いずれも NTT 東西のフレッツ光（NGN）の IPv6 IPoE 上で、VNE 事業者が提供するサービス。
方式は主に機器メーカーの動作確認一覧と設定例から整理したもので、各事業者の公式な技術仕様は確認していない。

| VNE 事業者 | サービス | 方式 | mapeced の対応状況 |
|---|---|---|---|
| JPIX | v6プラス | MAP-E | **動作確認済み** |
| JPIX | v6プラス 固定 IP サービス | IPIP | **動作確認済み** |
| NTT ドコモビジネス（旧 NTT コミュニケーションズ） | OCN バーチャルコネクト | MAP-E | 実装済み・未確認（疑似 ISP 環境で確認） |
| NTT ドコモビジネス | OCN バーチャルコネクト 固定 IP | IPv4 over IPv6 トンネル | 未対応（方式を未調査） |
| ビッグローブ | BIGLOBE IPv6 オプション | MAP-E（BIGLOBE 仕様。ルールは配信サーバーから取得） | 未対応（ルールの取得方式が未実装。静的ルールで通信できるかは未確認） |
| ビッグローブ | BIGLOBE IPv6 サービス | IPIP（手動設定）/ HB46PP（自動設定） | 未対応 |
| インターネットマルチフィード | transix | DS-Lite | 実装済み・未確認（疑似 ISP 環境で確認） |
| インターネットマルチフィード | transix IPv4 接続（固定 IP） | IPIP | 未対応（アドレスの登録が必要。後述） |
| アルテリア・ネットワークス | クロスパス（Xpass） | DS-Lite | 実装済み・未確認（疑似 ISP 環境で確認） |
| アルテリア・ネットワークス | クロスパス 固定 IP | IPIP | 未対応 |
| 朝日ネット | v6 コネクト | DS-Lite | 実装済み・未確認（疑似 ISP 環境で確認） |
| 朝日ネット | v6 コネクト 固定 IP | IPIP | 未対応 |
| BBIX | OCX 光 インターネット / v6IX | IPIP（手動設定）/ HB46PP（自動設定） | 未対応 |
| ソフトバンク（BBIX） | SoftBank 光 IPv6 高速ハイブリッド（IPv6 IPoE + IPv4） | 非公開 | 対象外（専用機器「光 BB ユニット」が必要で、方式が公開されていない） |

各 ISP は上記の VNE を通じてサービスを提供しているため、ISP 名ではなく VNE 名で判断する。
同じ VNE でも、NTT 東西や回線種別によって BR・AFTR のアドレスが異なる場合がある。

## 対応を広げるために必要な実装

### DS-Lite（transix、クロスパス、v6 コネクト）

実装済み（`[dslite]` セクション）。疑似 ISP 環境（`tools/lab` の `dslite` / `dslite-dhcp` モード）で、静的 AFTR FQDN の名前解決・DHCPv6 `OPTION_AFTR_NAME`（RFC 6334）・B4 アドレス付与・ポート制限なし SNAT・停止時の WAN IPv6 アドレス保持を確認済み。実回線での確認が残っている。

### IPIP 固定 IP の汎用化（transix、クロスパス、v6 コネクトの固定 IP）

現在の `[fixed_ip]` はトンネルを張るだけで、事業者へのアドレス登録を行わない。
transix の固定 IP では、アップデートサーバーの URL・ユーザー名・パスワード・インターフェース ID・トンネル終端装置の IPv6 アドレスが事業者から指定される（NEC の設定ガイドによる）。

- CE の IPv6 アドレスが決まった・変わったときに、アップデートサーバーへ HTTP で通知する
- 固定 IP が複数（IP8 / IP16 など）の契約で、アドレスを LAN 側に割り当てる（現在は /32 の 1 個のみ）

### HB46PP（BIGLOBE IPv6 サービス、v6IX など）

HB46PP（HTTP-Based IPv4 over IPv6 Provisioning Protocol）は、IPv4 over IPv6 の国内標準のプロビジョニング方式。
事業者から通知されたユーザー名・パスワードでプロビジョニングサーバーに問い合わせ、AFTR の FQDN、インターフェース ID、固定 IPv4 アドレスなどを取得してトンネルを張る。
仕様書は未確認。

### MAP-E のルール配信サーバー（BIGLOBE IPv6 オプションなど）

MAP ルールを DHCPv6 ではなく、事業者のサーバーから HTTP で取得する方式。
v6プラスでも同様のサーバーがあるが、利用には別途契約が必要とされるため、mapeced は公開情報から作った静的ルールで代替している（[v6plus-spec.md](v6plus-spec.md)）。

### OCN バーチャルコネクトの実回線での確認

疑似 ISP 環境（`tools/lab` の ocn モード）で、CE アドレス・PSID のポート集合・ICMP エラーの変換を確認した。
ただし CE アドレスの形式（Draft 方式）と BR の挙動は v6プラスと同じとみなしているため、実際の回線での確認が残っている。

## 出典

2026 年 12 月時点で参照した。

- ヤマハ「[動作確認済み IPv6 IPoE + IPv4 over IPv6 接続サービス](https://www.rtpro.yamaha.co.jp/RT/docs/ipoe_46/available_ipoe_46.html)」（VNE 事業者・サービス名・方式の一覧）
- ヤマハ「[HB46PP](https://www.rtpro.yamaha.co.jp/RT/docs/hb46pp/index.html)」
- ヤマハ「[transix](https://www.rtpro.yamaha.co.jp/RT/docs/transix/index.html)」
- NEC「[transix IPv4 接続（固定 IP）設定ガイド](https://jpn.nec.com/univerge/ix/Support/ipv6/transix-static/index.html)」
- NEC「[OCN バーチャルコネクト 固定 IP 設定例](https://jpn.nec.com/univerge/ix/Support/ipv6/OCN-VC/static-ip8.html)」
- アライドテレシス「[“IPv6 オプション” サービスによる IPv4・IPv6 インターネットへの同時接続](https://www.allied-telesis.co.jp/support/list/awp/rel/5.5.3-1.3/613-003066_F/docs/overview-373.html)」
- インターネットマルチフィード「[IPv4 接続（固定 IP）提供開始のお知らせ](https://www.mfeed.ad.jp/wp-content/uploads/2025/12/20190619.pdf)」
- ソフトバンク「[IPv6 高速ハイブリッド IPv6 IPoE + IPv4 に関する FAQ](https://www.softbank.jp/support/faq/view/19795)」
