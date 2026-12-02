# v6プラス 技術仕様

## 概要

v6プラスは、JPIX（株式会社日本インターネットエクスチェンジ）が提供する MAP-E（RFC 7597）ベースの IPv4 over IPv6 サービスである。
複数の ISP が v6プラスを採用しており、本ドキュメントでは初期実装ターゲットとしての仕様を整理する。

---

## MAP-E パラメータ（v6プラス固有値）

| パラメータ                       | 値        | 説明                                 |
| -------------------------------- | --------- | ------------------------------------ |
| PSID offset (a)                  | 4         | ポートセット先頭のオフセットビット数 |
| PSID length (k)                  | 8         | PSID のビット長                      |
| 1 アドレスあたりの共有ユーザー数 | 2^k = 256 | PSID 値の数                          |
| ユーザーあたり利用可能ポート数   | 240       | 後述の計算参照                       |

> v6プラスでは MAP Rule（BMR: Basic Mapping Rule）の IPv4/IPv6 プレフィックスおよび BR の IPv6 アドレスは、
> DHCPv6 の `OPTION_S46_CONT_MAPE`（code 94）では配布されない。
> 代わりに JPIX が事前に通告した専用サーバーから HTTP で取得する方式が採用されているが、
> このサーバーへのアクセスには別途契約が必要である。
> そのため、v6プラス用の MAP ルールはインターネット上の公開情報を元にアプリケーションに静的に埋め込むのが現実的である。

---

## MAP ルールの取得方式

### v6プラスにおける MAP ルール配布方式

v6プラスでは RFC 7598 で定義された DHCPv6 オプション（`OPTION_S46_CONT_MAPE`、code 94）による MAP ルール配布は行われない。
JPIX が運営する専用サーバーから HTTP で取得する方式が採用されているが、このサーバーへのアクセスには別途契約が必要である。

そのため、本実装では インターネット上の公開情報に基づき MAP ルールをアプリケーションに静的に埋め込む方針とする。
静的ルールは `assets/static_rules.json` に格納されており、設定ファイルで `static_rule = true` および `ce_calc = "draft"` を指定することで使用される。

### 静的埋め込みが必要な情報

| 項目                             | 説明                           |
| -------------------------------- | ------------------------------ |
| IPv4 プレフィックス（prefix4）   | MAP ルールの IPv4 アドレス範囲 |
| IPv6 プレフィックス（rule_ipv6） | MAP ルールの IPv6 アドレス範囲 |
| EA-bits 長（ea-len）             | 埋め込みアドレスビット長       |
| BR の IPv6 アドレス              | ボーダーリレーのエンドポイント |

### 参考：RFC 7598 DHCPv6 オプション構造

他の MAP-E サービスでは RFC 7598 に従い DHCPv6 で MAP ルールを配布する場合がある。その構造を参考として示す。

```
OPTION_S46_CONT_MAPE (code 94)          ← MAP-E コンテナ
  └─ OPTION_S46_RULE (code 89)          ← BMR（Basic Mapping Rule）
       ├─ flags           (1 byte)       ← bit0: FMR フラグ
       ├─ ea-len          (1 byte)       ← EA-bits 長（ビット数）
       ├─ prefix4-len     (1 byte)       ← IPv4 プレフィックス長
       ├─ ipv4-prefix     (4 bytes)      ← IPv4 プレフィックス
       ├─ ipv6-prefix-len (1 byte)       ← IPv6 プレフィックス長
       ├─ ipv6-prefix     (可変長)       ← IPv6 プレフィックス
       └─ OPTION_S46_PORTPARAMS (code 93)
            ├─ offset     (1 byte)       ← PSID offset a = 4
            ├─ psid-len   (1 byte)       ← PSID length k = 8
            └─ psid       (2 bytes)      ← PSID（左詰め）。EA-bits が PSID を含む場合は EA-bits の値を使う
  └─ OPTION_S46_BR (code 90)            ← BR の IPv6 アドレス（16 bytes）
```

- **ea-len**: EA-bits（Embedded Address bits）の長さ。IPv4 サフィックスと PSID の合計ビット数
- **PSID offset (a)**: ポート番号の上位 a ビット（R）の幅。R=0 のポート範囲（幅 `2^(16-a)`、a=4 なら 0〜4095）は使わない
- **PSID length (k)**: PSID のビット数。k=8 で 256 ユーザーが 1 つの IPv4 アドレスを共有
- **PSID**: この CE（Customer Edge）に割り当てられた Port Set ID

---

## IPv6 アドレスからのパラメータ導出

### EA-bits の抽出

IA_PD で委任された IPv6 プレフィックス（CE prefix）から EA-bits を抽出する。

```
CE IPv6 prefix:  [  MAP Rule IPv6 prefix  ][    EA-bits    ][ ... ]
                 |<---- rule-prefix-len --->|<-- ea-len --->|
```

**手順:**

1. DHCPv6 IA_PD（例: `/56`）または RA（`/64`、ひかり電話なし等）で配布されたプレフィックスを取得する
2. MAP Rule の IPv6 プレフィックス長（rule-prefix-len）に続く ea-len ビットを抽出する
   ```
   ea_bits = (ce_prefix >> (128 - rule_prefix_len - ea_len)) & ((1 << ea_len) - 1)
   ```

> **RA `/64` 環境での bit 56..63（サブネット ID）の扱い**:
> v6プラス / OCN バーチャルコネクトの MAP ルールでは `rule_prefix_len + ea_len = 56` となる。RFC 7597 Section 5.2 / 6 に従い、ステートレスな BR が CE の MAP IPv6 アドレスを一意に再構成できるよう、`rule_prefix_len + ea_len`〜64 bit のサブネット ID 領域は 0 で埋められる。NTT NGN の RA 環境では契約 `/56` の先頭 `/64`（bit 56..63 = `00`）が広告されるため一致する。もし上流ルーター配下などで bit 56..63 が非 0 の `/64` を受け取った場合、計算された CE IPv6 が受信 `/64` の外に出て通信できないため、MAP-E では警告ログを出力して当該候補をスキップする（固定 IP サービスでは上位 64 bit をそのまま保持するため利用可能）。

### IPv4 アドレスの導出

```
ipv4_suffix_len = 32 - prefix4_len
psid_bits       = ea_len - ipv4_suffix_len

ipv4_suffix = ea_bits >> psid_bits        ← EA-bits の上位ビット
psid        = ea_bits & ((1 << psid_bits) - 1)  ← EA-bits の下位ビット（= k ビット）

ipv4_addr   = ipv4_prefix | ipv4_suffix
```

> `psid_bits` は PSID length k と一致する。
> EA-bits に PSID が含まれない（`ea_len <= ipv4_suffix_len`）場合は、OPTION_S46_PORTPARAMS の PSID を使う。

### CE の IPv6 アドレスの構成

#### RFC 7597 Section 5.2 の定義

インターフェース識別子（下位 64 ビット）のレイアウト:

```
 63      48 47     16 15      0
+----------+----------+--------+
|    0x00  | IPv4 addr|  PSID  |
| (16 bits)| (32 bits)|(16 bits)|
+----------+----------+--------+
```

アドレス全体:

```
[  MAP Rule IPv6 prefix  ][ EA-bits ][ 0x0000 ][ IPv4 addr ][ PSID ]
 <-- rule_prefix_len ---->           <-16 pad-> <-- 32 --> <-- 16 -->
```

#### v6プラスの実装（[Internet Draft](https://datatracker.ietf.org/doc/html/draft-ietf-softwire-map-03#section-6) 準拠）

v6プラスではインターフェース識別子のレイアウトが RFC 7597 と異なる。
先頭パディングが 16 ビットではなく **8 ビット** となり、末尾に **8 ビット** のパディングが追加される。

```
 63   56 55     24 23      8 7     0
+-------+----------+--------+-------+
|  0x00 | IPv4 addr|  PSID  |  0x00 |
|(8bits)| (32 bits)|(16 bits)|(8bits)|
+-------+----------+--------+-------+
```

アドレス全体:

```
[  MAP Rule IPv6 prefix  ][ EA-bits ][ 0x00 ][ IPv4 addr ][ PSID ][ 0x00 ]
 <-- rule_prefix_len ---->           <-8pad-> <-- 32 --> <-- 16 --> <-8pad->
```

具体的な実装:

```
ce_ipv6 = rule_ipv6_prefix
ce_ipv6[rule_prefix_len : rule_prefix_len+ea_len] = ea_bits
ce_ipv6[128-56 : 128-24]                           = ipv4_addr   (32 bits)
ce_ipv6[128-24 : 128-8 ]                           = psid   (16 bit 欄に右詰め、上位は 0)
# ce_ipv6[128-8 : 128] は 0x00 (暗黙の 0 埋め)
```

> RFC 7597 では `ce_ipv6[128-48 : 128-16] = ipv4_addr` だが、
> v6プラスでは先頭パディングが 8 ビット短いため `128-56` から始まる点が異なる。
>
> PSID は 16 ビット欄に**右詰め**で格納する（例: k=8, PSID=0xC4 → IID 下位 24 ビットは `0x00C400`）。
> NTT 西日本 光クロス上の XG-100NE が BR と通信する際の CE アドレスで確認済み。

---

### 固定 IP サービスの CE アドレス

v6プラスの固定 IP サービスでは MAP ルールを使わない。CE の IPv6 アドレスは、委任プレフィックスの先頭 /64 と、ISP から通知されるインターフェース ID を組み合わせたものになる。

```
[ 委任プレフィックスの先頭 64 bit ][ インターフェース ID (64 bit) ]
```

NTT 西日本 光クロスの実機で観測したインターフェース ID は `0x00 | 固定 IPv4 | 0x0000 | 0x00`（Draft 方式で PSID = 0 と同じ形）だった。
ただし ISP がこの規則を保証しているとは限らないため、mapeced は IPv4 から算出せず、設定（`fixed_ip.interface_id`）で与える。

BR は MAP-E 用とは別のアドレスになる（NTT 西日本 光クロスの実機では `2404:9200:225:100::65`）。
ポート制限はなく、全ポートを使用できる。

---

## ポートセットの計算（RFC 7597 Section 5.1）

PSID と offset、length から利用可能なポート番号集合を計算する。

### パラメータ

| 記号         | 値（v6プラス） | 説明                                     |
| ------------ | -------------- | ---------------------------------------- |
| a            | 4              | PSID offset（R のビット数）              |
| k            | 8              | PSID length                              |
| m = 16-a-k   | 4              | ブロック内のポート番号 j のビット数      |
| 2^a          | 16             | R の値の数（ポートブロック数 + 1）       |

### ポート番号の算出式

```
Port(R, j) = R * 2^(k+m) + PSID * 2^m + j

ただし:
  R ∈ [a_min, 2^a - 1] = [1, 15]    （R=0 は使わない。a_min は p_exclude_max から決まる）
  j ∈ [0, 2^m - 1]     = [0, 15]
```

### ポートセット例（PSID=5 の場合）

```
R=1:  1 * 4096 + 5 * 16 + [0..15] = 4176 〜 4191
R=2:  2 * 4096 + 5 * 16 + [0..15] = 8272 〜 8287
...
R=15: 15 * 4096 + 5 * 16 + [0..15] = 61536 〜 61551
```

合計: 15 範囲 × 16 ポート = **240 ポート / ユーザー**

### 使わないポート範囲

R=0 に該当するポート（0〜4095）は使わない。ウェルノウンポート（0〜1023）を含む。
mapeced は `p_exclude_max`（既定 1023）以下のポートを含む R を使わないため、v6プラスでは a_min = 1 となり R=0 が除かれる。

---

## NAPT 設定

v6プラスの場合（a=4, k=8）、ポート番号の構造は以下の通り:

```
Port [15:12] = R     (4 bits)
Port [11:4]  = PSID  (8 bits)
Port [3:0]   = j     (4 bits)
```

このポート集合は連続していないため、nftables で同数の連続ポート（32784〜33023）へ SNAT し、tc pedit で上記の集合へ変換する。
詳細は [mape-port-allocation.md](mape-port-allocation.md) を参照。

---

## トンネル設定

### インターフェースタイプ

`ip6tnl` タイプのトンネルを使用する（Linux kernel の `ip6_tunnel` モジュール）。

```bash
# 相当する ip コマンド（実装では Netlink を直接使用）
ip -6 tunnel add mape0 mode ip4ip6 \
  local <CE_IPv6_addr> \
  remote <BR_IPv6_addr> \
  dev <wan_iface> encaplimit none
ip link set mape0 up
ip addr add <CE_IPv4_addr>/32 dev mape0
ip route add default dev mape0
```

v6プラスの BR は Tunnel Encapsulation Limit オプション（Destination Options ヘッダー）付きのパケットを破棄するため、`encaplimit none` が必要。

### MTU

MAP-E では IPv6 カプセル化により MTU が減少する。

| 項目                           | 値         |
| ------------------------------ | ---------- |
| IPv6 ヘッダーオーバーヘッド    | 40 bytes   |
| 推奨 MTU（WAN が 1500 の場合） | 1460 bytes |

TCP MSS のクランプは静的設定で済むため mapeced では行わず、利用者の nftables で設定する（[contrib/nftables-example.conf](../contrib/nftables-example.conf)）。

---

## 実装上の考慮事項

### MAP ルールの管理

v6プラスの MAP ルールはアプリケーションに静的に埋め込まれている（`assets/static_rules.json`）。
IA_PD で委任された IPv6 プレフィックスが取得できれば、埋め込みルールを用いてすべてのパラメータを計算できる。

- mapeced は systemd-networkd に D-Bus（`DescribeLink`）で委任プレフィックスを問い合わせ、その変化を検知する
- MAP ルール自体の変更は実装のアップデートとして扱う

### リース更新時の挙動

パラメータを再計算し、前回の値と比べて次のように更新する（上の行ほど優先）。

| 変化                                         | 対応                                   |
| -------------------------------------------- | -------------------------------------- |
| CE IPv6 アドレス変化（IPv4・PSID の変化を含む） | 全設定を削除して適用し直す             |
| BR アドレス変化                              | トンネルリモートエンドポイントのみ更新 |
| FMR の有無・プレフィックス変化               | FMR ルートのみ張り替え                 |
| 変化なし                                     | 何もしない                             |
| 委任プレフィックスの消失                     | 全設定を削除する                       |

### systemd-networkd との競合回避

- mapeced は IA_PD の取得を systemd-networkd に委ねる
- DHCPv6 モードでも AF_PACKET ソケットで受信するだけで、DHCPv6 クライアントポート（UDP 546）をバインドしないため、競合は発生しない

---

## 関連仕様・参考資料

- [RFC 7597](https://www.rfc-editor.org/rfc/rfc7597) — MAP-E アーキテクチャとアドレスマッピングルール
- [RFC 7598](https://www.rfc-editor.org/rfc/rfc7598) — DHCPv6 Options for MAP-E (`OPTION_S46_CONT_MAPE`)
- [RFC 7599](https://www.rfc-editor.org/rfc/rfc7599) — MAP-E アドレスマッピングルール詳細
- [v6プラス サービス](https://www.v6plus.jp/) — JPIX 公式サービスページ
