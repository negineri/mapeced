# v6プラス MAP-E（単一トンネル）設定例

Debian 13（trixie）の 2 NIC 構成（WAN: `eth0` / LAN: `lan0`）で、v6プラス（JPNE）の MAP-E トンネル（`mape0`）を 1 本張る標準的な HGW 構成です。

実ファイル一式は [`configs/v6plus-mape/`](./configs/v6plus-mape/) にあります。

## 構成と役割分担

```text
[LAN クライアント 192.168.1.0/24]
    │
  lan0  192.168.1.1/24
    │
  Debian 13 HGW
    ├─ systemd-networkd
    │    ├─ eth0 : RA + DHCPv6-PD（/56 を受領）
    │    ├─ lan0 : IPv4 /24 + DHCPv4、IPv6 PD 払い出し + RA
    │    └─ mape0: IPv4 デフォルト経路
    ├─ nftables
    │    ├─ SPI ファイアウォール
    │    └─ TCP MSS クランプ
    └─ mapeced
         ├─ eth0 の /56 を監視
         ├─ mape0 トンネルの生成・維持
         ├─ PSID ポート制限 SNAT
         └─ tc pedit（ポート集合変換）

  eth0 ──▶ mape0（ip6tnl, IPv4 over IPv6）──▶ BR
```

> **ポイント**: MAP-E（PSID によるポート共有）では、LAN からの送信元ポートを割り当てられたポート範囲に制限する必要があるため、SNAT は `mapeced` が管理する `table ip mapeced` に任せます。ユーザーの `/etc/nftables.conf` 側では `mape0` 向けの `masquerade` を書かないでください。

## 1. systemd-networkd

設定ファイルは `/etc/systemd/network/` に配置します。

### WAN: `10-wan.network`

実ファイル: [`configs/v6plus-mape/networkd/10-wan.network`](./configs/v6plus-mape/networkd/10-wan.network)

```ini
# WAN（ONU / HGW 直結・DHCPv6-PD /56）
[Match]
# WAN 側 NIC 名（環境に合わせて enp1s0 等へ変更）
Name=eth0

[Network]
# IPv6 のみ DHCPv6 を有効化（IPv4 は MAP-E トンネル経由）
DHCP=ipv6
# 上流ルーターからの RA（デフォルト経路・DNS 等）を受信する
IPv6AcceptRA=yes
# IPv6 リンクローカルアドレスのみ自動生成する
LinkLocalAddressing=ipv6
# networkd 再起動・停止時にも DHCPv6 リース（委任プレフィックス）を保持する
KeepConfiguration=dhcp-on-stop

[DHCPv6]
# RA の M/O フラグに依存せず DHCPv6 Solicit を送信する（NGN / ひかり電話なし環境向け）
WithoutRA=solicit
# ISP に /56 プレフィックスの委任（IA_PD）を希望するヒント
PrefixDelegationHint=::/56
# 委任されたプレフィックスを LAN 側インターフェースへの配分に利用する
UseDelegatedPrefix=yes
# IA_NA（単体 IPv6 アドレス）は要求せず、IA_PD のみ取得する
UseAddress=no
# ホスト名を DHCPv6 サーバーへ送信しない
SendHostname=no
# Rapid Commit を無効化（通常の 4 ウェイハンドシェイクを使用）
RapidCommit=no
# DUID にリンク層アドレス（DUID-LL）を使用する
DUIDType=link-layer

[Link]
# 起動時に systemd-networkd-wait-online の完了待ち対象にしない
RequiredForOnline=no
```

### LAN: `20-lan.network`

実ファイル: [`configs/v6plus-mape/networkd/20-lan.network`](./configs/v6plus-mape/networkd/20-lan.network)

```ini
# LAN（IPv4 DHCP サーバー + IPv6 RA / DHCPv6-PD 配分）
[Match]
# LAN 側 NIC 名（環境に合わせて enp2s0 等へ変更）
Name=lan0

[Network]
# HGW の LAN 側 IPv4 アドレス（LAN クライアントのデフォルトゲートウェイ）
Address=192.168.1.1/24
# LAN 向け IPv4 DHCP サーバーを有効化する
DHCPServer=yes
# LAN 側へ IPv6 RA（SLAAC / デフォルト経路 / RDNSS）を広告する
IPv6SendRA=yes
# WAN で受け取った DHCPv6-PD プレフィックスから LAN へ /64 を自動配分する
DHCPPrefixDelegation=yes
# IPv4 パケット転送を有効化する
IPv4Forwarding=yes
# IPv6 パケット転送を有効化する
IPv6Forwarding=yes

[DHCPServer]
# 払い出し開始オフセット（192.168.1.100 から配布）
PoolOffset=100
# 払い出しアドレス数（192.168.1.100〜192.168.1.199 の 100 個）
PoolSize=100
# DHCPv4 応答に DNS サーバー情報を含める
EmitDNS=yes
# LAN クライアントへ通知する IPv4 DNS サーバー（HGW 上の systemd-resolved）
DNS=192.168.1.1

[IPv6SendRA]
# RDNSS として HGW 自身の LAN 側リンクローカルアドレスを広告する（固定値不要）。
# 問い合わせは systemd-resolved（resolved/lan.conf の DNSStubListenerExtra=::）が受け、ISP の DNS へ転送する
DNS=_link_local

[DHCPPrefixDelegation]
# プレフィックスの取得元となる WAN 側インターフェース名
UplinkInterface=eth0
# 委任された /56 のうち LAN へ割り当てる /64 のサブネット ID（例: ::1::/64）
SubnetId=0x1
```

### MAP-E トンネル経路: `30-mape0.network`

実ファイル: [`configs/v6plus-mape/networkd/30-mape0.network`](./configs/v6plus-mape/networkd/30-mape0.network)

`mapeced` はトンネルデバイス `mape0` の作成・アドレス付与・UP までを行い、ルーティングは `systemd-networkd` に委ねます。

```ini
# MAP-E トンネルの経路管理（systemd-networkd 委譲）
[Match]
# mapeced.toml の [mape] tunnel_interface と一致させる
Name=mape0

[Network]
# mapeced がトンネルに付与した IPv4 アドレス等を networkd が上書き・削除しないようにする
KeepConfiguration=yes
# トンネルデバイス上の不要なリンクローカルアドレス生成を抑止する
LinkLocalAddressing=no
# トンネル経由の IPv4 パケット転送を有効化する
IPv4Forwarding=yes

[Route]
# IPv4 デフォルト経路を mape0 へ向ける
Destination=0.0.0.0/0

[Link]
# リンクの生成・UP/DOWN は mapeced 側で制御する
ActivationPolicy=manual
# 起動時に systemd-networkd-wait-online の完了待ち対象にしない
RequiredForOnline=no
```

## 2. nftables

実ファイル: [`configs/v6plus-mape/nftables.conf`](./configs/v6plus-mape/nftables.conf)

`/etc/nftables.conf` に配置します。`table inet hgw` のみを管理するため、`mapeced` が管理する `table ip mapeced` とは干渉しません。

```nft
#!/usr/sbin/nft -f
# Debian 13 HGW 設定例: v6プラス MAP-E（単一トンネル）
# ※ MAP-E のポート制限付き SNAT と tc マークは mapeced が table ip mapeced で自動管理する

# mapeced が管理する table ip mapeced を消さないよう、flush ruleset ではなく自テーブルのみ初期化する
table inet hgw
flush table inet hgw

table inet hgw {
	chain input {
		# HGW 自身宛ての通信は既定で破棄し、必要な通信のみ許可する
		type filter hook input priority filter; policy drop;

		# 確立済み・関連通信を許可し、不正な状態のパケットは破棄する
		ct state established,related accept
		ct state invalid drop
		# ループバックおよび LAN 側からの通信（DHCP / DNS / SSH 管理等）を許可する
		iif "lo" accept
		iifname "lan0" accept

		# WAN (IPv6): MAP-E カプセル化パケット（IPv4-in-IPv6）・ICMPv6（ND / PMTUD 等）・DHCPv6 応答
		iifname "eth0" meta l4proto ipip accept
		iifname "eth0" icmpv6 type {
			destination-unreachable,
			packet-too-big,
			time-exceeded,
			parameter-problem,
			echo-request,
			nd-router-advert,
			nd-neighbor-solicit,
			nd-neighbor-advert,
		} accept
		iifname "eth0" udp sport 547 udp dport 546 accept

		# トンネル内 ICMPv4（PMTUD・疎通確認等）
		iifname "mape0" icmp type { destination-unreachable, time-exceeded, echo-request } accept
	}

	chain forward {
		# ルーティング（転送）通信は既定で破棄し、LAN 発の通信のみ許可する
		type filter hook forward priority filter; policy drop;

		# 戻り通信を許可し、不正な状態のパケットは破棄する
		ct state established,related accept
		ct state invalid drop

		# LAN → インターネット（IPv4: mape0, IPv6: eth0）
		iifname "lan0" oifname { "mape0", "eth0" } accept
	}

	# TCP MSS クランプ（トンネル MTU に合わせて SYN / SYN-ACK の MSS を調整）
	chain clamp {
		type filter hook forward priority mangle; policy accept;
		iifname "mape0" tcp flags syn tcp option maxseg size set rt mtu
		oifname "mape0" tcp flags syn tcp option maxseg size set rt mtu
	}
}
```

## 3. mapeced

実ファイル: [`configs/v6plus-mape/mapeced.toml`](./configs/v6plus-mape/mapeced.toml)

`/etc/mapeced/config.toml` に配置します。

```toml
# WAN 側インターフェース名（環境に合わせて enp1s0 等へ変更）
upstream_interface = "eth0"

[mape]
# mapeced が作成・管理する ip6tnl トンネルインターフェース名
tunnel_interface = "mape0"
# true: 組み込み静的ルール（JPNE v6プラス等）から自動選択 / false: DHCPv6 から取得
static_rule      = true
# CE IPv6 アドレスの計算方式（v6プラス等の draft 実装は "draft"、RFC 準拠は "rfc7597"）
ce_calc          = "draft"
# トンネル MTU（IPv6 ヘッダ 40 バイト分を引いた 1460 バイト）
tunnel_mtu       = 1460
# 除外ポート上限値（0〜4095 を除外し、4096 以上のポート集合のみを使用）
p_exclude_max    = 4095
```

> **補足**: `static_rule = true` により、JPNE v6プラス等の組み込み静的ルールから `eth0` の委任プレフィックスに合致する BMR が自動選択されます。DHCPv6（`OPTION_S46_CONT_MAPE`）経由でルールを受け取る場合は `static_rule` を省略（既定 `false`）し、必要に応じて `map_rules_cache_file` を指定します（詳細は [`docs/config-format.md`](../config-format.md) を参照）。

## 4. LAN 向け DNS（`systemd-resolved`）

実ファイル: [`configs/v6plus-mape/resolved/lan.conf`](./configs/v6plus-mape/resolved/lan.conf)

`/etc/systemd/resolved.conf.d/lan.conf` に配置します（`apt-get install systemd-resolved` が必要）。LAN の IPv4 端末が問い合わせる `192.168.1.1` と、`20-lan.network` の `[IPv6SendRA] DNS=_link_local` で広告する LAN 側リンクローカルアドレス（`::` で待ち受け）で受け、ISP から通知された DNS サーバーへ転送します（[README](README.md#lan-向け-dns) を参照）。

```ini
# /etc/systemd/resolved.conf.d/lan.conf
# LAN 向け DNS: HGW の LAN 側アドレスでも systemd-resolved のスタブリスナーを待ち受け、
# WAN（eth0）の DHCPv6 / RA で ISP から通知された DNS サーバーへ転送する
[Resolve]
# LAN 側 IPv4 クライアント（DHCPv4 の DNS= で配布）からの問い合わせを待ち受けるアドレス
DNSStubListenerExtra=192.168.1.1
# LAN 側 RA で広告するリンクローカルアドレス（[IPv6SendRA] DNS=_link_local）宛ての問い合わせを受けるため、
# IPv6 は全アドレスで待ち受ける（固定値不要）。WAN・トンネルからの 53 番は nftables の input で破棄される
DNSStubListenerExtra=::
```

## 5. 適用と動作確認

```bash
sudo cp docs/examples/configs/v6plus-mape/networkd/*.network /etc/systemd/network/
sudo cp docs/examples/configs/v6plus-mape/nftables.conf /etc/nftables.conf
sudo cp docs/examples/configs/v6plus-mape/mapeced.toml /etc/mapeced/config.toml
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo cp docs/examples/configs/v6plus-mape/resolved/lan.conf /etc/systemd/resolved.conf.d/lan.conf

sudo networkctl reload
sudo systemctl enable --now nftables mapeced
sudo systemctl restart systemd-resolved
```

確認コマンド:

```bash
ip -d link show mape0
ip -4 route show default
sudo nft list table ip mapeced
sudo nft list table inet hgw
resolvectl dns eth0   # ISP から通知された DNS サーバー
```

`tools/lab` での自動検証は `./lab.sh test-examples` で実行できます。
