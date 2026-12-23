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
#
# - Name=eth0 は WAN 側 NIC 名。環境に合わせて enp1s0 等へ読み替える。
# - DHCPv6 では委任プレフィックス（IA_PD、/56 を希望）だけを受け取り（UseAddress=no）、
#   LAN 側へ /64 ずつ配分する（UseDelegatedPrefix=yes）。mapeced はこのプレフィックスから CE アドレスを計算する。
# - WithoutRA=solicit で、RA の M/O フラグを待たずに DHCPv6 を開始する。
# - KeepConfiguration=dhcp-on-stop で、networkd の停止・再起動時も委任プレフィックスを手放さない。
# - ISP から DHCPv6 / RA で通知された DNS サーバーは systemd-resolved に渡される（UseDNS= の既定値）。
# - SendHostname=no・RapidCommit=no・DUIDType=link-layer は NGN の DHCPv6 サーバー向けの一般的な設定。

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
UseAddress=no
SendHostname=no
RapidCommit=no
DUIDType=link-layer

[Link]
RequiredForOnline=no
```

### LAN: `20-lan.network`

実ファイル: [`configs/v6plus-mape/networkd/20-lan.network`](./configs/v6plus-mape/networkd/20-lan.network)

```ini
# LAN（IPv4 DHCP サーバー + IPv6 RA / DHCPv6-PD 配分）
#
# - Name=lan0 は LAN 側 NIC 名。環境に合わせて enp2s0 等へ読み替える。
# - IPv4: HGW のアドレス 192.168.1.1/24 をゲートウェイとし、DHCPv4 で .100〜.199 を配布する。
#   DNS には HGW 自身（192.168.1.1、systemd-resolved が resolved/lan.conf で待ち受け）を通知する。
# - IPv6: WAN（eth0）の委任プレフィックスからサブネット ID 0x1 の /64 を割り当て、RA で広告する。
#   RA の RDNSS には HGW 自身の LAN 側リンクローカルアドレスを載せる（DNS=_link_local。固定の IPv6 アドレス不要）。
#   systemd-resolved が DNSStubListenerExtra=:: でこれを受け、ISP から通知された DNS サーバーへ転送する。
# - パケット転送は networkd.conf.d/forwarding.conf で全体に有効にしている（リンク単位の IPv6Forwarding= だけでは IPv6 は転送されない）。

[Match]
Name=lan0

[Network]
Address=192.168.1.1/24
DHCPServer=yes
IPv6SendRA=yes
DHCPPrefixDelegation=yes

[DHCPServer]
PoolOffset=100
PoolSize=100
EmitDNS=yes
DNS=192.168.1.1

[IPv6SendRA]
DNS=_link_local

[DHCPPrefixDelegation]
UplinkInterface=eth0
SubnetId=0x1
```

### MAP-E トンネル経路: `30-mape0.network`

実ファイル: [`configs/v6plus-mape/networkd/30-mape0.network`](./configs/v6plus-mape/networkd/30-mape0.network)

`mapeced` はトンネルデバイス `mape0` の作成・アドレス付与・UP までを行い、ルーティングは `systemd-networkd` に委ねます。

```ini
# MAP-E トンネルの経路管理（systemd-networkd 委譲）
#
# - Name=mape0 は mapeced.toml の [mape] tunnel_interface と一致させる。
# - トンネルの作成・アドレス付与・UP は mapeced が行う。networkd は経路だけを管理する。
#   - ActivationPolicy=manual: networkd がリンクを UP/DOWN しない（mapeced が nftables・tc の準備後に UP する）。
#   - KeepConfiguration=yes: mapeced が付与したアドレスを networkd が削除しない。
#   - LinkLocalAddressing=no: トンネルに IPv6 リンクローカルアドレスを付けない。
# - [Route] Destination=0.0.0.0/0 で IPv4 デフォルト経路をこのトンネルへ向ける。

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

### パケット転送: `networkd.conf.d/forwarding.conf`

実ファイル: [`configs/v6plus-mape/networkd.conf.d/forwarding.conf`](./configs/v6plus-mape/networkd.conf.d/forwarding.conf)

`/etc/systemd/networkd.conf.d/forwarding.conf` に配置します。IPv6 の転送には `.network` のリンク単位の設定ではなく、この全体設定が必要です（[README](README.md#パケット転送) を参照）。

```ini
# /etc/systemd/networkd.conf.d/forwarding.conf
#
# HGW として IPv4 / IPv6 のパケット転送を全インターフェースで有効にする。
#
# - IPv6 は .network のリンク単位の IPv6Forwarding= だけでは転送されず、この全体設定
#   （net.ipv6.conf.all.forwarding）が必要。IPv4 もここで有効にすれば、各 .network での指定は不要になる。
# - WAN・トンネル側でも転送が有効になるが、nftables の forward チェイン（policy drop）で許可した通信だけが転送される。
# - 反映には systemd-networkd の再起動（systemctl restart systemd-networkd）が必要。

[Network]
IPv4Forwarding=yes
IPv6Forwarding=yes
```

## 2. nftables

実ファイル: [`configs/v6plus-mape/nftables.conf`](./configs/v6plus-mape/nftables.conf)

`/etc/nftables.conf` に配置します。`table inet hgw` のみを管理するため、`mapeced` が管理する `table ip mapeced` とは干渉しません。

```nft
#!/usr/sbin/nft -f
# Debian 13 HGW 設定例: v6プラス MAP-E（単一トンネル）
#
# - flush ruleset は使わず、自分のテーブル（table inet hgw 等）だけを flush する。
#   flush ruleset は mapeced が管理する table ip mapeced まで消してしまう。
# - input（HGW 宛て）・forward（転送）は既定で破棄し、戻り通信（established,related）と次の通信だけ許可する。
#   - LAN 側からの HGW 宛て通信（DHCP / DNS / 管理用 SSH 等）
#   - WAN（eth0）からの IPv4-in-IPv6 カプセル化パケット（meta l4proto ipip）・ICMPv6（ND / PMTUD 等）・DHCPv6 応答
#   - トンネル内の ICMPv4（PMTUD・疎通確認）
# - chain clamp: トンネルを通る TCP SYN の MSS を経路 MTU に合わせる。
#   filter の accept より先に評価されるよう、別チェインで mangle 優先度に置いている。
# - LAN（lan0）からの転送は IPv4 が mape0、IPv6 が eth0 へ出るものだけ許可する。
# - MAP-E のポート制限付き SNAT と tc 用マークは mapeced が table ip mapeced で自動管理するため、
#   ここに mape0 向けの masquerade / snat は書かない。

table inet hgw
flush table inet hgw

table inet hgw {
	chain input {
		type filter hook input priority filter; policy drop;

		ct state established,related accept
		ct state invalid drop
		iif "lo" accept
		iifname "lan0" accept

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

		iifname "mape0" icmp type { destination-unreachable, time-exceeded, echo-request } accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;

		ct state established,related accept
		ct state invalid drop

		iifname "lan0" oifname { "mape0", "eth0" } accept
	}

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
# mapeced 設定: v6プラス MAP-E（単一トンネル）
#
# - upstream_interface: WAN 側 NIC 名。環境に合わせて読み替える。
# - static_rule = true: 組み込みの静的 MAP ルール（v6プラス等）から委任プレフィックスに合うものを選ぶ。
#   省略（false）すると DHCPv6（OPTION_S46_CONT_MAPE）でルールを受け取る。
# - ce_calc = "draft": v6プラス・OCN バーチャルコネクト等の CE IPv6 アドレス計算方式（RFC 準拠は "rfc7597"）。
# - tunnel_mtu = 1460: WAN MTU 1500 から IPv6 ヘッダー 40 バイトを引いた値。
# - p_exclude_max = 4095: v6プラスでは 0〜4095 のポートを使わない（BR が破棄する）。

upstream_interface = "eth0"

[mape]
tunnel_interface = "mape0"
static_rule      = true
ce_calc          = "draft"
tunnel_mtu       = 1460
p_exclude_max    = 4095
```

> **補足**: `static_rule = true` により、JPNE v6プラス等の組み込み静的ルールから `eth0` の委任プレフィックスに合致する BMR が自動選択されます。DHCPv6（`OPTION_S46_CONT_MAPE`）経由でルールを受け取る場合は `static_rule` を省略（既定 `false`）し、必要に応じて `map_rules_cache_file` を指定します（詳細は [`docs/config-format.md`](../config-format.md) を参照）。

## 4. LAN 向け DNS（`systemd-resolved`）

実ファイル: [`configs/v6plus-mape/resolved/lan.conf`](./configs/v6plus-mape/resolved/lan.conf)

`/etc/systemd/resolved.conf.d/lan.conf` に配置します（`apt-get install systemd-resolved` が必要）。LAN の IPv4 端末が問い合わせる `192.168.1.1` と、`20-lan.network` の `[IPv6SendRA] DNS=_link_local` で広告する LAN 側リンクローカルアドレス（`::` で待ち受け）で受け、ISP から通知された DNS サーバーへ転送します（[README](README.md#lan-向け-dns) を参照）。

```ini
# /etc/systemd/resolved.conf.d/lan.conf
#
# LAN 向け DNS: LAN 端末からの問い合わせを systemd-resolved が受け、
# WAN（eth0）の DHCPv6 / RA で ISP から通知された DNS サーバーへ転送する。
#
# - 192.168.1.1: DHCPv4 で LAN 端末へ通知している HGW の LAN 側 IPv4 アドレス。
# - ::（IPv6 の全アドレス）: RA の RDNSS で通知している HGW の LAN 側リンクローカルアドレス（DNS=_link_local）宛ての
#   問い合わせを受けるため。IPv6 アドレスを固定で書く必要がない。WAN・トンネル側の 53 番は nftables の input で破棄される。
#   TCP でも受けるには sysctl.d/bindv6only.conf が必要。

[Resolve]
DNSStubListenerExtra=192.168.1.1
DNSStubListenerExtra=::
```

実ファイル: [`configs/v6plus-mape/sysctl.d/bindv6only.conf`](./configs/v6plus-mape/sysctl.d/bindv6only.conf)

`/etc/sysctl.d/bindv6only.conf` に配置します。無いと、IPv6 では UDP の問い合わせにしか応答しません。

```ini
# /etc/sysctl.d/bindv6only.conf
#
# systemd-resolved の DNSStubListenerExtra=::（resolved/lan.conf）を、IPv6 の TCP でも待ち受けられるようにする。
#
# - 既定（0）では :: の待ち受けが IPv4 も含むため、127.0.0.53 や LAN 側 IPv4 アドレスの待ち受けと重なり、
#   TCP の 53 番だけ開けない（journal に「Another process is already listening on TCP socket ::」が出る）。
# - 全プロセスに効く。:: だけで待ち受けて IPv4 も受けるつもりのソフトウェアには、0.0.0.0 の待ち受けを別に設定する。
# - 反映には sysctl -p /etc/sysctl.d/bindv6only.conf の後、systemd-resolved の再起動が必要。

net.ipv6.bindv6only = 1
```

## 5. 適用と動作確認

```bash
sudo cp docs/examples/configs/v6plus-mape/networkd/*.network /etc/systemd/network/
sudo mkdir -p /etc/systemd/networkd.conf.d
sudo cp docs/examples/configs/v6plus-mape/networkd.conf.d/forwarding.conf /etc/systemd/networkd.conf.d/forwarding.conf
sudo cp docs/examples/configs/v6plus-mape/nftables.conf /etc/nftables.conf
sudo mkdir -p /etc/mapeced
sudo cp docs/examples/configs/v6plus-mape/mapeced.toml /etc/mapeced/config.toml
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo cp docs/examples/configs/v6plus-mape/resolved/lan.conf /etc/systemd/resolved.conf.d/lan.conf
sudo cp docs/examples/configs/v6plus-mape/sysctl.d/bindv6only.conf /etc/sysctl.d/bindv6only.conf

sudo systemctl restart systemd-networkd
sudo nft -c -f /etc/nftables.conf
# 初期セットアップで nftables を有効化済みでも新しい /etc/nftables.conf を読み込むよう reload する
sudo systemctl enable nftables
sudo systemctl reload-or-restart nftables
sudo systemctl enable --now mapeced
sudo sysctl -p /etc/sysctl.d/bindv6only.conf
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
