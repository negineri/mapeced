# v6プラス MAP-E（単一トンネル）設定例

Debian 13（trixie）の 2 NIC 構成（WAN: `eth0` / LAN: `lan0`）で、v6プラス（JPNE）の MAP-E トンネル（`mape0`）を 1 本張る標準的な HGW 構成です。

実ファイル一式は [`configs/v6plus-mape/`](./configs/v6plus-mape/) にあります。

## 構成と役割分担

```
[LAN クライアント 192.168.1.0/24]
        │
     lan0 (192.168.1.1/24, DHCPv4 + IPv6 PD)
  ┌─────┴──────────────────────────┐
  │ Debian 13 HGW                  │
  │  - systemd-networkd:           │
  │      eth0: RA + DHCPv6-PD      │
  │      lan0: IPv4 /24 + DHCPv4   │
  │            + IPv6 PD 払い出し  │
  │      mape0: IPv4 デフォルト経路│
  │  - nftables:                   │
  │      SPI ファイアウォール      │
  │      TCP MSS クランピング      │
  │  - mapeced:                    │
  │      eth0 の /56 を監視        │
  │      mape0 トンネル生成・維持  │
  │      PSID ポート制限 SNAT      │
  │      tc pedit（ポート集合変換）│
  └─────┬──────────────────────────┘
     eth0 (IPv6 /56 PD 受領) ──▶ mape0 (ip6tnl) ──▶ BR
```

> **ポイント**: MAP-E（PSID によるポート共有）では、LAN からの送信元ポートを割り当てられたポート範囲に制限する必要があるため、SNAT は `mapeced` が管理する `table ip mapeced` に任せます。ユーザーの `/etc/nftables.conf` 側では `mape0` 向けの `masquerade` を書かないでください。

## 1. systemd-networkd

設定ファイルは `/etc/systemd/network/` に配置します。

### WAN: `10-wan.network`

実ファイル: [`configs/v6plus-mape/networkd/10-wan.network`](./configs/v6plus-mape/networkd/10-wan.network)

```ini
# WAN（ONU / HGW 直結・DHCPv6-PD /56）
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
[Match]
Name=lan0

[Network]
Address=192.168.1.1/24
DHCPServer=yes
IPv6SendRA=yes
DHCPPrefixDelegation=yes
IPv4Forwarding=yes
IPv6Forwarding=yes

[DHCPServer]
PoolOffset=100
PoolSize=100
EmitDNS=yes
DNS=192.168.1.1

[IPv6SendRA]
# RDNSS として HGW 自身の LAN 側リンクローカルアドレスを広告する（固定値不要）。
# 問い合わせは systemd-resolved（resolved/lan.conf の DNSStubListenerExtra=::）が受け、ISP の DNS へ転送する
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
[Match]
Name=mape0

[Network]
KeepConfiguration=yes
LinkLocalAddressing=no
IPv4Forwarding=yes

[Route]
Destination=0.0.0.0/0

[Link]
ActivationPolicy=manual
RequiredForOnline=no
```

## 2. nftables

実ファイル: [`configs/v6plus-mape/nftables.conf`](./configs/v6plus-mape/nftables.conf)

`/etc/nftables.conf` に配置します。`table inet hgw` のみを管理するため、`mapeced` が管理する `table ip mapeced` とは干渉しません。

```nft
#!/usr/sbin/nft -f
# Debian 13 HGW 設定例: v6プラス MAP-E（単一トンネル）
# ※ MAP-E のポート制限付き SNAT と tc マークは mapeced が table ip mapeced で自動管理する

table inet hgw
flush table inet hgw

table inet hgw {
	chain input {
		type filter hook input priority filter; policy drop;

		ct state established,related accept
		ct state invalid drop
		iif "lo" accept
		iifname "lan0" accept

		# WAN (IPv6): MAP-E カプセル化パケット・ICMPv6・DHCPv6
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

		# トンネル内 ICMPv4
		iifname "mape0" icmp type { destination-unreachable, time-exceeded, echo-request } accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;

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
# LAN 向け DNS: HGW の LAN 側アドレスでも systemd-resolved のスタブリスナーを待ち受け、
# WAN（eth0）の DHCPv6 / RA で ISP から通知された DNS サーバーへ転送する
[Resolve]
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
