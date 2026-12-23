# 設定例: v6プラス 固定 IP サービス（IP1 /32 および IP8〜IP64 /29〜/26）

実ファイル: [`configs/v6plus-fixed-ip/`](configs/v6plus-fixed-ip/)

```text
ISP (NGN) ──[eth0]── Debian 13 HGW (fixip0) ──[lan0]── LAN
```

固定 IP サービスではポート制限がないため、`mapeced` は `nftables` / `tc` に一切触れず、CE IPv6 付与と `ip6tnl` トンネル管理のみを行います。

## 1. `systemd-networkd`

- `/etc/systemd/network/10-wan.network` → [`10-wan.network`](configs/v6plus-fixed-ip/networkd/10-wan.network)
- `/etc/systemd/network/20-lan.network` → [`20-lan.network`](configs/v6plus-fixed-ip/networkd/20-lan.network)
- `/etc/systemd/network/30-fixip0.network` → [`30-fixip0.network`](configs/v6plus-fixed-ip/networkd/30-fixip0.network)
- `/etc/systemd/networkd.conf.d/forwarding.conf` → [`forwarding.conf`](configs/v6plus-fixed-ip/networkd.conf.d/forwarding.conf)（IPv4 / IPv6 転送の全体設定。反映には `systemctl restart systemd-networkd`）

## 2. `nftables`

- `/etc/nftables.conf` → [`nftables.conf`](configs/v6plus-fixed-ip/nftables.conf)

- **IP1（`/32`）契約**: `table ip hgw_nat` で `oifname "fixip0" masquerade` を設定します。
- **IP8（`/29`）〜 IP64（`/26`）契約**: LAN 側にグローバル IPv4 サブネット（例: `203.0.113.1/26`）を直接割り当て、**`table ip hgw_nat` を削除**して SNAT なしでルーティングします。

## 3. `mapeced`

- `/etc/mapeced/config.toml` → [`mapeced.toml`](configs/v6plus-fixed-ip/mapeced.toml)

### IP1（`/32`）契約の場合

```toml
# mapeced 設定: v6プラス 固定 IP サービス
#
# - upstream_interface: WAN 側 NIC 名。環境に合わせて読み替える。
# - ipv4_addr: 契約した固定 IPv4 アドレス（IP1 /32 契約）。トンネルに付与し、LAN は nftables の masquerade で NAT する。
#   IP8 /29 〜 IP64 /26 を LAN 側へ直接割り当てる場合は省略する（アンナンバードトンネル）。
# - br_addr / interface_id: ISP から通知された BR の IPv6 アドレスと CE のインターフェース ID（上位 64 bit は 0）。
#   CE IPv6 アドレスは委任プレフィックスの先頭 /64 と interface_id を組み合わせたものになる。
# - tunnel_mtu = 1460: WAN MTU 1500 から IPv6 ヘッダー 40 バイトを引いた値。

upstream_interface = "eth0"

[[fixed_ip]]
tunnel_interface = "fixip0"
tunnel_mtu       = 1460
ipv4_addr        = "203.0.113.10"
br_addr          = "2404:9200:225:100::65"
interface_id     = "::12:3456:789a:bc00"
```

### IP8（`/29`）〜 IP64（`/26`）契約の場合（アンナンバード）

`ipv4_addr` を省略するとトンネルに `/32` を付与せず、LAN 側サブネットをそのままルーティングできます。

```toml
upstream_interface = "eth0"

[[fixed_ip]]
tunnel_interface = "fixip0"
tunnel_mtu       = 1460
br_addr          = "2404:9200:225:100::65"
interface_id     = "::12:3456:789a:bc00"
```

## 4. LAN 向け DNS（`systemd-resolved`）

- `/etc/systemd/resolved.conf.d/lan.conf` → [`lan.conf`](configs/v6plus-fixed-ip/resolved/lan.conf)
- `/etc/sysctl.d/bindv6only.conf` → [`bindv6only.conf`](configs/v6plus-fixed-ip/sysctl.d/bindv6only.conf)（IPv6 の TCP でも DNS を受けるための設定）

ISP から通知された DNS サーバーへ LAN 側の名前解決を転送します（[README](README.md#lan-向け-dns) を参照）。
