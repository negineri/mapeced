# 設定例: 複数トンネル併用（MAP-E + 固定 IP、LAN 側 VLAN 分割）

実ファイル: [`configs/multi-tunnel-vlan/`](configs/multi-tunnel-vlan/)

LAN 側 NIC（`lan0`）をトランクポートとして 2 つの VLAN を切り、VLAN ごとに出口トンネル（MAP-E / 固定 IP）を切り替える構成です。

```text
                           ┌─ mape0  (Table 100) ◄── [vlan10: 192.168.10.0/24] ┐
ISP (NGN) ──[eth0]── HGW ──┤                                                   ├─[lan0 trunk]── L2 Switch
                           └─ fixip0 (Table 101) ◄── [vlan20: 192.168.20.0/24] ┘
```

| VLAN | サブネット | 経路表 | 出口トンネル | NAT 担当 |
| --- | --- | --- | --- | --- |
| `vlan10` (ID 10) | `192.168.10.0/24` | `100` | `mape0`（MAP-E） | `mapeced`（`table ip mapeced` + `tc`） |
| `vlan20` (ID 20) | `192.168.20.0/24` | `101` | `fixip0`（固定 IP） | `/etc/nftables.conf`（`table ip hgw_nat`） |

## 1. `systemd-networkd`

- `/etc/systemd/network/10-wan.network` → [`10-wan.network`](configs/multi-tunnel-vlan/networkd/10-wan.network)
- `/etc/systemd/network/15-vlan10.netdev` → [`15-vlan10.netdev`](configs/multi-tunnel-vlan/networkd/15-vlan10.netdev)
- `/etc/systemd/network/15-vlan20.netdev` → [`15-vlan20.netdev`](configs/multi-tunnel-vlan/networkd/15-vlan20.netdev)
- `/etc/systemd/network/20-lan.network` → [`20-lan.network`](configs/multi-tunnel-vlan/networkd/20-lan.network)
- `/etc/systemd/network/21-vlan10.network` → [`21-vlan10.network`](configs/multi-tunnel-vlan/networkd/21-vlan10.network)
- `/etc/systemd/network/22-vlan20.network` → [`22-vlan20.network`](configs/multi-tunnel-vlan/networkd/22-vlan20.network)
- `/etc/systemd/network/30-mape0.network` → [`30-mape0.network`](configs/multi-tunnel-vlan/networkd/30-mape0.network)
- `/etc/systemd/network/30-fixip0.network` → [`30-fixip0.network`](configs/multi-tunnel-vlan/networkd/30-fixip0.network)
- `/etc/systemd/networkd.conf.d/forwarding.conf` → [`forwarding.conf`](configs/multi-tunnel-vlan/networkd.conf.d/forwarding.conf)（IPv4 / IPv6 転送の全体設定。反映には `systemctl restart systemd-networkd`）

`21-vlan10.network` に `SuppressPrefixLength=0`（Priority 1000）を置くことで、HGW 宛てやサブネット間のローカル経路を優先しつつ、デフォルト経路だけを VLAN ごとの経路表（100 / 101）へ振り分けます。このルールは送信元を限定しない全体ルールで `vlan20` 側の戻り通信にも効くため、`21-vlan10.network` を削除・改名する場合は別の `.network` へ移してください。

IPv4 のデフォルト経路は経路表 100 / 101 にしかないため、HGW 自身が発信する IPv4 通信（`apt` の IPv4 ミラー等）は出口がありません。必要な場合は `30-mape0.network` の `[Route]` を `Table=` 指定なしでもう 1 つ追加し、main にもデフォルト経路を入れてください。

## 2. `nftables`

- `/etc/nftables.conf` → [`nftables.conf`](configs/multi-tunnel-vlan/nftables.conf)

- `forward` チェインで `vlan10 → mape0`・`vlan20 → fixip0` のみを許可し、両トンネルに TCP MSS クランプを適用します。
- `table ip hgw_nat` には固定 IP 側（`oifname "fixip0" masquerade`）のみを記述します（`mape0` のポート制限付き SNAT は `mapeced` が `table ip mapeced` で自動管理します）。
- 固定 IP が IP8（`/29`）〜 IP64（`/26`）契約で `vlan20` にグローバル IPv4 サブネットを直接割り当てる場合は、`table ip hgw_nat` を削除し `mapeced.toml` の `ipv4_addr` を省略してください。

## 3. `mapeced`

- `/etc/mapeced/config.toml` → [`mapeced.toml`](configs/multi-tunnel-vlan/mapeced.toml)

```toml
# mapeced 設定: MAP-E（mape0、VLAN 10 の出口）+ 固定 IP（fixip0、VLAN 20 の出口）の併用
#
# - upstream_interface: WAN 側 NIC 名。環境に合わせて読み替える。
# - [mape]: static_rule / ce_calc / p_exclude_max は v6plus-mape/mapeced.toml と同じ（v6プラス向け）。
# - [[fixed_ip]]: ipv4_addr（IP1 /32 契約。IP8〜IP64 では省略）・br_addr・interface_id は ISP から通知された値。
#   CE IPv6 アドレスは委任プレフィックスの先頭 /64 と interface_id を組み合わせたもので、MAP-E の CE アドレスとは別になる。
# - tunnel_mtu = 1460: WAN MTU 1500 から IPv6 ヘッダー 40 バイトを引いた値。
# - トンネル名は networkd/30-mape0.network・30-fixip0.network の Name= と一致させる。

upstream_interface = "eth0"

[mape]
tunnel_interface = "mape0"
static_rule      = true
ce_calc          = "draft"
tunnel_mtu       = 1460
p_exclude_max    = 4095

[[fixed_ip]]
tunnel_interface = "fixip0"
tunnel_mtu       = 1460
ipv4_addr        = "203.0.113.10"
br_addr          = "2404:9200:225:100::65"
interface_id     = "::12:3456:789a:bc00"
```

## 4. LAN 向け DNS（`systemd-resolved`）

- `/etc/systemd/resolved.conf.d/lan.conf` → [`lan.conf`](configs/multi-tunnel-vlan/resolved/lan.conf)
- `/etc/sysctl.d/bindv6only.conf` → [`bindv6only.conf`](configs/multi-tunnel-vlan/sysctl.d/bindv6only.conf)（IPv6 の TCP でも DNS を受けるための設定）

ISP から通知された DNS サーバーへ LAN 側の名前解決を転送します（[README](README.md#lan-向け-dns) を参照）。
