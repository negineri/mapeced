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
# WAN 側インターフェース名（環境に合わせて enp1s0 等へ変更）
upstream_interface = "eth0"

[mape]
# MAP-E 用 ip6tnl トンネルインターフェース名（VLAN 10 の出口）
tunnel_interface = "mape0"
# true: 組み込み静的ルール（JPNE v6プラス等）から自動選択 / false: DHCPv6 から取得
static_rule      = true
# CE IPv6 アドレスの計算方式（v6プラス等の draft 実装は "draft"、RFC 準拠は "rfc7597"）
ce_calc          = "draft"
# トンネル MTU（IPv6 ヘッダ 40 バイト分を引いた 1460 バイト）
tunnel_mtu       = 1460
# 除外ポート上限値（0〜4095 を除外し、4096 以上のポート集合のみを使用）
p_exclude_max    = 4095

[[fixed_ip]]
# 固定 IP 用 ip6tnl トンネルインターフェース名（VLAN 20 の出口）
tunnel_interface = "fixip0"
# トンネル MTU（IPv6 ヘッダ 40 バイト分を引いた 1460 バイト）
tunnel_mtu       = 1460
# 契約した固定 IPv4 アドレス（IP1 /32 契約時のみ指定。IP8〜IP64 のアンナンバード構成では省略）
ipv4_addr        = "203.0.113.10"
# ISP から通知された固定 IP サービス用 BR（Border Relay）の IPv6 アドレス
br_addr          = "2404:9200:225:100::65"
# ISP から通知された CE 側のインターフェース ID（上位 64 bit は 0。委任プレフィックスの先頭 /64 と結合される）
interface_id     = "::12:3456:789a:bc00"
```

## 4. LAN 向け DNS（`systemd-resolved`）

- `/etc/systemd/resolved.conf.d/lan.conf` → [`lan.conf`](configs/multi-tunnel-vlan/resolved/lan.conf)

ISP から通知された DNS サーバーへ LAN 側の名前解決を転送します（[README](README.md#lan-向け-dns) を参照）。
