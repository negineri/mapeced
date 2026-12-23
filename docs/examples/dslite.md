# 設定例: DS-Lite（transix / クロスパス / v6 コネクト）

実ファイル: [`configs/dslite/`](configs/dslite/)

```text
ISP (NGN) ──[eth0]── Debian 13 HGW (dslite0) ──[lan0: 192.168.1.1/24]── LAN
```

DS-Lite では NAPT を AFTR 側で行うため、`mapeced` は AFTR FQDN の名前解決（または DHCPv6 `OPTION_AFTR_NAME` 取得）・WAN IPv6 アドレス変化の追従・`ip6tnl` トンネル管理と B4 アドレス（`192.0.0.2/32`）付与のみを担います。

## 1. `systemd-networkd`

- `/etc/systemd/network/10-wan.network` → [`10-wan.network`](configs/dslite/networkd/10-wan.network)
  - `aftr` を省略して DHCPv6 `OPTION_AFTR_NAME`（RFC 6334）から取得する場合は、`[DHCPv6]` に `RequestOptions=64` を含めて ORO で要求します（設定例には記載済み）。
- `/etc/systemd/network/20-lan.network` → [`20-lan.network`](configs/dslite/networkd/20-lan.network)
- `/etc/systemd/network/30-dslite0.network` → [`30-dslite0.network`](configs/dslite/networkd/30-dslite0.network)
- `/etc/systemd/networkd.conf.d/forwarding.conf` → [`forwarding.conf`](configs/dslite/networkd.conf.d/forwarding.conf)（IPv4 / IPv6 転送の全体設定。反映には `systemctl restart systemd-networkd`）

## 2. `nftables`

- `/etc/nftables.conf` → [`nftables.conf`](configs/dslite/nftables.conf)

DS-Lite（RFC 6333）では NAPT を AFTR 側で行うため、B4（HGW）側では LAN 向けの NAT（`masquerade`）を設定する必要はなく、ファイアウォールと TCP MSS クランプのみ記述します。

## 3. `mapeced`

- `/etc/mapeced/config.toml` → [`mapeced.toml`](configs/dslite/mapeced.toml)

```toml
# mapeced 設定: DS-Lite（transix / クロスパス / v6 コネクト等）
#
# - upstream_interface: WAN 側 NIC 名。環境に合わせて読み替える。
# - aftr: AFTR の FQDN。transix は "gw.transix.jp"、クロスパスは "dgw.xpass.jp"、v6 コネクトは "dslite.v6connect.net"。
#   省略すると DHCPv6 の OPTION_AFTR_NAME（RFC 6334）から取得する（10-wan.network の RequestOptions=64 が必要）。
# - トンネルの送信元には WAN の既存グローバル IPv6 アドレスを使い、トンネルに B4 アドレス 192.0.0.2 を付与する。
# - tunnel_mtu = 1460: WAN MTU 1500 から IPv6 ヘッダー 40 バイトを引いた値。

upstream_interface = "eth0"

[dslite]
tunnel_interface = "dslite0"
tunnel_mtu       = 1460
aftr = "gw.transix.jp"
```

## 4. LAN 向け DNS（`systemd-resolved`）

- `/etc/systemd/resolved.conf.d/lan.conf` → [`lan.conf`](configs/dslite/resolved/lan.conf)
- `/etc/sysctl.d/bindv6only.conf` → [`bindv6only.conf`](configs/dslite/sysctl.d/bindv6only.conf)（IPv6 の TCP でも DNS を受けるための設定）

ISP から通知された DNS サーバーへ LAN 側の名前解決を転送します（[README](README.md#lan-向け-dns) を参照）。
