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

## 2. `nftables`

- `/etc/nftables.conf` → [`nftables.conf`](configs/dslite/nftables.conf)

DS-Lite（RFC 6333）では NAPT を AFTR 側で行うため、B4（HGW）側では LAN 向けの NAT（`masquerade`）を設定する必要はなく、ファイアウォールと TCP MSS クランプのみ記述します。

## 3. `mapeced`

- `/etc/mapeced/config.toml` → [`mapeced.toml`](configs/dslite/mapeced.toml)

```toml
# WAN 側インターフェース名（環境に合わせて enp1s0 等へ変更）
upstream_interface = "eth0"

[dslite]
# mapeced が作成・管理する ip6tnl トンネルインターフェース名
tunnel_interface = "dslite0"
# トンネル MTU（IPv6 ヘッダ 40 バイト分を引いた 1460 バイト）
tunnel_mtu       = 1460
# AFTR FQDN（例: transix = "gw.transix.jp", クロスパス = "dgw.xpass.jp", v6 コネクト = "dslite.v6connect.net"）
# 省略すると DHCPv6 OPTION_AFTR_NAME（RFC 6334）から自動取得する
aftr = "gw.transix.jp"
```

## 4. LAN 向け DNS（`systemd-resolved`）

- `/etc/systemd/resolved.conf.d/lan.conf` → [`lan.conf`](configs/dslite/resolved/lan.conf)

ISP から通知された DNS サーバーへ LAN 側の名前解決を転送します（[README](README.md#lan-向け-dns) を参照）。
