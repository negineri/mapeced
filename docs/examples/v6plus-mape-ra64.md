# 設定例: v6プラス MAP-E（WAN が RA の /64 のみの回線）

実ファイル: [`configs/v6plus-mape-ra64/`](configs/v6plus-mape-ra64/)

```text
ISP (NGN) ──[eth0: RA /64]── Debian 13 HGW (mape0) ──[lan0: 192.168.1.1/24 + WAN と同じ /64]── LAN
```

フレッツ 光ネクストのひかり電話なし契約など、WAN 側で DHCPv6-PD（委任プレフィックス）を受け取れず、RA の `/64` しか届かない回線向けの構成です。

- **IPv4（MAP-E）**: `mapeced` は RA の `/64` から CE アドレスを計算します（`prefix_source` は既定の `auto`）。設定は [v6plus-mape](v6plus-mape.md) と同じです。
- **LAN の IPv6**: 委任プレフィックスが無いため、WAN の `/64` を LAN と共有します（RA 中継 + NDP プロキシ）。`systemd-networkd` にはこの機能が無いため、補助スクリプト `lan-ipv6-relay` が WAN の `/64` に追従して次を設定します。
  - WAN の `/64` の LAN（`lan0`）向け経路（WAN 側は `UseOnLinkPrefix=no` でオンリンクにしない）
  - `radvd`: LAN へ WAN の `/64` を RA で広告し、RDNSS に HGW 自身の LAN 側リンクローカルアドレスを載せる
  - `ndppd`: ISP のルーターから LAN 端末のアドレスへの近隣要請（NS）に WAN で代理応答する
  - `/64` が変わった場合は設定を作り直し、`radvd` / `ndppd` を再起動する（古い `/64` は LAN 端末へ非推奨として通知）

## 1. `systemd-networkd`

- `/etc/systemd/network/10-wan.network` → [`10-wan.network`](configs/v6plus-mape-ra64/networkd/10-wan.network)
- `/etc/systemd/network/20-lan.network` → [`20-lan.network`](configs/v6plus-mape-ra64/networkd/20-lan.network)
- `/etc/systemd/network/30-mape0.network` → [`30-mape0.network`](configs/v6plus-mape-ra64/networkd/30-mape0.network)
- `/etc/systemd/networkd.conf.d/forwarding.conf` → [`forwarding.conf`](configs/v6plus-mape-ra64/networkd.conf.d/forwarding.conf)（IPv4 / IPv6 転送の全体設定。反映には `systemctl restart systemd-networkd`）

## 2. `nftables`

- `/etc/nftables.conf` → [`nftables.conf`](configs/v6plus-mape-ra64/nftables.conf)

[v6plus-mape](v6plus-mape.md) と同じルールです。`ndppd` の代理応答に必要な WAN からの近隣要請（`nd-neighbor-solicit`）は input で許可済みで、LAN 端末への戻り通信は forward の `established,related` で許可されます。

## 3. `mapeced`

- `/etc/mapeced/config.toml` → [`mapeced.toml`](configs/v6plus-mape-ra64/mapeced.toml)

## 4. LAN 向け DNS（`systemd-resolved`）

- `/etc/systemd/resolved.conf.d/lan.conf` → [`lan.conf`](configs/v6plus-mape-ra64/resolved/lan.conf)
- `/etc/sysctl.d/bindv6only.conf` → [`bindv6only.conf`](configs/v6plus-mape-ra64/sysctl.d/bindv6only.conf)（IPv6 の TCP でも DNS を受けるための設定）

ISP から通知された DNS サーバーへ LAN 側の名前解決を転送します（[README](README.md#lan-向け-dns) を参照）。IPv6 の RDNSS は `networkd` ではなく `radvd`（`lan-ipv6-relay` が生成する設定）が広告します。

## 5. LAN への IPv6 共有（`lan-ipv6-relay`）

- `/usr/local/sbin/lan-ipv6-relay` → [`lan-ipv6-relay`](configs/v6plus-mape-ra64/lan-ipv6-relay/lan-ipv6-relay)
- `/etc/systemd/system/lan-ipv6-relay.service` → [`lan-ipv6-relay.service`](configs/v6plus-mape-ra64/lan-ipv6-relay/lan-ipv6-relay.service)

`/etc/radvd.conf` と `/etc/ndppd.conf` は `lan-ipv6-relay` が生成・上書きするため、直接編集しないでください。`radvd` / `ndppd` は `lan-ipv6-relay` が起動するので、単独では有効化しません。

```bash
sudo apt-get install -y radvd ndppd
sudo systemctl disable --now radvd ndppd
sudo install -m 0755 docs/examples/configs/v6plus-mape-ra64/lan-ipv6-relay/lan-ipv6-relay /usr/local/sbin/lan-ipv6-relay
sudo cp docs/examples/configs/v6plus-mape-ra64/lan-ipv6-relay/lan-ipv6-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now lan-ipv6-relay
```

確認コマンド:

```bash
journalctl -u lan-ipv6-relay -n 20 --no-pager   # "sharing <WAN の /64> from eth0 with lan0" が出ていること
ip -6 route show dev lan0                       # WAN の /64 が lan0 に向いていること
cat /etc/radvd.conf /etc/ndppd.conf
```
