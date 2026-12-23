# Debian 13（trixie）HGW 設定例集

WAN / LAN の 2 NIC を持つ Debian 13（trixie）マシンをホームゲートウェイ（HGW / ルーター）として構成する際の、`systemd-networkd`・`nftables`・`mapeced` の設定例をまとめています。

すべての設定ファイル実体は [`configs/`](configs/) 配下に配置されており、疑似 ISP 環境（[`tools/lab`](../../tools/lab/README.md) の `./lab.sh test-examples`）で実際に Debian 13 コンテナ上での読み込み・構文検査・LAN 側からの E2E 通信（IPv4、および LAN に IPv6 を配るシナリオでは IPv6 の転送。DHCPv6-PD の委任プレフィックス、または `v6plus-mape-ra64` では WAN と共有する RA の `/64`）と、ISP から通知された DNS サーバーによる LAN 側の名前解決（HGW の `systemd-resolved` 経由。IPv4 は DHCPv4 で配布するアドレス、IPv6 は RA の RDNSS で広告するリンクローカルアドレス宛て）を自動検証しています。

## 前提環境

- **OS**: Debian 13 (trixie)
- **NIC 構成（2 NIC）**:
  - `eth0`: WAN 側（ONU / NGN 接続。実際の環境に合わせて `enp1s0` 等へ読み替える）
  - `lan0`: LAN 側（L2 スイッチ / 宅内ネットワーク接続。実際の環境に合わせて `enp2s0` 等へ読み替える）
- **責務分担**:
  - `systemd-networkd`: WAN/LAN リンク管理、VLAN 作成、DHCPv6-PD / RA、LAN DHCPv4、**全経路管理（`[Route]`・経路表・`[RoutingPolicyRule]`）**
  - `nftables`（`/etc/nftables.conf`）: ファイアウォール、**TCP MSS クランプ**、**ポート制限のない通常 NAT**（固定 IP `/32` の `masquerade`。DS-Lite は AFTR が NAPT を行うため B4 での NAT は不要）
  - `mapeced`: IPv6 プレフィックス / WAN IPv6 / AFTR FQDN の監視・解決、`ip6tnl` トンネル管理、**ポート制限付き MAP-E 専用の動的 SNAT + `tc` ポート変換**

## Debian 13 共通の初期セットアップ

```bash
# 必要パッケージのインストール
sudo apt-get update
sudo apt-get install -y nftables iproute2

# systemd-networkd と nftables の有効化（ifupdown / NetworkManager と併用しないこと）
sudo systemctl enable --now systemd-networkd nftables
```

### パケット転送

HGW として転送を有効にするため、各シナリオの `networkd.conf.d/forwarding.conf` を `/etc/systemd/networkd.conf.d/` に配置し、`systemd-networkd` を再起動します（`networkctl reload` では反映されません）。

```bash
sudo mkdir -p /etc/systemd/networkd.conf.d
sudo cp docs/examples/configs/<シナリオ>/networkd.conf.d/forwarding.conf /etc/systemd/networkd.conf.d/forwarding.conf
sudo systemctl restart systemd-networkd
```

> **注意**: `.network` のリンク単位の `IPv6Forwarding=yes`（`IPv6SendRA=yes` でも暗黙に有効）は、そのインターフェースの `forwarding` を切り替えるだけで、IPv6 パケットは転送されません。IPv6 の転送には `networkd.conf` の全体設定（`net.ipv6.conf.all.forwarding`）が必要です。IPv4 も同じファイルで全インターフェースの転送を有効にしています。転送させる通信は `nftables` の forward チェイン（`policy drop`）で制限します。

> **注意**: Debian 既定の `/etc/nftables.conf` 先頭にある `flush ruleset` は残さないでください。`nftables` の再読み込みのたびに `mapeced` が管理する `table ip mapeced`（MAP-E のポート制限付き SNAT・`tc` 用マーク）まで削除され、MAP-E の IPv4 通信が止まります。各設定例のように、自分で管理するテーブルだけを `flush table` してください。

### LAN 向け DNS

ISP から通知された DNS サーバー（IPv6）は、次の経路で LAN 側の名前解決に使われます。

1. WAN（`eth0`）の DHCPv6 / RA で受け取った ISP の DNS サーバーを、`systemd-networkd` が HGW 上の `systemd-resolved` に渡します。
2. LAN 端末には HGW 自身を DNS サーバーとして通知し、`systemd-resolved` が受けた問い合わせを ISP の DNS サーバーへ転送します。
   - **IPv4**: `[DHCPServer]` が HGW の LAN 側アドレス（例: `192.168.1.1`）を配布し、`resolved/lan.conf` の `DNSStubListenerExtra=192.168.1.1` で待ち受けます。
   - **IPv6**: LAN 側 RA の `[IPv6SendRA] DNS=_link_local` が HGW 自身の LAN 側リンクローカルアドレスを RDNSS として広告し、`DNSStubListenerExtra=::`（IPv6 の全アドレス）で待ち受けます。IPv6 アドレスを設定ファイルに固定で書く必要はありません。

> **補足**: `systemd-networkd` の RA は `DNS=` を指定しないと RDNSS を広告しません（WAN で受け取った ISP の DNS サーバーを LAN へそのまま中継する機能はありません）。そのため `DNS=_link_local` で HGW 自身を広告し、`systemd-resolved` 経由で ISP の DNS サーバーを使います。`DNSStubListenerExtra=::` は WAN・トンネル側でも待ち受けますが、設定例の `nftables` の input チェインがそれらからの 53 番ポートを破棄します。

> **補足**: `systemd-resolved` は `::` を IPv6 専用にせず待ち受けるため、カーネルの既定のままでは `127.0.0.53` などの IPv4 の待ち受けと重なり、TCP の 53 番だけ開けません（大きな応答を TCP で聞き直せなくなります）。`sysctl.d/bindv6only.conf`（`net.ipv6.bindv6only=1`）で IPv6 専用にして避けます。この設定は全プロセスに効くので、`::` だけで待ち受けて IPv4 も受けるつもりのソフトウェアを追加するときは、`0.0.0.0` の待ち受けも設定してください。

Debian 13 の既定状態では `systemd-resolved` が入っておらず、LAN 側で DNS を待ち受けるサービスがありません。各シナリオの `resolved/lan.conf` と `sysctl.d/bindv6only.conf` を配置してください（`dnsmasq` や `unbound` など別の DNS サーバーを使う場合は、ISP の DNS サーバーを転送先に設定してください）。

```bash
sudo apt-get install -y systemd-resolved
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo cp docs/examples/configs/<シナリオ>/resolved/lan.conf /etc/systemd/resolved.conf.d/lan.conf
sudo cp docs/examples/configs/<シナリオ>/sysctl.d/bindv6only.conf /etc/sysctl.d/bindv6only.conf
sudo sysctl -p /etc/sysctl.d/bindv6only.conf
sudo systemctl restart systemd-resolved
```

各設定ファイルを配置した後は以下で反映します。

```bash
# systemd-networkd の設定反映（networkd.conf.d を追加・変更した場合は restart）
sudo systemctl restart systemd-networkd

# nftables の構文チェックと反映
sudo nft -c -f /etc/nftables.conf
sudo systemctl reload nftables

# mapeced の起動・確認
sudo systemctl enable --now mapeced
sudo journalctl -u mapeced -n 50 --no-pager
```

## シナリオ一覧

| シナリオ | ドキュメント | 実ファイル | 概要 |
| --- | --- | --- | --- |
| **v6プラス MAP-E（単一）** | [v6plus-mape.md](v6plus-mape.md) | [`configs/v6plus-mape/`](configs/v6plus-mape/) | DHCPv6-PD `/56` + 単一 MAP-E トンネル（`mape0`） |
| **v6プラス MAP-E（WAN が RA の /64 のみ）** | [v6plus-mape-ra64.md](v6plus-mape-ra64.md) | [`configs/v6plus-mape-ra64/`](configs/v6plus-mape-ra64/) | DHCPv6-PD なし（光ネクストのひかり電話なし等）。WAN の `/64` を補助スクリプトで LAN と共有（RA 中継 + NDP プロキシ） |
| **v6プラス 固定 IP（単一）** | [v6plus-fixed-ip.md](v6plus-fixed-ip.md) | [`configs/v6plus-fixed-ip/`](configs/v6plus-fixed-ip/) | IP1（`/32`）および IP8〜IP64（`/29`〜`/26`）向け設定 |
| **複数トンネル + LAN VLAN 分割** | [multi-tunnel-vlan.md](multi-tunnel-vlan.md) | [`configs/multi-tunnel-vlan/`](configs/multi-tunnel-vlan/) | `lan0` に VLAN 10（MAP-E）と VLAN 20（固定 IP）を切って出口を分離 |
| **DS-Lite** | [dslite.md](dslite.md) | [`configs/dslite/`](configs/dslite/) | transix / クロスパス / v6 コネクト向け DS-Lite トンネル（`dslite0`） |
