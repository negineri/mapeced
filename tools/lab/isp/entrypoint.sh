#!/bin/bash
# 疑似 ISP: lab.sh が veth（wan0: CE 側、core0: inet 側）をつなぐのを待ってから設定する
set -euo pipefail

log() { echo "[isp] $*"; }

wait_link() {
    until ip link show "$1" >/dev/null 2>&1; do sleep 0.5; done
}

wait_linklocal() {
    until ip -6 addr show dev "$1" scope link | grep -q inet6 \
        && ! ip -6 addr show dev "$1" scope link | grep -q tentative; do
        sleep 0.5
    done
}

log "waiting for wan0 / core0"
wait_link wan0
wait_link core0

sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 \
    net.ipv6.conf.wan0.disable_ipv6=0 net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1
ip link set wan0 up
ip link set core0 up
wait_linklocal wan0

# inet 側 IPv4 リンク
ip addr add "${CORE_ISP}/24" dev core0

# BR アドレス
ip -6 addr add "${BR_MAPE}/128" dev lo
ip -6 addr add "${BR_FIXED}/128" dev lo

# 委任プレフィックスは CE がいる wan0 リンク上にある（CE は CE アドレスへの NS に応答する）
ip -6 route add "${PD_PREFIX}/${PD_LEN}" dev wan0

# 疑似 BR。正解の CE アドレス（lab.env）を remote にしたトンネル
ip -6 tunnel add br-mape mode ipip6 local "${BR_MAPE}" remote "${EXPECTED_MAPE_CE_IPV6}" encaplimit none
ip -6 tunnel add br-fixed mode ipip6 local "${BR_FIXED}" remote "${FIXED_CE_IPV6}" encaplimit none
ip link set br-mape mtu 1460 up
ip link set br-fixed mtu 1460 up
ip route add "${EXPECTED_MAPE_IPV4}/32" dev br-mape
ip route add "${FIXED_IPV4}/32" dev br-fixed

# BR の検査ルール
export PSID_PORT_BITS
PSID_PORT_BITS=$(printf '0x%04x' $((EXPECTED_PSID << 4)))
envsubst < /etc/lab/br.nft.in > /run/br.nft
nft -f /run/br.nft

# RA と DHCPv6-PD
envsubst < /etc/lab/radvd.conf.in > /run/radvd.conf
envsubst < /etc/lab/kea-dhcp6.json.in > /run/kea-dhcp6.json
mkdir -p /run/kea /var/lib/kea /var/run/radvd

log "starting radvd and kea-dhcp6 (PD ${PD_PREFIX}/${PD_LEN})"
radvd -n -C /run/radvd.conf -m stderr &
kea-dhcp6 -c /run/kea-dhcp6.json &

wait -n
