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

# BR・委任プレフィックスの経路・検査ルール・Kea の設定（lab.sh mode で切り替える）
/etc/lab/profile.sh "${ISP_PROFILE:-v6plus}"

# RA と DHCPv6-PD（Kea の設定は profile.sh が書き出す）
envsubst < /etc/lab/radvd.conf.in > /run/radvd.conf
mkdir -p /run/kea /var/lib/kea /var/run/radvd

log "starting radvd and kea-dhcp6"
radvd -n -C /run/radvd.conf -m stderr &
kea-dhcp6 -c /run/kea-dhcp6.json &

wait -n
