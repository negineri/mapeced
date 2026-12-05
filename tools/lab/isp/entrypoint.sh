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

# BR・委任プレフィックスの経路・検査ルール・radvd / Kea の設定（lab.sh mode で切り替える）
/etc/lab/profile.sh "${ISP_PROFILE:-v6plus}"

mkdir -p /run/kea /var/lib/kea /var/run/radvd

# ISP の DNS サーバー（全プロファイル共通。DHCPv6 dns-servers / RA RDNSS で通知する）
ip -6 addr add "${LAB_DNS_IPV6}/128" dev lo
log "starting dnsmasq (ISP DNS ${LAB_DNS_IPV6})"
dnsmasq --keep-in-foreground --no-resolv --no-hosts --no-poll --user=root \
    --bind-interfaces --listen-address="${LAB_DNS_IPV6}" \
    --host-record="${LAB_DNS_NAME},${CORE_INET}" \
    --log-queries --log-facility=- &

log "starting radvd and kea-dhcp6"
radvd -n -C /run/radvd.conf -m stderr &
echo $! > /run/radvd.pid
kea-dhcp6 -c /run/kea-dhcp6.json &
echo $! > /run/kea-dhcp6.pid

wait -n
