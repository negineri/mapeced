#!/bin/bash
# インターネット側ホスト: lab.sh が eth0 をつなぐのを待ってから設定する
set -euo pipefail

until ip link show eth0 >/dev/null 2>&1; do sleep 0.5; done
ip link set eth0 up
ip addr add "${CORE_INET}/24" dev eth0
ip route add default via "${CORE_ISP}"

echo "[inet] starting HTTP server on ${CORE_INET}:80"
exec python3 -u /etc/lab/whoami.py
