#!/bin/bash
# mapeced 疑似 ISP 環境の操作スクリプト
#
#   ./lab.sh up              ビルドして起動し、veth で配線して mapeced を v6plus モードで起動する
#   ./lab.sh mode <v6plus|fixed>
#                            mapeced の設定を切り替えて再起動する
#   ./lab.sh test            現在のモードで疎通・アドレス・ポートを検査する
#   ./lab.sh test-all        v6plus と fixed の両方を検査する
#   ./lab.sh logs [svc]      ログを表示する（ce は mapeced の journal）
#   ./lab.sh shell <svc>     コンテナに入る
#   ./lab.sh down            停止して削除する
#
# 配線（ip link / nsenter）にホストの root 権限が必要なため sudo を使う。
set -euo pipefail

cd "$(dirname "$0")"
# shellcheck source=lab.env
source ./lab.env

if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
else
    COMPOSE=(docker-compose)
fi

log() { echo "==> $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

cpid() {
    local id
    id=$("${COMPOSE[@]}" ps -q "$1")
    [ -n "$id" ] || fail "container $1 is not running"
    docker inspect -f '{{.State.Pid}}' "$id"
}

# veth を作り、両端をそれぞれのコンテナの netns に入れて名前を付ける
# 例: wire ce eth0 isp wan0
wire() {
    local a=$1 a_if=$2 b=$3 b_if=$4 pa pb tmp_a tmp_b
    pa=$(cpid "$a")
    pb=$(cpid "$b")
    if sudo nsenter -t "$pa" -n ip link show "$a_if" >/dev/null 2>&1; then
        return
    fi
    tmp_a="lab${pa}a"
    tmp_b="lab${pb}b"
    sudo ip link add "${tmp_a:0:15}" type veth peer name "${tmp_b:0:15}"
    sudo ip link set "${tmp_a:0:15}" netns "$pa"
    sudo ip link set "${tmp_b:0:15}" netns "$pb"
    sudo nsenter -t "$pa" -n ip link set "${tmp_a:0:15}" name "$a_if"
    sudo nsenter -t "$pb" -n ip link set "${tmp_b:0:15}" name "$b_if"
    sudo nsenter -t "$pa" -n ip link set "$a_if" up
    sudo nsenter -t "$pb" -n ip link set "$b_if" up
}

ce() { "${COMPOSE[@]}" exec -T ce "$@"; }

wait_for() {
    local desc=$1 timeout=$2
    shift 2
    local i
    for ((i = 0; i < timeout; i++)); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    fail "timed out waiting for $desc"
}

set_mode() {
    local mode=$1
    [ -f "ce/mapeced/${mode}.toml" ] || fail "unknown mode: $mode (v6plus | fixed)"
    ce cp "/etc/mapeced-lab/${mode}.toml" /etc/mapeced/config.toml
    ce systemctl restart mapeced
    log "mapeced mode: $mode"
}

cmd_up() {
    [ -x "${MAPECED_BIN:-../../target/release/mapeced}" ] \
        || fail "mapeced binary not found. run 'cargo build --release' or set MAPECED_BIN"
    sudo modprobe ip6_tunnel
    "${COMPOSE[@]}" up -d --build
    log "wiring veth links"
    wire ce eth0 isp wan0
    wire inet eth0 isp core0
    # 起動処理の完了を待つ（失敗したユニットがあっても先に進み、後で検査で検出する）
    wait_for "systemd in ce" 60 \
        sh -c "${COMPOSE[*]} exec -T ce systemctl is-system-running --wait | grep -qE '^(running|degraded)$'"
    wait_for "HTTP server in inet" 30 \
        sh -c "${COMPOSE[*]} exec -T inet ss -Hltn 'sport = :80' | grep -q LISTEN"
    set_mode v6plus
}

cmd_down() {
    "${COMPOSE[@]}" down --remove-orphans
}

current_mode() {
    if ce grep -q '^\[fixed_ip\]' /etc/mapeced/config.toml; then echo fixed; else echo v6plus; fi
}

# 現在のモードの検査
cmd_test() {
    local mode expect_v6 expect_v4 out addr port
    mode=$(current_mode)
    if [ "$mode" = fixed ]; then
        expect_v6=$FIXED_CE_IPV6
        expect_v4=$FIXED_IPV4
    else
        expect_v6=$EXPECTED_MAPE_CE_IPV6
        expect_v4=$EXPECTED_MAPE_IPV4
    fi
    log "[$mode] waiting for mapeced to apply"
    # 直近の起動以降に「configuration applied」が出るまで待つ（アドレス付与後も経路・nft・tc の設定が続くため）
    wait_for "mapeced to apply configuration" 60 \
        sh -c "${COMPOSE[*]} exec -T ce journalctl -u mapeced -o cat --no-pager \
            | awk '/Started mapeced/ {ok = 0} /configuration applied/ {ok = 1} END {exit !ok}'"
    wait_for "CE IPv6 ${expect_v6} on eth0" 60 \
        sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 | grep -q ' ${expect_v6}/128'"
    wait_for "CE IPv4 ${expect_v4} on mape0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev mape0 | grep -q ' ${expect_v4}/32'"
    log "[$mode] CE IPv6 ${expect_v6} / IPv4 ${expect_v4}: ok"

    ce ping -4 -c 2 -W 2 "$CORE_INET" >/dev/null || fail "[$mode] ping ${CORE_INET}"
    log "[$mode] ping ${CORE_INET}: ok"

    local i
    for i in 1 2 3 4 5; do
        out=$(ce curl -4 -sS -m 5 "http://${CORE_INET}/") || fail "[$mode] HTTP to ${CORE_INET}"
        addr=${out%:*}
        port=${out##*:}
        [ "$addr" = "$expect_v4" ] || fail "[$mode] source address ${addr}, expected ${expect_v4}"
        if [ "$mode" = v6plus ]; then
            if ((port < 4096 || ((port >> 4) & 0xff) != EXPECTED_PSID)); then
                fail "[$mode] source port ${port} is outside PSID ${EXPECTED_PSID}"
            fi
        fi
        log "[$mode] HTTP #$i seen from ${out}: ok"
    done
    log "[$mode] PASS"
}

cmd_test_all() {
    set_mode v6plus
    cmd_test
    set_mode fixed
    cmd_test
    set_mode v6plus
    log "ALL PASS"
}

cmd_logs() {
    case "${1:-}" in
        "" ) "${COMPOSE[@]}" logs --no-color isp inet
             ce journalctl -u mapeced -u systemd-networkd --no-pager -n 50 ;;
        ce ) ce journalctl -u mapeced -u systemd-networkd --no-pager -n 100 ;;
        * )  "${COMPOSE[@]}" logs --no-color "$1" ;;
    esac
}

case "${1:-}" in
    up) cmd_up ;;
    down) cmd_down ;;
    mode) set_mode "${2:?mode required (v6plus | fixed)}" ;;
    test) cmd_test ;;
    test-all) cmd_test_all ;;
    logs) cmd_logs "${2:-}" ;;
    shell) "${COMPOSE[@]}" exec "${2:?service required}" bash ;;
    *) sed -n '2,13p' "$0"; exit 1 ;;
esac
