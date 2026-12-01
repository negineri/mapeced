#!/bin/bash
# mapeced 疑似 ISP 環境の操作スクリプト
#
#   ./lab.sh up              ビルドして起動し、veth で配線して mapeced を v6plus モードで起動する
#   ./lab.sh mode <v6plus|fixed|dhcp>
#                            mapeced の設定を切り替えて再起動する
#   ./lab.sh test            現在のモードで疎通・アドレス・ポートを検査する
#   ./lab.sh test-dhcp       DHCPv6 で MAP ルールを受け取る流れとキャッシュを検査する
#   ./lab.sh test-icmp       ICMP Time Exceeded の埋め込みポートが変換されることを検査する
#   ./lab.sh test-all        v6plus・fixed・dhcp をすべて検査する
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
    [ -f "ce/mapeced/${mode}.toml" ] || fail "unknown mode: $mode (v6plus | fixed | dhcp)"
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
    if ce grep -q '^\[fixed_ip\]' /etc/mapeced/config.toml; then
        echo fixed
    elif ce grep -qE '^static_rule *= *true' /etc/mapeced/config.toml; then
        echo v6plus
    else
        echo dhcp
    fi
}

# 直近の mapeced 起動以降の journal に、パターン（awk の正規表現）に一致する行があるか
since_start() {
    ce journalctl -u mapeced -o cat --no-pager \
        | awk -v pat="$1" '/Started mapeced/ {ok = 0} $0 ~ pat {ok = 1} END {exit !ok}'
}

# 現在のモードの検査
cmd_test() {
    local mode expect_v6 expect_v4 out addr port
    mode=$(current_mode)
    if [ "$mode" = fixed ]; then
        expect_v6=$FIXED_CE_IPV6
        expect_v4=$FIXED_IPV4
    else
        # v6plus（静的ルール）も dhcp（DHCPv6 で受け取るルール）も同じルールなので期待値は同じ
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

    # dhcp モードでは MAP ルールを FMR として配っているため、FMR ルートが張られていること
    if [ "$mode" = dhcp ]; then
        ce ip -4 route show "$FMR_PREFIX" dev mape0 | grep -q . \
            || fail "[$mode] FMR route ${FMR_PREFIX} dev mape0 not found"
        log "[$mode] FMR route ${FMR_PREFIX} dev mape0: ok"
    fi

    ce ping -4 -c 2 -W 2 "$CORE_INET" >/dev/null || fail "[$mode] ping ${CORE_INET}"
    log "[$mode] ping ${CORE_INET}: ok"

    local i
    for i in 1 2 3 4 5; do
        out=$(ce curl -4 -sS -m 5 "http://${CORE_INET}/") || fail "[$mode] HTTP to ${CORE_INET}"
        addr=${out%:*}
        port=${out##*:}
        [ "$addr" = "$expect_v4" ] || fail "[$mode] source address ${addr}, expected ${expect_v4}"
        if [ "$mode" != fixed ]; then
            if ((port < 4096 || ((port >> 4) & 0xff) != EXPECTED_PSID)); then
                fail "[$mode] source port ${port} is outside PSID ${EXPECTED_PSID}"
            fi
        fi
        log "[$mode] HTTP #$i seen from ${out}: ok"
    done
    log "[$mode] PASS"
}

DHCP_CACHE=/var/lib/mapeced/rules.cache

# DHCPv6 で MAP ルールを受け取るモードの検査
#   1. 委任プレフィックスが MAP ルールより先に届いても、ルール受信後に適用されること
#   2. 受信したルールがキャッシュに保存され、再起動後はキャッシュから適用されること
cmd_test_dhcp() {
    log "[dhcp] MAP rules arriving after the delegated prefix"
    ce systemctl stop mapeced
    ce rm -f "$DHCP_CACHE"
    ce cp /etc/mapeced-lab/dhcp.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    # networkd は委任プレフィックスを保持済みなので先に届く。ルールはまだないため適用できない
    wait_for "mapeced to see the prefix without MAP rules" 30 since_start 'no MAP rule matches'
    if since_start 'configuration applied' && ! since_start 'MAP rules from DHCPv6 capture'; then
        fail "[dhcp] applied before receiving MAP rules"
    fi
    log "[dhcp] prefix arrived before MAP rules: ok"

    # Kea の T1 は 20 秒なので、networkd が委任プレフィックスを変えずに Renew し、Reply で MAP ルールが届く
    # （networkctl renew は DHCPv6 を送らないため、自然な更新を待つ）
    wait_for "MAP rules from DHCPv6 (Renew/Reply)" 60 since_start 'received [0-9]+ MAP rules from DHCPv6 capture'
    log "[dhcp] MAP rules received from DHCPv6: ok"
    cmd_test
    ce test -s "$DHCP_CACHE" || fail "[dhcp] cache file ${DHCP_CACHE} was not written"
    log "[dhcp] cache written to ${DHCP_CACHE}: ok"

    log "[dhcp] restoring MAP rules from cache after restart"
    ce systemctl restart mapeced
    wait_for "MAP rules loaded from cache" 30 since_start 'loaded [0-9]+ MAP rules from cache'
    log "[dhcp] MAP rules loaded from cache: ok"
    cmd_test
}

# ICMP Time Exceeded（type 11）の検査
#   inet 宛て UDP の TTL を CE の nftables で 1 にして送り、isp で Time Exceeded を返させる。
#   CE の tc が mark 0x89 を付けて埋め込みポートを S 空間から C 空間へ戻せていれば、
#   conntrack はこの ICMP を送信した UDP の related と判定する。
ICMP_TEST_PORT=33434

cmd_test_icmp() {
    local mode ok invalid i
    mode=$(current_mode)
    [ "$mode" != fixed ] || fail "test-icmp needs v6plus or dhcp mode (fixed IP has no port translation)"
    log "[$mode] ICMP time exceeded for UDP to ${CORE_INET}:${ICMP_TEST_PORT}"

    ce nft delete table ip labicmp >/dev/null 2>&1 || true
    ce nft -f - <<EOF
table ip labicmp {
	chain out {
		type filter hook output priority filter; policy accept;
		ip daddr ${CORE_INET} udp dport ${ICMP_TEST_PORT} ip ttl set 1
	}
	chain in {
		type filter hook input priority filter; policy accept;
		icmp type time-exceeded meta mark & 0xff == 0x89 ct state related counter comment "ok"
		icmp type time-exceeded ct state invalid counter comment "invalid"
	}
}
EOF
    # Linux は ICMP Time Exceeded の送信をレート制限するため間隔を空ける
    for i in 1 2 3; do
        ce bash -c "echo probe > /dev/udp/${CORE_INET}/${ICMP_TEST_PORT}" || true
        sleep 1.2
    done

    ok=$(ce nft list chain ip labicmp in | sed -nE 's/.*packets ([0-9]+) bytes [0-9]+ comment "ok".*/\1/p')
    invalid=$(ce nft list chain ip labicmp in | sed -nE 's/.*packets ([0-9]+) bytes [0-9]+ comment "invalid".*/\1/p')
    ce nft delete table ip labicmp
    log "[$mode] time exceeded: related with mark 0x89 = ${ok:-0}, invalid = ${invalid:-0}"
    [ "${ok:-0}" -gt 0 ] || fail "[$mode] no ICMP time exceeded was translated with mark 0x89"
    [ "${invalid:-0}" -eq 0 ] || fail "[$mode] ${invalid} ICMP time exceeded were not matched by conntrack"
    log "[$mode] ICMP time exceeded: ok"
}

cmd_test_all() {
    set_mode v6plus
    cmd_test
    cmd_test_icmp
    set_mode fixed
    cmd_test
    cmd_test_dhcp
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
    test-dhcp) cmd_test_dhcp ;;
    test-icmp) cmd_test_icmp ;;
    test-all) cmd_test_all ;;
    logs) cmd_logs "${2:-}" ;;
    shell) "${COMPOSE[@]}" exec "${2:?service required}" bash ;;
    *) sed -n '2,15p' "$0"; exit 1 ;;
esac
