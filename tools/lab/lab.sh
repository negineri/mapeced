#!/bin/bash
# mapeced 疑似 ISP 環境の操作スクリプト
#
#   ./lab.sh up              ビルドして起動し、veth で配線して mapeced を v6plus モードで起動する
#   ./lab.sh mode <v6plus|fixed|dhcp|ocn|ra|ra-fixed|dual|dslite|dslite-dhcp>
#                            mapeced の設定（と必要なら isp のプロファイル）を切り替えて再起動する
#   ./lab.sh test            現在のモードで疎通・アドレス・ポートを検査する
#   ./lab.sh test-dhcp       DHCPv6 で MAP ルールを受け取る流れとキャッシュを検査する
#   ./lab.sh test-ra         RA のみ（DHCPv6-PD なし）環境での MAP-E / 固定 IP / LAN /64 経路共存を検査する
#   ./lab.sh test-dual       MAP-E（mape0）+ 固定 IP（fixip0）の複数トンネル同時併用を検査する
#   ./lab.sh test-dslite     DS-Lite（静的 AFTR FQDN・DHCPv6 OPTION_AFTR_NAME）を検査する
#   ./lab.sh test-examples   docs/examples/configs/ の Debian 13 HGW 設定例（LAN/VLAN 転送・DNS 含む）を検査する
#   ./lab.sh test-icmp       ICMP Time Exceeded の埋め込みポートが変換されることを検査する
#   ./lab.sh test-group <basic|fixed|ocn|ra|dual|dslite|examples>
#                            テストグループを 1 つ実行する（up 直後の状態から単独で実行できる）
#   ./lab.sh test-all        すべてのテストグループを順番に実行する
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
isp() { "${COMPOSE[@]}" exec -T isp "$@"; }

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

MODES="v6plus | fixed | dhcp | ocn | ra | ra-fixed | dual | dslite | dslite-dhcp"

# CE のモードに対応する isp のプロファイル（isp/profile.sh）
isp_profile_for() {
    case "$1" in
        ocn) echo ocn ;;
        ra | ra-fixed) echo ra-multi ;;
        dslite | dslite-dhcp) echo dslite ;;
        *) echo v6plus ;;
    esac
}

# CE 側 10-wan.network の drop-in を切り替える（dhcpv6 | ra | ra-no-onlink | dslite）
configure_ce_wan_network() {
    local kind=$1
    case "$kind" in
        dhcpv6)
            ce rm -f /run/systemd/network/10-wan.network.d/ra.conf
            ;;
        ra)
            ce mkdir -p /run/systemd/network/10-wan.network.d
            ce sh -c 'cat > /run/systemd/network/10-wan.network.d/ra.conf <<EOF
[Network]
DHCP=no
IPv6AcceptRA=yes

[IPv6AcceptRA]
UseOnLinkPrefix=yes
UseAutonomousPrefix=yes
EOF'
            ;;
        ra-no-onlink)
            ce mkdir -p /run/systemd/network/10-wan.network.d
            ce sh -c 'cat > /run/systemd/network/10-wan.network.d/ra.conf <<EOF
[Network]
DHCP=no
IPv6AcceptRA=yes

[IPv6AcceptRA]
UseOnLinkPrefix=no
UseAutonomousPrefix=yes
EOF'
            ;;
        dslite)
            ce mkdir -p /run/systemd/network/10-wan.network.d
            ce sh -c 'cat > /run/systemd/network/10-wan.network.d/ra.conf <<EOF
[Network]
DHCP=ipv6
IPv6AcceptRA=yes

[DHCPv6]
WithoutRA=solicit
UseAddress=yes
UseDelegatedPrefix=no
# OPTION_AFTR_NAME（RFC 6334）は ORO で要求しないとサーバーは返さない
RequestOptions=64
EOF'
            ;;
        *) fail "unknown CE WAN network kind: $kind" ;;
    esac
    ce networkctl reload
}

# isp のプロファイルを切り替え、CE に新しいプレフィックス（DHCPv6-PD または RA）を受け取らせる
switch_isp_profile() {
    local profile=$1 pd ra_match ngn_match
    # 前回の実行が SIGKILL 等で中断され Kea が停止したまま残っていても復旧させる
    isp pkill -CONT -x kea-dhcp6 2>/dev/null || true
    [ "$(isp cat /run/lab-profile)" = "$profile" ] && return
    isp /etc/lab/profile.sh "$profile"
    case "$profile" in
        ocn | v6plus)
            case "$profile" in
                ocn) pd="${OCN_PD_PREFIX}/${OCN_PD_LEN}" ;;
                *) pd="${PD_PREFIX}/${PD_LEN}" ;;
            esac
            configure_ce_wan_network dhcpv6
            # networkd に DHCPv6 をやり直させる。networkd は委任プレフィックスに unreachable ルートを張る
            ce networkctl reconfigure eth0
            wait_for "delegated prefix ${pd} on ce" 60 \
                sh -c "${COMPOSE[*]} exec -T ce ip -6 route show proto dhcp | grep -qF '${pd}'"
            log "isp profile: ${profile} (delegated prefix ${pd})"
            ;;
        ra | ra-multi)
            ra_match="${RA_PREFIX%::}:"
            ngn_match="${RA_NGN_PREFIX%::}:"
            configure_ce_wan_network ra
            ce networkctl reconfigure eth0
            wait_for "RA SLAAC address in ${RA_PREFIX}/${RA_LEN} on ce" 60 \
                sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 scope global | grep -qE 'inet6 ${ra_match}[^ ]+/${RA_LEN} '"
            if [ "$profile" = ra-multi ]; then
                wait_for "RA NGN dummy address in ${RA_NGN_PREFIX}/64 on ce" 60 \
                    sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 scope global | grep -qE 'inet6 ${ngn_match}[^ ]+/64 '"
            else
                if ce ip -6 addr show dev eth0 scope global | grep -qE "inet6 ${ngn_match}[^ ]+/64 "; then
                    fail "[ra] stale NGN dummy prefix ${RA_NGN_PREFIX}/64 still present on eth0"
                fi
            fi
            log "isp profile: ${profile} (RA ${RA_PREFIX}/${RA_LEN})"
            ;;
        dslite)
            configure_ce_wan_network dslite
            ce networkctl reconfigure eth0
            wait_for "DS-Lite WAN IPv6 ${DSLITE_CE_IPV6} on ce" 60 \
                sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 scope global | grep -qF ' ${DSLITE_CE_IPV6}/'"
            log "isp profile: ${profile} (WAN ${DSLITE_CE_IPV6}, AFTR ${DSLITE_AFTR_IPV6})"
            ;;
        *) fail "unknown isp profile: $profile" ;;
    esac
}

set_mode() {
    local mode=$1
    [ -f "ce/mapeced/${mode}.toml" ] || fail "unknown mode: $mode ($MODES)"
    switch_isp_profile "$(isp_profile_for "$mode")"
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
    "${COMPOSE[@]}" down --remove-orphans -t 2
}

# ce/mapeced/<mode>.toml の先頭行「# lab-mode: <mode>」から現在のモードを得る
current_mode() {
    ce sed -n 's/^# lab-mode: *//p' /etc/mapeced/config.toml
}

# 直近の mapeced 起動以降の journal に、パターン（awk の正規表現）に一致する行があるか
since_start() {
    ce journalctl -u mapeced -o cat --no-pager \
        | awk -v pat="$1" '/Started mapeced/ {ok = 0} $0 ~ pat {ok = 1} END {exit !ok}'
}

# 現在のモードの検査
cmd_test() {
    local mode expect_v6 expect_v4 psid="" psid_offset psid_len port_min out addr port
    mode=$(current_mode)
    case "$mode" in
        fixed | ra-fixed)
            # ポート制限なし
            expect_v6=$FIXED_CE_IPV6
            expect_v4=$FIXED_IPV4
            ;;
        dslite | dslite-dhcp)
            # DS-Lite: トンネルには B4 アドレス、inet には AFTR の CGNAT 後の IPv4 が見える
            expect_v6=$DSLITE_CE_IPV6
            expect_v4=$DSLITE_B4_IPV4
            ;;
        ocn)
            expect_v6=$EXPECTED_OCN_CE_IPV6
            expect_v4=$EXPECTED_OCN_IPV4
            psid=$EXPECTED_OCN_PSID
            psid_offset=$OCN_PSID_OFFSET
            psid_len=$OCN_PSID_LEN
            port_min=$OCN_PORT_MIN
            ;;
        v6plus | dhcp | ra | dual)
            # v6plus（静的ルール）、dhcp（DHCPv6 で受け取るルール）、ra（RA /64）、dual の mape0 側はいずれも同じルール
            expect_v6=$EXPECTED_MAPE_CE_IPV6
            expect_v4=$EXPECTED_MAPE_IPV4
            psid=$EXPECTED_PSID
            psid_offset=$V6PLUS_PSID_OFFSET
            psid_len=$V6PLUS_PSID_LEN
            port_min=$V6PLUS_PORT_MIN
            ;;
        *) fail "unknown mode in /etc/mapeced/config.toml: '${mode}'" ;;
    esac
    log "[$mode] waiting for mapeced to apply"
    # 直近の起動以降に「configuration applied」が出るまで待つ（アドレス付与後も経路・nft・tc の設定が続くため）
    wait_for "mapeced to apply configuration" 60 \
        sh -c "${COMPOSE[*]} exec -T ce journalctl -u mapeced -o cat --no-pager \
            | awk '/Started mapeced/ {ok = 0} /configuration applied/ {ok = 1} END {exit !ok}'"
    wait_for "CE IPv6 ${expect_v6} on eth0" 60 \
        sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 | grep -q ' ${expect_v6}/128'"
    wait_for "CE IPv4 ${expect_v4} on mape0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev mape0 | grep -q ' ${expect_v4}/32'"
    wait_for "default route via mape0 (systemd-networkd)" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show default dev mape0 | grep -q ."
    log "[$mode] CE IPv6 ${expect_v6} / IPv4 ${expect_v4} / default route: ok"

    ce ping -4 -c 2 -W 2 "$CORE_INET" >/dev/null || fail "[$mode] ping ${CORE_INET}"
    log "[$mode] ping ${CORE_INET}: ok"

    local expect_http_v4=$expect_v4
    if [ "$mode" = dslite ] || [ "$mode" = dslite-dhcp ]; then
        expect_http_v4=$DSLITE_AFTR_PUBLIC_IPV4
    fi

    local i
    for i in 1 2 3 4 5; do
        out=$(ce curl -4 -sS -m 5 "http://${CORE_INET}/") || fail "[$mode] HTTP to ${CORE_INET}"
        addr=${out%:*}
        port=${out##*:}
        [ "$addr" = "$expect_http_v4" ] || fail "[$mode] source address ${addr}, expected ${expect_http_v4}"
        # ポート = R (psid_offset ビット) | PSID (psid_len ビット) | j
        if [ -n "$psid" ]; then
            local m=$((16 - psid_offset - psid_len))
            if ((port < port_min || ((port >> m) & ((1 << psid_len) - 1)) != psid)); then
                fail "[$mode] source port ${port} is outside PSID ${psid}"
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
    switch_isp_profile v6plus
    log "[dhcp] MAP rules arriving after the delegated prefix"
    # Kea の T1 (20 秒) の Renew が mapeced 起動直後と重なると、ルール未到着状態を
    # 観測する前に Reply が届いてしまうため、確認が終わるまで Kea を一時停止する。
    # NOTE: EXIT trap はスクリプト全体で 1 つだけのため、他所で使う場合は統合すること。
    trap 'isp pkill -CONT -x kea-dhcp6 2>/dev/null || true' EXIT
    isp pkill -STOP -x kea-dhcp6
    ce systemctl stop mapeced
    ce rm -f "$DHCP_CACHE"
    ce cp /etc/mapeced-lab/dhcp.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    # networkd は委任プレフィックスを保持済みなので先に届く。ルールはまだないため適用できない
    wait_for "mapeced to see the prefix without MAP rules" 30 since_start 'no MAP rule matches'
    if since_start 'configuration applied' && ! since_start 'MAP rules from DHCPv6 capture'; then
        fail "[dhcp] applied before receiving MAP rules"
    fi
    isp pkill -CONT -x kea-dhcp6
    trap - EXIT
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
    [ "$mode" != fixed ] && [ "$mode" != ra-fixed ] && [ "$mode" != dslite ] && [ "$mode" != dslite-dhcp ] \
        || fail "test-icmp needs a MAP-E mode (fixed IP / DS-Lite have no port translation)"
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
    # Linux は ICMP Time Exceeded の送信をレート制限するためプローブ間隔を空ける
    # 最後のプローブ後は ICMP 応答の到着待ちのみでよい
    for i in 1 2 3; do
        ce bash -c "echo probe > /dev/udp/${CORE_INET}/${ICMP_TEST_PORT}" || true
        if [ "$i" -lt 3 ]; then
            sleep 1.2
        else
            sleep 0.2
        fi
    done

    ok=$(ce nft list chain ip labicmp in | sed -nE 's/.*packets ([0-9]+) bytes [0-9]+ comment "ok".*/\1/p')
    invalid=$(ce nft list chain ip labicmp in | sed -nE 's/.*packets ([0-9]+) bytes [0-9]+ comment "invalid".*/\1/p')
    ce nft delete table ip labicmp
    log "[$mode] time exceeded: related with mark 0x89 = ${ok:-0}, invalid = ${invalid:-0}"
    [ "${ok:-0}" -gt 0 ] || fail "[$mode] no ICMP time exceeded was translated with mark 0x89"
    [ "${invalid:-0}" -eq 0 ] || fail "[$mode] ${invalid} ICMP time exceeded were not matched by conntrack"
    log "[$mode] ICMP time exceeded: ok"
}

# RA のみ（DHCPv6-PD なし）環境の検査
#   1. 複数グローバル /64（非マッチ NGN プレフィックス + v6プラス）および ULA 混在環境で
#      prefix_source = "auto" が RA へ自動フォールバックし、MAP-E 通信・ICMP 変換できること
#   2. 同一マルチプレフィックス環境で prefix_source = "ra" + prefix_filter により固定 IP サービスが動作すること
#   3. UseOnLinkPrefix=no + LAN 側 /64 ルート共存構成（NDP Proxy 構成相当）で CE IPv6 /128 が
#      local テーブル優先で正常通信でき、mapeced 停止時に SLAAC /64 アドレスが消えないこと
cmd_test_ra() {
    local ra_match="${RA_PREFIX%::}:"

    # 途中失敗しても lan0 削除と v6plus モード復帰まで戻す（後続 ./lab.sh test を壊さないため）
    trap 'ce ip link del lan0 2>/dev/null || true; set_mode v6plus >/dev/null 2>&1 || true' EXIT

    log "[ra] testing MAP-E over RA-only multi-prefix (auto fallback)"
    set_mode ra
    if ce ip -6 route show proto dhcp | grep -q .; then
        fail "[ra] unexpected DHCPv6-PD route present in RA-only mode"
    fi
    cmd_test
    cmd_test_icmp

    log "[ra-fixed] testing fixed IP over RA-only multi-prefix (prefix_source = ra + prefix_filter)"
    set_mode ra-fixed
    cmd_test

    log "[ra] testing UseOnLinkPrefix=no + LAN /64 route coexistence"
    ce systemctl stop mapeced
    configure_ce_wan_network ra-no-onlink
    ce networkctl reconfigure eth0
    wait_for "RA SLAAC address (UseOnLinkPrefix=no) on ce" 60 \
        sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 scope global | grep -qE 'inet6 ${ra_match}[^ ]+/${RA_LEN} '"
    if ce ip -6 route show dev eth0 | grep -qF "${RA_PREFIX}/${RA_LEN}"; then
        fail "[ra] unexpected on-link ${RA_PREFIX}/${RA_LEN} route on eth0 with UseOnLinkPrefix=no"
    fi
    log "[ra] UseOnLinkPrefix=no verified (SLAAC /64 present without WAN on-link /64 route): ok"

    ce ip link del lan0 2>/dev/null || true
    ce ip link add lan0 type dummy
    ce ip link set lan0 up
    ce ip -6 route replace "${RA_PREFIX}/${RA_LEN}" dev lan0 metric 100

    ce cp /etc/mapeced-lab/ra.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    cmd_test

    ce ip -6 route get "${EXPECTED_MAPE_CE_IPV6}" | grep -q '^local ' \
        || fail "[ra] CE IPv6 ${EXPECTED_MAPE_CE_IPV6} did not resolve to local table"
    ce ip -6 route get "${RA_PREFIX}9999" | grep -q 'dev lan0' \
        || fail "[ra] LAN host in ${RA_PREFIX}/${RA_LEN} did not route to lan0"
    log "[ra] CE /128 local route + LAN /64 route coexistence: ok"

    # mapeced 停止時に CE /128 のみ削除され、WAN の SLAAC /64 が残ること
    ce systemctl stop mapeced
    if ce ip -6 addr show dev eth0 | grep -q " ${EXPECTED_MAPE_CE_IPV6}/128"; then
        fail "[ra] CE IPv6 /128 remained after mapeced stop"
    fi
    ce ip -6 addr show dev eth0 scope global | grep -qE "inet6 ${ra_match}[^ ]+/${RA_LEN} " \
        || fail "[ra] SLAAC /64 address was unexpectedly deleted on mapeced stop"
    log "[ra] SLAAC /64 preserved after mapeced stop: ok"

    ce ip link del lan0
    trap - EXIT
    set_mode v6plus
    log "[ra] ALL RA CHECKS PASS"
}

# systemd-networkd の経路設定順序の検査
#   1. mape0 を DOWN 状態で作成したとき、ActivationPolicy=manual により networkd が
#      勝手に UP にせず、ConfigureWithoutCarrier 無効により default route も追加されないこと
#   2. mape0 を UP にした（キャリア確立）後に default route が追加されること
cmd_test_ordering() {
    trap 'ce ip link del mape0 2>/dev/null || true; ce systemctl start mapeced 2>/dev/null || true' EXIT
    log "[ordering] verifying networkd waits for mape0 UP before adding default route"
    ce systemctl stop mapeced
    ce ip link del mape0 2>/dev/null || true
    ce ip link add mape0 type ip6tnl mode ipip6 \
        local "$EXPECTED_MAPE_CE_IPV6" remote "$BR_MAPE" dev eth0
    wait_for "networkd to match 30-mape0.network on mape0" 15 \
        sh -c "${COMPOSE[*]} exec -T ce networkctl status mape0 | grep -q '30-mape0.network'"
    sleep 1

    if ce ip link show dev mape0 | head -n 1 | grep -qE '<([^>]*,)?UP(,[^>]*)?>'; then
        fail "[ordering] systemd-networkd brought mape0 UP despite ActivationPolicy=manual"
    fi
    if ce ip -4 route show default dev mape0 | grep -q .; then
        fail "[ordering] default route was added while mape0 was DOWN"
    fi
    log "[ordering] mape0 stayed DOWN without default route: ok"

    ce ip link set mape0 up
    wait_for "default route via mape0 after UP" 15 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show default dev mape0 | grep -q ."
    log "[ordering] default route added after mape0 UP: ok"

    ce ip link del mape0
    ce systemctl start mapeced
    trap - EXIT
}

# 複数トンネル（MAP-E mape0 + 固定 IP fixip0）同時併用の検査
cmd_test_dual() {
    local out addr i
    trap 'ce ip rule del from "${FIXED_IPV4}" table 101 pref 100 2>/dev/null || true; set_mode v6plus >/dev/null 2>&1 || true' EXIT

    log "[dual] testing simultaneous MAP-E (mape0) + fixed IP (fixip0)"
    set_mode dual

    # mape0 側の検査（CE IPv6 / IPv4 / default route / ping / HTTP + PSID ポート検証）
    cmd_test

    # fixip0 側の検査（CE IPv6 / IPv4 / table 101 default route）
    wait_for "fixed CE IPv6 ${FIXED_CE_IPV6} on eth0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 | grep -q ' ${FIXED_CE_IPV6}/128'"
    wait_for "fixed IPv4 ${FIXED_IPV4} on fixip0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev fixip0 | grep -q ' ${FIXED_IPV4}/32'"
    wait_for "default route via fixip0 in table 101 (systemd-networkd)" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show table 101 default dev fixip0 | grep -q ."
    log "[dual] fixip0 CE IPv6 / IPv4 / table 101 route: ok"

    # tc: mape0 には clsact あり、fixip0 には clsact なし
    ce tc qdisc show dev mape0 | grep -q clsact \
        || fail "[dual] expected tc clsact on mape0"
    if ce tc qdisc show dev fixip0 | grep -q clsact; then
        fail "[dual] unexpected tc clsact on fixip0"
    fi
    log "[dual] tc clsact only on mape0 (not fixip0): ok"

    # ポリシールーティング経由で fixip0 から通信し、送信元が FIXED_IPV4 であることを検証
    ce ip rule add from "${FIXED_IPV4}" table 101 pref 100
    for i in 1 2 3; do
        out=$(ce curl -4 --interface "${FIXED_IPV4}" -sS -m 5 "http://${CORE_INET}/") \
            || fail "[dual] HTTP via fixip0 to ${CORE_INET}"
        addr=${out%:*}
        [ "$addr" = "$FIXED_IPV4" ] \
            || fail "[dual] fixip0 source address ${addr}, expected ${FIXED_IPV4}"
        log "[dual] fixip0 HTTP #$i seen from ${out}: ok"
    done

    ce ip rule del from "${FIXED_IPV4}" table 101 pref 100
    trap - EXIT
    set_mode v6plus
    log "[dual] ALL DUAL-TUNNEL CHECKS PASS"
}

# DS-Lite の検査（静的 AFTR FQDN + DHCPv6 OPTION_AFTR_NAME + 停止時 WAN IPv6 保持）
cmd_test_dslite() {
    trap 'set_mode v6plus >/dev/null 2>&1 || true' EXIT

    log "[dslite] testing DS-Lite with static AFTR FQDN (${DSLITE_AFTR_FQDN})"
    set_mode dslite
    cmd_test

    # tc clsact および table ip mapeced が作成されていないこと（ポート制限なしのため利用者 nftables へ委譲）
    if ce tc qdisc show dev mape0 | grep -q clsact; then
        fail "[dslite] unexpected tc clsact on mape0"
    fi
    if ce nft list table ip mapeced >/dev/null 2>&1; then
        fail "[dslite] unexpected table ip mapeced in DS-Lite-only mode"
    fi
    log "[dslite] no tc clsact / no table ip mapeced: ok"

    log "[dslite-dhcp] testing DS-Lite with DHCPv6 OPTION_AFTR_NAME (RFC 6334)"
    set_mode dslite-dhcp
    # Kea の T1 は 20 秒なので、Renew/Reply で OPTION_AFTR_NAME が届くのを待つ
    wait_for "AFTR name from DHCPv6 (Renew/Reply)" 60 \
        since_start "received AFTR name '${DSLITE_AFTR_FQDN}' from DHCPv6 capture"
    cmd_test

    # mapeced 停止時に WAN の IPv6 アドレスが削除されないこと
    ce systemctl stop mapeced
    ce ip -6 addr show dev eth0 scope global | grep -qF " ${DSLITE_CE_IPV6}/" \
        || fail "[dslite] WAN IPv6 ${DSLITE_CE_IPV6} was unexpectedly deleted on mapeced stop"
    log "[dslite] WAN IPv6 preserved after mapeced stop: ok"

    trap - EXIT
    set_mode v6plus
    log "[dslite] ALL DS-LITE CHECKS PASS"
}

# docs/examples/configs/ の設定例検証用ヘルパー
examples_reset_ce() {
    ce systemctl stop mapeced >/dev/null 2>&1 || true
    ce systemctl stop lan-ipv6-relay radvd ndppd >/dev/null 2>&1 || true
    ce rm -f /run/systemd/system/lan-ipv6-relay.service /usr/local/sbin/lan-ipv6-relay \
        /etc/radvd.conf /etc/ndppd.conf /run/lan-ipv6-relay.state
    ce systemctl daemon-reload >/dev/null 2>&1 || true
    ce systemctl stop systemd-resolved >/dev/null 2>&1 || true
    ce rm -rf /run/systemd/resolved.conf.d /etc/netns/lanclient /run/systemd/networkd.conf.d
    # networkd は設定を外しても sysctl を戻さないため、設定例の forwarding.conf が転送を有効にすることを検査できるよう戻す
    ce sysctl -qw net.ipv4.conf.all.forwarding=0 net.ipv4.conf.default.forwarding=0 \
        net.ipv6.conf.all.forwarding=0 net.ipv6.conf.default.forwarding=0 \
        net.ipv6.bindv6only=0 >/dev/null 2>&1 || true
    ce nft delete table inet hgw >/dev/null 2>&1 || true
    ce nft delete table ip hgw_nat >/dev/null 2>&1 || true
    ce ip netns del lanclient >/dev/null 2>&1 || true
    ce ip link del vlan10 >/dev/null 2>&1 || true
    ce ip link del vlan20 >/dev/null 2>&1 || true
    ce ip link del lan0 >/dev/null 2>&1 || true
    ce rm -f \
        /run/systemd/network/15-*.netdev \
        /run/systemd/network/20-*.network \
        /run/systemd/network/21-*.network \
        /run/systemd/network/22-*.network \
        /run/systemd/network/25-example-*.network
    ce networkctl reload >/dev/null 2>&1 || true
}

# /etc/mapeced-examples/<scenario>/networkd/ の設定を /run/systemd/network/ に配置する
# （30-*.network は /etc/systemd/network/30-*.network より先にマッチするよう 25-example-* として配置）
#
# 10-wan.network は配置せず、疑似 ISP に合わせた lab 側の WAN 設定（ce/10-wan.network と mode ごとの drop-in）を使う。
# そのため設定例の 10-wan.network（特に dslite の UseAddress=yes・RequestOptions=64）は test-examples では適用されない。
# 同等の WAN 設定は test-dslite（dslite-dhcp モード）で検証している。
install_example_networkd() {
    local scenario=$1
    ce sh -c "
        set -e
        dir=/etc/mapeced-examples/${scenario}/networkd
        for f in \"\$dir\"/15-*.netdev \"\$dir\"/20-*.network \"\$dir\"/21-*.network \"\$dir\"/22-*.network; do
            [ -f \"\$f\" ] || continue
            cp \"\$f\" /run/systemd/network/
        done
        for f in \"\$dir\"/30-*.network; do
            [ -f \"\$f\" ] || continue
            cp \"\$f\" \"/run/systemd/network/25-example-\$(basename \"\$f\")\"
        done
        mkdir -p /run/systemd/networkd.conf.d
        cp /etc/mapeced-examples/${scenario}/networkd.conf.d/forwarding.conf /run/systemd/networkd.conf.d/
    "
    # networkd.conf.d（IPv4 / IPv6 転送の全体設定）は reload では反映されないため再起動する
    ce systemctl restart systemd-networkd
    [ "$(ce sysctl -n net.ipv6.conf.all.forwarding)" = 1 ] && [ "$(ce sysctl -n net.ipv4.conf.all.forwarding)" = 1 ] \
        || fail "[examples:${scenario}] networkd.conf.d/forwarding.conf did not enable IPv4 / IPv6 forwarding"
    log "[examples:${scenario}] IPv4 / IPv6 forwarding enabled by networkd.conf.d/forwarding.conf: ok"
}

# ce 内に LAN 側 veth（lan0 <-> lanclient:eth0）を作成する
setup_example_lan() {
    ce ip netns add lanclient
    ce ip link add lan0 type veth peer name eth0 netns lanclient
    ce ip netns exec lanclient ip link set lo up
    ce ip netns exec lanclient ip link set eth0 up
    ce ip link set lan0 up
    ce networkctl reconfigure lan0
}

# /etc/mapeced-examples/<scenario>/ の resolved/lan.conf と sysctl.d/bindv6only.conf を反映して systemd-resolved を起動する
install_example_resolved() {
    local scenario=$1
    ce mkdir -p /run/systemd/resolved.conf.d
    ce cp "/etc/mapeced-examples/${scenario}/resolved/lan.conf" /run/systemd/resolved.conf.d/lan.conf
    ce sysctl -q -p "/etc/mapeced-examples/${scenario}/sysctl.d/bindv6only.conf"
    ce systemctl restart systemd-resolved
}

# systemd-resolved の待ち受け状況とログを表示する（DNS 検査失敗時の診断用）
dump_resolved_state() {
    echo "---- ce: DNS listeners (ss -lnup / -lntp sport 53) ----" >&2
    ce ss -lnup 'sport = :53' >&2 || true
    ce ss -lntp 'sport = :53' >&2 || true
    echo "---- ce: journalctl -u systemd-resolved ----" >&2
    ce journalctl -u systemd-resolved --no-pager -n 50 >&2 || true
}

dns_fail() {
    dump_resolved_state
    fail "$@"
}

# lanclient の /etc/resolv.conf（ip netns exec で重ねる）を指定の DNS サーバーにして名前解決・HTTP を検査する
lanclient_lookup() {
    local label=$1 desc=$2 nameserver=$3 got out
    ce sh -c "mkdir -p /etc/netns/lanclient && echo 'nameserver ${nameserver}' > /etc/netns/lanclient/resolv.conf"
    for _ in $(seq 30); do
        got=$(ce ip netns exec lanclient getent ahostsv4 "$LAB_DNS_NAME" 2>/dev/null | awk 'NR == 1 { print $1 }') || true
        [ -n "$got" ] && break
        sleep 1
    done
    [ "$got" = "$CORE_INET" ] \
        || dns_fail "[examples:${label}] ${LAB_DNS_NAME} resolved to '${got}' via ${desc} ${nameserver}, expected ${CORE_INET}"
    out=$(ce ip netns exec lanclient curl -4 -sS -m 5 "http://${LAB_DNS_NAME}/") \
        || dns_fail "[examples:${label}] HTTP to ${LAB_DNS_NAME} from lanclient (${desc})"
    log "[examples:${label}] ${desc} DNS ${nameserver} -> ISP DNS (${LAB_DNS_NAME} = ${got}, HTTP seen from ${out}): ok"
    # 大きな応答は TCP で聞き直されるため、TCP でも引けること（use-vc で TCP を強制する）
    got=$(ce ip netns exec lanclient env RES_OPTIONS=use-vc getent ahostsv4 "$LAB_DNS_NAME" 2>/dev/null | awk 'NR == 1 { print $1 }') || true
    [ "$got" = "$CORE_INET" ] \
        || dns_fail "[examples:${label}] ${LAB_DNS_NAME} resolved to '${got}' over TCP via ${desc} ${nameserver}, expected ${CORE_INET}"
    log "[examples:${label}] ${desc} DNS ${nameserver} over TCP: ok"
}

# ISP から通知された DNS サーバーが LAN 側で使われることを検査する
#   1. CE の systemd-resolved が WAN（eth0）の DHCPv6 / RA から ISP の DNS サーバーを取得している
#   2. IPv4: HGW の LAN 側 IPv4 アドレス（DHCPServer の DNS=）経由で、ISP の DNS でのみ解決できる名前を解決できる
#   3. IPv6: HGW が LAN へ送る RA の RDNSS が HGW 自身の LAN 側リンクローカルアドレス（DNS=_link_local）であり、
#      そのアドレス宛ての問い合わせ（systemd-resolved の DNSStubListenerExtra=::）で同じ名前を解決できる
verify_lanclient_dns() {
    local label=$1 gw=$2 hgw_if=$3 client_if=$4 lla rdnss
    wait_for "[examples:${label}] ISP DNS ${LAB_DNS_IPV6} on ce eth0 (systemd-resolved)" 60 \
        sh -c "${COMPOSE[*]} exec -T ce resolvectl dns eth0 | grep -qF '${LAB_DNS_IPV6}'"
    log "[examples:${label}] resolved learned ISP DNS ${LAB_DNS_IPV6} on eth0: ok"

    lanclient_lookup "$label" "IPv4" "$gw"

    lla=$(ce ip -6 addr show dev "$hgw_if" scope link | awk '/inet6/ { sub("/.*", "", $2); print $2; exit }')
    [ -n "$lla" ] || dns_fail "[examples:${label}] no link-local address on ce ${hgw_if}"
    rdnss=""
    for _ in $(seq 30); do
        rdnss=$(ce ip netns exec lanclient rdisc6 -1 -w 3000 "$client_if" 2>/dev/null \
            | awk 'tolower($0) ~ /recursive dns server/ { print $NF; exit }') || true
        [ -n "$rdnss" ] && break
        sleep 1
    done
    [ "$rdnss" = "$lla" ] \
        || dns_fail "[examples:${label}] RA RDNSS on lanclient ${client_if} is '${rdnss}', expected HGW ${hgw_if} link-local ${lla}"
    log "[examples:${label}] RA RDNSS advertises HGW link-local ${lla}: ok"

    lanclient_lookup "$label" "IPv6 RDNSS" "${rdnss}%${client_if}"
}

# lanclient から ISP 側の IPv6 アドレス（ISP の DNS サーバー）への通信が HGW で転送されることを検査する
#   lanclient は HGW の RA（委任プレフィックスから配分した /64）で SLAAC アドレスを得る。
#   実 ISP と同様に、疑似 ISP 側の委任プレフィックスの経路を CE のリンクローカルアドレス宛てにする
verify_lanclient_ipv6() {
    local label=$1 client_if=$2 ce_lla src
    ce_lla=$(ce ip -6 addr show dev eth0 scope link | awk '/inet6/ { sub("/.*", "", $2); print $2; exit }')
    [ -n "$ce_lla" ] || fail "[examples:${label}] no link-local address on ce eth0"
    isp ip -6 route replace "${PD_PREFIX}/${PD_LEN}" via "$ce_lla" dev wan0
    wait_for "[examples:${label}] SLAAC address on lanclient ${client_if}" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip netns exec lanclient ip -6 addr show dev '${client_if}' scope global -tentative | grep -q inet6"
    src=$(ce ip netns exec lanclient ip -6 addr show dev "$client_if" scope global | awk '/inet6/ { sub("/.*", "", $2); print $2; exit }')
    wait_for "[examples:${label}] IPv6 ping from lanclient ${src} to ${LAB_DNS_IPV6}" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip netns exec lanclient ping -6 -c 1 -W 2 '${LAB_DNS_IPV6}'"
    log "[examples:${label}] IPv6 forwarding lanclient ${src} -> ${LAB_DNS_IPV6}: ok"
}

# /etc/mapeced-examples/<scenario>/lan-ipv6-relay/ の補助スクリプトとユニットを配置して起動する
install_example_relay() {
    local scenario=$1 dir=/etc/mapeced-examples/$1/lan-ipv6-relay
    ce install -m 0755 "${dir}/lan-ipv6-relay" /usr/local/sbin/lan-ipv6-relay
    ce cp "${dir}/lan-ipv6-relay.service" /run/systemd/system/lan-ipv6-relay.service
    ce systemctl daemon-reload
    ce systemctl start lan-ipv6-relay
    wait_for "[examples:${scenario}] radvd / ndppd started by lan-ipv6-relay" 60 \
        sh -c "${COMPOSE[*]} exec -T ce systemctl is-active --quiet radvd ndppd"
    log "[examples:${scenario}] lan-ipv6-relay: $(ce journalctl -u lan-ipv6-relay --no-pager -o cat | grep sharing | tail -n 1)"
}

# WAN の RA /64 を LAN と共有する構成（lan-ipv6-relay）で、lanclient の IPv6 通信が往復することを検査する
#   疑似 ISP（ra プロファイル）は RA の /64 を wan0 のオンリンクとして扱う（経路は変えない）。
#   LAN 端末宛ての近隣要請に ndppd が代理応答しないと戻り通信が届かない
verify_lanclient_ipv6_shared() {
    local label=$1 client_if=$2 ra_match="${RA_PREFIX%::}:" src ce_mac
    wait_for "[examples:${label}] SLAAC address in ${RA_PREFIX}/${RA_LEN} on lanclient ${client_if}" 60 \
        sh -c "${COMPOSE[*]} exec -T ce ip netns exec lanclient ip -6 addr show dev '${client_if}' scope global -tentative | grep -qE 'inet6 ${ra_match}'"
    src=$(ce ip netns exec lanclient ip -6 addr show dev "$client_if" scope global \
        | awk -v m="$ra_match" '$1 == "inet6" && index($2, m) == 1 { sub("/.*", "", $2); print $2; exit }')
    log "[examples:${label}] lanclient got ${src} from the shared WAN /64 (radvd): ok"
    wait_for "[examples:${label}] IPv6 ping from lanclient ${src} to ${LAB_DNS_IPV6}" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip netns exec lanclient ping -6 -c 1 -W 2 -I '${src}' '${LAB_DNS_IPV6}'"
    ce_mac=$(ce cat /sys/class/net/eth0/address)
    isp ip -6 neigh show "$src" dev wan0 | grep -qi "lladdr ${ce_mac}" \
        || fail "[examples:${label}] ISP neighbor entry for ${src} is not the CE (${ce_mac}); NDP proxy (ndppd) did not answer"
    log "[examples:${label}] IPv6 lanclient ${src} <-> ${LAB_DNS_IPV6} via ndppd (ISP sees ${src} at CE ${ce_mac}): ok"
}

# lanclient からの HTTP 疎通と送信元 IP（および MAP-E の場合は PSID ポート）を検査する
verify_lanclient_http() {
    local label=$1 expect_v4=$2 psid=${3:-} psid_offset=${4:-0} psid_len=${5:-0} port_min=${6:-0}
    local i out addr port m
    for i in 1 2 3; do
        out=$(ce ip netns exec lanclient curl -4 -sS -m 5 "http://${CORE_INET}/") \
            || fail "[examples:${label}] HTTP from lanclient to ${CORE_INET}"
        addr=${out%:*}
        port=${out##*:}
        [ "$addr" = "$expect_v4" ] \
            || fail "[examples:${label}] source address ${addr}, expected ${expect_v4}"
        if [ -n "$psid" ]; then
            m=$((16 - psid_offset - psid_len))
            if ((port < port_min || ((port >> m) & ((1 << psid_len) - 1)) != psid)); then
                fail "[examples:${label}] source port ${port} is outside PSID ${psid}"
            fi
        fi
        log "[examples:${label}] LAN HTTP #$i seen from ${out}: ok"
    done
}

# docs/examples/configs/ の Debian 13 HGW 設定例（systemd-networkd + nftables + mapeced）の検証
cmd_test_examples() {
    local scenario
    trap 'examples_reset_ce; set_mode v6plus >/dev/null 2>&1 || true' EXIT

    # 1. 全シナリオの nftables.conf 構文検証
    for scenario in v6plus-mape v6plus-mape-ra64 v6plus-fixed-ip multi-tunnel-vlan dslite; do
        ce nft -c -f "/etc/mapeced-examples/${scenario}/nftables.conf" \
            || fail "[examples] nft syntax check failed for ${scenario}/nftables.conf"
        log "[examples] nft -c -f ${scenario}/nftables.conf: ok"
    done

    # 2. v6plus-mape（単一 MAP-E トンネル + LAN 転送）
    log "[examples:v6plus-mape] testing Debian 13 HGW example"
    examples_reset_ce
    switch_isp_profile v6plus
    install_example_networkd v6plus-mape
    setup_example_lan
    wait_for "lan0 IPv4 192.168.1.1/24" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev lan0 | grep -q ' 192.168.1.1/24'"
    ce nft -f /etc/mapeced-examples/v6plus-mape/nftables.conf
    install_example_resolved v6plus-mape
    ce cp /etc/mapeced-examples/v6plus-mape/mapeced.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    wait_for "mapeced apply (v6plus-mape)" 60 since_start 'configuration applied'
    wait_for "default route via mape0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show default dev mape0 | grep -q ."
    ce ip netns exec lanclient ip addr replace 192.168.1.10/24 dev eth0
    ce ip netns exec lanclient ip route replace default via 192.168.1.1 dev eth0
    verify_lanclient_http "v6plus-mape" "$EXPECTED_MAPE_IPV4" \
        "$EXPECTED_PSID" "$V6PLUS_PSID_OFFSET" "$V6PLUS_PSID_LEN" "$V6PLUS_PORT_MIN"
    verify_lanclient_dns "v6plus-mape" 192.168.1.1 lan0 eth0
    verify_lanclient_ipv6 "v6plus-mape" eth0

    # 3. v6plus-fixed-ip（固定 IP IP1 /32 + nftables masquerade + LAN 転送）
    log "[examples:v6plus-fixed-ip] testing Debian 13 HGW example"
    examples_reset_ce
    switch_isp_profile v6plus
    install_example_networkd v6plus-fixed-ip
    setup_example_lan
    wait_for "lan0 IPv4 192.168.1.1/24" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev lan0 | grep -q ' 192.168.1.1/24'"
    ce nft -f /etc/mapeced-examples/v6plus-fixed-ip/nftables.conf
    install_example_resolved v6plus-fixed-ip
    ce cp /etc/mapeced-examples/v6plus-fixed-ip/mapeced.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    wait_for "mapeced apply (v6plus-fixed-ip)" 60 since_start 'configuration applied'
    wait_for "default route via fixip0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show default dev fixip0 | grep -q ."
    ce ip netns exec lanclient ip addr replace 192.168.1.10/24 dev eth0
    ce ip netns exec lanclient ip route replace default via 192.168.1.1 dev eth0
    verify_lanclient_http "v6plus-fixed-ip" "$FIXED_IPV4"
    verify_lanclient_dns "v6plus-fixed-ip" 192.168.1.1 lan0 eth0
    verify_lanclient_ipv6 "v6plus-fixed-ip" eth0

    # 4. multi-tunnel-vlan（MAP-E mape0 + 固定 IP fixip0、LAN VLAN 10 / 20 振り分け）
    log "[examples:multi-tunnel-vlan] testing Debian 13 HGW multi-tunnel + VLAN 10/20 example"
    examples_reset_ce
    switch_isp_profile v6plus
    install_example_networkd multi-tunnel-vlan
    setup_example_lan
    wait_for "vlan10 IPv4 192.168.10.1/24" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev vlan10 | grep -q ' 192.168.10.1/24'"
    wait_for "vlan20 IPv4 192.168.20.1/24" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev vlan20 | grep -q ' 192.168.20.1/24'"
    ce nft -f /etc/mapeced-examples/multi-tunnel-vlan/nftables.conf
    install_example_resolved multi-tunnel-vlan
    ce cp /etc/mapeced-examples/multi-tunnel-vlan/mapeced.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    wait_for "mapeced apply (multi-tunnel-vlan)" 60 since_start 'configuration applied'
    wait_for "table 100 default route via mape0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show table 100 default dev mape0 | grep -q ."
    wait_for "table 101 default route via fixip0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show table 101 default dev fixip0 | grep -q ."
    wait_for "policy rule for VLAN 10 (table 100)" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 rule show | grep -q 'from 192.168.10.0/24 lookup 100'"
    wait_for "policy rule for VLAN 20 (table 101)" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 rule show | grep -q 'from 192.168.20.0/24 lookup 101'"
    log "[examples:multi-tunnel-vlan] vlan10/vlan20 + table 100/101 + policy rules: ok"

    ce ip netns exec lanclient ip link add link eth0 name eth0.10 type vlan id 10
    ce ip netns exec lanclient ip link add link eth0 name eth0.20 type vlan id 20
    ce ip netns exec lanclient ip link set eth0.10 up
    ce ip netns exec lanclient ip link set eth0.20 up
    ce ip netns exec lanclient ip addr replace 192.168.10.10/24 dev eth0.10
    ce ip netns exec lanclient ip addr replace 192.168.20.10/24 dev eth0.20

    # VLAN 10 → mape0（MAP-E、PSID ポート制限あり）
    ce ip netns exec lanclient ip route replace default via 192.168.10.1 dev eth0.10
    verify_lanclient_http "multi-tunnel-vlan/vlan10" "$EXPECTED_MAPE_IPV4" \
        "$EXPECTED_PSID" "$V6PLUS_PSID_OFFSET" "$V6PLUS_PSID_LEN" "$V6PLUS_PORT_MIN"
    verify_lanclient_dns "multi-tunnel-vlan/vlan10" 192.168.10.1 vlan10 eth0.10
    verify_lanclient_ipv6 "multi-tunnel-vlan/vlan10" eth0.10

    # VLAN 20 → fixip0（固定 IP）
    ce ip netns exec lanclient ip route replace default via 192.168.20.1 dev eth0.20
    verify_lanclient_http "multi-tunnel-vlan/vlan20" "$FIXED_IPV4"
    verify_lanclient_dns "multi-tunnel-vlan/vlan20" 192.168.20.1 vlan20 eth0.20
    verify_lanclient_ipv6 "multi-tunnel-vlan/vlan20" eth0.20

    # 5. v6plus-mape-ra64（WAN が RA の /64 のみ。lan-ipv6-relay で WAN の /64 を LAN と共有）
    #    設定例の 10-wan.network（UseOnLinkPrefix=no）に相当する lab の ra-no-onlink を WAN に使う
    log "[examples:v6plus-mape-ra64] testing Debian 13 HGW example (WAN RA /64 only, shared with LAN)"
    examples_reset_ce
    switch_isp_profile ra
    configure_ce_wan_network ra-no-onlink
    ce networkctl reconfigure eth0
    wait_for "RA SLAAC address (UseOnLinkPrefix=no) on ce" 60 \
        sh -c "${COMPOSE[*]} exec -T ce ip -6 addr show dev eth0 scope global | grep -qE 'inet6 ${RA_PREFIX%::}:[^ ]+/${RA_LEN} '"
    install_example_networkd v6plus-mape-ra64
    setup_example_lan
    wait_for "lan0 IPv4 192.168.1.1/24" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev lan0 | grep -q ' 192.168.1.1/24'"
    ce nft -f /etc/mapeced-examples/v6plus-mape-ra64/nftables.conf
    install_example_resolved v6plus-mape-ra64
    install_example_relay v6plus-mape-ra64
    ce cp /etc/mapeced-examples/v6plus-mape-ra64/mapeced.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    wait_for "mapeced apply (v6plus-mape-ra64)" 60 since_start 'configuration applied'
    wait_for "default route via mape0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show default dev mape0 | grep -q ."
    ce ip netns exec lanclient ip addr replace 192.168.1.10/24 dev eth0
    ce ip netns exec lanclient ip route replace default via 192.168.1.1 dev eth0
    verify_lanclient_http "v6plus-mape-ra64" "$EXPECTED_MAPE_IPV4" \
        "$EXPECTED_PSID" "$V6PLUS_PSID_OFFSET" "$V6PLUS_PSID_LEN" "$V6PLUS_PORT_MIN"
    verify_lanclient_dns "v6plus-mape-ra64" 192.168.1.1 lan0 eth0
    verify_lanclient_ipv6_shared "v6plus-mape-ra64" eth0

    # 6. dslite（DS-Lite dslite0 + B4 NAT なし LAN 転送、AFTR 側で CGNAT）
    log "[examples:dslite] testing Debian 13 HGW DS-Lite example"
    examples_reset_ce
    switch_isp_profile dslite
    install_example_networkd dslite
    setup_example_lan
    wait_for "lan0 IPv4 192.168.1.1/24" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 addr show dev lan0 | grep -q ' 192.168.1.1/24'"
    ce nft -f /etc/mapeced-examples/dslite/nftables.conf
    install_example_resolved dslite
    ce cp /etc/mapeced-examples/dslite/mapeced.toml /etc/mapeced/config.toml
    ce systemctl start mapeced
    wait_for "mapeced apply (dslite)" 60 since_start 'configuration applied'
    wait_for "default route via dslite0" 30 \
        sh -c "${COMPOSE[*]} exec -T ce ip -4 route show default dev dslite0 | grep -q ."
    ce ip netns exec lanclient ip addr replace 192.168.1.10/24 dev eth0
    ce ip netns exec lanclient ip route replace default via 192.168.1.1 dev eth0
    verify_lanclient_http "dslite" "$DSLITE_AFTR_PUBLIC_IPV4"
    verify_lanclient_dns "dslite" 192.168.1.1 lan0 eth0
    # 疑似 AFTR（dslite プロファイル）は委任プレフィックスを配らず LAN に IPv6 が無いため、IPv6 転送は検査しない

    examples_reset_ce
    trap - EXIT
    set_mode v6plus
    log "[examples] ALL DEBIAN 13 HGW EXAMPLES PASS"
}

# テストグループ。各グループは `./lab.sh up` 直後の状態から単独で実行でき、
# 必要なモード切り替えを自分で行う（CI では matrix でグループごとに環境を立てて並列実行する）
TEST_GROUPS="basic fixed ocn ra dual dslite examples"

cmd_test_group() {
    local group=$1
    case "$group" in
        basic)
            cmd_test_ordering
            set_mode v6plus
            cmd_test
            cmd_test_icmp
            ;;
        fixed)
            set_mode fixed
            cmd_test
            cmd_test_dhcp
            ;;
        ocn)
            set_mode ocn
            cmd_test
            cmd_test_icmp
            ;;
        ra) cmd_test_ra ;;
        dual) cmd_test_dual ;;
        dslite) cmd_test_dslite ;;
        examples) cmd_test_examples ;;
        *) fail "unknown test group: $group ($TEST_GROUPS)" ;;
    esac
    log "GROUP ${group} PASS"
}

cmd_test_all() {
    local group
    for group in $TEST_GROUPS; do
        cmd_test_group "$group"
    done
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
    mode) set_mode "${2:?mode required ($MODES)}" ;;
    test) cmd_test ;;
    test-dhcp) cmd_test_dhcp ;;
    test-ra) cmd_test_ra ;;
    test-dual) cmd_test_dual ;;
    test-dslite) cmd_test_dslite ;;
    test-examples) cmd_test_examples ;;
    test-icmp) cmd_test_icmp ;;
    test-ordering) cmd_test_ordering ;;
    test-group) cmd_test_group "${2:?group required ($TEST_GROUPS)}" ;;
    test-all) cmd_test_all ;;
    logs) cmd_logs "${2:-}" ;;
    shell) "${COMPOSE[@]}" exec "${2:?service required}" bash ;;
    *) sed -n '2,19p' "$0"; exit 1 ;;
esac
