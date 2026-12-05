#!/bin/bash
# 疑似 ISP のプロファイルを適用する
#
#   profile.sh <v6plus|ocn|ra|ra-multi|dslite>
#
# entrypoint.sh が起動時に、lab.sh mode が CE のモード切り替え時に呼ぶ。
# 前のプロファイルの BR・経路・検査ルールを消してから作り直し、radvd と Kea の設定を差し替える。
# 値はすべて lab.env（コンテナの環境変数）から取る。
set -euo pipefail

profile=${1:?profile required (v6plus | ocn | ra | ra-multi | dslite)}

log() { echo "[isp] $*"; }

# PSID のポート集合を nftables で検査するための値（PSID_PORT_MASK / PSID_PORT_BITS）
#   ポート = R (offset ビット) | PSID (len ビット) | j (16 - offset - len ビット)
psid_port_check() {
    local offset=$1 len=$2 psid=$3 m
    m=$((16 - offset - len))
    PSID_PORT_MASK=$(printf '0x%04x' $((((1 << len) - 1) << m)))
    PSID_PORT_BITS=$(printf '0x%04x' $((psid << m)))
    export PSID_PORT_MASK PSID_PORT_BITS
}

# BR: lo に BR アドレスを付け、正解の CE アドレスを remote にしたトンネルを張って IPv4 を向ける
add_br() {
    local name=$1 br=$2 ce=$3 ipv4=$4
    ip -6 addr add "${br}/128" dev lo
    ip -6 tunnel add "$name" mode ipip6 local "$br" remote "$ce" encaplimit none
    ip link set "$name" mtu 1460 up
    ip route add "${ipv4}/32" dev "$name"
}

# 委任プレフィックスは CE がいる wan0 リンク上にある（CE は CE アドレスへの NS に応答する）
add_pd_route() {
    ip -6 route add "$1/$2" dev wan0
}

ra_prefix_block() {
    local prefix=$1 len=$2
    cat <<EOF
    prefix ${prefix}/${len} {
        AdvOnLink on;
        AdvAutonomous on;
        AdvValidLifetime 300;
        AdvPreferredLifetime 120;
    };
EOF
}

kea_pd_subnet() {
    local prefix=$1 len=$2 opts=$3
    cat <<EOF
      {
        "id": 1,
        "subnet": "2001:db8:ffff:1::/64",
        "interface": "wan0",
        "option-data": [ ${opts} ],
        "pd-pools": [
          {
            "prefix": "${prefix}",
            "prefix-len": ${len},
            "delegated-len": ${len}
          }
        ]
      }
EOF
}

teardown() {
    local t a p
    for t in br-mape br-fixed br-ocn br-dslite; do
        ip link del "$t" 2>/dev/null || true
    done
    for a in "$BR_MAPE" "$BR_FIXED" "$BR_OCN" "$DSLITE_AFTR_IPV6"; do
        ip -6 addr del "${a}/128" dev lo 2>/dev/null || true
    done
    for p in \
        "${PD_PREFIX}/${PD_LEN}" \
        "${OCN_PD_PREFIX}/${OCN_PD_LEN}" \
        "${RA_PREFIX}/${RA_LEN}" \
        "${DSLITE_WAN_PREFIX}/${DSLITE_WAN_LEN}"; do
        ip -6 route del "$p" dev wan0 2>/dev/null || true
    done
    nft delete table inet br 2>/dev/null || true
}

teardown

case "$profile" in
    v6plus)
        # v6プラス（MAP-E）と固定 IP サービス。dhcp モード用に MAP ルールを DHCPv6 でも配る
        add_pd_route "$PD_PREFIX" "$PD_LEN"
        add_br br-mape "$BR_MAPE" "$EXPECTED_MAPE_CE_IPV6" "$EXPECTED_MAPE_IPV4"
        add_br br-fixed "$BR_FIXED" "$FIXED_CE_IPV6" "$FIXED_IPV4"
        psid_port_check "$V6PLUS_PSID_OFFSET" "$V6PLUS_PSID_LEN" "$EXPECTED_PSID"
        envsubst < /etc/lab/br-v6plus.nft.in | nft -f -
        RADVD_MANAGED=on
        RADVD_OTHER=on
        RADVD_PREFIXES=""
        KEA_OPTION_DATA='
          { "name": "s46-cont-mape", "always-send": true },
          { "space": "s46-cont-mape-options", "name": "s46-rule", "data": "'"$MAPE_RULE"'" },
          { "space": "s46-rule-options", "name": "s46-portparams", "data": "'"$MAPE_PORTPARAMS"'" },
          { "space": "s46-cont-mape-options", "name": "s46-br", "data": "'"$BR_MAPE"'" }'
        KEA_SUBNET6=$(kea_pd_subnet "$PD_PREFIX" "$PD_LEN" "$KEA_OPTION_DATA")
        desc="PD ${PD_PREFIX}/${PD_LEN}"
        ;;
    ocn)
        # OCN バーチャルコネクト（MAP-E、PSID offset 6）。MAP ルールは DHCPv6 で配らない
        add_pd_route "$OCN_PD_PREFIX" "$OCN_PD_LEN"
        add_br br-ocn "$BR_OCN" "$EXPECTED_OCN_CE_IPV6" "$EXPECTED_OCN_IPV4"
        psid_port_check "$OCN_PSID_OFFSET" "$OCN_PSID_LEN" "$EXPECTED_OCN_PSID"
        envsubst < /etc/lab/br-ocn.nft.in | nft -f -
        RADVD_MANAGED=on
        RADVD_OTHER=on
        RADVD_PREFIXES=""
        KEA_SUBNET6=$(kea_pd_subnet "$OCN_PD_PREFIX" "$OCN_PD_LEN" "")
        desc="PD ${OCN_PD_PREFIX}/${OCN_PD_LEN}"
        ;;
    ra)
        # RA（SLAAC /64）のみ。DHCPv6-PD は配らず、ULA を混ぜて除外も検証する
        add_pd_route "$RA_PREFIX" "$RA_LEN"
        add_br br-mape "$BR_MAPE" "$EXPECTED_MAPE_CE_IPV6" "$EXPECTED_MAPE_IPV4"
        add_br br-fixed "$BR_FIXED" "$FIXED_CE_IPV6" "$FIXED_IPV4"
        psid_port_check "$V6PLUS_PSID_OFFSET" "$V6PLUS_PSID_LEN" "$EXPECTED_PSID"
        envsubst < /etc/lab/br-v6plus.nft.in | nft -f -
        RADVD_MANAGED=off
        RADVD_OTHER=off
        RADVD_PREFIXES="$(ra_prefix_block "$RA_PREFIX" "$RA_LEN")
$(ra_prefix_block "$RA_ULA_PREFIX" 64)"
        KEA_SUBNET6=""
        desc="RA ${RA_PREFIX}/${RA_LEN} (+ ULA)"
        ;;
    ra-multi)
        # RA（SLAAC /64）のみ + NGN 閉域網を模した非マッチグローバル /64 と ULA を同時広告
        add_pd_route "$RA_PREFIX" "$RA_LEN"
        add_br br-mape "$BR_MAPE" "$EXPECTED_MAPE_CE_IPV6" "$EXPECTED_MAPE_IPV4"
        add_br br-fixed "$BR_FIXED" "$FIXED_CE_IPV6" "$FIXED_IPV4"
        psid_port_check "$V6PLUS_PSID_OFFSET" "$V6PLUS_PSID_LEN" "$EXPECTED_PSID"
        envsubst < /etc/lab/br-v6plus.nft.in | nft -f -
        RADVD_MANAGED=off
        RADVD_OTHER=off
        RADVD_PREFIXES="$(ra_prefix_block "$RA_NGN_PREFIX" 64)
$(ra_prefix_block "$RA_PREFIX" "$RA_LEN")
$(ra_prefix_block "$RA_ULA_PREFIX" 64)"
        KEA_SUBNET6=""
        desc="RA multi (${RA_NGN_PREFIX}/64 + ${RA_PREFIX}/${RA_LEN} + ULA)"
        ;;
    dslite)
        # DS-Lite 疑似 AFTR: DHCPv6 IA_NA で固定 WAN IPv6 と OPTION_AFTR_NAME（RFC 6334）を配布
        # （実 ISP と同様、OPTION_AFTR_NAME はクライアントが ORO で要求した場合のみ返す）
        add_pd_route "$DSLITE_WAN_PREFIX" "$DSLITE_WAN_LEN"
        add_br br-dslite "$DSLITE_AFTR_IPV6" "$DSLITE_CE_IPV6" "$DSLITE_B4_IPV4"
        # RFC 6333: B4 は LAN 側 NAT を行わずプライベート IPv4 をそのまま AFTR へ転送するため、
        # 疑似 AFTR 側でも LAN サブネット宛ての戻り経路を br-dslite へ向ける
        ip -4 route replace 192.168.0.0/16 dev br-dslite
        envsubst < /etc/lab/br-dslite.nft.in | nft -f -
        RADVD_MANAGED=on
        RADVD_OTHER=on
        RADVD_PREFIXES=""
        KEA_SUBNET6="
      {
        \"id\": 1,
        \"subnet\": \"${DSLITE_WAN_PREFIX}/${DSLITE_WAN_LEN}\",
        \"interface\": \"wan0\",
        \"pools\": [
          { \"pool\": \"${DSLITE_CE_IPV6}-${DSLITE_CE_IPV6}\" }
        ],
        \"option-data\": [
          { \"name\": \"aftr-name\", \"data\": \"${DSLITE_AFTR_FQDN}\" }
        ]
      }"
        desc="DS-Lite (WAN ${DSLITE_CE_IPV6}, AFTR ${DSLITE_AFTR_FQDN} -> ${DSLITE_AFTR_IPV6})"
        ;;
    *)
        echo "unknown profile: $profile (v6plus | ocn | ra | ra-multi | dslite)" >&2
        exit 1
        ;;
esac

export RADVD_MANAGED RADVD_OTHER RADVD_PREFIXES KEA_SUBNET6
envsubst < /etc/lab/radvd.conf.in > /run/radvd.conf
envsubst < /etc/lab/kea-dhcp6.json.in > /run/kea-dhcp6.json
echo "$profile" > /run/lab-profile

# 起動済みの radvd / Kea には設定を読み直させる（起動前なら entrypoint.sh が起動する）
# radvd は privsep 子プロセスを持つため、pkill ではなく親 PID にのみ SIGHUP を送る。
reloaded=0
if [ -f /run/radvd.pid ] && kill -0 "$(cat /run/radvd.pid)" 2>/dev/null; then
    kill -HUP "$(cat /run/radvd.pid)"
    reloaded=1
fi
if [ -f /run/kea-dhcp6.pid ] && kill -0 "$(cat /run/kea-dhcp6.pid)" 2>/dev/null; then
    kill -HUP "$(cat /run/kea-dhcp6.pid)"
    reloaded=1
fi
if [ "$reloaded" -eq 1 ]; then
    # SIGHUP の非同期リロード完了前に CE が RS / Solicit を送る競合を避ける
    sleep 0.5
fi
log "profile: ${profile} (${desc})"
