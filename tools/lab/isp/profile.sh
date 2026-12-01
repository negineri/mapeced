#!/bin/bash
# 疑似 ISP のプロファイルを適用する
#
#   profile.sh <v6plus|ocn>
#
# entrypoint.sh が起動時に、lab.sh mode が CE のモード切り替え時に呼ぶ。
# 前のプロファイルの BR・経路・検査ルールを消してから作り直し、Kea の設定を差し替える。
# 値はすべて lab.env（コンテナの環境変数）から取る。
set -euo pipefail

profile=${1:?profile required (v6plus | ocn)}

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

teardown() {
    local t a p
    for t in br-mape br-fixed br-ocn; do
        ip link del "$t" 2>/dev/null || true
    done
    for a in "$BR_MAPE" "$BR_FIXED" "$BR_OCN"; do
        ip -6 addr del "${a}/128" dev lo 2>/dev/null || true
    done
    for p in "${PD_PREFIX}/${PD_LEN}" "${OCN_PD_PREFIX}/${OCN_PD_LEN}"; do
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
        KEA_PD_PREFIX=$PD_PREFIX
        KEA_PD_LEN=$PD_LEN
        KEA_OPTION_DATA='
          { "name": "s46-cont-mape", "always-send": true },
          { "space": "s46-cont-mape-options", "name": "s46-rule", "data": "'"$MAPE_RULE"'" },
          { "space": "s46-rule-options", "name": "s46-portparams", "data": "'"$MAPE_PORTPARAMS"'" },
          { "space": "s46-cont-mape-options", "name": "s46-br", "data": "'"$BR_MAPE"'" }'
        ;;
    ocn)
        # OCN バーチャルコネクト（MAP-E、PSID offset 6）。MAP ルールは DHCPv6 で配らない
        add_pd_route "$OCN_PD_PREFIX" "$OCN_PD_LEN"
        add_br br-ocn "$BR_OCN" "$EXPECTED_OCN_CE_IPV6" "$EXPECTED_OCN_IPV4"
        psid_port_check "$OCN_PSID_OFFSET" "$OCN_PSID_LEN" "$EXPECTED_OCN_PSID"
        envsubst < /etc/lab/br-ocn.nft.in | nft -f -
        KEA_PD_PREFIX=$OCN_PD_PREFIX
        KEA_PD_LEN=$OCN_PD_LEN
        KEA_OPTION_DATA=''
        ;;
    *)
        echo "unknown profile: $profile (v6plus | ocn)" >&2
        exit 1
        ;;
esac

export KEA_PD_PREFIX KEA_PD_LEN KEA_OPTION_DATA
envsubst < /etc/lab/kea-dhcp6.json.in > /run/kea-dhcp6.json
echo "$profile" > /run/lab-profile

# 起動済みの Kea には設定を読み直させる（起動前なら entrypoint.sh が起動する）
if pid=$(pidof kea-dhcp6); then
    kill -HUP "$pid"
fi
log "profile: ${profile} (PD ${KEA_PD_PREFIX}/${KEA_PD_LEN})"
