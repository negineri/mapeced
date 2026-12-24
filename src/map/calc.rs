use std::net::{Ipv4Addr, Ipv6Addr};

/// 上位 `prefix_len` ビットが 1 のマスクを返す（128 を超える値は 128 とみなす）。
#[inline]
fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << 128u32.saturating_sub(u32::from(prefix_len))
    }
}

/// ホストビットを 0 に落として正規化した IPv6 プレフィックスを返す。
pub fn mask_ipv6_prefix(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(addr) & ipv6_prefix_mask(prefix_len))
}

/// IPv6 プレフィックスマッチ: `addr` の上位 `prefix_len` ビットが `prefix` と一致するか
pub fn ipv6_prefix_matches(addr: Ipv6Addr, prefix: Ipv6Addr, prefix_len: u8) -> bool {
    mask_ipv6_prefix(addr, prefix_len) == mask_ipv6_prefix(prefix, prefix_len)
}

/// CE IPv6 アドレスの上位 64 bit（`[rule_ipv6_prefix][EA-bits]`、下位 64 bit は 0）を構成する。
#[inline]
fn ce_ipv6_upper_bits(
    rule_ipv6_prefix: u128,
    rule_prefix_len: u8,
    ea_bits: u64,
    ea_len: u8,
) -> u128 {
    let ea_shift = 128u32.saturating_sub(u32::from(rule_prefix_len) + u32::from(ea_len));
    let base =
        (rule_ipv6_prefix & ipv6_prefix_mask(rule_prefix_len)) | (u128::from(ea_bits) << ea_shift);
    base & (u128::MAX << 64)
}

/// CE プレフィックスから EA-bits を抽出する。
///
/// `ce_prefix` は IPv6 アドレスを big-endian で u128 に格納した値（MSB = IPv6 先頭ビット = bit127）。
/// `u128::from_be_bytes(addr.octets())` で変換する。
/// ce_prefix の bit[rule_prefix_len .. rule_prefix_len+ea_len] を取り出す。
/// RFC 7597 では EA-bits 長は最大 48 bit（IPv4 サフィックス最大 32 bit + PSID 最大 16 bit）のため
/// `u64` で返す。
#[inline]
pub fn extract_ea_bits(ce_prefix: u128, rule_prefix_len: u8, ea_len: u8) -> u64 {
    if ea_len == 0 {
        return 0;
    }
    let total = u32::from(rule_prefix_len) + u32::from(ea_len);
    debug_assert!(total <= 128, "rule_prefix_len + ea_len must be <= 128");
    debug_assert!(ea_len <= 64, "ea_len must be <= 64");
    let shift = 128u32.saturating_sub(total);
    let mask = if ea_len >= 64 {
        u64::MAX
    } else {
        (1u64 << ea_len) - 1
    };
    ((ce_prefix >> shift) as u64) & mask
}

/// EA-bits から IPv4 アドレスを導出する（RFC 7597 Section 5.1 / 5.2）。
///
/// `ipv4_prefix` のホストビットは `prefix4_len` でマスクして正規化する。
/// - `ea_len >= 32 - prefix4_len`: EA-bits の上位 `32 - prefix4_len` bit が IPv4 サフィックス
/// - `ea_len < 32 - prefix4_len`: IPv4 プレフィックス委任として EA-bits を左詰め配置
#[inline]
pub fn derive_ipv4_addr(
    ea_bits: u64,
    ipv4_prefix: Ipv4Addr,
    prefix4_len: u8,
    ea_len: u8,
) -> Ipv4Addr {
    let prefix4_len = prefix4_len.min(32);
    let ipv4_suffix_len = 32 - prefix4_len;
    let prefix_mask = if prefix4_len == 0 {
        0u32
    } else {
        !0u32 << ipv4_suffix_len
    };
    let base_prefix = u32::from(ipv4_prefix) & prefix_mask;

    let ipv4_suffix = if ipv4_suffix_len == 0 {
        0u32
    } else if ea_len >= ipv4_suffix_len {
        let shift = ea_len - ipv4_suffix_len;
        let suffix_mask = if ipv4_suffix_len == 32 {
            u32::MAX
        } else {
            (1u32 << ipv4_suffix_len) - 1
        };
        ((ea_bits >> shift) as u32) & suffix_mask
    } else {
        let shift = ipv4_suffix_len - ea_len;
        let ea_mask = if ea_len == 0 {
            0u64
        } else {
            (1u64 << ea_len) - 1
        };
        (((ea_bits & ea_mask) as u32) << shift) & !prefix_mask
    };

    Ipv4Addr::from(base_prefix | ipv4_suffix)
}

/// EA-bits から PSID を導出する。
///
/// `psid = ea_bits & ((1 << psid_len) - 1)`
#[inline]
pub fn derive_psid(ea_bits: u64, psid_len: u8) -> u16 {
    if psid_len == 0 {
        return 0;
    }
    let mask = if psid_len >= 16 {
        u64::from(u16::MAX)
    } else {
        (1u64 << psid_len) - 1
    };
    (ea_bits & mask) as u16
}

/// CE の IPv6 アドレスを構成する（RFC 7597 モード）。
///
/// アドレス全体のレイアウト（RFC 7597 Section 5.2 準拠）:
/// `[rule_ipv6_prefix (prefix6_len bits)][EA-bits (ea_len bits)][0x0000 (16 bits)][IPv4 (32 bits)][PSID (16 bits)]`
///
/// IID: `[0x0000(16)] [IPv4(32)] [PSID(16)]`
/// PSID フィールド（16 bit）への配置: 右詰め（`psid` をそのまま下位に配置）。
/// `psid_len` は PSID 値の確認用。IID 構成時のシフト量には使用しない。
#[inline]
pub fn build_ce_ipv6_rfc(
    rule_ipv6_prefix: u128,
    rule_prefix_len: u8,
    ea_bits: u64,
    ea_len: u8,
    ipv4_addr: Ipv4Addr,
    psid: u16,
    _psid_len: u8,
) -> Ipv6Addr {
    // IID: [0x0000(16)] [IPv4(32)] [PSID(16)]
    // bits 47..16: IPv4（<< 16）, bits 15..0: PSID
    let iid = ((u32::from(ipv4_addr) as u128) << 16) | (psid as u128);

    let upper = ce_ipv6_upper_bits(rule_ipv6_prefix, rule_prefix_len, ea_bits, ea_len);
    Ipv6Addr::from(upper | iid)
}

/// CE の IPv6 アドレスを構成する（v6プラス Draft モード）。
///
/// アドレス全体のレイアウト（v6plus-spec.md Draft 準拠）:
/// `[rule_ipv6_prefix (prefix6_len bits)][EA-bits (ea_len bits)][0x00 (8 bits)][IPv4 (32 bits)][PSID (16 bits)][0x00 (8 bits)]`
///
/// IID: `[0x00(8)] [IPv4(32)] [PSID right-aligned(16)] [0x00(8)]`
/// PSID フィールド（16 bit）への配置: 右詰め（上位を 0 埋め）。
/// 実機（NTT 西日本 光クロス + v6プラス、XG-100NE）のキャプチャで確認済み:
/// PSID=0xC4 のとき IID 下位 24 bit は `0x00C400` となる。
#[inline]
pub fn build_ce_ipv6_v6plus(
    rule_ipv6_prefix: u128,
    rule_prefix_len: u8,
    ea_bits: u64,
    ea_len: u8,
    ipv4_addr: Ipv4Addr,
    psid: u16,
    psid_len: u8,
) -> Ipv6Addr {
    // IID: [0x00(8)] [IPv4(32)] [PSID right-aligned(16)] [0x00(8)]
    // bits 55..24: IPv4（<< 24）, bits 23..8: PSID 右詰め（<< 8）
    let psid_field: u128 = if psid_len == 0 {
        0
    } else if psid_len >= 16 {
        psid as u128
    } else {
        (psid as u128) & ((1u128 << psid_len) - 1)
    };
    let iid = ((u32::from(ipv4_addr) as u128) << 24) | (psid_field << 8);

    let upper = ce_ipv6_upper_bits(rule_ipv6_prefix, rule_prefix_len, ea_bits, ea_len);
    Ipv6Addr::from(upper | iid)
}

/// 委任プレフィックスの先頭 /64 とインターフェース ID から CE IPv6 アドレスを構成する。
///
/// v6プラス 固定 IP サービスで使う。インターフェース ID は ISP から通知された値を
/// 設定で与える（IPv4 アドレスからは算出しない）。
#[inline]
pub fn build_ce_ipv6_from_iid(ce_prefix: u128, interface_id: u64) -> Ipv6Addr {
    let upper = ce_prefix & (u128::MAX << 64);
    Ipv6Addr::from(upper | interface_id as u128)
}

#[cfg(test)]
mod tests {
    use super::*;

    // テスト用パラメータ（v6プラス固定値: a=4, k=8, M=4）
    // rule_prefix: 2001:db8::/32（TEST-NET-1 相当）
    // IPv4 prefix: 203.0.113.0/24（TEST-NET-3, RFC 5737）
    // CE prefix = rule_prefix(32) | ea_bits(16) | zeros
    // EA-bits レイアウト: [IPv4_suffix(8)] [PSID(8)]

    // テスト用 CE プレフィックスを生成する
    fn ce_prefix_u128(ea_bits_val: u16) -> u128 {
        // rule_prefix(32) = 2001:0db8::
        let rule: u128 = 0x20010db8_00000000_00000000_00000000;
        // ea_bits を bits 95..80 に配置（ea_shift = 128 - 32 - 16 = 80）
        rule | ((ea_bits_val as u128) << 80)
    }

    #[test]
    fn test_extract_ea_bits_v6plus() {
        // EA-bits = 0x01AB: IPv4_suffix=1, PSID=0xAB
        assert_eq!(extract_ea_bits(ce_prefix_u128(0x01AB), 32, 16), 0x01AB);
    }

    #[test]
    fn test_extract_ea_bits_psid_zero() {
        // PSID=0, IPv4_suffix=5 → EA-bits = 0x0500
        assert_eq!(extract_ea_bits(ce_prefix_u128(0x0500), 32, 16), 0x0500);
    }

    #[test]
    fn test_extract_ea_bits_psid_max() {
        // PSID=255（最大）, IPv4_suffix=0 → EA-bits = 0x00FF
        assert_eq!(extract_ea_bits(ce_prefix_u128(0x00FF), 32, 16), 0x00FF);
    }

    #[test]
    fn test_derive_ipv4_addr() {
        // ea_bits=0x01AB, prefix4_len=24, ea_len=16 (ipv4_suffix=8bit, psid=8bit) → suffix=1 → 203.0.113.1
        let result = derive_ipv4_addr(0x01AB, Ipv4Addr::new(203, 0, 113, 0), 24, 16);
        assert_eq!(result, Ipv4Addr::new(203, 0, 113, 1));
    }

    #[test]
    fn test_derive_ipv4_addr_psid_zero() {
        // ea_bits=0x0500, prefix4_len=24, ea_len=16 → suffix=5 → 203.0.113.5
        let result = derive_ipv4_addr(0x0500, Ipv4Addr::new(203, 0, 113, 0), 24, 16);
        assert_eq!(result, Ipv4Addr::new(203, 0, 113, 5));
    }

    #[test]
    fn test_derive_ipv4_addr_psid_max() {
        // ea_bits=0x00FF, prefix4_len=24, ea_len=16 → suffix=0 → 203.0.113.0
        let result = derive_ipv4_addr(0x00FF, Ipv4Addr::new(203, 0, 113, 0), 24, 16);
        assert_eq!(result, Ipv4Addr::new(203, 0, 113, 0));
    }

    #[test]
    fn test_extract_and_derive_ea_len_over_32() {
        // RFC 7597: ea_len=40 (IPv4 32bit + PSID 8bit), rule_prefix_len=16
        // IPv4 = 203.0.113.42 (0xcb00712a), PSID = 0x5c → ea_bits = 0xcb00712a5c
        let rule: u128 = 0x2001_0000_0000_0000_0000_0000_0000_0000;
        let expected_ea: u64 = 0x00cb_0071_2a5c;
        let ce = rule | ((expected_ea as u128) << (128 - 16 - 40));
        let ea = extract_ea_bits(ce, 16, 40);
        assert_eq!(ea, expected_ea);
        assert_eq!(
            derive_ipv4_addr(ea, Ipv4Addr::UNSPECIFIED, 0, 40),
            Ipv4Addr::new(203, 0, 113, 42)
        );
        assert_eq!(derive_psid(ea, 8), 0x5c);
    }

    #[test]
    fn test_derive_ipv4_addr_masks_dirty_host_bits_and_handles_prefix_delegation() {
        // ホストビットが立っている ipv4_prefix は prefix4_len で正規化される
        let result = derive_ipv4_addr(0x01AB, Ipv4Addr::new(203, 0, 113, 99), 24, 16);
        assert_eq!(result, Ipv4Addr::new(203, 0, 113, 1));

        // ea_len < 32 - prefix4_len（IPv4 プレフィックス委任: /16 + 8bit → /24）
        let delegated = derive_ipv4_addr(0x02, Ipv4Addr::new(192, 0, 0, 0), 16, 8);
        assert_eq!(delegated, Ipv4Addr::new(192, 0, 2, 0));
    }

    #[test]
    fn test_derive_psid() {
        // ea_bits=0x01AB, psid_len=8 → psid=0xAB=171
        assert_eq!(derive_psid(0x01AB, 8), 0xAB);
    }

    #[test]
    fn test_derive_psid_zero() {
        // PSID=0
        assert_eq!(derive_psid(0x0500, 8), 0);
    }

    #[test]
    fn test_derive_psid_max() {
        // PSID=255（最大）
        assert_eq!(derive_psid(0x00FF, 8), 255);
    }

    #[test]
    fn test_build_ce_ipv6_rfc() {
        // rule: 2001:db8::/32, ea_bits=0x01AB, ea_len=16
        // IPv4=203.0.113.1 (0xCB007101), PSID=0xAB=171, psid_len=8
        //
        // base upper64: 0x20010DB8_01AB0000（group2 = 0x01AB）
        // IID: (0xCB007101 << 16) | 0xAB = 0x0000CB00_710100AB
        // groups 4..7: 0x0000, 0xCB00, 0x7101, 0x00AB
        // → 2001:0db8:01ab:0000:0000:cb00:7101:00ab
        let rule_prefix: u128 = 0x20010db8_00000000_00000000_00000000;
        let result = build_ce_ipv6_rfc(
            rule_prefix,
            32,
            0x01AB,
            16,
            Ipv4Addr::new(203, 0, 113, 1),
            0xAB,
            8,
        );
        let expected = Ipv6Addr::new(
            0x2001, 0x0db8, 0x01ab, 0x0000, 0x0000, 0xcb00, 0x7101, 0x00ab,
        );
        assert_eq!(result, expected);
    }

    #[test]
    fn test_build_ce_ipv6_rfc_psid_zero() {
        // PSID=0 の境界値テスト
        // ea_bits=0x0500, IPv4=203.0.113.5 (0xCB007105)
        // IID: (0xCB007105 << 16) | 0 = 0x0000CB00_71050000
        // groups 4..7: 0x0000, 0xCB00, 0x7105, 0x0000
        let rule_prefix: u128 = 0x20010db8_00000000_00000000_00000000;
        let result = build_ce_ipv6_rfc(
            rule_prefix,
            32,
            0x0500,
            16,
            Ipv4Addr::new(203, 0, 113, 5),
            0,
            8,
        );
        let expected = Ipv6Addr::new(
            0x2001, 0x0db8, 0x0500, 0x0000, 0x0000, 0xcb00, 0x7105, 0x0000,
        );
        assert_eq!(result, expected);
    }

    #[test]
    fn test_build_ce_ipv6_rfc_psid_max() {
        // PSID=255（最大）の境界値テスト
        // ea_bits=0x00FF, IPv4=203.0.113.0 (0xCB007100)
        // IID: (0xCB007100 << 16) | 255 = 0x0000CB00_710000FF
        // groups 4..7: 0x0000, 0xCB00, 0x7100, 0x00FF
        let rule_prefix: u128 = 0x20010db8_00000000_00000000_00000000;
        let result = build_ce_ipv6_rfc(
            rule_prefix,
            32,
            0x00FF,
            16,
            Ipv4Addr::new(203, 0, 113, 0),
            255,
            8,
        );
        let expected = Ipv6Addr::new(
            0x2001, 0x0db8, 0x00ff, 0x0000, 0x0000, 0xcb00, 0x7100, 0x00ff,
        );
        assert_eq!(result, expected);
    }

    #[test]
    fn test_build_ce_ipv6_v6plus() {
        // rule: 2001:db8::/32, ea_bits=0x01AB, ea_len=16
        // IPv4=203.0.113.1 (0xCB007101), PSID=0xAB=171, psid_len=8
        //
        // psid_field = 0x00AB（右詰め）
        // IID: (0xCB007101 << 24) | (0x00AB << 8)
        //    = 0x00CB007101000000 | 0x000000000000AB00
        //    = 0x00CB00710100AB00
        // groups 4..7: 0x00CB, 0x0071, 0x0100, 0xAB00
        // → 2001:0db8:01ab:0000:00cb:0071:0100:ab00
        let rule_prefix: u128 = 0x20010db8_00000000_00000000_00000000;
        let result = build_ce_ipv6_v6plus(
            rule_prefix,
            32,
            0x01AB,
            16,
            Ipv4Addr::new(203, 0, 113, 1),
            0xAB,
            8,
        );
        let expected = Ipv6Addr::new(
            0x2001, 0x0db8, 0x01ab, 0x0000, 0x00cb, 0x0071, 0x0100, 0xab00,
        );
        assert_eq!(result, expected);
    }

    #[test]
    fn test_build_ce_ipv6_v6plus_psid_zero() {
        // PSID=0 の境界値テスト
        // ea_bits=0x0500, IPv4=203.0.113.5 (0xCB007105)
        // psid_field = 0
        // IID: (0xCB007105 << 24) | 0 = 0x00CB007105000000
        // groups 4..7: 0x00CB, 0x0071, 0x0500, 0x0000
        let rule_prefix: u128 = 0x20010db8_00000000_00000000_00000000;
        let result = build_ce_ipv6_v6plus(
            rule_prefix,
            32,
            0x0500,
            16,
            Ipv4Addr::new(203, 0, 113, 5),
            0,
            8,
        );
        let expected = Ipv6Addr::new(
            0x2001, 0x0db8, 0x0500, 0x0000, 0x00cb, 0x0071, 0x0500, 0x0000,
        );
        assert_eq!(result, expected);
    }

    #[test]
    fn test_build_ce_ipv6_v6plus_psid_max() {
        // PSID=255（最大）の境界値テスト
        // ea_bits=0x00FF, IPv4=203.0.113.0 (0xCB007100)
        // psid_field = 0x00FF（右詰め）
        // IID: (0xCB007100 << 24) | (0x00FF << 8)
        //    = 0x00CB007100000000 | 0x000000000000FF00
        //    = 0x00CB00710000FF00
        // groups 4..7: 0x00CB, 0x0071, 0x0000, 0xFF00
        let rule_prefix: u128 = 0x20010db8_00000000_00000000_00000000;
        let result = build_ce_ipv6_v6plus(
            rule_prefix,
            32,
            0x00FF,
            16,
            Ipv4Addr::new(203, 0, 113, 0),
            255,
            8,
        );
        let expected = Ipv6Addr::new(
            0x2001, 0x0db8, 0x00ff, 0x0000, 0x00cb, 0x0071, 0x0000, 0xff00,
        );
        assert_eq!(result, expected);
    }

    #[test]
    fn test_build_ce_ipv6_from_iid() {
        let prefix = u128::from_be_bytes("2001:db8:1:2300::".parse::<Ipv6Addr>().unwrap().octets());
        let result = build_ce_ipv6_from_iid(prefix, 0x0012_3456_789a_bc00);
        assert_eq!(
            result,
            "2001:db8:1:2300:12:3456:789a:bc00"
                .parse::<Ipv6Addr>()
                .unwrap()
        );
    }

    #[test]
    fn test_build_ce_ipv6_from_iid_ignores_lower_prefix_bits() {
        // /64 より下位のビットが立っていてもインターフェース ID で上書きされる
        let prefix = u128::from_be_bytes(
            "2001:db8:1:2300:ffff::1"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let result = build_ce_ipv6_from_iid(prefix, 0x0012_3456_789a_bc00);
        assert_eq!(
            result,
            "2001:db8:1:2300:12:3456:789a:bc00"
                .parse::<Ipv6Addr>()
                .unwrap()
        );
    }

    #[test]
    fn test_ipv6_prefix_matches() {
        let addr: Ipv6Addr = "2400:4050:1234:5678::".parse().unwrap();
        let prefix: Ipv6Addr = "2400:4050::".parse().unwrap();
        assert!(ipv6_prefix_matches(addr, prefix, 32));
        assert!(!ipv6_prefix_matches(
            "2401:4050:1234:5678::".parse().unwrap(),
            prefix,
            32
        ));
        assert!(ipv6_prefix_matches(addr, Ipv6Addr::UNSPECIFIED, 0));
    }
}
