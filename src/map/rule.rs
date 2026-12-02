use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::error::MapEError;

use super::{calc, port_set};

/// MAP Rule（BMR: Basic Mapping Rule）1 件分。
/// キャッシュ保存に serde_json を使用するため `Serialize` / `Deserialize` を付与する。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MapRule {
    pub ipv4_prefix: Ipv4Addr,   // IPv4 プレフィックスアドレス
    pub prefix4_len: u8,         // IPv4 プレフィックス長（0–32）
    pub ipv6_prefix: Ipv6Addr,   // MAP Rule IPv6 プレフィックス
    pub prefix6_len: u8,         // IPv6 プレフィックス長（0–128）
    pub ea_len: u8,              // EA-bits 長
    pub port_params: PortParams, // PSID パラメータ
    pub br_addr: Ipv6Addr,       // BR の IPv6 アドレス
    pub is_fmr: bool,            // FMR フラグ（RFC 7598 OPTION_S46_RULE flags bit0）
}

impl MapRule {
    /// CE プレフィックスから MAP-E パラメータ一式を計算する。
    ///
    /// 次の場合はエラーを返す。
    /// - `prefix4_len > 32` / `ea_len > 48` / `prefix6_len + ea_len > 64`: `MapEError::InvalidMapRule`
    /// - `ce_prefix_len < rule.prefix6_len + rule.ea_len`: `MapEError::InvalidCePrefix`
    /// - `psid_offset + psid_len >= 16` または `psid_offset > psid_len`: `MapEError::InvalidMapRule`
    /// - `p_exclude_max` を除くと使えるポートが残らない: `MapEError::EmptyPortRanges`
    ///
    /// `p_exclude_max` は `Config::p_exclude_max`（デフォルト 1023）を渡す。
    /// `use_v6plus` は CE IPv6 アドレスを Draft 方式で構成するか（`Config::ce_calc.use_v6plus()`）。
    pub fn try_compute(
        &self,
        ce_prefix: Ipv6Addr,
        ce_prefix_len: u8,
        p_exclude_max: u16,
        use_v6plus: bool,
    ) -> Result<MapeParams, MapEError> {
        if self.prefix4_len > 32 {
            return Err(MapEError::InvalidMapRule(format!(
                "prefix4_len must be <= 32 (got {})",
                self.prefix4_len
            )));
        }
        if self.ea_len > 48 {
            return Err(MapEError::InvalidMapRule(format!(
                "ea_len must be <= 48 (got {})",
                self.ea_len
            )));
        }
        let end_user_prefix_len = u16::from(self.prefix6_len) + u16::from(self.ea_len);
        if end_user_prefix_len > 64 {
            return Err(MapEError::InvalidMapRule(format!(
                "prefix6_len + ea_len must be <= 64 (got {} + {})",
                self.prefix6_len, self.ea_len
            )));
        }
        if ce_prefix_len > 128 || u16::from(ce_prefix_len) < end_user_prefix_len {
            return Err(MapEError::InvalidCePrefix);
        }
        let PortParams {
            psid_offset,
            psid_len,
            psid: assigned_psid,
        } = self.port_params;
        // キャッシュファイル由来のルールはパーサーの検証を経ていないため、ここでも確認する
        if u16::from(psid_offset) + u16::from(psid_len) >= 16 {
            return Err(MapEError::InvalidMapRule(format!(
                "psid_offset + psid_len must be < 16 (got {psid_offset} + {psid_len})"
            )));
        }
        // 連続レンジ（C 空間）を経由するポート変換は、R ビットを PSID の位置に置くため
        // psid_offset <= psid_len でなければ表現できない（docs/mape-port-allocation.md）
        if psid_offset > psid_len {
            return Err(MapEError::InvalidMapRule(format!(
                "psid_offset > psid_len is not supported (got {psid_offset} > {psid_len})"
            )));
        }

        let ipv4_suffix_len = 32 - self.prefix4_len;
        if self.ea_len > ipv4_suffix_len && self.ea_len - ipv4_suffix_len > 16 {
            return Err(MapEError::InvalidMapRule(format!(
                "derived PSID length exceeds 16 bits (ea_len={}, prefix4_len={})",
                self.ea_len, self.prefix4_len
            )));
        }

        let ce_prefix_bits = u128::from_be_bytes(ce_prefix.octets());
        let rule_prefix_bits = u128::from_be_bytes(self.ipv6_prefix.octets());

        let ea_bits = calc::extract_ea_bits(ce_prefix_bits, self.prefix6_len, self.ea_len);

        let ipv4_addr =
            calc::derive_ipv4_addr(ea_bits, self.ipv4_prefix, self.prefix4_len, self.ea_len);

        // EA-bits が PSID を含む（ea_len が IPv4 サフィックス長より長い）場合は EA-bits から導出する。
        // PORTPARAMS の PSID 欄は、EA-bits に PSID が含まれない場合にだけ使う。
        // DHCPv6 では EA-bits から導出させる場合も PSID 欄は 0 で届くため、優先すると PSID が 0 になる。
        let derived_psid = calc::derive_psid(ea_bits, psid_len);
        let psid = if self.ea_len > ipv4_suffix_len {
            derived_psid
        } else {
            assigned_psid.unwrap_or(derived_psid)
        };

        let ce_ipv6_addr = if use_v6plus {
            calc::build_ce_ipv6_v6plus(
                rule_prefix_bits,
                self.prefix6_len,
                ea_bits,
                self.ea_len,
                ipv4_addr,
                psid,
                psid_len,
            )
        } else {
            calc::build_ce_ipv6_rfc(
                rule_prefix_bits,
                self.prefix6_len,
                ea_bits,
                self.ea_len,
                ipv4_addr,
                psid,
                psid_len,
            )
        };

        let a_min = port_set::calc_a_min(psid_offset, psid_len, p_exclude_max)?;
        let (port_start, port_end) =
            port_set::calc_continuous_range(psid_offset, psid_len, psid, a_min)?;

        Ok(MapeParams {
            ipv4_addr: Some(ipv4_addr),
            ce_ipv6_addr,
            br_ipv6_addr: self.br_addr,
            psid_offset,
            psid_len,
            psid,
            port_start,
            port_end,
            manage_wan_ipv6: true,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PortParams {
    pub psid_offset: u8, // a: PSID offset（v6プラスは 4）
    pub psid_len: u8,    // k: PSID length（v6プラスは 8）
    /// OPTION_S46_PORTPARAMS で配られた PSID 値（右詰め）。
    /// `try_compute` は EA-bits に PSID が含まれる（`ea_len` が IPv4 サフィックス長より長い）場合は
    /// EA-bits から導出した値を使い、この値は EA-bits に PSID が含まれない場合にだけ使う。
    /// 静的ルールでは `None` を設定する。
    #[serde(default)]
    pub psid: Option<u16>,
}

/// CE（Customer Edge）に対して計算されたトンネルパラメータ一式。
#[derive(Clone, Debug, PartialEq)]
pub struct MapeParams {
    /// トンネルに付与・SNAT に使用する IPv4 `/32` アドレス。
    /// `None` の場合はアンナンバードトンネル（IP8 `/29` 〜 IP64 `/26` の経路配送向け、SNAT なし）。
    pub ipv4_addr: Option<Ipv4Addr>,
    /// CE の IPv6 アドレス（トンネル local）
    pub ce_ipv6_addr: Ipv6Addr,
    /// BR の IPv6 アドレス（トンネル remote）
    pub br_ipv6_addr: Ipv6Addr,
    /// a: PSID offset
    pub psid_offset: u8,
    /// k: PSID length
    pub psid_len: u8,
    /// この CE の PSID（EA-bits または OPTION_S46_PORTPARAMS から解決済みの値）
    pub psid: u16,
    /// nftables SNAT 用連続レンジ開始（ポート集合 C の先頭）
    pub port_start: u16,
    /// nftables SNAT 用連続レンジ終了（ポート集合 C の末尾）
    pub port_end: u16,
    /// `true`: mapeced が `ce_ipv6_addr/128` を WAN インターフェースへ付与・削除する（MAP-E / 固定 IP）。
    /// `false`: WAN 既存の IPv6 アドレスをそのままトンネル `local` に使い、付与・削除しない（DS-Lite）。
    pub manage_wan_ipv6: bool,
}

impl MapeParams {
    /// v6プラス 固定 IP サービス用のパラメータを構成する。
    ///
    /// CE IPv6 アドレスは委任プレフィックスの先頭 /64 に `interface_id` を付けたもの。
    /// `ipv4_addr` に `Some(addr)` を渡すと IP1（`/32`）としてトンネル付与・SNAT を行い、
    /// `None` を渡すと IP8（`/29`）〜 IP64（`/26`）向けアンナンバードトンネル（SNAT なし）となる。
    pub fn fixed_ip(
        ce_prefix: Ipv6Addr,
        ce_prefix_len: u8,
        ipv4_addr: Option<Ipv4Addr>,
        br_addr: Ipv6Addr,
        interface_id: u64,
    ) -> Result<Self, MapEError> {
        if ce_prefix_len > 64 {
            return Err(MapEError::InvalidCePrefix);
        }
        let ce_prefix_bits = u128::from_be_bytes(ce_prefix.octets());
        Ok(MapeParams {
            ipv4_addr,
            ce_ipv6_addr: calc::build_ce_ipv6_from_iid(ce_prefix_bits, interface_id),
            br_ipv6_addr: br_addr,
            psid_offset: 0,
            psid_len: 0,
            psid: 0,
            port_start: 0,
            port_end: u16::MAX,
            manage_wan_ipv6: true,
        })
    }

    /// DS-Lite（RFC 6333）用のパラメータを構成する。
    ///
    /// トンネルの `local` には WAN 側の既存 IPv6 アドレス（`wan_ipv6_addr`）、
    /// `remote` には解決済み AFTR の IPv6 アドレス（`aftr_ipv6_addr`）を使用する。
    /// トンネルには B4 アドレス（既定 `192.0.0.2`）を付与し、NAPT は AFTR 側で行うため
    /// ポート制限および `tc` 変換は行わない。また `manage_wan_ipv6 = false` とし、
    /// WAN 側の IPv6 アドレスの付与・削除は行わない。
    pub fn dslite(
        wan_ipv6_addr: Ipv6Addr,
        aftr_ipv6_addr: Ipv6Addr,
        b4_ipv4_addr: Ipv4Addr,
    ) -> Self {
        MapeParams {
            ipv4_addr: Some(b4_ipv4_addr),
            ce_ipv6_addr: wan_ipv6_addr,
            br_ipv6_addr: aftr_ipv6_addr,
            psid_offset: 0,
            psid_len: 0,
            psid: 0,
            port_start: 0,
            port_end: u16::MAX,
            manage_wan_ipv6: false,
        }
    }

    /// ポート制限がない（固定 IP・DS-Lite）パラメータかどうか
    pub fn is_unrestricted(&self) -> bool {
        self.psid_len == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixed_ip_params() {
        let p = MapeParams::fixed_ip(
            "2001:db8:1:2300::".parse().unwrap(),
            56,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
            "2001:db8:ffff::65".parse().unwrap(),
            0x0012_3456_789a_bc00,
        )
        .unwrap();
        // CE アドレスは IPv4 からではなく、指定したインターフェース ID から決まる
        assert_eq!(
            p.ce_ipv6_addr,
            "2001:db8:1:2300:12:3456:789a:bc00"
                .parse::<Ipv6Addr>()
                .unwrap()
        );
        assert_eq!(p.ipv4_addr, Some(Ipv4Addr::new(203, 0, 113, 10)));
        assert_eq!(
            p.br_ipv6_addr,
            "2001:db8:ffff::65".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(p.psid_offset, 0);
        assert!(p.is_unrestricted());
        assert!(p.manage_wan_ipv6);
        assert_eq!((p.port_start, p.port_end), (0, u16::MAX));
    }

    #[test]
    fn test_dslite_params() {
        let wan: Ipv6Addr = "2404:8e00:1234:5600::100".parse().unwrap();
        let aftr: Ipv6Addr = "2404:8e00::feed:100".parse().unwrap();
        let b4 = Ipv4Addr::new(192, 0, 0, 2);
        let p = MapeParams::dslite(wan, aftr, b4);

        assert_eq!(p.ce_ipv6_addr, wan);
        assert_eq!(p.br_ipv6_addr, aftr);
        assert_eq!(p.ipv4_addr, Some(b4));
        assert_eq!(p.psid_offset, 0);
        assert!(p.is_unrestricted());
        assert!(!p.manage_wan_ipv6);
        assert_eq!((p.port_start, p.port_end), (0, u16::MAX));

        // アンナンバード（/29〜/26 向け）
        let p_unnumbered = MapeParams::fixed_ip(
            "2001:db8:1:2300::".parse().unwrap(),
            56,
            None,
            "2001:db8:ffff::65".parse().unwrap(),
            0x0012_3456_789a_bc00,
        )
        .unwrap();
        assert_eq!(p_unnumbered.ipv4_addr, None);
    }

    fn v6plus_rule(is_fmr: bool) -> MapRule {
        MapRule {
            ipv4_prefix: Ipv4Addr::new(106, 72, 0, 0),
            prefix4_len: 15,
            ipv6_prefix: "2404:9200:225::".parse().unwrap(),
            prefix6_len: 48,
            ea_len: 16,
            port_params: PortParams {
                psid_offset: 4,
                psid_len: 8,
                psid: None,
            },
            br_addr: "2404:9200:225:100::64".parse().unwrap(),
            is_fmr,
        }
    }

    fn ce_prefix() -> Ipv6Addr {
        "2404:9200:225:105::".parse().unwrap()
    }

    #[test]
    fn test_try_compute_resolves_psid_and_ports() {
        let p = v6plus_rule(false)
            .try_compute(ce_prefix(), 64, 1023, false)
            .unwrap();
        assert_eq!((p.psid_offset, p.psid_len), (4, 8));
        assert_eq!((p.port_start, p.port_end), (32784, 33023));
    }

    #[test]
    fn test_try_compute_empty_port_ranges() {
        // p_exclude_max=65535 → a_min=16 > R の最大値 15
        let r = v6plus_rule(false).try_compute(ce_prefix(), 64, u16::MAX, false);
        assert!(matches!(r, Err(MapEError::EmptyPortRanges)));
        // p_exclude_max=61440 → a_min=16 (a=4, k=8 の境界値)
        let r2 = v6plus_rule(false).try_compute(ce_prefix(), 64, 61440, false);
        assert!(matches!(r2, Err(MapEError::EmptyPortRanges)));
    }

    #[test]
    fn test_try_compute_rejects_invalid_psid_params() {
        let mut rule = v6plus_rule(false);
        rule.port_params.psid_offset = 8;
        let r = rule.try_compute(ce_prefix(), 64, 1023, false);
        assert!(matches!(r, Err(MapEError::InvalidMapRule(_))));
    }

    #[test]
    fn test_try_compute_rejects_offset_longer_than_psid_len() {
        let mut rule = v6plus_rule(false);
        rule.port_params.psid_offset = 6;
        rule.port_params.psid_len = 4;
        let r = rule.try_compute(ce_prefix(), 64, 1023, false);
        assert!(matches!(r, Err(MapEError::InvalidMapRule(_))));
    }

    #[test]
    fn test_try_compute_prefix_len_sum_does_not_overflow_and_rejects_over_64() {
        // u8 オーバーフロー境界
        let mut rule = v6plus_rule(false);
        rule.ea_len = 200;
        let r = rule.try_compute(ce_prefix(), 128, 1023, false);
        assert!(matches!(r, Err(MapEError::InvalidMapRule(_))));

        // prefix6_len + ea_len > 64（IID 領域に EA-bits がはみ出す）
        let mut rule2 = v6plus_rule(false);
        rule2.prefix6_len = 56;
        rule2.ea_len = 16;
        let r2 = rule2.try_compute(ce_prefix(), 72, 1023, false);
        assert!(matches!(r2, Err(MapEError::InvalidMapRule(_))));
    }

    #[test]
    fn test_try_compute_rejects_invalid_prefix4_len() {
        let mut rule = v6plus_rule(false);
        rule.prefix4_len = 33;
        let r = rule.try_compute(ce_prefix(), 64, 1023, false);
        assert!(matches!(r, Err(MapEError::InvalidMapRule(_))));
    }

    #[test]
    fn test_try_compute_supports_ea_len_over_32() {
        // RFC 7597: prefix6_len=16, ea_len=40 (IPv4 32bit + PSID 8bit), prefix4_len=0
        let rule = MapRule {
            ipv4_prefix: Ipv4Addr::UNSPECIFIED,
            prefix4_len: 0,
            ipv6_prefix: "2001::".parse().unwrap(),
            prefix6_len: 16,
            ea_len: 40,
            port_params: PortParams {
                psid_offset: 4,
                psid_len: 8,
                psid: None,
            },
            br_addr: "2001:db8::64".parse().unwrap(),
            is_fmr: false,
        };
        // EA-bits = 0xcb00712a5c (IPv4=203.0.113.42, PSID=0x5c)
        let ce: Ipv6Addr = "2001:cb00:712a:5c00::".parse().unwrap();
        let params = rule.try_compute(ce, 56, 1023, false).unwrap();
        assert_eq!(params.ipv4_addr, Some(Ipv4Addr::new(203, 0, 113, 42)));
        assert_eq!(params.psid, 0x5c);
    }

    #[test]
    fn test_fixed_ip_rejects_prefix_longer_than_64() {
        let r = MapeParams::fixed_ip(
            "2001:db8:1:2300::".parse().unwrap(),
            80,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
            "2001:db8:ffff::65".parse().unwrap(),
            0x0012_3456_789a_bc00,
        );
        assert!(matches!(r, Err(MapEError::InvalidCePrefix)));
    }
}
