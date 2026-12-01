use serde::Deserialize;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::error::MapEError;
use crate::map::static_rules::CeCalcMethod;
use crate::prefix_watcher::mask_ipv6_prefix;

fn default_p_exclude_max() -> u16 {
    1023
}

/// WAN インターフェースから IPv6 プレフィックスを取得する方式。
#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrefixSource {
    /// DHCPv6-PD（IA_PD）を優先し、取得できない場合は RA（NDisc）へフォールバックする（デフォルト）
    #[default]
    Auto,
    /// DHCPv6-PD（IA_PD）のみ使用する
    Dhcpv6Pd,
    /// RA（Router Advertisement / NDisc）のみ使用する
    Ra,
}

/// WAN IPv6 プレフィックスの絞り込み用 CIDR（例: `"240b:250::/31"`）。
///
/// 複数のグローバルプレフィックスが広告される環境（NGN 閉域網プレフィックス混在等）で、
/// 固定 IP モードや特定 VNE 向けに対象プレフィックスを限定するために使用する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6PrefixFilter {
    pub addr: Ipv6Addr,
    pub len: u8,
}

impl Ipv6PrefixFilter {
    /// 指定されたプレフィックス `(addr, len)` がこのフィルタの範囲に含まれるか判定する。
    pub fn matches(&self, addr: Ipv6Addr, len: u8) -> bool {
        len >= self.len && mask_ipv6_prefix(addr, self.len) == self.addr
    }

    fn validate(&self) -> Result<(), MapEError> {
        if self.len == 0 || self.len > 64 {
            return Err(MapEError::InvalidConfig(format!(
                "prefix_filter prefix length must be between 1 and 64, got /{}",
                self.len
            )));
        }
        let masked = mask_ipv6_prefix(self.addr, self.len);
        if self.addr != masked {
            return Err(MapEError::InvalidConfig(format!(
                "prefix_filter has non-zero host bits: {}/{} (did you mean {masked}/{}?)",
                self.addr, self.len, self.len
            )));
        }
        if self.addr.is_unspecified()
            || self.addr.is_loopback()
            || self.addr.is_multicast()
            || self.addr.is_unicast_link_local()
            || self.addr.is_unique_local()
            || (self.addr.segments()[0] & 0xffc0) == 0xfec0
            || self.addr.to_ipv4_mapped().is_some()
        {
            return Err(MapEError::InvalidConfig(format!(
                "prefix_filter must be a global unicast prefix, got {self}"
            )));
        }
        Ok(())
    }
}

impl fmt::Display for Ipv6PrefixFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for Ipv6PrefixFilter {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr_str, len_str) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid IPv6 CIDR '{s}': expected '<addr>/<len>'"))?;
        let addr: Ipv6Addr = addr_str
            .parse()
            .map_err(|e| format!("invalid IPv6 address in prefix_filter '{s}': {e}"))?;
        let len: u8 = len_str
            .parse()
            .map_err(|e| format!("invalid prefix length in prefix_filter '{s}': {e}"))?;
        Ok(Self { addr, len })
    }
}

impl<'de> Deserialize<'de> for Ipv6PrefixFilter {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// v6プラス 固定 IP サービスの設定。
/// 指定した場合は MAP-E（MAP ルール）を使わず、固定 IPv4 アドレス用のトンネルを張る。
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FixedIpConfig {
    /// ISP から割り当てられた固定 IPv4 アドレス
    pub ipv4_addr: Ipv4Addr,
    /// 固定 IP サービスの BR の IPv6 アドレス
    pub br_addr: Ipv6Addr,
    /// CE IPv6 アドレスのインターフェース ID（下位 64 bit）。ISP から通知された値。
    /// IPv6 アドレス表記で指定し、上位 64 bit は 0 であること（例: `"::12:3456:789a:bc00"`）。
    /// 委任プレフィックスの先頭 /64 と組み合わせて CE IPv6 アドレスになる。
    pub interface_id: Ipv6Addr,
}

impl FixedIpConfig {
    /// インターフェース ID の下位 64 bit
    pub fn interface_id_bits(&self) -> u64 {
        u128::from_be_bytes(self.interface_id.octets()) as u64
    }

    fn validate(&self) -> Result<(), MapEError> {
        if self.ipv4_addr.is_unspecified()
            || self.ipv4_addr.is_multicast()
            || self.ipv4_addr.is_broadcast()
        {
            return Err(MapEError::InvalidConfig(format!(
                "fixed_ip.ipv4_addr must be a valid unicast address, got {}",
                self.ipv4_addr
            )));
        }
        if self.br_addr.is_unspecified() || self.br_addr.is_multicast() {
            return Err(MapEError::InvalidConfig(format!(
                "fixed_ip.br_addr must be a valid unicast address, got {}",
                self.br_addr
            )));
        }
        let bits = u128::from_be_bytes(self.interface_id.octets());
        if bits >> 64 != 0 {
            return Err(MapEError::InvalidConfig(format!(
                "fixed_ip.interface_id must have the upper 64 bits zero (e.g. \"::12:3456:789a:bc00\"), got {}",
                self.interface_id
            )));
        }
        if bits == 0 {
            return Err(MapEError::InvalidConfig(
                "fixed_ip.interface_id must not be zero".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub upstream_interface: String,
    pub tunnel_interface: String,
    #[serde(default)]
    pub tunnel_mtu: Option<u32>,
    #[serde(default)]
    pub map_rules_cache_file: Option<PathBuf>,
    /// `true` のとき `assets/static_rules.json` の埋め込みルールを使用する。
    /// `false`（デフォルト）のとき DHCPv6 キャプチャでルールを取得する。
    #[serde(default)]
    pub static_rule: bool,
    /// CE IPv6 アドレスの計算方式。デフォルトは `rfc7597`。
    /// v6プラス・OCN VC 等 Internet Draft 方式の ISP では `draft` を指定する。
    #[serde(default)]
    pub ce_calc: CeCalcMethod,
    #[serde(default = "default_p_exclude_max")]
    pub p_exclude_max: u16,
    /// WAN インターフェースからの IPv6 プレフィックス取得方式。デフォルトは `auto`。
    #[serde(default)]
    pub prefix_source: PrefixSource,
    /// 監視対象プレフィックスの絞り込み CIDR（例: `"240b:250::/31"`）。
    /// 複数のグローバルプレフィックスが広告される環境（特に固定 IP モード）で使用する。
    #[serde(default)]
    pub prefix_filter: Option<Ipv6PrefixFilter>,
    /// v6プラス 固定 IP サービスを使う場合に指定する（MAP-E は無効になる）。
    #[serde(default)]
    pub fixed_ip: Option<FixedIpConfig>,
}

/// MAP-E パラメータの取得元
#[derive(Debug, PartialEq)]
pub enum RuleSource<'a> {
    /// v6プラス 固定 IP サービス（MAP ルールを使わない）
    FixedIp(&'a FixedIpConfig),
    /// 埋め込みの静的 MAP ルール
    StaticRules,
    /// DHCPv6 キャプチャで MAP ルールを取得する（任意でキャッシュから初期化）
    Dhcpv6 { cache_file: Option<&'a Path> },
}

fn validate_interface_name(name: &str, field: &str) -> Result<(), MapEError> {
    if name.is_empty() {
        return Err(MapEError::InvalidConfig(format!(
            "{field} must not be empty"
        )));
    }
    if name == "." || name == ".." {
        return Err(MapEError::InvalidConfig(format!(
            "{field} must not be '.' or '..'"
        )));
    }
    if name.len() > 15 {
        return Err(MapEError::InvalidConfig(format!(
            "{field} must be 15 characters or fewer, got {}",
            name.len()
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(MapEError::InvalidConfig(format!(
            "{field} contains invalid characters (only ASCII alphanumeric, '-', '_', '.' are allowed)"
        )));
    }
    Ok(())
}

impl Config {
    /// 設定から MAP-E パラメータの取得元を決める。
    /// `fixed_ip` と `static_rule` の併用は [`Config::validate`] で弾かれる。
    pub fn rule_source(&self) -> RuleSource<'_> {
        if let Some(ref fixed) = self.fixed_ip {
            RuleSource::FixedIp(fixed)
        } else if self.static_rule {
            RuleSource::StaticRules
        } else {
            RuleSource::Dhcpv6 {
                cache_file: self.map_rules_cache_file.as_deref(),
            }
        }
    }

    pub fn validate(&self) -> Result<(), MapEError> {
        validate_interface_name(&self.upstream_interface, "upstream_interface")?;
        validate_interface_name(&self.tunnel_interface, "tunnel_interface")?;

        if self.upstream_interface == self.tunnel_interface {
            return Err(MapEError::InvalidConfig(
                "upstream_interface and tunnel_interface must be different".to_string(),
            ));
        }

        if let Some(ref filter) = self.prefix_filter {
            filter.validate()?;
        }

        if let Some(ref fixed) = self.fixed_ip {
            fixed.validate()?;
        }

        if self.fixed_ip.is_some() && self.static_rule {
            return Err(MapEError::InvalidConfig(
                "fixed_ip and static_rule cannot be used together (fixed_ip disables MAP-E)"
                    .to_string(),
            ));
        }

        if let Some(mtu) = self.tunnel_mtu {
            if mtu < 1280 {
                return Err(MapEError::InvalidConfig(format!(
                    "tunnel_mtu must be at least 1280 (IPv6 minimum MTU), got {mtu}"
                )));
            }
            if mtu > 65535 {
                return Err(MapEError::InvalidConfig(format!(
                    "tunnel_mtu must be at most 65535, got {mtu}"
                )));
            }
        }

        Ok(())
    }
}

pub fn load_config(path: &Path) -> Result<Config, MapEError> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MapEError::ConfigNotFound {
                path: path.to_path_buf(),
            }
        } else {
            MapEError::InvalidConfig(e.to_string())
        }
    })?;
    let config: Config =
        toml::from_str(&content).map_err(|e| MapEError::InvalidConfig(e.to_string()))?;
    config.validate()?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::static_rules::CeCalcMethod;

    fn parse(toml: &str) -> Result<Config, MapEError> {
        let config: Config =
            toml::from_str(toml).map_err(|e| MapEError::InvalidConfig(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    // --- 正常系 ---

    #[test]
    fn test_minimal_valid_config() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.upstream_interface, "eth0");
        assert_eq!(cfg.tunnel_interface, "ip6tnl0");
        assert_eq!(cfg.tunnel_mtu, None);
        assert_eq!(cfg.map_rules_cache_file, None);
        assert!(!cfg.static_rule);
        assert_eq!(cfg.ce_calc, CeCalcMethod::Rfc7597);
        assert_eq!(cfg.p_exclude_max, 1023);
        assert_eq!(cfg.prefix_source, PrefixSource::Auto);
        assert_eq!(cfg.prefix_filter, None);
    }

    #[test]
    fn test_prefix_filter_valid() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            prefix_filter = "240b:250::/31"
            "#,
        )
        .unwrap();
        let filter = cfg.prefix_filter.unwrap();
        assert_eq!(filter.addr, "240b:250::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(filter.len, 31);
        assert!(filter.matches("240b:250:1234:5600::".parse().unwrap(), 64));
        assert!(filter.matches("240b:250:1234:5600::".parse().unwrap(), 56));
        assert!(!filter.matches("2408:1234:5678:9abc::".parse().unwrap(), 64));
        assert!(!filter.matches("240b:250::".parse().unwrap(), 30));
    }

    #[test]
    fn test_prefix_filter_invalid() {
        for bad in [
            "240b:250::",
            "240b:250::/0",
            "240b:250::/65",
            "240b:251::/31",
            "fe80::/10",
            "fc00::/7",
            "fec0::/10",
            "ff00::/8",
            "not-an-addr/64",
        ] {
            let result = parse(&format!(
                r#"
                upstream_interface = "eth0"
                tunnel_interface = "ip6tnl0"
                prefix_filter = "{bad}"
                "#
            ));
            assert!(
                matches!(result, Err(MapEError::InvalidConfig(_))),
                "expected error for prefix_filter={bad:?}"
            );
        }
    }

    #[test]
    fn test_prefix_source_values() {
        for (raw, expected) in [
            ("auto", PrefixSource::Auto),
            ("dhcpv6_pd", PrefixSource::Dhcpv6Pd),
            ("ra", PrefixSource::Ra),
        ] {
            let cfg = parse(&format!(
                r#"
                upstream_interface = "eth0"
                tunnel_interface = "ip6tnl0"
                prefix_source = "{raw}"
                "#
            ))
            .unwrap();
            assert_eq!(cfg.prefix_source, expected);
        }
    }

    #[test]
    fn test_prefix_source_invalid() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            prefix_source = "slaac"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_static_rule_true() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            static_rule = true
            ce_calc = "draft"
            "#,
        )
        .unwrap();
        assert!(cfg.static_rule);
        assert_eq!(cfg.ce_calc, CeCalcMethod::Draft);
        assert_eq!(cfg.rule_source(), RuleSource::StaticRules);
    }

    #[test]
    fn test_rule_source_dhcpv6() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.rule_source(), RuleSource::Dhcpv6 { cache_file: None });

        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            map_rules_cache_file = "/var/cache/mapeced/rules.json"
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.rule_source(),
            RuleSource::Dhcpv6 {
                cache_file: Some(Path::new("/var/cache/mapeced/rules.json"))
            }
        );
    }

    #[test]
    fn test_static_rule_default_false() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            "#,
        )
        .unwrap();
        assert!(!cfg.static_rule);
    }

    #[test]
    fn test_ce_calc_default_rfc7597() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.ce_calc, CeCalcMethod::Rfc7597);
    }

    #[test]
    fn test_ce_calc_draft() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            ce_calc = "draft"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.ce_calc, CeCalcMethod::Draft);
    }

    #[test]
    fn test_ce_calc_invalid() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            ce_calc = "unknown"
            "#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_default_p_exclude_max_is_1023() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.p_exclude_max, 1023);
    }

    #[test]
    fn test_explicit_p_exclude_max() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            p_exclude_max = 2047
            "#,
        )
        .unwrap();
        assert_eq!(cfg.p_exclude_max, 2047);
    }

    #[test]
    fn test_tunnel_mtu_valid() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            tunnel_mtu = 1500
            "#,
        )
        .unwrap();
        assert_eq!(cfg.tunnel_mtu, Some(1500));
    }

    #[test]
    fn test_tunnel_mtu_minimum_valid() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            tunnel_mtu = 1280
            "#,
        )
        .unwrap();
        assert_eq!(cfg.tunnel_mtu, Some(1280));
    }

    #[test]
    fn test_tunnel_mtu_maximum_valid() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            tunnel_mtu = 65535
            "#,
        )
        .unwrap();
        assert_eq!(cfg.tunnel_mtu, Some(65535));
    }

    #[test]
    fn test_map_rules_cache_file() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            map_rules_cache_file = "/var/cache/mapeced/rules.json"
            "#,
        )
        .unwrap();
        assert_eq!(
            cfg.map_rules_cache_file,
            Some(PathBuf::from("/var/cache/mapeced/rules.json"))
        );
    }

    #[test]
    fn test_interface_name_with_dots_and_dashes() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0.100"
            tunnel_interface = "ip6tnl-1"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.upstream_interface, "eth0.100");
        assert_eq!(cfg.tunnel_interface, "ip6tnl-1");
    }

    #[test]
    fn test_interface_name_max_length_15() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0123456789ab"
            tunnel_interface = "ip6tnl0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.upstream_interface.len(), 15);
    }

    // --- 異常系: 必須フィールド欠落 ---

    #[test]
    fn test_missing_upstream_interface() {
        let result = parse(
            r#"
            tunnel_interface = "ip6tnl0"
            "#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_tunnel_interface() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            "#,
        );
        assert!(result.is_err());
    }

    // --- 異常系: インターフェース名バリデーション ---

    #[test]
    fn test_empty_upstream_interface() {
        let result = parse(
            r#"
            upstream_interface = ""
            tunnel_interface = "ip6tnl0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_empty_tunnel_interface() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = ""
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_upstream_interface_too_long() {
        let result = parse(
            r#"
            upstream_interface = "eth01234567890ab"
            tunnel_interface = "ip6tnl0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_interface_invalid_char_space() {
        let result = parse(
            r#"
            upstream_interface = "eth 0"
            tunnel_interface = "ip6tnl0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_interface_invalid_char_semicolon() {
        let result = parse(
            r#"
            upstream_interface = "eth0;rm"
            tunnel_interface = "ip6tnl0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_same_upstream_and_tunnel_interface() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "eth0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    // --- 異常系: tunnel_mtu バリデーション ---

    #[test]
    fn test_tunnel_mtu_too_small() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            tunnel_mtu = 1279
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_tunnel_mtu_zero() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            tunnel_mtu = 0
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    // --- load_config: ファイル不在 ---

    #[test]
    fn test_load_config_not_found() {
        let result = load_config(Path::new("/nonexistent/path/config.toml"));
        assert!(matches!(result, Err(MapEError::ConfigNotFound { .. })));
    }

    #[test]
    fn test_fixed_ip_default_none() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.fixed_ip, None);
    }

    #[test]
    fn test_fixed_ip() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"

            [fixed_ip]
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"
            "#,
        )
        .unwrap();
        assert!(matches!(cfg.rule_source(), RuleSource::FixedIp(_)));
        let fixed = cfg.fixed_ip.unwrap();
        assert_eq!(
            fixed.ipv4_addr,
            "203.0.113.10".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            fixed.br_addr,
            "2001:db8:ffff::65".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(fixed.interface_id_bits(), 0x0012_3456_789a_bc00);
    }

    #[test]
    fn test_fixed_ip_missing_interface_id() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"

            [fixed_ip]
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            "#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_fixed_ip_interface_id_upper_bits_set() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"

            [fixed_ip]
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "2001:db8::12:3456:789a:bc00"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_fixed_ip_interface_id_zero() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"

            [fixed_ip]
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_fixed_ip_missing_br_addr() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"

            [fixed_ip]
            ipv4_addr = "203.0.113.10"
            "#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_fixed_ip_unknown_field() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"

            [fixed_ip]
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"
            br = "2001:db8:ffff::64"
            "#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_fixed_ip_with_static_rule_is_error() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            static_rule = true

            [fixed_ip]
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_unknown_top_level_field_is_rejected() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            tunnel_interface = "ip6tnl0"
            static_rules = true
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_interface_name_rejects_unicode() {
        let result = parse(
            r#"
            upstream_interface = "eth０"
            tunnel_interface = "ip6tnl0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_interface_name_rejects_dot_and_dotdot() {
        for bad in [".", ".."] {
            let result = parse(&format!(
                r#"
                upstream_interface = "{bad}"
                tunnel_interface = "ip6tnl0"
                "#
            ));
            assert!(
                matches!(result, Err(MapEError::InvalidConfig(_))),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn test_fixed_ip_rejects_unspecified_and_multicast_addrs() {
        for (ipv4, br) in [
            ("0.0.0.0", "2001:db8:ffff::65"),
            ("224.0.0.1", "2001:db8:ffff::65"),
            ("255.255.255.255", "2001:db8:ffff::65"),
            ("203.0.113.10", "::"),
            ("203.0.113.10", "ff02::1"),
        ] {
            let result = parse(&format!(
                r#"
                upstream_interface = "eth0"
                tunnel_interface = "ip6tnl0"

                [fixed_ip]
                ipv4_addr = "{ipv4}"
                br_addr = "{br}"
                interface_id = "::12:3456:789a:bc00"
                "#
            ));
            assert!(
                matches!(result, Err(MapEError::InvalidConfig(_))),
                "expected error for ipv4={ipv4}, br={br}"
            );
        }
    }
}
