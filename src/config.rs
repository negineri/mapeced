use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::error::MapEError;
use crate::map::calc::mask_ipv6_prefix;
use crate::map::static_rules::CeCalcMethod;

fn default_p_exclude_max() -> u16 {
    1023
}

/// RFC 6333 Section 5.7 で規定された B4 のデフォルト IPv4 アドレス（192.0.0.2）
pub const DEFAULT_B4_IPV4_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 2);

fn default_b4_ipv4_addr() -> Ipv4Addr {
    DEFAULT_B4_IPV4_ADDR
}

/// AFTR FQDN のデフォルト再解決間隔（秒）
pub const DEFAULT_AFTR_RESOLVE_INTERVAL_SECS: u64 = 300;
const MIN_AFTR_RESOLVE_INTERVAL_SECS: u64 = 10;
const MAX_AFTR_RESOLVE_INTERVAL_SECS: u64 = 86_400;

fn default_aftr_resolve_interval_secs() -> u64 {
    DEFAULT_AFTR_RESOLVE_INTERVAL_SECS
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
        if !is_routable_global_prefix(self.addr) {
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

/// MAP-E トンネルの設定（`[mape]` セクション）。
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MapeConfig {
    /// MAP-E トンネルインターフェース名（例: `"mape0"`）
    pub tunnel_interface: String,
    /// トンネル MTU（バイト、1280〜65535）
    #[serde(default)]
    pub tunnel_mtu: Option<u32>,
    /// DHCPv6 で受信した MAP ルールのキャッシュファイルパス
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
    /// 除外ポート上限値（デフォルト: 1023）
    #[serde(default = "default_p_exclude_max")]
    pub p_exclude_max: u16,
}

impl MapeConfig {
    /// MAP ルールの取得元を返す。
    pub fn rule_source(&self) -> MapeRuleSource<'_> {
        if self.static_rule {
            MapeRuleSource::StaticRules
        } else {
            MapeRuleSource::Dhcpv6 {
                cache_file: self.map_rules_cache_file.as_deref(),
            }
        }
    }

    fn validate(&self) -> Result<(), MapEError> {
        validate_interface_name(&self.tunnel_interface, "mape.tunnel_interface")?;
        validate_tunnel_mtu(self.tunnel_mtu, "mape.tunnel_mtu")?;
        Ok(())
    }
}

/// MAP-E ルールの取得元
#[derive(Debug, PartialEq)]
pub enum MapeRuleSource<'a> {
    /// 埋め込みの静的 MAP ルール
    StaticRules,
    /// DHCPv6 キャプチャで MAP ルールを取得する（任意でキャッシュから初期化）
    Dhcpv6 { cache_file: Option<&'a Path> },
}

/// v6プラス 固定 IP サービスのトンネル設定（`[[fixed_ip]]` セクション）。
/// 複数指定して複数の固定 IP トンネルを同時に張ることができる。
///
/// - IP1（`/32`）契約: `ipv4_addr` を指定するとトンネルへ `/32` を付与し、ポート制限なし SNAT を行う。
/// - IP8（`/29`）〜 IP64（`/26`）契約: `ipv4_addr` を省略するとアンナンバードトンネルとして作成し、
///   SNAT を行わない（グローバル IPv4 サブネットの LAN 側割り当てと経路は `systemd-networkd` で設定する）。
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FixedIpConfig {
    /// 固定 IP トンネルインターフェース名（例: `"fixip0"`）
    pub tunnel_interface: String,
    /// トンネル MTU（バイト、1280〜65535）
    #[serde(default)]
    pub tunnel_mtu: Option<u32>,
    /// ISP から割り当てられた固定 IPv4 アドレス（IP1 `/32` 向け）。
    /// IP8（`/29`）〜 IP64（`/26`）を LAN 側へ直接ルーティングする場合は省略する。
    #[serde(default)]
    pub ipv4_addr: Option<Ipv4Addr>,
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

    fn validate(&self, index: usize) -> Result<(), MapEError> {
        validate_interface_name(
            &self.tunnel_interface,
            &format!("fixed_ip[{index}].tunnel_interface"),
        )?;
        validate_tunnel_mtu(self.tunnel_mtu, &format!("fixed_ip[{index}].tunnel_mtu"))?;

        if let Some(ipv4_addr) = self.ipv4_addr
            && (ipv4_addr.is_unspecified() || ipv4_addr.is_multicast() || ipv4_addr.is_broadcast())
        {
            return Err(MapEError::InvalidConfig(format!(
                "fixed_ip[{index}].ipv4_addr must be a valid unicast address, got {ipv4_addr}"
            )));
        }
        if self.br_addr.is_unspecified() || self.br_addr.is_multicast() {
            return Err(MapEError::InvalidConfig(format!(
                "fixed_ip[{index}].br_addr must be a valid unicast address, got {}",
                self.br_addr
            )));
        }
        let bits = u128::from_be_bytes(self.interface_id.octets());
        if bits >> 64 != 0 {
            return Err(MapEError::InvalidConfig(format!(
                "fixed_ip[{index}].interface_id must have the upper 64 bits zero (e.g. \"::12:3456:789a:bc00\"), got {}",
                self.interface_id
            )));
        }
        if bits == 0 {
            return Err(MapEError::InvalidConfig(format!(
                "fixed_ip[{index}].interface_id must not be zero"
            )));
        }
        Ok(())
    }
}

/// DS-Lite の AFTR（Address Family Transition Router）指定。
///
/// IPv6 アドレスの直接指定、または AAAA レコードで名前解決する FQDN のいずれかを保持する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AftrEndpoint {
    /// IPv6 アドレスを直接指定
    Ipv6(Ipv6Addr),
    /// FQDN を指定（末尾ドット除去・小文字正規化済み）
    Fqdn(String),
}

impl AftrEndpoint {
    fn validate(&self) -> Result<(), MapEError> {
        match self {
            Self::Ipv6(addr) => validate_aftr_ipv6(*addr, "dslite.aftr"),
            Self::Fqdn(fqdn) => validate_fqdn(fqdn, "dslite.aftr"),
        }
    }
}

impl fmt::Display for AftrEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv6(addr) => write!(f, "{addr}"),
            Self::Fqdn(fqdn) => f.write_str(fqdn),
        }
    }
}

impl FromStr for AftrEndpoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("dslite.aftr must not be empty".to_string());
        }
        if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
            return Ok(Self::Ipv6(v6));
        }
        if trimmed.parse::<Ipv4Addr>().is_ok() {
            return Err(format!(
                "dslite.aftr must be an IPv6 address or FQDN, got IPv4 address '{trimmed}'"
            ));
        }
        let normalized = trimmed
            .strip_suffix('.')
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        Ok(Self::Fqdn(normalized))
    }
}

impl<'de> Deserialize<'de> for AftrEndpoint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// グローバルユニキャスト IPv6 プレフィックスとして利用可能か判定する。
///
/// リンクローカル（`fe80::/10`）、ULA（`fc00::/7`）、廃止されたサイトローカル（`fec0::/10`）、
/// マルチキャスト（`ff00::/8`）、未指定（`::`）、ループバック（`::1`）、
/// IPv4 射影アドレス（`::ffff:0:0/96`）を除外する。
pub(crate) fn is_routable_global_prefix(addr: Ipv6Addr) -> bool {
    !(addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.is_unicast_link_local()
        || addr.is_unique_local()
        || (addr.segments()[0] & 0xffc0) == 0xfec0
        || addr.to_ipv4_mapped().is_some())
}

/// AFTR として利用可能な IPv6 アドレスか検証する。
pub fn is_valid_aftr_ipv6(addr: Ipv6Addr) -> bool {
    !(addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.is_unicast_link_local()
        || addr.to_ipv4_mapped().is_some())
}

fn validate_aftr_ipv6(addr: Ipv6Addr, field: &str) -> Result<(), MapEError> {
    if !is_valid_aftr_ipv6(addr) {
        return Err(MapEError::InvalidConfig(format!(
            "{field} must be a valid routable unicast IPv6 address, got {addr}"
        )));
    }
    Ok(())
}

/// DNS FQDN の構文を検証する（RFC 1035 / RFC 1123 準拠）。
pub fn validate_fqdn(fqdn: &str, field: &str) -> Result<(), MapEError> {
    if fqdn.is_empty() || fqdn.len() > 253 {
        return Err(MapEError::InvalidConfig(format!(
            "{field} must be between 1 and 253 characters, got '{fqdn}'"
        )));
    }
    if fqdn.parse::<Ipv4Addr>().is_ok() {
        return Err(MapEError::InvalidConfig(format!(
            "{field} must be an IPv6 address or FQDN, got IPv4 address '{fqdn}'"
        )));
    }
    for label in fqdn.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(MapEError::InvalidConfig(format!(
                "{field} has invalid DNS label length in '{fqdn}'"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(MapEError::InvalidConfig(format!(
                "{field} has label starting or ending with '-' in '{fqdn}'"
            )));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(MapEError::InvalidConfig(format!(
                "{field} contains invalid DNS characters in '{fqdn}'"
            )));
        }
    }
    Ok(())
}

/// DS-Lite（RFC 6333 / RFC 6334）のトンネル設定（`[dslite]` セクション）。
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DsLiteConfig {
    /// DS-Lite トンネルインターフェース名（例: `"dslite0"`）
    pub tunnel_interface: String,
    /// トンネル MTU（バイト、1280〜65535）
    #[serde(default)]
    pub tunnel_mtu: Option<u32>,
    /// AFTR の FQDN または IPv6 アドレス。
    /// 省略した場合は DHCPv6 の `OPTION_AFTR_NAME`（RFC 6334）から取得する。
    #[serde(default)]
    pub aftr: Option<AftrEndpoint>,
    /// B4 トンネルインターフェースに付与する IPv4 アドレス（デフォルト: `192.0.0.2`、RFC 6333）。
    #[serde(default = "default_b4_ipv4_addr")]
    pub b4_ipv4_addr: Ipv4Addr,
    /// AFTR FQDN を定期再解決する間隔（秒、デフォルト: 300、範囲: 10〜86400）。
    #[serde(default = "default_aftr_resolve_interval_secs")]
    pub aftr_resolve_interval_secs: u64,
}

impl DsLiteConfig {
    fn validate(&self) -> Result<(), MapEError> {
        validate_interface_name(&self.tunnel_interface, "dslite.tunnel_interface")?;
        validate_tunnel_mtu(self.tunnel_mtu, "dslite.tunnel_mtu")?;
        if let Some(ref aftr) = self.aftr {
            aftr.validate()?;
        }
        if self.b4_ipv4_addr.is_unspecified()
            || self.b4_ipv4_addr.is_multicast()
            || self.b4_ipv4_addr.is_broadcast()
            || self.b4_ipv4_addr.is_loopback()
        {
            return Err(MapEError::InvalidConfig(format!(
                "dslite.b4_ipv4_addr must be a valid unicast address, got {}",
                self.b4_ipv4_addr
            )));
        }
        if !(MIN_AFTR_RESOLVE_INTERVAL_SECS..=MAX_AFTR_RESOLVE_INTERVAL_SECS)
            .contains(&self.aftr_resolve_interval_secs)
        {
            return Err(MapEError::InvalidConfig(format!(
                "dslite.aftr_resolve_interval_secs must be between {MIN_AFTR_RESOLVE_INTERVAL_SECS} and {MAX_AFTR_RESOLVE_INTERVAL_SECS}, got {}",
                self.aftr_resolve_interval_secs
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// WAN 側インターフェース名（必須）
    pub upstream_interface: String,
    /// WAN インターフェースからの IPv6 プレフィックス取得方式。デフォルトは `auto`。
    #[serde(default)]
    pub prefix_source: PrefixSource,
    /// 監視対象プレフィックスの絞り込み CIDR（例: `"240b:250::/31"`）。
    /// 複数のグローバルプレフィックスが広告される環境（特に固定 IP・DS-Lite モード）で使用する。
    #[serde(default)]
    pub prefix_filter: Option<Ipv6PrefixFilter>,
    /// MAP-E トンネルの設定（任意）
    #[serde(default)]
    pub mape: Option<MapeConfig>,
    /// 固定 IP トンネルの設定（0 本以上。`[mape]`・`[dslite]` と併用可能）
    #[serde(default)]
    pub fixed_ip: Vec<FixedIpConfig>,
    /// DS-Lite トンネルの設定（任意。`[mape]`・`[[fixed_ip]]` と併用可能）
    #[serde(default)]
    pub dslite: Option<DsLiteConfig>,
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

/// インターフェース名を `seen` に登録し、既出ならエラーを返す。
///
/// `location` はエラーメッセージで名前の直後に置く補足（例: `" in dslite"`）。
fn insert_unique_interface<'a>(
    seen: &mut HashSet<&'a str>,
    name: &'a str,
    location: &str,
) -> Result<(), MapEError> {
    if !seen.insert(name) {
        return Err(MapEError::InvalidConfig(format!(
            "duplicate interface name '{name}'{location} (upstream_interface and all tunnel_interface must be unique)"
        )));
    }
    Ok(())
}

fn validate_tunnel_mtu(mtu: Option<u32>, field: &str) -> Result<(), MapEError> {
    if let Some(mtu) = mtu {
        if mtu < 1280 {
            return Err(MapEError::InvalidConfig(format!(
                "{field} must be at least 1280 (IPv6 minimum MTU), got {mtu}"
            )));
        }
        if mtu > 65535 {
            return Err(MapEError::InvalidConfig(format!(
                "{field} must be at most 65535, got {mtu}"
            )));
        }
    }
    Ok(())
}

impl Config {
    /// 設定されている全トンネルインターフェース名を返す。
    pub fn all_tunnel_interfaces(&self) -> Vec<&str> {
        let mut names = Vec::new();
        if let Some(ref mape) = self.mape {
            names.push(mape.tunnel_interface.as_str());
        }
        for fixed in &self.fixed_ip {
            names.push(fixed.tunnel_interface.as_str());
        }
        if let Some(ref dslite) = self.dslite {
            names.push(dslite.tunnel_interface.as_str());
        }
        names
    }

    pub fn validate(&self) -> Result<(), MapEError> {
        validate_interface_name(&self.upstream_interface, "upstream_interface")?;

        if let Some(ref filter) = self.prefix_filter {
            filter.validate()?;
        }

        if self.mape.is_none() && self.fixed_ip.is_empty() && self.dslite.is_none() {
            return Err(MapEError::InvalidConfig(
                "at least one tunnel ([mape], [[fixed_ip]], or [dslite]) must be configured"
                    .to_string(),
            ));
        }

        let mut seen_ifaces: HashSet<&str> = HashSet::new();
        seen_ifaces.insert(self.upstream_interface.as_str());

        if let Some(ref mape) = self.mape {
            mape.validate()?;
            insert_unique_interface(&mut seen_ifaces, &mape.tunnel_interface, "")?;
        }

        let mut seen_iids: HashSet<Ipv6Addr> = HashSet::new();
        let mut seen_ipv4s: HashSet<Ipv4Addr> = HashSet::new();

        for (i, fixed) in self.fixed_ip.iter().enumerate() {
            fixed.validate(i)?;
            insert_unique_interface(
                &mut seen_ifaces,
                &fixed.tunnel_interface,
                &format!(" in fixed_ip[{i}]"),
            )?;
            if !seen_iids.insert(fixed.interface_id) {
                return Err(MapEError::InvalidConfig(format!(
                    "duplicate interface_id '{}' across [[fixed_ip]] entries",
                    fixed.interface_id
                )));
            }
            if let Some(ipv4_addr) = fixed.ipv4_addr
                && !seen_ipv4s.insert(ipv4_addr)
            {
                return Err(MapEError::InvalidConfig(format!(
                    "duplicate ipv4_addr '{ipv4_addr}' across [[fixed_ip]] entries"
                )));
            }
        }

        if let Some(ref dslite) = self.dslite {
            dslite.validate()?;
            insert_unique_interface(&mut seen_ifaces, &dslite.tunnel_interface, " in dslite")?;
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

    #[test]
    fn test_minimal_mape_config() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"

            [mape]
            tunnel_interface = "mape0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.upstream_interface, "eth0");
        assert_eq!(cfg.prefix_source, PrefixSource::Auto);
        assert_eq!(cfg.prefix_filter, None);
        assert!(cfg.fixed_ip.is_empty());

        let mape = cfg.mape.unwrap();
        assert_eq!(mape.tunnel_interface, "mape0");
        assert_eq!(mape.tunnel_mtu, None);
        assert_eq!(mape.map_rules_cache_file, None);
        assert!(!mape.static_rule);
        assert_eq!(mape.ce_calc, CeCalcMethod::Rfc7597);
        assert_eq!(mape.p_exclude_max, 1023);
        assert_eq!(
            mape.rule_source(),
            MapeRuleSource::Dhcpv6 { cache_file: None }
        );
    }

    #[test]
    fn test_mape_and_multiple_fixed_ip_config() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"

            [mape]
            tunnel_interface = "mape0"
            static_rule = true
            ce_calc = "draft"
            tunnel_mtu = 1460

            [[fixed_ip]]
            tunnel_interface = "fixip0"
            ipv4_addr = "203.0.113.10"
            br_addr = "2404:9200:225:100::65"
            interface_id = "::12:3456:789a:bc00"
            tunnel_mtu = 1460

            [[fixed_ip]]
            tunnel_interface = "fixip1"
            ipv4_addr = "203.0.113.11"
            br_addr = "2404:9200:225:100::65"
            interface_id = "::12:3456:789a:bc01"
            "#,
        )
        .unwrap();

        assert_eq!(
            cfg.all_tunnel_interfaces(),
            vec!["mape0", "fixip0", "fixip1"]
        );
        assert_eq!(
            cfg.mape.as_ref().unwrap().rule_source(),
            MapeRuleSource::StaticRules
        );
        assert_eq!(cfg.fixed_ip.len(), 2);
        assert_eq!(cfg.fixed_ip[0].interface_id_bits(), 0x0012_3456_789a_bc00);
        assert_eq!(cfg.fixed_ip[1].tunnel_mtu, None);
    }

    #[test]
    fn test_fixed_ip_only_config() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"

            [[fixed_ip]]
            tunnel_interface = "fixip0"
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"
            "#,
        )
        .unwrap();
        assert!(cfg.mape.is_none());
        assert_eq!(cfg.fixed_ip.len(), 1);
        assert_eq!(cfg.all_tunnel_interfaces(), vec!["fixip0"]);

        // IP8 (/29) 〜 IP64 (/26) 向けアンナンバード固定 IP（ipv4_addr 省略）
        let unnumbered = parse(
            r#"
            upstream_interface = "eth0"

            [[fixed_ip]]
            tunnel_interface = "fixip0"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"
            "#,
        )
        .unwrap();
        assert_eq!(unnumbered.fixed_ip[0].ipv4_addr, None);
    }

    #[test]
    fn test_no_tunnel_configured_is_error() {
        let result = parse(
            r#"
            upstream_interface = "eth0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_duplicate_tunnel_interface_across_mape_and_fixed_ip_rejected() {
        let result = parse(
            r#"
            upstream_interface = "eth0"

            [mape]
            tunnel_interface = "mape0"

            [[fixed_ip]]
            tunnel_interface = "mape0"
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_duplicate_fixed_ip_interface_id_rejected() {
        let result = parse(
            r#"
            upstream_interface = "eth0"

            [[fixed_ip]]
            tunnel_interface = "fixip0"
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"

            [[fixed_ip]]
            tunnel_interface = "fixip1"
            ipv4_addr = "203.0.113.11"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_duplicate_fixed_ip_ipv4_addr_rejected() {
        let result = parse(
            r#"
            upstream_interface = "eth0"

            [[fixed_ip]]
            tunnel_interface = "fixip0"
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc00"

            [[fixed_ip]]
            tunnel_interface = "fixip1"
            ipv4_addr = "203.0.113.10"
            br_addr = "2001:db8:ffff::65"
            interface_id = "::12:3456:789a:bc01"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_same_upstream_and_tunnel_interface_rejected() {
        let result = parse(
            r#"
            upstream_interface = "eth0"

            [mape]
            tunnel_interface = "eth0"
            "#,
        );
        assert!(matches!(result, Err(MapEError::InvalidConfig(_))));
    }

    #[test]
    fn test_prefix_filter_valid_and_invalid() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"
            prefix_filter = "240b:250::/31"

            [mape]
            tunnel_interface = "mape0"
            "#,
        )
        .unwrap();
        let filter = cfg.prefix_filter.unwrap();
        assert!(filter.matches("240b:250:1234:5600::".parse().unwrap(), 64));
        assert!(!filter.matches("2408:1234:5678:9abc::".parse().unwrap(), 64));

        for bad in [
            "240b:250::",
            "240b:250::/0",
            "240b:250::/65",
            "240b:251::/31",
            "fe80::/10",
            "fc00::/7",
        ] {
            let result = parse(&format!(
                r#"
                upstream_interface = "eth0"
                prefix_filter = "{bad}"
                [mape]
                tunnel_interface = "mape0"
                "#
            ));
            assert!(
                matches!(result, Err(MapEError::InvalidConfig(_))),
                "bad={bad}"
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
                prefix_source = "{raw}"
                [mape]
                tunnel_interface = "mape0"
                "#
            ))
            .unwrap();
            assert_eq!(cfg.prefix_source, expected);
        }
    }

    #[test]
    fn test_tunnel_mtu_bounds() {
        for ok in [1280, 1460, 65535] {
            assert!(
                parse(&format!(
                    r#"
                upstream_interface = "eth0"
                [mape]
                tunnel_interface = "mape0"
                tunnel_mtu = {ok}
                "#
                ))
                .is_ok()
            );
        }
        for bad in [0, 1279, 65536] {
            assert!(matches!(
                parse(&format!(
                    r#"
                    upstream_interface = "eth0"
                    [mape]
                    tunnel_interface = "mape0"
                    tunnel_mtu = {bad}
                    "#
                )),
                Err(MapEError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn test_interface_name_validation() {
        for bad in [
            "",
            ".",
            "..",
            "eth01234567890ab",
            "eth 0",
            "eth0;rm",
            "eth０",
        ] {
            assert!(matches!(
                parse(&format!(
                    r#"
                    upstream_interface = "{bad}"
                    [mape]
                    tunnel_interface = "mape0"
                    "#
                )),
                Err(MapEError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn test_fixed_ip_validation() {
        for (ipv4, br, iid) in [
            ("0.0.0.0", "2001:db8::65", "::1"),
            ("224.0.0.1", "2001:db8::65", "::1"),
            ("255.255.255.255", "2001:db8::65", "::1"),
            ("203.0.113.10", "::", "::1"),
            ("203.0.113.10", "ff02::1", "::1"),
            ("203.0.113.10", "2001:db8::65", "::"),
            ("203.0.113.10", "2001:db8::65", "2001:db8::1"),
        ] {
            let result = parse(&format!(
                r#"
                upstream_interface = "eth0"
                [[fixed_ip]]
                tunnel_interface = "fixip0"
                ipv4_addr = "{ipv4}"
                br_addr = "{br}"
                interface_id = "{iid}"
                "#
            ));
            assert!(
                matches!(result, Err(MapEError::InvalidConfig(_))),
                "expected error for ipv4={ipv4}, br={br}, iid={iid}"
            );
        }
    }

    #[test]
    fn test_load_config_not_found() {
        let result = load_config(Path::new("/nonexistent/path/config.toml"));
        assert!(matches!(result, Err(MapEError::ConfigNotFound { .. })));
    }

    #[test]
    fn test_dslite_configs_and_validation() {
        let cfg = parse(
            r#"
            upstream_interface = "eth0"

            [dslite]
            tunnel_interface = "dslite0"
            aftr = "GW.Transix.JP."
            "#,
        )
        .unwrap();
        let ds = cfg.dslite.unwrap();
        assert_eq!(ds.tunnel_interface, "dslite0");
        assert_eq!(
            ds.aftr,
            Some(AftrEndpoint::Fqdn("gw.transix.jp".to_string()))
        );
        assert_eq!(ds.b4_ipv4_addr, DEFAULT_B4_IPV4_ADDR);
        assert_eq!(
            ds.aftr_resolve_interval_secs,
            DEFAULT_AFTR_RESOLVE_INTERVAL_SECS
        );

        // DHCPv6 OPTION_AFTR_NAME（aftr 省略）+ IPv6 直接指定
        let dhcp_cfg = parse(
            r#"
            upstream_interface = "eth0"
            [dslite]
            tunnel_interface = "dslite0"
            "#,
        )
        .unwrap();
        assert_eq!(dhcp_cfg.dslite.unwrap().aftr, None);

        // 不正な AFTR・B4・間隔は拒否
        for bad in [
            "",
            "192.0.2.1",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "-bad.jp",
            "a..b",
        ] {
            assert!(matches!(
                parse(&format!(
                    r#"
                    upstream_interface = "eth0"
                    [dslite]
                    tunnel_interface = "dslite0"
                    aftr = "{bad}"
                    "#
                )),
                Err(MapEError::InvalidConfig(_))
            ));
        }
        assert!(matches!(
            parse(
                r#"
                upstream_interface = "eth0"
                [dslite]
                tunnel_interface = "dslite0"
                b4_ipv4_addr = "127.0.0.1"
                "#
            ),
            Err(MapEError::InvalidConfig(_))
        ));
        assert!(matches!(
            parse(
                r#"
                upstream_interface = "eth0"
                [dslite]
                tunnel_interface = "dslite0"
                aftr_resolve_interval_secs = 5
                "#
            ),
            Err(MapEError::InvalidConfig(_))
        ));
    }

    #[test]
    fn test_docs_example_configs_are_valid() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        for scenario in [
            "v6plus-mape",
            "v6plus-mape-ra64",
            "v6plus-fixed-ip",
            "multi-tunnel-vlan",
            "dslite",
        ] {
            let path = manifest_dir
                .join("docs/examples/configs")
                .join(scenario)
                .join("mapeced.toml");
            load_config(&path).unwrap_or_else(|e| {
                panic!("example config {} failed validation: {e}", path.display())
            });
        }
    }
}
