use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MapEError {
    #[error("config file not found: {path}")]
    ConfigNotFound { path: PathBuf },

    #[error("invalid config: {0}")]
    InvalidConfig(String),

    /// EA-bits 長と CE prefix 長の不一致
    #[error("EA-bits length and CE prefix length mismatch")]
    InvalidCePrefix,

    /// OPTION_S46_BR が省略された
    #[error("OPTION_S46_BR is missing")]
    MissingBrAddress,

    /// p_exclude_max を除くと使えるポートが残らない
    #[error("port ranges are empty")]
    EmptyPortRanges,

    /// DHCPv6 で受け取った、またはキャッシュから読んだ MAP Rule が不正
    #[error("invalid MAP rule: {0}")]
    InvalidMapRule(String),

    /// DHCPv6 の OPTION_AFTR_NAME（RFC 6334）が不正
    #[error("invalid AFTR name: {0}")]
    InvalidAftrName(String),

    /// AFTR FQDN の名前解決失敗
    #[error("AFTR resolution error: {0}")]
    AftrResolutionError(String),

    #[error("interface {name} not found: {reason}")]
    InterfaceNotFound { name: String, reason: String },

    #[error("netlink error: {0}")]
    NetlinkError(String),

    /// systemd-networkd との D-Bus 通信の失敗
    #[error("D-Bus error: {0}")]
    DbusError(String),

    /// DHCPv6 パケットキャプチャ用ソケットの失敗
    #[error("packet capture error: {0}")]
    CaptureError(String),

    #[error("signal handler error: {0}")]
    SignalError(String),

    #[error("nft error: {0}")]
    NftError(String),

    #[error("tc error: {0}")]
    TcError(String),
}
