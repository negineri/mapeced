#[cfg(target_os = "linux")]
pub mod addr;
#[cfg(target_os = "linux")]
pub mod route;
#[cfg(target_os = "linux")]
pub mod tunnel;

use crate::error::MapEError;

/// インターフェース名から ifindex を引く
pub fn ifindex(name: &str) -> Result<u32, MapEError> {
    nix::net::if_::if_nametoindex(name).map_err(|e| MapEError::InterfaceNotFound {
        name: name.to_string(),
        reason: e.to_string(),
    })
}
