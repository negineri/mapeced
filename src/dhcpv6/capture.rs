use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use libc;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::error::MapEError;
use crate::map::rule::MapRule;

use super::parser::{parse_aftr_name_option, parse_mape_option};

const DHCPV6_CLIENT_PORT: u16 = 546;
const DHCPV6_SERVER_PORT: u16 = 547;
const RECV_BACKOFF_INITIAL: Duration = Duration::from_millis(100);
const RECV_BACKOFF_MAX: Duration = Duration::from_secs(5);

// BPF filter: IPv6 UDP dst port 546 or src port 547
// Index 0: ldh [12]              load EtherType
// Index 1: jeq #0x86dd jt=0 jf=7  IPv6? (no → reject at index 9)
// Index 2: ldb [20]              load IPv6 Next Header
// Index 3: jeq #0x11  jt=0 jf=5   UDP? (no → reject)
// Index 4: ldh [56]              load UDP dst port
// Index 5: jeq #0x222 jt=2 jf=0   dst port 546? (yes → accept at index 8)
// Index 6: ldh [54]              load UDP src port
// Index 7: jeq #0x223 jt=0 jf=1   src port 547? (yes → accept, no → reject)
// Index 8: ret #65535            accept
// Index 9: ret #0                reject
static BPF_FILTER: [libc::sock_filter; 10] = [
    libc::sock_filter {
        code: 0x28,
        jt: 0,
        jf: 0,
        k: 12,
    }, // ldh [12]
    libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf: 7,
        k: 0x86dd,
    }, // jeq #0x86dd jt=0 jf=7
    libc::sock_filter {
        code: 0x30,
        jt: 0,
        jf: 0,
        k: 20,
    }, // ldb [20]
    libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf: 5,
        k: 0x11,
    }, // jeq #0x11 jt=0 jf=5
    libc::sock_filter {
        code: 0x28,
        jt: 0,
        jf: 0,
        k: 56,
    }, // ldh [56]
    libc::sock_filter {
        code: 0x15,
        jt: 2,
        jf: 0,
        k: 0x222,
    }, // jeq #0x222 jt=2 jf=0
    libc::sock_filter {
        code: 0x28,
        jt: 0,
        jf: 0,
        k: 54,
    }, // ldh [54]
    libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf: 1,
        k: 0x223,
    }, // jeq #0x223 jt=0 jf=1
    libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 65535,
    }, // ret #65535
    libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0,
    }, // ret #0
];

/// Create a raw AF_PACKET socket bound to the given interface with a BPF filter
/// for DHCPv6 packets (UDP dst port 546 or src port 547).
///
/// `protocol = 0` でソケットを作成してから BPF をアタッチし、最後に `bind(ifindex, ETH_P_IPV6)`
/// を行うことで、バインド前の他インターフェース・他プロトコルパケットの混入を防ぐ。
fn create_packet_socket(ifindex: u32) -> Result<OwnedFd, MapEError> {
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(MapEError::CaptureError(format!(
            "socket() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // Wrap immediately in OwnedFd so all error paths close the descriptor via RAII.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };

    // Attach BPF filter before binding to protocol/interface.
    let prog = libc::sock_fprog {
        len: BPF_FILTER.len() as u16,
        filter: BPF_FILTER.as_ptr() as *mut libc::sock_filter,
    };
    let ret = unsafe {
        libc::setsockopt(
            owned_fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &prog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        return Err(MapEError::CaptureError(format!(
            "setsockopt SO_ATTACH_FILTER failed: {err}"
        )));
    }

    // Bind to the specific interface with ETH_P_IPV6 only.
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_IPV6 as u16).to_be();
    sll.sll_ifindex = ifindex as i32;

    let ret = unsafe {
        libc::bind(
            owned_fd.as_raw_fd(),
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        return Err(MapEError::CaptureError(format!("bind() failed: {err}")));
    }

    Ok(owned_fd)
}

/// Extract DHCPv6 payload from a raw Ethernet frame.
/// Frame layout:
///   0..13:  Ethernet header (14 bytes)
///   14..53: IPv6 header (40 bytes)
///   54..61: UDP header (8 bytes)
///   62..:   DHCPv6 payload
fn extract_dhcpv6_payload(frame: &[u8]) -> Option<&[u8]> {
    // Check minimum frame length (14 Eth + 40 IPv6 + 8 UDP = 62 bytes)
    if frame.len() < 62 {
        return None;
    }

    // Check EtherType = 0x86DD (IPv6)
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != 0x86DD {
        return None;
    }

    // Check IPv6 Next Header = 17 (UDP)
    if frame[20] != 17 {
        return None;
    }

    // Verify UDP ports match DHCPv6 (dst port 546 or src port 547)
    let src_port = u16::from_be_bytes([frame[54], frame[55]]);
    let dst_port = u16::from_be_bytes([frame[56], frame[57]]);
    if dst_port != DHCPV6_CLIENT_PORT && src_port != DHCPV6_SERVER_PORT {
        return None;
    }

    // UDP length is at offset 58 (Eth:14 + IPv6:40 + UDP length field offset:4)
    let udp_total_len = u16::from_be_bytes([frame[58], frame[59]]) as usize;
    if udp_total_len < 8 {
        return None;
    }
    let udp_payload_len = udp_total_len - 8;

    let dhcpv6_start = 62;
    if frame.len() < dhcpv6_start + udp_payload_len {
        return None;
    }

    Some(&frame[dhcpv6_start..dhcpv6_start + udp_payload_len])
}

/// `recv()` のエラーが回復不能（ソケット・インターフェース消失等）かを判定する。
fn is_fatal_recv_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENODEV | libc::EBADF | libc::ENXIO | libc::EINVAL | libc::EPERM | libc::EACCES)
    )
}

/// 連続エラー回数に応じた指数バックオフ時間を計算する（100ms → 最大 5s）。
fn recv_error_backoff(consecutive_errors: u32) -> Duration {
    let shift = consecutive_errors.saturating_sub(1).min(6);
    RECV_BACKOFF_INITIAL
        .saturating_mul(1u32 << shift)
        .min(RECV_BACKOFF_MAX)
}

/// Capture DHCPv6 packets on the given interface and send parsed MAP rules via `tx`.
pub async fn run_capture(ifname: &str, tx: mpsc::Sender<Vec<MapRule>>) -> Result<(), MapEError> {
    run_capture_loop(ifname, tx, parse_mape_option).await
}

/// Capture DHCPv6 packets on the given interface and send parsed AFTR FQDN
/// (`OPTION_AFTR_NAME`, RFC 6334) via `tx`.
pub async fn run_aftr_capture(ifname: &str, tx: mpsc::Sender<String>) -> Result<(), MapEError> {
    run_capture_loop(ifname, tx, parse_aftr_name_option).await
}

async fn run_capture_loop<T, F>(
    ifname: &str,
    tx: mpsc::Sender<T>,
    parse: F,
) -> Result<(), MapEError>
where
    F: Fn(&[u8]) -> Result<Option<T>, MapEError>,
{
    let ifindex = crate::netlink::ifindex(ifname)?;

    let owned_fd = create_packet_socket(ifindex)?;
    // SAFETY: `owned_fd` owns a valid non-blocking file descriptor and is not
    // replaced or closed while owned by `AsyncFd`.
    let async_fd = unsafe { AsyncFd::register(owned_fd) }
        .map_err(|e| MapEError::CaptureError(format!("AsyncFd::register failed: {e}")))?;

    let mut buf = vec![0u8; 65535];
    let mut consecutive_errors: u32 = 0;

    loop {
        let mut guard = async_fd
            .readable()
            .await
            .map_err(|e| MapEError::CaptureError(format!("readable() failed: {e}")))?;

        let result = guard.try_io(|fd| {
            let n = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });

        match result {
            Ok(Ok(n)) => {
                consecutive_errors = 0;
                debug!("received {} bytes on DHCPv6 socket", n);
                if let Some(dhcpv6_payload) = extract_dhcpv6_payload(&buf[..n]) {
                    match parse(dhcpv6_payload) {
                        Ok(Some(value)) => {
                            if tx.send(value).await.is_err() {
                                // Receiver dropped, exit gracefully
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            warn!("DHCPv6 parse error: {e}");
                        }
                    }
                }
            }
            Ok(Err(e)) => {
                if is_fatal_recv_error(&e) {
                    return Err(MapEError::CaptureError(format!(
                        "unrecoverable recv() error: {e}"
                    )));
                }
                consecutive_errors = consecutive_errors.saturating_add(1);
                let backoff = recv_error_backoff(consecutive_errors);
                warn!(
                    "recv error (attempt {consecutive_errors}, retrying in {:?}): {e}",
                    backoff
                );
                tokio::time::sleep(backoff).await;
            }
            Err(_would_block) => {
                // WouldBlock: guard not ready yet, continue
                continue;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv6_udp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 62 + payload.len()];
        // EtherType = 0x86DD (IPv6)
        frame[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
        // IPv6 Next Header = 17 (UDP)
        frame[20] = 17;
        // UDP header
        frame[54..56].copy_from_slice(&src_port.to_be_bytes());
        frame[56..58].copy_from_slice(&dst_port.to_be_bytes());
        let udp_len = (8 + payload.len()) as u16;
        frame[58..60].copy_from_slice(&udp_len.to_be_bytes());
        frame[62..].copy_from_slice(payload);
        frame
    }

    #[test]
    fn test_extract_dhcpv6_payload_valid_ports() {
        let payload = [0x07, 0x11, 0x22, 0x33];
        let f1 = build_ipv6_udp_frame(547, 546, &payload);
        assert_eq!(extract_dhcpv6_payload(&f1), Some(&payload[..]));

        let f2 = build_ipv6_udp_frame(12345, 546, &payload);
        assert_eq!(extract_dhcpv6_payload(&f2), Some(&payload[..]));

        let f3 = build_ipv6_udp_frame(547, 12345, &payload);
        assert_eq!(extract_dhcpv6_payload(&f3), Some(&payload[..]));
    }

    #[test]
    fn test_extract_dhcpv6_payload_rejects_non_dhcpv6_ports() {
        let frame = build_ipv6_udp_frame(53, 5353, &[0x07, 0x11, 0x22, 0x33]);
        assert_eq!(extract_dhcpv6_payload(&frame), None);
    }

    #[test]
    fn test_extract_dhcpv6_payload_rejects_non_ipv6_and_truncated() {
        let mut frame = build_ipv6_udp_frame(547, 546, &[0x07, 0x11, 0x22, 0x33]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        assert_eq!(extract_dhcpv6_payload(&frame), None);

        assert_eq!(extract_dhcpv6_payload(&frame[..61]), None);
    }

    #[test]
    fn test_is_fatal_recv_error() {
        assert!(is_fatal_recv_error(&std::io::Error::from_raw_os_error(
            libc::ENODEV
        )));
        assert!(is_fatal_recv_error(&std::io::Error::from_raw_os_error(
            libc::EBADF
        )));
        assert!(!is_fatal_recv_error(&std::io::Error::from_raw_os_error(
            libc::ENETDOWN
        )));
        assert!(!is_fatal_recv_error(&std::io::Error::from_raw_os_error(
            libc::ENOBUFS
        )));
    }

    #[test]
    fn test_recv_error_backoff_caps_at_max() {
        assert_eq!(recv_error_backoff(1), Duration::from_millis(100));
        assert_eq!(recv_error_backoff(2), Duration::from_millis(200));
        assert_eq!(recv_error_backoff(10), RECV_BACKOFF_MAX);
    }
}
