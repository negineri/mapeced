mod cli;
mod config;
mod daemon;
mod dhcpv6;
mod error;
mod map;
mod netlink;
mod nftables;

use clap::Parser;
use tracing::error;
use tracing_subscriber::EnvFilter;

use cli::Cli;
use config::load_config;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    init_tracing(&cli.log_level);

    let config = match load_config(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };

    #[cfg(target_os = "linux")]
    {
        if let Err(e) = daemon::runner::run(config).await {
            error!("{e}");
            std::process::exit(1);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        error!("mapeced only supports Linux");
        std::process::exit(1);
    }
}

fn init_tracing(log_level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(log_level));

    // systemd が stderr を journal に接続している場合のみ journald へ送る。
    // 端末から直接起動した場合は stderr に出力し、起動エラー等をその場で確認できるようにする。
    #[cfg(target_os = "linux")]
    {
        if stderr_is_journal() {
            match tracing_journald::layer() {
                Ok(journald) => {
                    use tracing_subscriber::prelude::*;
                    tracing_subscriber::registry()
                        .with(filter)
                        .with(journald)
                        .init();
                    return;
                }
                Err(e) => eprintln!("failed to connect to journald, logging to stderr: {e}"),
            }
        }
    }

    use std::io::IsTerminal;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
}

/// stderr が systemd の journal に接続されているかを判定する。
///
/// systemd は journal に接続した stderr の `<dev>:<inode>` を `JOURNAL_STREAM` に設定する。
/// 環境変数は子プロセスにも引き継がれるため、実際の stderr と一致するかまで確認する
/// （systemd.exec(5) の推奨方法）。
#[cfg(target_os = "linux")]
fn stderr_is_journal() -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(stream) = std::env::var("JOURNAL_STREAM") else {
        return false;
    };
    let Ok(meta) = std::fs::metadata("/proc/self/fd/2") else {
        return false;
    };
    journal_stream_matches(&stream, meta.dev(), meta.ino())
}

/// `JOURNAL_STREAM`（`<dev>:<inode>`、10 進数）が指定の dev / inode と一致するか
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_stream_matches(journal_stream: &str, dev: u64, ino: u64) -> bool {
    let Some((d, i)) = journal_stream.split_once(':') else {
        return false;
    };
    matches!((d.parse::<u64>(), i.parse::<u64>()), (Ok(d), Ok(i)) if d == dev && i == ino)
}

#[cfg(test)]
mod tests {
    use super::journal_stream_matches;

    #[test]
    fn test_journal_stream_matches() {
        assert!(journal_stream_matches("8:12345", 8, 12345));
    }

    #[test]
    fn test_journal_stream_mismatch() {
        assert!(!journal_stream_matches("8:12345", 8, 99999));
        assert!(!journal_stream_matches("9:12345", 8, 12345));
    }

    #[test]
    fn test_journal_stream_malformed() {
        assert!(!journal_stream_matches("", 8, 12345));
        assert!(!journal_stream_matches("8", 8, 12345));
        assert!(!journal_stream_matches("a:b", 8, 12345));
    }
}
