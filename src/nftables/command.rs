//! `nft` / `tc` などの外部コマンドの実行。

use std::fmt;
use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// 外部コマンド実行の失敗
#[derive(Debug)]
pub(super) enum CmdError {
    /// 起動・入出力に失敗した
    Io(std::io::Error),
    /// 非 0 で終了した（stderr を保持）
    Failed(String),
}

impl fmt::Display for CmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CmdError::Io(e) => write!(f, "{e}"),
            CmdError::Failed(stderr) => write!(f, "{}", stderr.trim_end()),
        }
    }
}

/// 外部コマンドを実行する。`stdin` を渡した場合は標準入力に書き込む。
pub(super) async fn run_cmd(
    program: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Result<(), CmdError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(CmdError::Io)?;

    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(input).await.map_err(CmdError::Io)?;
        // drop で EOF を送る
    }

    let output = child.wait_with_output().await.map_err(CmdError::Io)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(CmdError::Failed(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }
}
