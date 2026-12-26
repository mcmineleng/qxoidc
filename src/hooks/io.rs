//! 钩子输出处理：stdout 行缓冲转发（只认 `log:<level>:<target>=<msg>`），stderr 丢弃。
//!
//! 阻塞的逐行读取统一丢进 spawn_blocking，避免占用 tokio worker 线程。

use std::io::{BufRead, Read};
use std::process::{Command, Stdio};

use tracing::{debug, warn};

use super::proto;

/// 把一行脚本输出按协议发成 tracing 事件。
/// 非协议行静默丢弃；协议行但格式非法打一条 warn 提示脚本作者。
pub fn emit_line(line: &str, hook: &str) {
    match proto::parse(line) {
        Ok(None) => {
            debug!(target: "qxoidc::hooks", hook, "丢弃非协议行");
        }
        Ok(Some(l)) => match l.level {
            proto::Level::Error => tracing::error!(target: l.target.as_str(), hook, "{}", l.message),
            proto::Level::Warn => tracing::warn!(target: l.target.as_str(), hook, "{}", l.message),
            proto::Level::Info => tracing::info!(target: l.target.as_str(), hook, "{}", l.message),
        },
        Err(e) => {
            warn!(target: "qxoidc::hooks", hook, "钩子输出格式错误({e}): {line}");
        }
    }
}

/// 同步读干一个 stdout（行缓冲），逐行转发。
fn drain_stdout_sync<R: Read>(r: R, hook: &str) {
    for line in BufRead::lines(std::io::BufReader::new(r)) {
        match line {
            Ok(l) => emit_line(&l, hook),
            Err(e) => {
                debug!(target: "qxoidc::hooks", hook, "读取钩子输出中断: {e}");
                break;
            }
        }
    }
}

/// 同步执行：stdout 管道逐行转发，stderr 丢弃。返回退出状态（输出已被消费，
/// 所以不再返回 Output，调用方只需要知道成功与否）。
pub fn run_sync(mut child: std::process::Child, hook: &str) -> std::io::Result<std::process::ExitStatus> {
    // stdout 已被 take，这里拿走；理论上不会是 None
    let stdout = child.stdout.take();
    let reader = std::thread::spawn({
        let hook = hook.to_string();
        move || {
            if let Some(s) = stdout {
                drain_stdout_sync(s, &hook);
            }
        }
    });
    let status = child.wait()?;
    let _ = reader.join();
    Ok(status)
}

/// 为同步 Command 配好 stdio：stdout 管道、stderr 丢弃
pub fn pipe_stdio(cmd: &mut Command) {
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
}

/// async 执行：stdout 逐行转发（阻塞读进 spawn_blocking），stderr 丢弃。
pub async fn run_async(
    mut child: tokio::process::Child,
    hook: &str,
) -> std::io::Result<std::process::ExitStatus> {
    // take 出 owned 句柄再转阻塞句柄：Child 本身不跨线程移动，
    // 且 try_into_blocking 需要较新 tokio，blocking_read 兼容性更好。
    let stdout = child.stdout.take();
    let hook_owned = hook.to_string();
    let reader = tokio::task::spawn_blocking(move || {
        let Some(mut blocking) = stdout.map(|mut s| s.blocking_read()) else { return };
        let mut buf: Vec<u8> = Vec::with_capacity(256);
        loop {
            buf.clear();
            match blocking.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {
                    let line = match std::str::from_utf8(&buf) {
                        Ok(x) => x.trim_end_matches(['\r', '\n']).to_string(),
                        Err(_) => String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).into_owned(),
                    };
                    emit_line(&line, &hook_owned);
                }
                Err(e) => {
                    debug!(target: "qxoidc::hooks", hook = hook_owned, "读取钩子输出中断: {e}");
                    break;
                }
            }
        }
    });
    let status = child.wait().await?;
    let _ = reader.await;
    Ok(status)
}

/// 为 tokio Command 配好 stdio
pub fn pipe_stdio_async(cmd: &mut tokio::process::Command) {
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
}
