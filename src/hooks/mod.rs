//! 钩子：Windows 嗅探式（PE 链校验防假 MZ，脚本按后缀选 powershell/cmd）；Unix execve。
//! 7 钩子点 + _async 变体。钩子不存在静默跳过。
//!
//! 输出协议：脚本 stdout 写 `log:<level>:<target>=<message>` 会被转发成 tracing 日志
//! （见 proto.rs）；其他行丢弃，stderr 整条丢弃。退出码非 0 记一条 warn。
#[cfg(windows)]
mod sniff;

mod io;
mod proto;

pub use proto::{Level as LogLevel, LogLine};

#[derive(Debug, Clone, Copy)]
pub enum HookPoint { PreRegister, PostRegister, PreLogin, PostLogin, PreAuthorize, PostAuthorize, PostToken }
impl HookPoint { pub fn name(&self) -> &'static str { match self {
    Self::PreRegister=>"pre_register", Self::PostRegister=>"post_register",
    Self::PreLogin=>"pre_login", Self::PostLogin=>"post_login",
    Self::PreAuthorize=>"pre_authorize", Self::PostAuthorize=>"post_authorize", Self::PostToken=>"post_token" } } }

fn find_hook(dir: &std::path::Path, p: HookPoint) -> Option<std::path::PathBuf> {
    let b = dir.join(p.name());
    if b.exists() { return Some(b); }
    for ext in &["exe","ps1","cmd","bat","sh"] { let q = b.with_extension(ext); if q.exists() { return Some(q); } }
    None
}

/// 检查退出码，非 0 记一条 warn（输出已在读取阶段转发完毕）
fn check_status(hook: &str, st: std::io::Result<std::process::ExitStatus>) {
    match st {
        Ok(s) if !s.success() => tracing::warn!(target: "qxoidc::hooks", hook, "钩子退出码非 0: {s}"),
        Err(e) => tracing::error!(target: "qxoidc::hooks", hook, "钩子执行失败: {e}"),
        _ => {}
    }
}

pub fn trigger(dir: Option<&str>, p: HookPoint, args: Vec<String>) -> std::io::Result<Option<()>> {
    let d = match dir { Some(d) => std::path::PathBuf::from(d), None => return Ok(None) };
    let path = match find_hook(&d, p) { Some(x) => x, None => return Ok(None) };
    #[cfg(windows)] { run(&path, &args, p.name()) }
    #[cfg(not(windows))] {
        let mut c = std::process::Command::new(&path);
        c.args(&args);
        io::pipe_stdio(&mut c);
        let child = c.spawn()?;
        check_status(p.name(), io::run_sync(child, p.name()));
        Ok(Some(()))
    }
}
pub async fn trigger_async(dir: Option<&str>, p: HookPoint, args: Vec<String>) -> std::io::Result<Option<()>> {
    let d = match dir { Some(d) => std::path::PathBuf::from(d), None => return Ok(None) };
    let path = match find_hook(&d, p) { Some(x) => x, None => return Ok(None) };
    #[cfg(windows)] { run_async(&path, &args, p.name()).await }
    #[cfg(not(windows))] {
        let mut c = tokio::process::Command::new(&path);
        c.args(&args);
        io::pipe_stdio_async(&mut c);
        let child = c.spawn()?;
        check_status(p.name(), io::run_async(child, p.name()).await);
        Ok(Some(()))
    }
}

#[cfg(windows)]
fn run(path: &std::path::Path, args: &[String], hook: &str) -> std::io::Result<Option<()>> {
    match sniff::decide(path) {
        sniff::ExecPlan::Program => {
            let mut c = std::process::Command::new(path);
            c.args(args);
            io::pipe_stdio(&mut c);
            if let Ok(ch) = c.spawn() { check_status(hook, io::run_sync(ch, hook)); return Ok(Some(())); }
        }
        _ => {}
    }
    script(path, args, hook)
}
#[cfg(windows)]
async fn run_async(path: &std::path::Path, args: &[String], hook: &str) -> std::io::Result<Option<()>> {
    match sniff::decide(path) {
        sniff::ExecPlan::Program => {
            let mut c = tokio::process::Command::new(path);
            c.args(args);
            io::pipe_stdio_async(&mut c);
            if let Ok(ch) = c.spawn() { check_status(hook, io::run_async(ch, hook).await); return Ok(Some(())); }
        }
        _ => {}
    }
    use tokio::process::Command;
    let mut c = match sniff::script_kind_by_ext(path) {
        sniff::ScriptKind::PowerShell => { let mut x = Command::new("powershell.exe"); x.arg("-File"); x }
        sniff::ScriptKind::Cmd => { let mut x = Command::new("cmd.exe"); x.arg("/C"); x }
    };
    c.arg(path).args(args);
    io::pipe_stdio_async(&mut c);
    let child = c.spawn()?;
    check_status(hook, io::run_async(child, hook).await);
    Ok(Some(()))
}
#[cfg(windows)]
fn script(path: &std::path::Path, args: &[String], hook: &str) -> std::io::Result<Option<()>> {
    let mut c = match sniff::script_kind_by_ext(path) {
        sniff::ScriptKind::PowerShell => { let mut x = std::process::Command::new("powershell.exe"); x.arg("-File"); x }
        sniff::ScriptKind::Cmd => { let mut x = std::process::Command::new("cmd.exe"); x.arg("/C"); x }
    };
    c.arg(path).args(args);
    io::pipe_stdio(&mut c);
    let child = c.spawn()?;
    check_status(hook, io::run_sync(child, hook));
    Ok(Some(()))
}
