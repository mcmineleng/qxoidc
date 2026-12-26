//! 钩子：Windows 嗅探式（PE 链校验防假 MZ，脚本按后缀选 powershell/cmd）；Unix execve。
//! 7 钩子点 + _async 变体。钩子不存在静默跳过。
#[cfg(windows)]
mod sniff;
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

pub fn trigger(dir: Option<&str>, p: HookPoint, args: Vec<String>) -> std::io::Result<Option<std::process::Output>> {
    let d = match dir { Some(d) => std::path::PathBuf::from(d), None => return Ok(None) };
    let path = match find_hook(&d, p) { Some(x) => x, None => return Ok(None) };
    #[cfg(windows)] { run(&path, &args) }
    #[cfg(not(windows))] { Ok(Some(std::process::Command::new(&path).args(&args).output()?)) }
}
pub async fn trigger_async(dir: Option<&str>, p: HookPoint, args: Vec<String>) -> std::io::Result<Option<std::process::Output>> {
    let d = match dir { Some(d) => std::path::PathBuf::from(d), None => return Ok(None) };
    let path = match find_hook(&d, p) { Some(x) => x, None => return Ok(None) };
    #[cfg(windows)] { run_async(&path, &args).await }
    #[cfg(not(windows))] { Ok(Some(tokio::process::Command::new(&path).args(&args).output().await?)) }
}

#[cfg(windows)]
fn run(path: &std::path::Path, args: &[String]) -> std::io::Result<Option<std::process::Output>> {
    match sniff::decide(path) {
        sniff::ExecPlan::Program => {
            let r = std::process::Command::new(path).args(args).output();
            if let Ok(o) = r { return Ok(Some(o)); }
        }
        _ => {}
    }
    script(path, args)
}
#[cfg(windows)]
async fn run_async(path: &std::path::Path, args: &[String]) -> std::io::Result<Option<std::process::Output>> {
    match sniff::decide(path) {
        sniff::ExecPlan::Program => {
            if let Ok(o) = tokio::process::Command::new(path).args(args).output().await { return Ok(Some(o)); }
        }
        _ => {}
    }
    use tokio::process::Command;
    match sniff::script_kind_by_ext(path) {
        sniff::ScriptKind::PowerShell => Ok(Some(Command::new("powershell.exe").arg("-File").arg(path).args(args).output().await?)),
        sniff::ScriptKind::Cmd => Ok(Some(Command::new("cmd.exe").arg("/C").arg(path).args(args).output().await?)),
    }
}
#[cfg(windows)]
fn script(path: &std::path::Path, args: &[String]) -> std::io::Result<Option<std::process::Output>> {
    match sniff::script_kind_by_ext(path) {
        sniff::ScriptKind::PowerShell => Ok(Some(std::process::Command::new("powershell.exe").arg("-File").arg(path).args(args).output()?)),
        sniff::ScriptKind::Cmd => Ok(Some(std::process::Command::new("cmd.exe").arg("/C").arg(path).args(args).output()?)),
    }
}
