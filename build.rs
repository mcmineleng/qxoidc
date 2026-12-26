//! build.rs 四职责：
//!   1. --version 取 Cargo 宏（运行期），这里不注入
//!   2. build-info：按 [build-info] 开关生成 build_info.rs
//!   3. 前端：动静都跑构建命令；[static].web 控内嵌、[static].zip 控打包（正交）
//!   4. 注入编译期常量（默认 storage_dir / config 路径等）
//!
//! 配置来源：仅 build-cfg.toml（仓库根，建议 gitignore）。
//!   **不再解析 Cargo.toml / package.metadata**。文件缺失 = 全默认。
//!
//! 约束：
//!   - 不读 SOURCE_DATE_EPOCH
//!   - 所有日志走 stderr（cargo:warning 天然到 stderr）
//!   - git 不可用/失败 -> commit=unknown，不中断构建

use std::path::{Path, PathBuf};
use std::process::Command;

const CFG_FILE: &str = "build-cfg.toml";

// ---------- 配置结构（与 build-cfg.toml 一一对应） ----------

#[derive(serde::Deserialize, Default)]
struct BuildCfg {
    r#static: Option<StaticCfg>,
    node: Option<NodeCfg>,
    build_info: Option<BuildInfoCfg>,
    default: Option<DefaultCfg>,
}

#[derive(serde::Deserialize, Default, Clone)]
struct StaticCfg {
    web: Option<bool>,
    zip: Option<bool>,
    zip_name: Option<String>,
    build_cmd: Option<String>,
    build_dir: Option<String>,
    dist_dir: Option<String>,
}

/// [node]：node / npm / auto_instdeps，全不写 = 全默认
#[derive(serde::Deserialize, Default, Clone)]
struct NodeCfg {
    node: Option<String>,
    npm: Option<String>,
    auto_instdeps: Option<bool>,
}

/// [build-info]：build-info = false 可整体关掉；否则逐字段开关
#[derive(serde::Deserialize, Default, Clone)]
struct BuildInfoCfg {
    build_info: Option<bool>,
    rustc_version: Option<bool>,
    rustc_commit: Option<bool>,
    rustc_built_time: Option<bool>,
    target: Option<bool>,
    built_time: Option<bool>,
    commit: Option<bool>,
}

#[derive(serde::Deserialize, Default)]
struct DefaultCfg {
    /// 唯一硬编码基准目录；config.toml 文件名固定，落在该目录下
    storage_dir: Option<String>,
}

/// 读 build-cfg.toml；缺失或解析失败 -> 全默认（解析失败给 warning）
fn load_cfg(base: &Path) -> BuildCfg {
    let p = base.join(CFG_FILE);
    let s = match std::fs::read_to_string(&p) {
        Ok(s) => s,
        Err(_) => return BuildCfg::default(),
    };
    match toml::from_str::<BuildCfg>(&s) {
        Ok(c) => c,
        Err(e) => {
            println!(
                "cargo:warning={} parse failed ({}), using defaults",
                CFG_FILE, e
            );
            BuildCfg::default()
        }
    }
}

// ---------- 小工具 ----------

// ---------- 占位符 / 环境变量展开 ----------
//   {{NAME}} -> 内置占位符，目前仅 NODE / NPM（取自 [node]）
//   ${NAME}  -> 环境变量；未设置则原样保留（不报错）
const PLACEHOLDER_DOC: &str = "placeholders: {{NODE}} {{NPM}}; ${NAME} reads env";

fn expand_str(input: &str, node: &str, npm: &str, bad: &mut Vec<String>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if i + 1 < input.len() && bytes[i] == b'{' && bytes[i + 1] == b'{' {
            if let Some(end) = input[i + 2..].find("}}") {
                let name = input[i + 2..i + 2 + end].trim().to_string();
                match name.as_str() {
                    "NODE" => out.push_str(node),
                    "NPM" => out.push_str(npm),
                    _ => { bad.push(name); out.push_str(&input[i..i + 2 + end + 2]); }
                }
                i += 2 + end + 2;
                continue;
            }
        }
        if i + 1 < input.len() && bytes[i] == b'$' && bytes[i + 1] == b'{' {
            if let Some(end) = input[i + 2..].find('}') {
                let name = input[i + 2..i + 2 + end].to_string();
                match std::env::var(&name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => out.push_str(&input[i..i + 2 + end + 1]),
                }
                i += 2 + end + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn expand_cmd(cmd: &str, node: &str, npm: &str) -> Result<Vec<String>, String> {
    let mut bad = Vec::new();
    let expanded = expand_str(cmd, node, npm, &mut bad);
    if !bad.is_empty() {
        return Err(format!("unknown placeholder {{{{{}}}}}; {}", bad.join("}}, {{"), PLACEHOLDER_DOC));
    }
    let parts: Vec<String> = expanded.split_whitespace().map(|x| x.to_string()).collect();
    if parts.is_empty() { return Err("build_cmd expanded to empty".into()); }
    Ok(parts)
}

/// 在 PATH 里查找可执行文件（纯查找，不起进程）
///
/// 含路径分隔符的名字（如 `./pnpm`、`C:\\x\\pnpm.cmd`）直接按路径判定，
/// 不做 PATH 搜索；裸名字逐个 PATH 条目拼路径试 `is_file`。
/// Windows 上额外按 PATHEXT 补齐后缀。
///
/// 设计决定：找到后就地 execve，不做任何兜底重试。
/// 特别是不做「Exec format error → `node <script>` 重试」：npm 装的 pnpm 12
/// 在构建脚本被拦截时会留下纯文本占位 wrapper（无 shebang），execve 必然
/// ENOEXEC；这是环境装错，应该由使用者修环境（换 PNPM_HOME 的原生 binary
/// 或 `npm i -g pnpm --foreground-scripts`），而不是让构建脚本悄悄换一种
/// 方式把它跑起来——那样会掩盖问题并让不同机器的行为不一致。
/// spawn 失败时报错原文 + 上方打印的 PATH 已足够定位。
fn which_ok(prog: &str) -> bool {
    if prog.contains('/') || prog.contains('\\') {
        return std::path::Path::new(prog).is_file();
    }
    let Ok(path) = std::env::var("PATH") else {
        return false;
    };
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".into())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in path.split(if cfg!(windows) { ';' } else { ':' }) {
        if dir.is_empty() {
            continue;
        }
        let base = std::path::Path::new(dir).join(prog);
        for e in &exts {
            if base.with_extension(e.trim_start_matches('.')).is_file() {
                return true;
            }
        }
    }
    false
}

/// 找不到工具时把 PATH 原样打出来，方便对照排查
fn dump_path_why(what: &str, prog: &str) {
    let raw = std::env::var("PATH").unwrap_or_else(|_| "<PATH 未设置>".into());
    println!("cargo:warning={} `{}` not found in PATH", what, prog);
    println!("cargo:warning=PATH={}", raw);
    if cfg!(windows) {
        if let Ok(pe) = std::env::var("PATHEXT") {
            println!("cargo:warning=PATHEXT={}", pe);
        }
    }
}

fn run_cmd(prog: &str, args: &[&str], cwd: &std::path::Path) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;
    use std::thread;

    let mut child = Command::new(prog)
        .args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn `{}`: {}", prog, e))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    // 逐行转发，每行加 cargo:warning= 前缀。
    // 用独立线程读管道，避免子进程写满管道缓冲区后死锁。
    let prefix_out = format!("{} {}", prog, args.join(" "));
    let t_out = thread::spawn(move || -> String {
        let Some(s) = stdout else { return String::new(); };
        let mut n = 0usize;
        for line in BufReader::new(s).lines().map_while(Result::ok) {
            n += 1;
            println!("cargo:warning={}", line);
        }
        format!("{}", n)
    });
    let t_err = thread::spawn(move || -> String {
        let Some(mut s) = stderr else { return String::new(); };
        let mut buf = String::new();
        let _ = s.read_to_string(&mut buf);
        buf
    });

    let status = child
        .wait()
        .map_err(|e| format!("failed to wait on `{}`: {}", prog, e))?;
    match t_out.join() {
        Ok(n) => println!("cargo:warning=[{}] stdout {} 行", prefix_out, n),
        Err(_) => println!("cargo:warning=[{}] stdout 读取线程异常", prefix_out),
    }
    let err_buf = t_err.join().unwrap_or_default();

    if !status.success() {
        // stderr 也逐行加前缀打一遍，保证失败现场完整可见
        for line in err_buf.lines().filter(|l| !l.is_empty()) {
            println!("cargo:warning=[stderr] {}", line);
        }
        return Err(format!(
            "`{}` failed: exit {}",
            prefix_out,
            status
        ));
    }
    Ok(())
}

fn git_out(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn is_repo() -> bool {
    git_out(&["rev-parse", "--is-inside-work-tree"])
        .map(|s| s == "true")
        .unwrap_or(false)
}

// ---------- build-info ----------

/// 生成 build_info.rs。配置来自 build-cfg.toml 的 [build-info]
fn emit_build_info(cfg: Option<&BuildInfoCfg>) {
    let c = match cfg {
        Some(c) => c,
        None => {
            // 整段不写 = 全开
            emit_build_info_full(&BuildInfoCfg::default());
            return;
        }
    };

    // 总开关：build-info = false -> 整个关掉
    if c.build_info == Some(false) {
        println!("cargo:rustc-cfg=BUILD_INFO_DISABLED");
        std::fs::write(
            PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("build_info.rs"),
            r#"pub const BUILD_INFO_ENABLED: bool = false;
pub fn build_info_line() -> Option<&'static str> { None }
"#,
        )
        .unwrap();
        return;
    }

    emit_build_info_full(c);
}

fn emit_build_info_full(c: &BuildInfoCfg) {
    let flag = |v: Option<bool>| v.unwrap_or(true); // 不写 = 开

    let build_mode = if cfg!(debug_assertions) { "debug" } else { "release" };
    let rustc_v = if flag(c.rustc_version) {
        Command::new("rustc").arg("--version").output().ok().and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            s.split_whitespace().nth(1).map(|x| x.to_string())
        })
    } else {
        None
    };
    let verbose = if flag(c.rustc_commit) || flag(c.rustc_built_time) {
        Command::new("rustc")
            .arg("--version")
            .arg("--verbose")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
    } else {
        None
    };
    let rustc_commit = flag(c.rustc_commit).then(|| {
        verbose.as_ref().and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("commit-hash:"))
                .map(|l| l.trim_start_matches("commit-hash:").trim().to_string())
        })
    }).flatten();
    let rustc_bt = flag(c.rustc_built_time).then(|| {
        verbose.as_ref().and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("build-date:"))
                .map(|l| l.trim_start_matches("build-date:").trim().to_string())
        })
    }).flatten();
    let target = if flag(c.target) { std::env::var("TARGET").ok() } else { None };
    let built_time = if flag(c.built_time) {
        Some(chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string())
    } else {
        None
    };
    let commit = if flag(c.commit) {
        if is_repo() {
            let hash = git_out(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into());
            let dirty = git_out(&["status", "--porcelain"])
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            Some(if dirty { format!("{}[dirty]", hash) } else { hash })
        } else {
            Some("unknown".to_string())
        }
    } else {
        None
    };

    let mut parts = vec![format!("build_mode={}", build_mode)];
    if let Some(v) = rustc_v { parts.push(format!("rustc_version={}", v)); }
    if let Some(v) = rustc_commit { parts.push(format!("rustc_commit={}", v)); }
    if let Some(v) = rustc_bt { parts.push(format!("rustc_built_time={}", v)); }
    if let Some(v) = target { parts.push(format!("target={}", v)); }
    if let Some(v) = built_time { parts.push(format!("built_time={}", v)); }
    if let Some(v) = commit { parts.push(format!("commit={}", v)); }
    let line = parts.join(",");
    let quoted = line.replace('\\', "\\\\").replace('"', "\\\"");

    std::fs::write(
        PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("build_info.rs"),
        format!(
            r#"pub const BUILD_INFO_ENABLED: bool = true;
pub const BUILD_INFO_LINE: &str = "{}";
pub fn build_info_line() -> Option<&'static str> {{ Some(BUILD_INFO_LINE) }}
"#,
            quoted
        ),
    )
    .unwrap();
}

// ---------- 前端 ----------

/// 前端：动静都构建。web=内嵌；zip=打包。二者正交。
fn handle_frontend(base: &Path, s: Option<&StaticCfg>, n: Option<&NodeCfg>) {
    let s = s.cloned().unwrap_or_default();
    let web = s.web.unwrap_or(false);
    let do_zip = s.zip.unwrap_or(false);
    let build_dir = s.build_dir.clone().unwrap_or_else(|| "web".into());
    let dist_dir = s.dist_dir.clone().unwrap_or_else(|| "dist".into());
    let cmd = s.build_cmd.clone().unwrap_or_else(|| "{{NPM}} run build".into());
    let web_dir = base.join(&build_dir);
    let dist = web_dir.join(&dist_dir);

    let n = n.cloned().unwrap_or_default();
    let node = n.node.clone().unwrap_or_else(|| "node".into());
    let npm = n.npm.clone().unwrap_or_else(|| "npm".into());
    let auto_inst = n.auto_instdeps.unwrap_or(true);
    let cmd_parts = match expand_cmd(&cmd, &node, &npm) {
        Ok(p) => p,
        Err(e) => panic!("[static] build_cmd invalid: {} ({})", e, PLACEHOLDER_DOC),
    };
    println!("cargo:warning=build_cmd: {}", cmd_parts.join(" "));

    // 只在前端工程存在时才构建（便于纯服务端 CI 场景）
    if web_dir.join("package.json").exists() {
        println!("cargo:rerun-if-changed={}/src", build_dir);
        println!("cargo:rerun-if-changed={}/package.json", build_dir);
        println!("cargo:rerun-if-changed={}/vite.config.ts", build_dir);

        if !which_ok(&node) {
            dump_path_why("node executable", &node);
            panic!(
                "node executable `{}` not found in PATH; install Node.js or set [node] node in {} \
                 (PATH 已打印到上方 cargo:warning，注意 build script 不继承 alias/函数，只看 PATH)",
                node, CFG_FILE
            );
        }
        if !which_ok(&npm) {
            dump_path_why("package manager", &npm);
            panic!(
                "package manager `{}` not found in PATH; install it or set [node] npm in {} \
                 (PATH 已打印到上方 cargo:warning，注意 build script 不继承 alias/函数，只看 PATH)",
                npm, CFG_FILE
            );
        }

        if auto_inst && !web_dir.join("node_modules").exists() {
            println!("cargo:warning=web/node_modules not found, running `{} install`", npm);
            if let Err(e) = run_cmd(&npm, &["install"], &web_dir) {
                panic!("auto_instdeps failed: {}", e);
            }
        }

        let prog = cmd_parts[0].clone();
        let args: Vec<&str> = cmd_parts[1..].iter().map(|x| x.as_str()).collect();
        if let Err(e) = run_cmd(&prog, &args, &web_dir) {
            panic!("{}", e);
        }
    } else {
        println!("cargo:warning={}/package.json not found, skip front-end build", build_dir);
    }

    if do_zip && dist.exists() {
        let zip_name = s.zip_name.clone().unwrap_or_else(|| "webui.zip".into());
        let target =
            PathBuf::from(std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".into()))
                .join(&zip_name);
        match zip_dir(&dist, &target) {
            Ok(()) => println!("cargo:warning=packed webui zip: {}", target.display()),
            Err(e) => panic!("zip webui failed: {}", e),
        }
    }

    if web {
        if dist.exists() {
            println!("cargo:rerun-if-changed={}", dist.display());
        } else {
            println!("cargo:warning=static.web=true but dist missing: {}", dist.display());
        }
    }
}

/// 打包 webui.zip：fork/exec 外部命令，不引入 zip 依赖。跨平台策略：
///   1) 优先 `zip -rq`（Unix 常见；Windows 上若装了 zip.exe/WSL 也能用）
///   2) 回退 `tar -a -c -f <target> .`（Win10+ 自带 bsdtar，支持 -a 按扩展名推断 zip）
///   3) 最后兜底 `tar -czf` 产出 .tar.gz 并提示格式变了
/// 全部失败才中断构建。
fn zip_dir(src: &Path, target: &Path) -> Result<(), String> {
    if target.exists() {
        std::fs::remove_file(target).map_err(|e| format!("remove old zip: {}", e))?;
    }

    if let Ok(status) = Command::new("zip").arg("-rq").arg(target).arg(".").current_dir(src).status() {
        if status.success() {
            return Ok(());
        }
        println!("cargo:warning=`zip` exited with {}, trying tar fallback", status);
    }

    if let Ok(status) = Command::new("tar").arg("-a").arg("-c").arg("-f").arg(target).arg(".").current_dir(src).status() {
        if status.success() {
            return Ok(());
        }
        println!("cargo:warning=`tar -a` exited with {}, trying gzip tar fallback", status);
    }

    let tgz = target.with_extension("tar.gz");
    if let Ok(status) = Command::new("tar").arg("-czf").arg(&tgz).arg(".").current_dir(src).status() {
        if status.success() {
            println!("cargo:warning=packed as {} (zip/tar -a unavailable)", tgz.display());
            return Ok(());
        }
        return Err(format!(
            "all packers failed: zip / tar -a / tar -czf (last exited with {})",
            status
        ));
    }

    Err("no usable packer: need `zip` or `tar` on PATH（Windows 10+ 自带 tar）".into())
}

// ---------- 入口 ----------

fn main() {
    let base = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", CFG_FILE);
    println!("cargo:rerun-if-changed=web/package.json");
    println!("cargo:rerun-if-changed=web/vite.config.ts");
    println!("cargo:rerun-if-changed=web/src");

    let cfg = load_cfg(&base);

    emit_build_info(cfg.build_info.as_ref());
    handle_frontend(&base, cfg.r#static.as_ref(), cfg.node.as_ref());

    let d = cfg.default.unwrap_or_default();
    println!(
        "cargo:rustc-env=QXOIDC_DEFAULT_STORAGE_DIR={}",
        d.storage_dir.unwrap_or_else(|| "data/storage".into())
    );
}
