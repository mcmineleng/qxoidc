//! build.rs 四职责：
//!   1. --version 取 Cargo 宏（运行期），这里不注入
//!   2. build-info：按 [package.metadata] build-info 开关生成 build_info.rs
//!   3. 前端：动静都跑构建命令；[static].web 控内嵌、[static].zip 控打包（正交）
//!   4. 注入编译期常量（默认 storage_dir / config 路径等）
//!
//! 约束：
//!   - 不读 SOURCE_DATE_EPOCH
//!   - 所有日志走 stderr（cargo:warning 天然到 stderr）
//!   - git 不可用/失败 -> commit=unknown，不中断构建

use std::path::PathBuf;
use std::process::Command;

#[derive(serde::Deserialize, Default)]
struct StaticCfg {
    web: Option<bool>,
    zip: Option<bool>,
    zip_name: Option<String>,
    build_cmd: Option<String>,
    build_dir: Option<String>,
    dist_dir: Option<String>,
}

#[derive(serde::Deserialize, Default)]
struct BuildConfigFile {
    r#static: Option<StaticCfg>,
    default: Option<DefaultCfg>,
}

#[derive(serde::Deserialize, Default)]
struct DefaultCfg {
    storage_dir: Option<String>,
    config_dir: Option<String>,
}

/// [package.metadata.node] 配置（全都不写 = 全默认）
#[derive(serde::Deserialize, Default)]
struct NodeMeta {
    node: Option<String>,
    npm: Option<String>,
    auto_instdeps: Option<bool>,
}

/// 把 `npm run build` 里的 npm 换成配置的包管理器（pnpm/yarn/...）
fn resolve_cmd(cmd: &str, npm: &str) -> String {
    let mut parts = cmd.split_whitespace();
    match parts.next() {
        Some("npm") => std::iter::once(npm)
            .chain(parts)
            .collect::<Vec<_>>()
            .join(" "),
        _ => cmd.to_string(),
    }
}

/// 检查某个可执行文件能否在 PATH 上找到（Unix: which；Windows: where + PATHEXT）
fn which_ok(prog: &str) -> bool {
    Command::new(prog)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_cmd(prog: &str, args: &[&str], cwd: &std::path::Path) -> Result<(), String> {
    let out = Command::new(prog)
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("failed to spawn `{}`: {}", prog, e))?;
    if !out.status.success() {
        return Err(format!(
            "`{} {}` failed: {}",
            prog,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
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

/// 生成 build_info.rs。base_dir = CARGO_MANIFEST_DIR
fn emit_build_info(base: &std::path::Path) {
    let manifest: toml::Value = std::fs::read_to_string(base.join("Cargo.toml"))
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(toml::Value::Table(Default::default()));

    // 总开关：package.metadata.build-info = false -> 整个关掉
    let pkg_meta = manifest.get("package").and_then(|p| p.get("metadata"));
    let master_off = pkg_meta
        .and_then(|m| m.get("build-info"))
        .and_then(|v| v.as_bool())
        .map(|b| !b)
        .unwrap_or(false); // 不写 = 默认开

    if master_off {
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

    // 字段级开关：不写表 = 全 true
    let tbl = pkg_meta.and_then(|m| m.get("build-info")).and_then(|v| v.as_table());
    let flag = |k: &str| -> bool {
        tbl.and_then(|t| t.get(k)).and_then(|v| v.as_bool()).unwrap_or(true)
    };
    // 未知 key 警告但不中断
    if let Some(t) = tbl {
        const KNOWN: &[&str] = &[
            "rustc_version",
            "rustc_commit",
            "rustc_built_time",
            "target",
            "built_time",
            "commit",
        ];
        for k in t.keys() {
            if !KNOWN.contains(&k.as_str()) {
                println!("cargo:warning=unknown key `{}` under [package.metadata.build-info]", k);
            }
        }
    }

    let build_mode = if cfg!(debug_assertions) { "debug" } else { "release" };
    let rustc_v = if flag("rustc_version") {
        Command::new("rustc").arg("--version").output().ok().and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            s.split_whitespace().nth(1).map(|x| x.to_string())
        })
    } else {
        None
    };
    let rustc_commit = if flag("rustc_commit") {
        Command::new("rustc").arg("--version").arg("--verbose").output().ok().and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find(|l| l.starts_with("commit-hash:"))
                .map(|l| l.trim_start_matches("commit-hash:").trim().to_string())
        })
    } else {
        None
    };
    let rustc_bt = if flag("rustc_built_time") {
        Command::new("rustc").arg("--version").arg("--verbose").output().ok().and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find(|l| l.starts_with("build-date:"))
                .map(|l| l.trim_start_matches("build-date:").trim().to_string())
        })
    } else {
        None
    };
    let target = if flag("target") {
        std::env::var("TARGET").ok()
    } else {
        None
    };
    let built_time = if flag("built_time") {
        Some(chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string())
    } else {
        None
    };
    let commit = if flag("commit") {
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

/// 前端：动静都构建。web=内嵌；zip=打包。二者正交。
fn handle_frontend(base: &std::path::Path) {
    let cfg_path = base.join("build-config.toml");
    let cfg: BuildConfigFile = std::fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default();
    let s = cfg.r#static.unwrap_or_default();
    let web = s.web.unwrap_or(false);
    let do_zip = s.zip.unwrap_or(false);
    let build_dir = s.build_dir.clone().unwrap_or_else(|| "web".into());
    let dist_dir = s.dist_dir.clone().unwrap_or_else(|| "dist".into());
    let cmd = s
        .build_cmd
        .clone()
        .unwrap_or_else(|| "npm run build".into());
    let web_dir = base.join(&build_dir);
    let dist = web_dir.join(&dist_dir);

    // [package.metadata.node]：node / npm / auto_instdeps，全不写 = 全默认
    let manifest: toml::Value = std::fs::read_to_string(base.join("Cargo.toml"))
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(toml::Value::Table(Default::default()));
    let nm: NodeMeta = manifest
        .get("package")
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("node"))
        .and_then(|v| v.clone().try_into().ok())
        .unwrap_or_default();
    let node = nm.node.clone().unwrap_or_else(|| "node".into());
    let npm = nm.npm.clone().unwrap_or_else(|| "npm".into());
    let auto_inst = nm.auto_instdeps.unwrap_or(true);
    let build_cmd = resolve_cmd(&cmd, &npm);

    // 只在前端工程存在时才构建（便于纯服务端 CI 场景）
    if web_dir.join("package.json").exists() {
        println!("cargo:rerun-if-changed={}/src", build_dir);
        println!("cargo:rerun-if-changed={}/package.json", build_dir);
        println!("cargo:rerun-if-changed={}/vite.config.ts", build_dir);

        // 工具链自检：缺 node 或包管理器直接报错，提示怎么配
        if !which_ok(&node) {
            panic!(
                "node executable `{}` not found in PATH; install Node.js or set [package.metadata.node] node",
                node
            );
        }
        if !which_ok(&npm) {
            panic!(
                "package manager `{}` not found in PATH; install it or set [package.metadata.node] npm",
                npm
            );
        }

        // 依赖安装：auto_instdeps = true（默认）时，node_modules 不存在就自动装
        if auto_inst && !web_dir.join("node_modules").exists() {
            println!(
                "cargo:warning=web/node_modules not found, running `{} install`",
                npm
            );
            match run_cmd(&npm, &["install"], &web_dir) {
                Ok(()) => {}
                Err(e) => panic!("auto_instdeps failed: {}", e),
            }
        }

        // 构建：build_cmd 已由 resolve_cmd 把前导 npm 换成配置的包管理器
        let mut parts = build_cmd.split_whitespace();
        let prog = parts.next().unwrap_or(&npm).to_string();
        let args: Vec<&str> = parts.collect();
        match run_cmd(&prog, &args, &web_dir) {
            Ok(()) => {}
            Err(e) => panic!("{}", e),
        }
    } else {
        println!("cargo:warning=web/package.json not found, skip front-end build");
    }

    if do_zip && dist.exists() {
        let zip_name = s.zip_name.clone().unwrap_or_else(|| "webui.zip".into());
        let target = PathBuf::from(std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".into()))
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
///   2) 回退 `tar -a -c -f <target> .`（Win10+ 自带 bsdtar，支持 -a 按扩展名推断 zip；
///      Unix 上 GNU tar 无 -a 时会失败，再落到 `tar -czf` 产出 .tar.gz 并改名提示）
/// 全部失败才构建中断。
fn zip_dir(src: &std::path::Path, target: &std::path::Path) -> Result<(), String> {
    if target.exists() {
        std::fs::remove_file(target).map_err(|e| format!("remove old zip: {}", e))?;
    }

    // 1) 优先 zip
    if let Ok(status) = Command::new("zip").arg("-rq").arg(target).arg(".").current_dir(src).status() {
        if status.success() {
            return Ok(());
        }
        println!("cargo:warning=`zip` exited with {}, trying tar fallback", status);
    }

    // 2) 回退 tar（Win10+ 自带 bsdtar；-a 按 .zip 扩展名自动选 zip 格式）
    if let Ok(status) = Command::new("tar").arg("-a").arg("-c").arg("-f").arg(target).arg(".").current_dir(src).status() {
        if status.success() {
            return Ok(());
        }
        println!("cargo:warning=`tar -a` exited with {}, trying gzip tar fallback", status);
    }

    // 3) 最后兜底：产出 .tar.gz（GNU tar）。改个名让用户知道格式变了
    let tgz = target.with_extension("tar.gz");
    if let Ok(status) = Command::new("tar").arg("-czf").arg(&tgz).arg(".").current_dir(src).status() {
        if status.success() {
            println!(
                "cargo:warning=packed as {} (zip/tar -a unavailable)",
                tgz.display()
            );
            return Ok(());
        }
        return Err(format!(
            "all packers failed: zip / tar -a / tar -czf (last exited with {})",
            status
        ));
    }

    Err("no usable packer: need `zip` or `tar` on PATH（Windows 10+ 自带 tar）".into())
}

fn main() {
    let base = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build-config.toml");
    println!("cargo:rerun-if-changed=Cargo.toml");

    emit_build_info(&base);
    handle_frontend(&base);

    // 编译期常量：默认路径
    let cfg = std::fs::read_to_string(base.join("build-config.toml"))
        .ok()
        .and_then(|s| toml::from_str::<BuildConfigFile>(s.as_str()).ok())
        .unwrap_or_default();
    let d = cfg.default.unwrap_or_default();
    let storage_dir = d.storage_dir.unwrap_or_else(|| "data/storage".into());
    let config_dir = d
        .config_dir
        .unwrap_or_else(|| "/etc/qxoidc".into());
    println!("cargo:rustc-env=QXOIDC_DEFAULT_STORAGE_DIR={}", storage_dir);
    println!("cargo:rustc-env=QXOIDC_DEFAULT_CONFIG_DIR={}", config_dir);
}
