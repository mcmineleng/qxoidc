//! qxoidc：单二进制 = OIDC 服务端 + 控制面(CTL)
//!   qxoidc --server              启动服务端
//!   qxoidc apply-policy [file]   应用策略到 DB（经私有 API）
//!   qxoidc gen-policy   [file]   从 DB 全量生成 SQL（不碰 policy.toml）
//!   qxoidc export-policy[file]   导出 DB 策略到 stdout/文件
//!   qxoidc init                  CTL 引导初始化
//!   qxoidc init-status           查看初始化状态/取 inittoken
//!
//! 日志：全部 -> stderr。stdout 只给机器可读输出（SQL / JSON）。

mod admin;
mod bootstrap;
mod cli;
mod config;
mod crypto;
mod error;
mod hooks;
mod oidc;
mod policy;
mod storage;
mod web;

use clap::{Parser, Subcommand};

include!(concat!(env!("OUT_DIR"), "/build_info.rs"));

const PKG_NAME: &str = env!("CARGO_PKG_NAME");
const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(name = "qxoidc", version = short_version(), about = "Self-hosted OIDC provider + CTL")]
struct Cli {
    /// 启动服务端（与子命令互斥）
    #[arg(long = "server")]
    server: bool,

    /// 打印构建信息（别名 built-info）
    #[arg(long = "build-info", alias = "built-info")]
    build_info: bool,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    ApplyPolicy(cli::ApplyPolicyArgs),
    GenPolicy(cli::GenPolicyArgs),
    ExportPolicy(cli::ExportPolicyArgs),
    Init(cli::InitArgs),
    InitStatus,
}

/// --version：程序名不随 argv0，格式 "name version (build_mode)"
fn short_version() -> String {
    let mode = if cfg!(debug_assertions) { "debug" } else { "release" };
    format!("{} {} ({})", PKG_NAME, PKG_VERSION, mode)
}

fn init_logging() {
    use tracing_subscriber::{fmt, EnvFilter};
    // 所有日志 -> stderr
    let _ = fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if cli.build_info {
        match build_info_line() {
            Some(line) => println!("{} {} ({})", PKG_NAME, PKG_VERSION, line),
            None => println!("{} {} (build-info disabled at compile time)", PKG_NAME, PKG_VERSION),
        }
        return;
    }

    if cli.server {
        init_logging();
        if let Err(e) = bootstrap::run_server().await {
            tracing::error!(target: "qxoidc", "fatal: {}", e);
            std::process::exit(1);
        }
        return;
    }

    match cli.cmd {
        Some(Cmd::ApplyPolicy(a)) => cli::apply_policy(a).await,
        Some(Cmd::GenPolicy(a)) => cli::gen_policy(a).await,
        Some(Cmd::ExportPolicy(a)) => cli::export_policy(a).await,
        Some(Cmd::Init(a)) => cli::init_cmd(a).await,
        Some(Cmd::InitStatus) => cli::init_status().await,
        None => {
            // 无子命令又没 --server -> help
            use clap::CommandFactory;
            Cli::command().print_help().ok();
            println!();
        }
    }
}
