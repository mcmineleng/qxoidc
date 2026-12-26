//! config.toml 只放运行机制（监听/存储/钩子/头像），不含任何策略。
//!
//! 路径铁律：storage_dir 是唯一基准，一切相对路径都基于它。
//!   - config.toml 文件名硬编码，位置固定为 <storage_dir>/config.toml
//!   - SQLite 默认 <storage_dir>/qxoidc.db；头像默认 <storage_dir>/avatar
//!   - QXOIDC_CONFIG_DIR 可整体覆盖基准目录（等价于覆盖 storage_dir）
//! 判定：基准目录不存在=报错退出；目录在但 config.toml 不存在=INIT

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub(crate) const CONFIG_FILE: &str = "config.toml";

/// 唯一基准目录：QXOIDC_CONFIG_DIR > 编译期硬编码 QXOIDC_DEFAULT_STORAGE_DIR
pub fn default_storage_dir() -> PathBuf {
    if let Ok(p) = std::env::var("QXOIDC_CONFIG_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p.trim());
        }
    }
    PathBuf::from(env!("QXOIDC_DEFAULT_STORAGE_DIR"))
}

/// config.toml 的固定文件名（不提供配置键改名）
pub fn config_file_name() -> &'static str {
    CONFIG_FILE
}

/// config.toml 绝对路径 = <基准目录>/config.toml
pub fn config_file_path() -> PathBuf {
    default_storage_dir().join(CONFIG_FILE)
}

/// 兼容旧命名：现在等同于基准目录（storage_dir）
pub fn default_config_dir() -> PathBuf {
    default_storage_dir()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub listen: ListenCfg,
    pub storage: StorageCfg,
    #[serde(default)]
    pub r#static: StaticServeCfg,
    #[serde(default)]
    pub hooks: HooksCfg,
    #[serde(default)]
    pub avatar: AvatarCfg,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ListenCfg {
    pub address: String,
    #[serde(default)]
    pub tls: Option<TlsCfg>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TlsCfg {
    pub cert: String,
    pub key: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StorageCfg {
    /// "sqlite" | "mysql"
    pub backend: String,
    /// sqlite: 文件路径；mysql: 连接串或由 host/port/db 组成
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// 头像目录（相对 storage_dir 或绝对），默认 <storage_dir>/avatar
    #[serde(default)]
    pub avatar_dir: Option<String>,
    /// 基础存储目录（sqlite 相对路径/avatar 相对路径的根）
    #[serde(default)]
    pub storage_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct StaticServeCfg {
    /// 运行时是否内嵌前端优先（静态=true 用内嵌；false 磁盘 dist）
    #[serde(default)]
    pub embedded: Option<bool>,
    #[serde(default)]
    pub dist_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct HooksCfg {
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub dir_from_base: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AvatarCfg {
    #[serde(default = "default_max_avatar")]
    pub max_bytes: usize,
    #[serde(default = "default_avatar_fmts")]
    pub allow_formats: Vec<String>,
}
impl Default for AvatarCfg {
    fn default() -> Self {
        Self { max_bytes: default_max_avatar(), allow_formats: default_avatar_fmts() }
    }
}
fn default_max_avatar() -> usize { 2 * 1024 * 1024 }
fn default_avatar_fmts() -> Vec<String> {
    vec!["jpg".into(), "jpeg".into(), "png".into(), "webp".into()]
}

#[derive(Debug)]
pub enum ConfigProbe {
    /// config.toml 存在，可解析
    Present(Config),
    /// 目录在但 config.toml 不存在 -> INIT
    Missing,
}

/// 探测配置目录与文件。目录不存在 -> Err(报错退出)
pub fn probe() -> anyhow::Result<ConfigProbe> {
    let dir = default_storage_dir();
    if !dir.exists() {
        anyhow::bail!("storage dir not found: {} (create it or set QXOIDC_CONFIG_DIR)", dir.display());
    }
    let file = dir.join(CONFIG_FILE);
    if !file.exists() {
        return Ok(ConfigProbe::Missing);
    }
    let raw = std::fs::read_to_string(&file)?;
    let cfg: Config = toml::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("config.toml parse failed: {}", e))?;
    Ok(ConfigProbe::Present(cfg))
}

/// INIT：把 config.toml 写到 <dir>/config.toml（dir 即 storage_dir 基准目录）
pub fn write_initial_config(dir: &Path, cfg: &Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let s = toml::to_string_pretty(cfg)?;
    std::fs::write(dir.join(CONFIG_FILE), s)?;
    Ok(())
}

/// 解析头像目录：绝对直接用；相对则拼在 storage_dir 下
pub fn resolve_avatar_dir(cfg: &Config) -> PathBuf {
    let base = storage_dir(&cfg.storage);
    match cfg.storage.avatar_dir.as_ref() {
        Some(p) => {
            let pb = PathBuf::from(p);
            if pb.is_absolute() { pb } else { base.join(pb) }
        }
        None => base.join("avatar"),
    }
}

/// 钩子目录（供 oidc 等模块使用）
pub fn hooks_dir() -> Option<String> {
    Config::load_ok().and_then(|c| {
        c.hooks.dir.clone().or_else(|| {
            c.hooks
                .dir_from_base
                .as_ref()
                .map(|b| storage_dir(&c.storage).join(b).to_string_lossy().into())
        })
    })
}

impl Config {
    pub fn load_ok() -> Option<Config> {
        let dir = config_dir_path();
        match probe() { Ok(ConfigProbe::Present(c)) => Some(c), _ => None }
    }
}

/// 当前配置目录（QXOIDC_CONFIG_DIR > 编译期硬编码）
pub fn config_dir_path() -> PathBuf {
    default_storage_dir()
}

/// storage_dir：配置里的 storage.storage_dir 相对则拼在基准目录上；缺省=基准目录
pub fn storage_dir(cfg: &StorageCfg) -> PathBuf {
    match cfg.storage_dir.as_ref() {
        Some(p) => {
            let pb = PathBuf::from(p);
            if pb.is_absolute() { pb } else { default_storage_dir().join(pb) }
        }
        None => default_storage_dir(),
    }
}

impl Config {
    /// INIT 流程：把初始配置写成 toml 文件（config.toml 与库一起落地）
    pub fn write_to(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let body = toml::to_string_pretty(self)?;
        std::fs::write(path, body)?;
        Ok(())
    }
}
