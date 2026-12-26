//! 启动引导：配置/数据库存在性判定链决定 正常启动 or INIT。
//! 只有“真的不存在”才进 INIT；存在但访问不了（权限/网络/认证/语法错）-> 报错退出。
//!
//!   配置目录不存在                          -> 报错退出
//!   目录在, config.toml 不存在              -> INIT（完成：写 config.toml + 建表 + 建管理员）
//!   config.toml 语法错                      -> 报错退出
//!   SQLite: 上级目录不存在 -> 报错退出；文件不存在 -> INIT；打不开(权限) -> 报错退出
//!   MySQL:  服务连不上 -> 重试 3 次后报错退出；服务通但库不存在(1049) -> 报错退出；库在 -> 查管理员
//!   无管理员 -> INIT；有管理员 -> 正常启动
//! MySQL 上层库仅在 INIT 流程中创建（库+表+管理员+config.toml 一起落地）。

use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::config::{self, Config, StorageCfg};
use crate::storage::{Backend, Pool, Store};

const MYSQL_RETRY: usize = 3;

pub async fn run_server() -> anyhow::Result<()> {
    let dir = config::default_config_dir();
    if !dir.exists() {
        anyhow::bail!("config dir not found: {} (create it or set QXOIDC_CONFIG_DIR)", dir.display());
    }
    match config::probe(&dir)? {
        config::ConfigProbe::Present(cfg) => {
            let b = Backend::parse(&cfg.storage.backend)?;
            let pool = open_checked(&cfg, b).await?;
            let admins = pool.count_admins().await.unwrap_or(0);
            let it = Arc::new(RwLock::new(crate::crypto::random_token(24)));
            if admins == 0 {
                tracing::info!(target: "qxoidc", "init: no admin in db, inittoken={} (memory only, valid until process restart)", it.read().await);
            }
            serve(cfg, pool, Some(it)).await
        }
        config::ConfigProbe::Missing => {
            tracing::warn!(target: "qxoidc", "config.toml missing -> INIT mode");
            let it = Arc::new(RwLock::new(crate::crypto::random_token(24)));
            tracing::info!(target: "qxoidc", "init: server not initialized, inittoken={} (memory only, valid until process restart)", it.read().await);
            serve_init_only(dir.clone(), it).await
        }
    }
}

/// 正常启动路径：只认“已存在且可访问”的库；不存在一律报错（不建库/不建目录）
async fn open_checked(cfg: &Config, b: Backend) -> anyhow::Result<Pool> {
    match b {
        Backend::Sqlite => {
            let p = crate::storage::sqlite_path(&cfg.storage);
            if let Some(parent) = p.parent().filter(|s| !s.as_os_str().is_empty()) {
                if !parent.exists() {
                    anyhow::bail!("sqlite parent dir not found: {} (refuse to create outside INIT)", parent.display());
                }
            }
            if !p.exists() {
                anyhow::bail!("sqlite db not found: {} (auto-created only during INIT)", p.display());
            }
            let url = crate::storage::sqlite_url(&cfg.storage)?;
            // mode=rwc 会在缺失时建文件；这里文件已存在，连接失败即权限/损坏问题
            let pool = sqlx::SqlitePool::connect(&url).await
                .map_err(|e| anyhow::anyhow!("sqlite connect failed (permission?): {}", e))?;
            sqlx::query("SELECT COUNT(*) FROM sqlite_master").execute(&pool).await
                .map_err(|e| anyhow::anyhow!("sqlite db unreadable (permission or corrupted): {}", e))?;
            Ok(Pool::Sqlite(pool))
        }
        Backend::MySql => {
            let mut last = None;
            for i in 1..=MYSQL_RETRY {
                match sqlx::MySqlPool::connect(&crate::storage::mysql_url(&cfg.storage)).await {
                    Ok(pool) => {
                        let db = cfg.storage.database.clone().unwrap_or_else(|| "qxoidc".into());
                        let found: Option<String> = sqlx::query_scalar(
                            "SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = ?")
                            .bind(&db).fetch_optional(&pool).await.unwrap_or(None);
                        if found.is_none() {
                            anyhow::bail!("mysql database '{}' not found (auto-created only during INIT)", db);
                        }
                        return Ok(Pool::MySql(pool));
                    }
                    Err(e) => {
                        let m = e.to_string();
                        if m.contains("1049") || m.to_lowercase().contains("unknown database") {
                            anyhow::bail!("mysql database not found (auto-created only during INIT)");
                        }
                        last = Some(e);
                        if i < MYSQL_RETRY {
                            tracing::warn!(target:"qxoidc","mysql connect attempt {} failed, retrying: {}", i, m);
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            anyhow::bail!("mysql connect failed after {} attempts: {}", MYSQL_RETRY, last.map(|e| e.to_string()).unwrap_or_default())
        }
        Backend::Postgres => anyhow::bail!("postgres backend is reserved and not implemented"),
    }
}

fn sqlite_path(cfg: &StorageCfg) -> PathBuf {
    if let Some(u) = cfg.url.as_ref() {
        let s = u.trim_start_matches("sqlite://");
        return PathBuf::from(s.split('?').next().unwrap_or(s));
    }
    PathBuf::from(cfg.database.as_deref().unwrap_or("data/qxoidc.db"))
}

/// INIT 模式：仅监听 127.0.0.1:0，只开 /api/init*；端口写 <configdir>/init.port 供本机 CTL 发现
async fn serve_init_only(cfg_dir: PathBuf, it: Arc<RwLock<String>>) -> anyhow::Result<()> {
    use axum::routing::get;
    let router = axum::Router::new()
        .route("/api/init/status", get(crate::web::init_status_only))
        .route("/api/init", axum::routing::post(crate::web::init_handler))
        .with_state(crate::web::InitState { token: it, config_path: Some(cfg_dir.join("config.toml")) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let _ = std::fs::write(cfg_dir.join("init.port"), addr.to_string());
    tracing::info!(target: "qxoidc", "INIT mode listening on http://{} (port written to {})", addr, cfg_dir.join("init.port").display());
    axum::serve(listener, router.into_make_service()).await?;
    Ok(())
}

async fn serve(cfg: Config, pool: Pool, it: Option<Arc<RwLock<String>>>) -> anyhow::Result<()> {
    let listen = cfg.listen.address.clone();
    let tls = cfg.listen.tls.clone();
    let app = crate::web::router(pool, cfg, it).into_make_service();
    if let Some(t) = tls.as_ref() {
        use axum_server::tls_rustls::RustlsConfig;
        let rc = RustlsConfig::from_pem_file(&t.cert, &t.key).await?;
        tracing::info!(target: "qxoidc", "listening on https://{} (rustls)", listen);
        axum_server::bind_rustls(listen.parse()?, rc).serve(app).await?;
    } else {
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        tracing::info!(target: "qxoidc", "listening on http://{}", listen);
        axum::serve(listener, app).await?;
    }
    Ok(())
}
