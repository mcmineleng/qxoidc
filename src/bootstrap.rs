//! 启动引导：配置/数据库存在性判定链决定 正常启动 or INIT。
//! 只有“真的不存在”才进 INIT；存在但访问不了 -> 报错退出。

use std::sync::Arc;
use tokio::sync::RwLock;
use crate::config::{self, ConfigProbe};
use crate::storage::{Backend, Pool, Store};

pub async fn run_server() -> anyhow::Result<()> {
    let dir = config::default_config_dir();
    if !dir.exists() {
        anyhow::bail!("config dir not found: {} (create it or set QXOIDC_CONFIG_DIR)", dir.display());
    }
    let probe = config::probe(&dir)?;
    let (cfg, pool, backend, need_init) = match probe {
        ConfigProbe::Present(c) => {
            let b = Backend::parse(&c.storage.backend)?;
            let (pool, be) = open_or_init_db(&c, b).await?;
            let need = pool.count_admins().await? == 0;
            (c, pool, be, need)
        }
        ConfigProbe::Missing => {
            tracing::warn!(target:"qxoidc", "config.toml missing -> INIT mode");
            let token = crate::crypto::random_token(24);
            tracing::info!(target:"qxoidc", "init: server not initialized, inittoken={} (valid for this process lifetime, memory only)", token);
            let it: Arc<RwLock<String>> = Arc::new(RwLock::new(token));
            serve_init_only(it).await?;
            return Ok(());
        }
    };
    let init_token: Arc<RwLock<String>> = Arc::new(RwLock::new(crate::crypto::random_token(24)));
    if need_init { tracing::info!(target:"qxoidc", "init: no admin in db, inittoken={}", init_token.read().await); }
    tracing::info!(target:"qxoidc", "storage backend = {}", backend.as_str());
    serve(Some((cfg, pool)), init_token).await
}

async fn open_or_init_db(cfg: &crate::config::Config, b: Backend) -> anyhow::Result<(Pool, Backend)> {
    Ok(Pool::connect(&cfg.storage, b).await?)
}

async fn serve_init_only(it: Arc<RwLock<String>>) -> anyhow::Result<()> {
    use axum::Router;
    let router = Router::new()
        .route("/api/init/status", axum::routing::get(init_status_only))
        .route("/api/init", axum::routing::post(crate::web::init_handler))
        .with_state(it);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    tracing::info!(target:"qxoidc", "INIT mode listening on {}", listener.local_addr()?);
    axum::serve(listener, router).await?;
    Ok(())
}

async fn serve(state: Option<(crate::config::Config, Pool)>, it: Arc<RwLock<String>>) -> anyhow::Result<()> {
    use axum::Router;
    let listen = state.as_ref().map(|(c,_)| c.listen.address.clone()).unwrap_or_else(|| "127.0.0.1:8080".into());
    let router: Router = match state {
        Some((cfg, pool)) => crate::web::router(pool, cfg, Some(it)),
        None => {
            // INIT 模式：仅 /api/init*
            Router::new().route("/api/init/status", axum::routing::get(init_status_only))
                .route("/api/init", axum::routing::post(crate::web::init_handler))
                .with_state(it)
        }
    };
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(target:"qxoidc", "listening on {}", listen);
    axum::serve(listener, router).await?;
    Ok(())
}

async fn init_status_only(it: axum::extract::State<Arc<RwLock<String>>>) -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({"initialized":false,"inittoken": it.read().await.clone()}))
}
