//! HTTP 服务：标准 OIDC 端点 + 私有 REST API(/api) + 前端静态资源。
//! 私有 API：非标准、不进发现文档，供第三方自写前端；错误只回点分 code。

mod session;
mod api;

use std::sync::Arc;
use axum::Router;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use tower_http::services::{ServeDir, ServeFile};
use tokio::sync::RwLock;

use crate::config::Config;

#[derive(Clone)]
pub struct AppState {
    pub store: crate::storage::Pool,
    pub cfg: Config,
    pub init_token: Option<Arc<RwLock<String>>>,
}

/// INIT 模式（无 config.toml）最小路由器用的 State
#[derive(Clone)]
pub struct InitState {
    pub token: Arc<RwLock<String>>,
    pub config_path: Option<std::path::PathBuf>,
}

pub async fn init_status_only(St(it): St<InitState>) -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({"initialized": false, "inittoken": it.token.read().await.clone()}))
}

pub async fn init_handler(St(it): St<InitState>, axum::Json(b): axum::Json<api::InitBody>) -> Response {
    match api::init_post_initmode(&it.token, it.config_path.as_deref(), b).await {
        Ok(r) => r.into_response(),
        Err(e) => e.into_response(),
    }
}

// ---- InitState 提取器（INIT 模式最小路由器） ----
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
pub struct St(pub InitState);
#[axum::async_trait]
impl FromRequestParts<InitState> for St {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(_: &mut Parts, st: &InitState) -> Result<Self, Self::Rejection> {
        Ok(St(st.clone()))
    }
}

pub fn router(store: crate::storage::Pool, cfg: Config, init_token: Option<Arc<RwLock<String>>>) -> Router {
    let st = AppState { store, cfg: cfg.clone(), init_token };
    let issuer = {
        let scheme = cfg.listen.tls.as_ref().map(|_| "https").unwrap_or("http");
        let host = cfg.listen.address.replace("0.0.0.0", "127.0.0.1");
        format!("{}://{}", scheme, host)
    };
    let dist = cfg.r#static.dist_dir.clone().unwrap_or_else(|| "web/dist".into());
    let avatar_limit = cfg.avatar.max_bytes as usize;

    let api_router: Router<()> = api::router(st.clone()).with_state(st.clone());

    let mut r = Router::new()
        .merge(crate::oidc::router(st.store.clone(), issuer, crate::config::storage_dir(&cfg.storage).to_string_lossy().into(), cfg.hooks.dir.clone()))
        .nest("/api", api_router)
        .route("/avatars/{id}", axum::routing::get(api::avatar_get))
        .with_state(st);

    // 头像上传单独放宽 body 限制（axum 默认 2MB）
    r = r.layer(axum::extract::DefaultBodyLimit::max(avatar_limit.max(1024 * 1024)));
    let _ = &mut r;

    // 前端：内嵌优先 or 磁盘；SPA fallback 到 index.html
    #[cfg(feature = "embedded-web")]
    { r = r.fallback(embedded_handler); }
    #[cfg(not(feature = "embedded-web"))]
    { r = r.fallback_service(static_spa(dist)); }
    r
}

#[cfg(not(feature = "embedded-web"))]
fn static_spa(dist: String) -> tower_http::services::ServeDir {
    // ServeDir::fallback 打到 index.html：前端路由刷新可用
    ServeDir::new(dist.clone()).fallback(axum::routing::get_service(ServeFile::new(format!("{}/index.html", dist))))
}

#[cfg(feature = "embedded-web")]
async fn embedded_handler(uri: axum::http::Uri) -> Response {
    use axum::response::IntoResponse;
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    let mime_of = |p: &str| mime_guess::from_path(p).first_or_octet_stream();
    if let Some(f) = EmbeddedWeb::get(path) {
        let mime = mime_of(path);
        return ([(axum::http::header::CONTENT_TYPE, mime.as_ref())], f.data).into_response();
    }
    // 非文件资源路径 -> SPA 回退 index.html
    if let Some(f) = EmbeddedWeb::get("index.html") {
        return ([(axum::http::header::CONTENT_TYPE, "text/html")], f.data).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

#[cfg(feature = "embedded-web")]
struct EmbeddedWeb;
#[cfg(feature = "embedded-web")]
impl EmbeddedWeb {
    fn get(path: &str) -> Option<&'static include_dir::File<'static>> {
        include_dir::include_dir!("$CARGO_MANIFEST_DIR/web/dist").get_file(path)
    }
}
