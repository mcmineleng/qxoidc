//! HTTP 服务：标准 OIDC 端点 + 私有 REST API(/api) + 前端静态资源。
//! 私有 API：非标准、不进发现文档，供第三方自写前端；错误只回点分 code。

mod session;
mod api;

use std::sync::Arc;
use axum::Router;
use tower_http::services::ServeDir;
use crate::config::Config;

#[derive(Clone)]
pub struct AppState {
    pub store: crate::storage::Pool,
    pub cfg: Config,
    pub init_token: Option<Arc<tokio::sync::RwLock<String>>>,
}

pub async fn init_handler(
    State(st): State<AppState>, Json(b): Json<crate::web::api::InitBody>,
) -> Result<axum::response::Response, crate::error::AppError> {
    // 转发到 api::init_post
    crate::web::api::init_post(State(st), Json(b)).await.map(|r| r.into_response())
}

pub fn router(store: crate::storage::Pool, cfg: Config, init_token: Option<Arc<tokio::sync::RwLock<String>>>) -> Router {
    let st = AppState { store, cfg: cfg.clone(), init_token };
    let issuer = cfg.listen.tls.as_ref().map(|_| "https").unwrap_or("http");
    let host = cfg.listen.address.replace("0.0.0.0", "127.0.0.1");
    let issuer = format!("{}://{}", issuer, host);
    let mut r = Router::new()
        .merge(crate::oidc::router(st.store.clone(), issuer, crate::config::storage_dir(&cfg.storage).to_string_lossy().into(), cfg.hooks.dir.clone()))
        .nest("/api", api::router(st.clone()));
    // 头像（公开读取）
    r = r.route("/avatars/{id}", axum::routing::get(api::avatar_get));
    // 前端：内嵌优先 or 磁盘
    let dist = cfg.r#static.dist_dir.clone().unwrap_or_else(|| "web/dist".into());
    #[cfg(feature = "embedded-web")]
    { r = r.fallback(embedded_handler); }
    #[cfg(not(feature = "embedded-web"))]
    { r = r.fallback(ServeDir::new(dist)); }
    let _ = &cfg;
    r
}

#[cfg(feature = "embedded-web")]
async fn embedded_handler(uri: axum::http::Uri) -> axum::response::Response {
    use axum::response::IntoResponse;
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    match EmbeddedWeb::get(&path) {
        Some(f) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            ([(axum::http::header::CONTENT_TYPE, mime.as_ref())], f.data).into_response()
        }
        None => match EmbeddedWeb::get("index.html") {
            Some(f) => ([(axum::http::header::CONTENT_TYPE, "text/html")], f.data).into_response(),
            None => axum::StatusCode::NOT_FOUND.into_response(),
        },
    }
}

#[cfg(feature = "embedded-web")]
struct EmbeddedWeb;
#[cfg(feature = "embedded-web")]
impl EmbeddedWeb {
    fn get(path: &str) -> Option<include_dir::File<'static>> {
        include_dir::include_dir!("$CARGO_MANIFEST_DIR/web/dist").get_file(path)
    }
}

/// INIT 模式（config.toml 不存在/无管理员）下的最小路由器
pub async fn init_status_handler(State(it): State<Arc<RwLock<String>>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({"initialized":false,"inittoken":it.read().await.clone()}))
}
pub async fn init_handler(State(it): State<Arc<RwLock<String>>>, Json(b): Json<api::InitBody>) -> impl IntoResponse {
    api::init_post_static(&it, b).await
}
