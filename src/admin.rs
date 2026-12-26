//! 管理面板补充接口：ACL（按资源/动作配置允许的角色）。
//! 策略真源在 DB（KV 表），key = acl.rules（JSON）。

use axum::http::StatusCode;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

use crate::error::AppError;
use crate::storage::Store;
use crate::web::session::Admin;
use crate::web::AppState;

const ACL_KEY: &str = "acl.rules";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/acl", get(get_acl).put(put_acl))
        .route("/acl/{key}", axum::routing::delete(del_acl))
}

#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
pub struct AclRules(pub std::collections::BTreeMap<String, Vec<String>>);

async fn ensure_admin(st: &AppState, a: Option<Admin>) -> Result<(), AppError> {
    if a.is_none() {
        return Err(AppError::code_only(StatusCode::FORBIDDEN, crate::error::codes::AUTH_FORBIDDEN));
    }
    Ok(())
}

async fn get_acl(State(st): State<AppState>, a: Option<Admin>) -> Response {
    if let Err(e) = ensure_admin(&st, a).await { return e.into_response(); }
    let v = st.store.policy_all().await.unwrap_or_default();
    let rules: AclRules = v.into_iter().find(|(k,_)| k==ACL_KEY).and_then(|(_,s)| serde_json::from_str(&s).ok()).unwrap_or_default();
    Json(rules).into_response()
}

async fn put_acl(State(st): State<AppState>, a: Option<Admin>, Json(r): Json<AclRules>) -> Response {
    if let Err(e) = ensure_admin(&st, a).await { return e.into_response(); }
    let s = match serde_json::to_string(&r) {
        Ok(s) => s,
        Err(_) => return AppError::code_only(StatusCode::BAD_REQUEST, "policy.apply.failed").into_response(),
    };
    let mut map = std::collections::BTreeMap::new(); map.insert(ACL_KEY.to_string(), s);
    match st.store.policy_upsert_map(&map).await {
        Ok(()) => (StatusCode::NO_CONTENT).into_response(),
        Err(e) => AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, "policy.apply.failed").with_payload(serde_json::json!({"detail":e.to_string()})).into_response(),
    }
}

async fn del_acl(State(st): State<AppState>, a: Option<Admin>, Path(key): Path<String>) -> Response {
    if let Err(e) = ensure_admin(&st, a).await { return e.into_response(); }
    let mut map = std::collections::BTreeMap::new(); map.insert(key.clone(), String::new());
    let _ = st.store.policy_upsert_map(&map).await;
    let _ = st.store.policy_delete_not_in(&[]).await;
    StatusCode::NO_CONTENT.into_response()
}
