//! 会话：Bearer token（localStorage）鉴权；cookie 写入供 OIDC 同意页/授权码流使用。
use axum::{extract::FromRequestParts, http::request::Parts, RequestPartsExt};
use crate::crypto::{SessionClaims, verify_jwt, session_secret};
use super::AppState;

pub const COOKIE: &str = "qxoidc_session";
pub const CONSENT_COOKIE: &str = "qxoidc_consent";

pub struct Auth(pub SessionClaims);

impl FromRequestParts<AppState> for Auth {
    type Rejection = crate::error::AppError;
    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, Self::Rejection> {
        let token = parts.headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ")).map(|s| s.trim().to_string())
            .or_else(|| cookie_val(parts, COOKIE))
            .ok_or_else(|| crate::error::AppError::unauthorized(crate::error::codes::AUTH_UNAUTHENTICATED))?;
        let c = verify_session(&token, &session_secret())
            .map_err(|_| crate::error::AppError::unauthorized(crate::error::codes::AUTH_TOKEN_EXPIRED))?;
        Ok(Auth(c))
    }
}

pub struct Admin(pub SessionClaims);
impl FromRequestParts<AppState> for Admin {
    type Rejection = crate::error::AppError;
    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let a = Auth::from_request_parts(parts, st).await?;
        if !a.0.is_admin { return Err(crate::error::AppError::forbidden(crate::error::codes::AUTH_FORBIDDEN)); }
        Ok(Admin(a.0))
    }
}

pub fn cookie_val(parts: &Parts, name: &str) -> Option<String> {
    parts.headers.get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').map(|x| x.trim()).find(|kv| kv.starts_with(name)))
        .and_then(|kv| kv.split_once('=').map(|(_, v)| v.to_string()))
}

/// 前端调用登录成功后，写入供 OIDC 跳转使用的 cookie
pub fn session_cookie_header(name: &str, val: &str, max_age: i64) -> String {
    format!("{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}", name, val, max_age)
}
