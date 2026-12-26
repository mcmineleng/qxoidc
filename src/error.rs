//! 错误体系：私有 API 只回机器可读的点分 code，不回 msg（前端自映射文案）。
//! 响应体：{"error":{"code":"a.b.c","data":{...可选...}}
//! 标准 OIDC 端点（/authorize /token）另走 RFC 规范 error，见 oidc 模块。

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code(pub &'static str);

// ---- 错误码定义（域.子域...具体）----
pub mod codes {
    pub const AUTH_SESSION_INVALID: &str = "auth.session.invalid";
    pub const INIT_STORAGE_UNREACHABLE: &str = "init.storage.unreachable";
    pub const INIT_INVALID_CONFIG: &str = "init.invalid.config";
    pub const AUTH_SESSION_INVALID_CREDENTIALS: &str = "auth.session.invalid_credentials";
    pub const AUTH_TOKEN_EXPIRED: &str = "auth.token.expired";
    pub const AUTH_TOKEN_MALFORMED: &str = "auth.token.malformed";
    pub const AUTH_UNAUTHENTICATED: &str = "auth.unauthenticated";
    pub const AUTH_FORBIDDEN: &str = "auth.forbidden";

    pub const USER_USERNAME_TAKEN: &str = "user.username.taken";
    pub const USER_USERNAME_CHANGE_RATE_LIMITED: &str = "user.username.change_rate_limited";
    pub const USER_USERNAME_LOCKED: &str = "user.username.locked";
    pub const USER_NICKNAME_TOO_LONG: &str = "user.nickname.too_long";
    pub const USER_PASSWORD_WEAK: &str = "user.password.weak";
    pub const USER_ID_TAKEN: &str = "user.id.taken";
pub const USER_NOT_FOUND: &str = "user.not_found";

    pub const CLIENT_NOT_FOUND: &str = "client.not_found";
    pub const CLIENT_NOT_OWNER: &str = "client.not_owner";
    pub const CLIENT_REDIRECT_URI_INVALID: &str = "client.redirect_uri.invalid";

    pub const POLICY_APPLY_FAILED: &str = "policy.apply.failed";
    pub const POLICY_LOCKED: &str = "policy.locked";

    pub const AVATAR_INVALID_FORMAT: &str = "avatar.invalid_format";
    pub const AVATAR_TOO_LARGE: &str = "avatar.too_large";

    pub const INIT_ALREADY_INITIALIZED: &str = "init.already_initialized";
    pub const INIT_TOKEN_INVALID: &str = "init.token_invalid";
    pub const INIT_NOT_INITIALIZED: &str = "init.not_initialized";

    pub const HOOK_EXEC_FAILED: &str = "hook.exec.failed";
    pub const INTERNAL_DB_ERROR: &str = "internal.db_error";
    pub const INTERNAL_ERROR: &str = "internal.error";
}

#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub code: Code,
    pub data: Option<serde_json::Value>,
}

impl AppError {
    pub fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code: Code(code), data: None }
    }
    pub fn with_payload(mut self, d: serde_json::Value) -> Self {
        self.data = Some(d);
        self
    }
    pub fn unauthorized(c: &'static str) -> Self { Self::new(StatusCode::UNAUTHORIZED, c) }
    pub fn forbidden(c: &'static str) -> Self { Self::new(StatusCode::FORBIDDEN, c) }
    pub fn bad(c: &'static str) -> Self { Self::new(StatusCode::BAD_REQUEST, c) }
    pub fn conflict(c: &'static str) -> Self { Self::new(StatusCode::CONFLICT, c) }
    pub fn internal() -> Self { Self::new(StatusCode::INTERNAL_SERVER_ERROR, codes::INTERNAL_ERROR) }
}

#[derive(Serialize)]
struct ErrBody<'a> {
    error: ErrInner<'a>,
}
#[derive(Serialize)]
struct ErrInner<'a> {
    code: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = Json(ErrBody {
            error: ErrInner { code: self.code.0, data: self.data },
        });
        (self.status, body).into_response()
    }
}

impl From<sqlx::Error> for AppError {
    fn from(_: sqlx::Error) -> Self {
        AppError::new(StatusCode::INTERNAL_SERVER_ERROR, codes::INTERNAL_DB_ERROR)
    }
}
impl From<anyhow::Error> for AppError {
    fn from(_: anyhow::Error) -> Self { AppError::internal() }
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn code_only(status: StatusCode, code: &'static str) -> Self { Self { status, code: Code(code), data: None } }
    /// 带业务数据的错误构造（与 `with_payload` 区分：本函数新建，后者在已有 AppError 上附加）
    pub fn with_data(status: StatusCode, code: &'static str, data: serde_json::Value) -> Self {
        Self { status, code: Code(code), data: Some(data) }
    }
}
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = match self.data {
            Some(d) => serde_json::json!({"error":{"code":self.code.0,"data":d}}),
            None => serde_json::json!({"error":{"code":self.code.0}}),
        };
        (self.status, Json(body)).into_response()
    }
}
