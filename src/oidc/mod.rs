//! OIDC 标准端点：/authorize /token /userinfo /jwks.json /.well-known/openid-configuration
//! 标准端点错误严守 RFC（error=invalid_request/...），不使用私有 API 的点分 code。
mod key;
use std::sync::Arc;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Router;
use axum::extract::{Query, State};
use serde::Deserialize;
use base64::Engine;
use crate::storage::{Pool, AuthCode, Store};
use crate::crypto;

const CODE_TTL: i64 = 300;
const ACCESS_TTL: i64 = 3600;

#[derive(Clone)]
pub struct OidcState { pub store: Pool, pub issuer: String, pub key_dir: String, pub hook_dir: Option<String> }

pub fn router(store: Pool, issuer: String, key_dir: String, hook_dir: Option<String>) -> Router {
    let st = OidcState { store, issuer, key_dir, hook_dir };
    Router::<OidcState>::new()
        .route("/authorize", axum::routing::get(authorize))
        .route("/token", axum::routing::post(token))
        .route("/userinfo", axum::routing::get(userinfo))
        .route("/jwks.json", axum::routing::get(jwks))
        .route("/.well-known/openid-configuration", axum::routing::get(discovery))
        .with_state(st)
}

#[derive(Debug)]
pub struct OidcErr { pub code: &'static str, pub desc: Option<String>, pub status: StatusCode }
impl OidcErr { fn new(c: &'static str) -> Self { Self { code: c, desc: None, status: StatusCode::BAD_REQUEST } }
    fn d(c: &'static str, d: String, s: StatusCode) -> Self { Self { code: c, desc: Some(d), status: s } } }
impl IntoResponse for OidcErr {
    fn into_response(self) -> Response {
        (self.status, axum::Json(serde_json::json!({"error": self.code, "error_description": self.desc}))).into_response()
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>, pub client_id: Option<String>, pub redirect_uri: Option<String>,
    pub scope: Option<String>, pub state: Option<String>, pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>, pub nonce: Option<String>,
}

async fn authorize(State(st): State<OidcState>, h: HeaderMap, q: Query<AuthorizeQuery>) -> Result<Response, OidcErr> {
    let q = q.0;
    let cid = q.client_id.clone().ok_or_else(|| OidcErr::new("invalid_request"))?;
    let ru = q.redirect_uri.clone().ok_or_else(|| OidcErr::new("invalid_request"))?;
    if q.response_type.as_deref().unwrap_or("code") != "code" { return Err(OidcErr::new("unsupported_response_type")); }
    let client = st.store.get_client(&cid).await.map_err(|_| OidcErr::d("server_error", "lookup failed".into(), StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or_else(|| OidcErr::new("unauthorized_client"))?;
    if !client.redirect_uris.iter().any(|u| u == &ru) { return Err(OidcErr::d("invalid_request", "redirect_uri not allowed".into(), StatusCode::BAD_REQUEST)); }
    let cc = q.code_challenge.clone().ok_or_else(|| OidcErr::d("invalid_request", "PKCE code_challenge required".into(), StatusCode::BAD_REQUEST))?;
    let m = q.code_challenge_method.clone().unwrap_or_else(|| "plain".into());
    if m != "S256" && m != "plain" { return Err(OidcErr::new("invalid_request")); }
    let scope = q.scope.clone().unwrap_or_else(|| "openid".into());
    let params = build_params(&cid, &ru, &cc, &m, &scope, q.state.as_deref().unwrap_or(""), q.nonce.as_deref());
    crate::hooks::trigger(st.hook_dir.as_deref(), crate::hooks::HookPoint::PreAuthorize, vec![cid.clone(), ru.clone()]).ok();
    // 已登录 -> 直接发码（真实场景应检查同意记录；此处有会话即视为已同意）
    if let Some(claims) = session_claims(&h) {
        if let Ok(Some(u)) = st.store.get_user(&claims.sub).await {
            let code = issue_code(&st, &cid, &u, &ru, &scope, &cc, &m).await?;
            let stt = q.state.clone().unwrap_or_default();
            return Ok(Redirect::to(&format!("{}?code={}&state={}", ru, code, stt)).into_response());
        }
    }
    Ok(Redirect::to(&format!("/authorize?{}", params)).into_response())
}

fn build_params(cid: &str, ru: &str, cc: &str, m: &str, scope: &str, state: &str, nonce: Option<&str>) -> String {
    let mut p = vec![("client_id", cid.to_string()), ("redirect_uri", ru.to_string()), ("response_type", "code".into()),
        ("code_challenge", cc.into()), ("code_challenge_method", m.into()), ("scope", scope.into())];
    if !state.is_empty() { p.push(("state", state.into())); }
    if let Some(n) = nonce { p.push(("nonce", n.into())); }
    use urlencoding::encode;
    p.iter().map(|(k, v)| format!("{}={}", encode(k), encode(v))).collect::<Vec<_>>().join("&")
}

fn session_claims(h: &HeaderMap) -> Option<crate::crypto::SessionClaims> {
    let raw = cookie_val(h, "qxoidc_session")?;
    let sec = crate::crypto::session_secret().ok()?;
    crate::crypto::verify_session(&raw, &sec).ok()
}
pub fn cookie_val(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').map(|x| x.trim()).find(|kv| kv.strip_prefix(name).and_then(|r| r.strip_prefix('=')).is_some()))
        .and_then(|kv| kv.split_once('=').map(|(_, v)| v.to_string()))
}

pub fn issuer_of(cfg: &crate::config::Config) -> String {
    let scheme = cfg.listen.tls.as_ref().map(|_| "https").unwrap_or("http");
    let host = cfg.listen.address.replace("0.0.0.0", "127.0.0.1");
    format!("{}://{}", scheme, host)
}

pub async fn issue_code(st: &OidcState, cid: &str, u: &crate::storage::User, ru: &str, scope: &str, cc: &str, m: &str) -> Result<String, OidcErr> {
    let code = crypto::random_token(32);
    st.store.save_auth_code(&AuthCode { code: code.clone(), client_id: cid.into(), user_id: u.id.clone(), redirect_uri: ru.into(),
        scope: scope.into(), code_challenge: cc.into(), code_challenge_method: m.into(),
        expires_at: chrono::Utc::now().timestamp() + CODE_TTL }).await
        .map_err(|_| OidcErr::d("server_error", "save code failed".into(), StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(code)
}

#[derive(Debug, Deserialize)]
struct TokenForm { grant_type: Option<String>, code: Option<String>, redirect_uri: Option<String>,
    client_id: Option<String>, client_secret: Option<String>, code_verifier: Option<String>, refresh_token: Option<String> }

async fn token(State(st): State<OidcState>, h: HeaderMap, body: String) -> Result<axum::Json<serde_json::Value>, OidcErr> {
    let f: TokenForm = serde_urlencoded::from_str(&body).map_err(|_| OidcErr::new("invalid_request"))?;
    let (cid, csec) = basic_client(&h, &f)?;
    let client = st.store.get_client(&cid).await.map_err(|_| OidcErr::d("invalid_client", "lookup failed".into(), StatusCode::UNAUTHORIZED))?
        .ok_or_else(|| OidcErr::d("invalid_client", "unknown client".into(), StatusCode::UNAUTHORIZED))?;
    if let Some(ref sec) = csec { if client.client_secret != *sec { return Err(OidcErr::d("invalid_client", "bad secret".into(), StatusCode::UNAUTHORIZED)); } }
    match f.grant_type.as_deref() {
        Some("authorization_code") => {
            let code = f.code.ok_or_else(|| OidcErr::new("invalid_request"))?;
            let ru = f.redirect_uri.ok_or_else(|| OidcErr::new("invalid_request"))?;
            let rec = st.store.consume_auth_code(&code).await.map_err(|_| OidcErr::d("server_error", "consume failed".into(), StatusCode::INTERNAL_SERVER_ERROR))?
                .ok_or_else(|| OidcErr::d("invalid_grant", "unknown or reused code".into(), StatusCode::BAD_REQUEST))?;
            if rec.client_id != cid || rec.redirect_uri != ru { return Err(OidcErr::d("invalid_grant", "mismatch".into(), StatusCode::BAD_REQUEST)); }
            if rec.expires_at < chrono::Utc::now().timestamp() { return Err(OidcErr::d("invalid_grant", "code expired".into(), StatusCode::BAD_REQUEST)); }
            let v = f.code_verifier.ok_or_else(|| OidcErr::d("invalid_grant", "code_verifier required".into(), StatusCode::BAD_REQUEST))?;
            if !verify_pkce(&rec.code_challenge, &rec.code_challenge_method, &v) { return Err(OidcErr::d("invalid_grant", "PKCE failed".into(), StatusCode::BAD_REQUEST)); }
            let u = st.store.get_user(&rec.user_id).await.ok().flatten().ok_or_else(|| OidcErr::d("invalid_grant", "user gone".into(), StatusCode::BAD_REQUEST))?;
            let toks = issue_tokens(&st, &cid, &u, &rec.scope).await?;
            crate::hooks::trigger(st.hook_dir.as_deref(), crate::hooks::HookPoint::PostToken, vec![cid, u.id]).ok();
            Ok(axum::Json(toks))
        }
        Some("refresh_token") => {
            let rt = f.refresh_token.ok_or_else(|| OidcErr::new("invalid_request"))?;
            let c = crypto::verify_jwt::<crate::crypto::JwtClaims>(&rt).map_err(|_| OidcErr::d("invalid_grant", "bad refresh token".into(), StatusCode::BAD_REQUEST))?;
            if c.typ != "refresh" || c.aud != cid { return Err(OidcErr::d("invalid_grant", "bad refresh token".into(), StatusCode::BAD_REQUEST)); }
            let u = st.store.get_user(&c.sub).await.ok().flatten().ok_or_else(|| OidcErr::d("invalid_grant", "user gone".into(), StatusCode::BAD_REQUEST))?;
            Ok(axum::Json(issue_tokens(&st, &cid, &u, &c.scope).await?))
        }
        _ => Err(OidcErr::new("unsupported_grant_type")),
    }
}

async fn issue_tokens(st: &OidcState, cid: &str, u: &crate::storage::User, scope: &str) -> Result<serde_json::Value, OidcErr> {
    let kid = key::kid(&st.key_dir);
    let at = crypto::sign_access_token(&kid, &st.issuer, cid, &u.id, scope, ACCESS_TTL).map_err(|_| OidcErr::d("server_error", "sign".into(), StatusCode::INTERNAL_SERVER_ERROR))?;
    let it = crypto::sign_id_token(&kid, &st.issuer, cid, &u.id, &u.username).map_err(|_| OidcErr::d("server_error", "sign".into(), StatusCode::INTERNAL_SERVER_ERROR))?;
    let rt = crypto::sign_refresh_token(&st.issuer, cid, &u.id, scope).map_err(|_| OidcErr::d("server_error", "sign".into(), StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(serde_json::json!({"access_token":at,"token_type":"Bearer","expires_in":ACCESS_TTL,"id_token":it,"refresh_token":rt,"scope":scope}))
}

fn verify_pkce(ch: &str, m: &str, v: &str) -> bool {
    match m {
        "S256" => { use sha2::{Sha256, Digest}; base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())) == ch }
        "plain" => v == ch,
        _ => false,
    }
}

fn basic_client(h: &HeaderMap, f: &TokenForm) -> Result<(String, Option<String>), OidcErr> {
    if let Some(b) = h.get("authorization").and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("Basic ")) {
        let raw = base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|_| OidcErr::new("invalid_request"))?;
        let s = String::from_utf8_lossy(&raw);
        let (a, p) = s.split_once(':').ok_or_else(|| OidcErr::new("invalid_request"))?;
        return Ok((a.into(), Some(p.into())));
    }
    Ok((f.client_id.clone().ok_or_else(|| OidcErr::new("invalid_request"))?, f.client_secret.clone()))
}

async fn userinfo(State(st): State<OidcState>, h: HeaderMap) -> Result<axum::Json<serde_json::Value>, OidcErr> {
    let a = h.get("authorization").and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| OidcErr::d("invalid_token", "bearer required".into(), StatusCode::UNAUTHORIZED))?;
    let c = crypto::verify_jwt::<crate::crypto::JwtClaims>(a).map_err(|_| OidcErr::d("invalid_token", "bad token".into(), StatusCode::UNAUTHORIZED))?;
    let u = st.store.get_user(&c.sub).await.ok().flatten().ok_or_else(|| OidcErr::d("invalid_token", "user gone".into(), StatusCode::UNAUTHORIZED))?;
    Ok(axum::Json(serde_json::json!({"sub":u.id,"username":u.username,"nickname":u.nickname,"email":u.email,"avatar_url":format!("/avatars/{}",u.id)})))
}

async fn jwks(State(st): State<OidcState>) -> axum::Json<serde_json::Value> {
    let mut out = Vec::new();
    if let Ok(k) = key::load_or_gen_signing_key(&st.key_dir) { if let Ok(v) = key::public_jwk(&k) { out.push(v); } }
    axum::Json(serde_json::json!({"keys":out}))
}

async fn discovery(State(st): State<OidcState>) -> axum::Json<serde_json::Value> {
    let i = st.issuer.trim_end_matches('/').to_string();
    axum::Json(serde_json::json!({
        "issuer": i,
        "authorization_endpoint": format!("{}/authorize", i),
        "token_endpoint": format!("{}/token", i),
        "userinfo_endpoint": format!("{}/userinfo", i),
        "jwks_uri": format!("{}/jwks.json", i),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code","refresh_token"],
        "code_challenge_methods_supported": ["S256","plain"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256","HS256"],
        "scopes_supported": ["openid","profile","email"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic","client_secret_post","none"],
    }))
}
