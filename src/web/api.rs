//! 私有非私密 REST API：/api/**
//! 资源：sessions / users / clients / policy / init；错误只回 {"error":{"code","data?}}。
use std::sync::Arc;
use axum::{Router, routing::{get, post, put, patch, delete}, extract::{State, Path, Query}, Json, http::StatusCode, response::IntoResponse, http::header};
use serde::Deserialize;
use tokio::sync::RwLock;

use crate::storage::{NewUser, UserUpdate, OAuthClient, Pool, Store};
use crate::error::AppError;
use crate::crypto::{hash_password, verify_password, sign_session_token, gen_id_random_alnum};
use crate::policy;
use super::session::{Auth, Admin, session_cookie_header, COOKIE};
use super::AppState;

pub fn router(st: AppState) -> Router<()> {
    Router::new()
        .route("/init/status", get(init_status))
        .route("/init", post(init_post))
        .route("/sessions", post(login).delete(logout))
        .route("/sessions/me", get(me))
        .route("/users", post(create_user).get(list_users))
        .route("/users/me", get(me_user).patch(patch_me))
        .route("/users/me/avatar", put(put_avatar).delete(del_avatar))
        .route("/users/{id}", get(get_user).patch(patch_user).delete(delete_user))
        .route("/clients", get(list_clients).post(create_client))
        .route("/clients/{id}", get(get_client).patch(patch_client).delete(delete_client))
        .route("/policy", get(get_policy).patch(patch_policy))
        .route("/policy/sql", get(get_policy_sql))
        .merge(crate::admin::router())
        .route("/authorize/confirm", post(authorize_confirm))
        .with_state(st)
}

// ---------- init ----------
#[derive(Deserialize)] pub(crate) struct InitBody { token: String, admin: InitAdmin, #[serde(default)] storage: InitStorage, #[serde(default)] listen: InitListen }
#[derive(Deserialize, Default)] pub(crate) struct InitStorage { backend: Option<String>, url: Option<String>, host: Option<String>, port: Option<u16>, database: Option<String>, username: Option<String>, password: Option<String> }
#[derive(Deserialize, Default)] pub(crate) struct InitListen { address: Option<String> }
#[derive(Deserialize)] struct InitAdmin { username: String, password: String, email: Option<String> }

async fn init_status(State(st): State<AppState>) -> impl IntoResponse {
    match st.store.count_admins().await {
        Ok(0) => Json(serde_json::json!({"initialized":false,"inittoken": st.init_token.as_ref().map(|t| t.read().await.clone())})),
        Ok(n) => Json(serde_json::json!({"initialized":true,"admins":n})),
        Err(_) => Json(serde_json::json!({"initialized":false})),
    }
}

pub(crate) async fn init_post(State(st): State<AppState>, Json(b): Json<InitBody>) -> Result<impl IntoResponse, AppError> {
    // 正常模式（已有 config+DB，但无管理员）：真正创建管理员
    if st.store.count_admins().await.unwrap_or(0) == 0 {
        return init_post_real(&st, b).await;
    }
    // Config 结构体不带 cfg_path 字段；配置落盘位置固定为 config_dir_path()/config.toml
    let cfg_path = crate::config::config_dir_path().join(crate::config::CONFIG_FILE);
    init_post_static(&st.init_token, Some(cfg_path.as_path()), b).await
}
pub(crate) async fn init_post_static(
    it: &Option<Arc<RwLock<String>>>, cfg_path: Option<&std::path::Path>,
    b: InitBody,
) -> Result<impl IntoResponse, AppError> {
    let t = match it.as_ref() { Some(x) => x, None => return Err(AppError::code_only(StatusCode::FORBIDDEN, crate::error::codes::INIT_TOKEN_INVALID)) };
    if *t.read().await != b.token { return Err(AppError::code_only(StatusCode::FORBIDDEN, crate::error::codes::INIT_TOKEN_INVALID)); }
    let cfg_path = match cfg_path { Some(p) => p.to_path_buf(), None => { return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::INIT_TOKEN_INVALID)); } };
    if b.admin.username.len() < 3 || b.admin.password.len() < 8 {
        return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::USER_PASSWORD_WEAK));
    }
    let mut cfg = Config::default();
    cfg.storage.backend = b.storage.backend.clone().unwrap_or_else(|| "sqlite".into());
    if let Some(u) = &b.storage.url { cfg.storage.url = Some(u.clone()); }
    if let Some(h) = &b.storage.host { cfg.storage.host = Some(h.clone()); }
    if let Some(p) = b.storage.port { cfg.storage.port = Some(p); }
    if let Some(d) = &b.storage.database { cfg.storage.database = Some(d.clone()); }
    if let Some(u) = &b.storage.username { cfg.storage.username = Some(u.clone()); }
    if let Some(p) = &b.storage.password { cfg.storage.password = Some(p.clone()); }
    if let Some(a) = &b.listen.address { cfg.listen.address = a.clone(); }
    let backend = Backend::parse(&cfg.storage.backend).map_err(|_| AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::INIT_INVALID_CONFIG))?;
    if backend == Backend::MySql {
        // 库必须已存在（只查服务通+库在），不自动建上层库
        let pool = sqlx::MySqlPool::connect(&crate::storage::mysql_url(&cfg)).await
            .map_err(|_| AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::INIT_STORAGE_UNREACHABLE))?;
        let db = cfg.storage.database.clone().unwrap_or_else(|| "qxoidc".into());
        let found: Option<String> = sqlx::query_scalar("SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME=?").bind(&db).fetch_optional(&pool).await.ok().flatten();
        if found.is_none() { return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::INIT_STORAGE_UNREACHABLE)); }
    } else {
        // SQLite：上级目录必须存在
        let p = crate::storage::sqlite_path(&cfg.storage);
        let parent = p.parent().filter(|s| !s.as_os_str().is_empty());
        if let Some(par) = parent { if !par.exists() { return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::INIT_STORAGE_UNREACHABLE)); } }
    }
    let (pool, _) = Pool::connect(&cfg.storage, backend.clone()).await
        .map_err(|_| AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::INIT_STORAGE_UNREACHABLE))?;
    pool.migrate().await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    let hash = hash_password(&b.admin.password).map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    pool.create_admin(&NewUser{id:None,username:b.admin.username.clone(),nickname:None,password_hash:hash,email:b.admin.email.clone()}).await
        .map_err(|_| AppError::code_only(StatusCode::CONFLICT, crate::error::codes::USER_USERNAME_TAKEN))?;
    cfg.write_to(&cfg_path).map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    t.write().await.clear();
    Ok((StatusCode::CREATED, Json(serde_json::json!({"ok":true,"initialized":true}))))
}
async fn init_post_real(st: &AppState, b: InitBody) -> Result<impl IntoResponse, AppError> {
    if st.store.count_admins().await.unwrap_or(0) > 0 { return Err(AppError::code_only(StatusCode::CONFLICT, crate::error::codes::INIT_ALREADY_INITIALIZED)); }
    let ok = match &st.init_token {
        Some(t) => *t.read().await == b.token,
        None => false,
    };
    if !ok { return Err(AppError::code_only(StatusCode::FORBIDDEN, crate::error::codes::INIT_TOKEN_INVALID)); }
    if b.admin.username.len() < 3 || b.admin.password.len() < 8 {
        return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::USER_PASSWORD_WEAK));
    }
    let id = Some(policy::engine::next_user_id(&st.store, &crate::policy::PolicyFile::default()).await.unwrap_or_else(|_| gen_id_random_alnum(12)));
    let hash = hash_password(&b.admin.password).map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    match st.store.create_admin(&NewUser{id: id.clone(),username:b.admin.username.clone(),nickname:None,password_hash:hash,email:b.admin.email.clone()}).await {
        Ok(_) => {
            if let Some(t) = &st.init_token { t.write().await.clear(); }
            Ok((StatusCode::CREATED, Json(serde_json::json!({"ok":true}))))
        }
        Err(e) => Err(AppError::with_data(StatusCode::CONFLICT, crate::error::codes::USER_USERNAME_TAKEN, serde_json::json!({"detail":e.to_string()}))),
    }
}

// ---------- 授权同意（前端同意页调用） ----------
#[derive(Deserialize)] struct AuthorizeConfirmBody { client_id: String, redirect_uri: String, scope: Option<String>, code_challenge: String, code_challenge_method: Option<String> }
async fn authorize_confirm(Auth(c): Auth, State(st): State<AppState>, Json(b): Json<AuthorizeConfirmBody>) -> Result<impl IntoResponse, AppError> {
    let client = st.store.get_client(&b.client_id).await.ok().flatten()
        .ok_or_else(|| AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::CLIENT_NOT_FOUND))?;
    if !client.redirect_uris.iter().any(|u| u == &b.redirect_uri) {
        return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::CLIENT_REDIRECT_URI_INVALID));
    }
    let u = st.store.get_user(&c.sub).await.ok().flatten().ok_or_else(|| AppError::code_only(StatusCode::UNAUTHORIZED, crate::error::codes::AUTH_SESSION_INVALID))?;
    let code = crate::oidc::issue_code(&crate::oidc::OidcState{store:st.store.clone(),issuer:crate::oidc::issuer_of(&st.cfg),key_dir:crate::config::storage_dir(&st.cfg.storage).to_string_lossy().into(),hook_dir:st.cfg.hooks.dir.clone()},
        &b.client_id,&u,&b.redirect_uri,b.scope.as_deref().unwrap_or("openid"),&b.code_challenge,b.code_challenge_method.as_deref().unwrap_or("plain")).await
        .map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    Ok(Json(serde_json::json!({"code":code})))
}

// ---------- sessions ----------
#[derive(Deserialize)] struct LoginBody { username: String, password: String }
async fn login(State(st): State<AppState>, Json(b): Json<LoginBody>) -> Result<impl IntoResponse, AppError> {
    crate::hooks::trigger(st.cfg.hooks.dir.as_deref(), crate::hooks::HookPoint::PreLogin, vec![b.username.clone()]).ok();
    let u = st.store.get_user_by_name(&b.username).await.ok().flatten()
        .ok_or_else(|| AppError::code_only(StatusCode::UNAUTHORIZED, crate::error::codes::AUTH_SESSION_INVALID_CREDENTIALS))?;
    if !verify_password(&b.password, &u.password_hash) {
        return Err(AppError::code_only(StatusCode::UNAUTHORIZED, crate::error::codes::AUTH_SESSION_INVALID_CREDENTIALS));
    }
    let tok = sign_session_token(&u.id,&u.username,u.is_admin).map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    crate::hooks::trigger(st.cfg.hooks.dir.as_deref(), crate::hooks::HookPoint::PostLogin, vec![u.id.clone()]).ok();
    Ok((StatusCode::OK, [(header::SET_COOKIE, session_cookie_header(COOKIE,&tok,3600))], Json(serde_json::json!({"token":tok,"is_admin":u.is_admin}))))
}

async fn logout(State(st): State<AppState>, a: Option<Auth>) -> impl IntoResponse {
    if let Some(Auth(c)) = a { crate::hooks::trigger(st.cfg.hooks.dir.as_deref(), crate::hooks::HookPoint::PostLogin, vec![c.sub.clone()]).ok(); }
    (StatusCode::NO_CONTENT, [(header::SET_COOKIE, session_cookie_header(COOKIE,"",0))])
}

async fn me(State(st): State<AppState>, Auth(c): Auth) -> Result<impl IntoResponse, AppError> {
    let u = st.store.get_user(&c.sub).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?
        .ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    Ok(Json(public_user(&u)))
}

// ---------- users ----------
fn public_user(u: &crate::storage::User) -> serde_json::Value {
    serde_json::json!({"id":u.id,"username":u.username,"nickname":u.nickname,"email":u.email,"is_admin":u.is_admin,
        "has_avatar":u.avatar_path.is_some(),"username_locked":u.username_locked,
        "username_changes":u.username_changes,"nickname_changes":u.nickname_changes})
}

#[derive(Deserialize)] struct RegBody { username: String, password: String, nickname: Option<String>, email: Option<String> }
async fn create_user(State(st): State<AppState>, a: Option<Auth>, Json(b): Json<RegBody>) -> Result<impl IntoResponse, AppError> {
    let (is_admin, self_reg) = match a { Some(Auth(ref c)) => (c.is_admin, false), None => (false, true) };
    if self_reg { crate::hooks::trigger(st.cfg.hooks.dir.as_deref(), crate::hooks::HookPoint::PreRegister, vec![b.username.clone()]).ok(); }
    else if !is_admin { return Err(AppError::code_only(StatusCode::UNAUTHORIZED, crate::error::codes::AUTH_UNAUTHENTICATED)); }
    if b.username.len() < 3 || b.password.len() < 8 { return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::USER_PASSWORD_WEAK)); }
    if st.store.get_user_by_name(&b.username).await.ok().flatten().is_some() { return Err(AppError::code_only(StatusCode::CONFLICT, crate::error::codes::USER_USERNAME_TAKEN)); }
    let pol = policy::engine::current(&st.store).await.unwrap_or_default();
    let id = policy::engine::next_user_id(&st.store,&pol).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    let hash = hash_password(&b.password).map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    let u = st.store.create_admin(&NewUser{id,username:b.username.clone(),nickname:b.nickname.clone(),password_hash:hash,email:b.email.clone()}).await
        .map_err(|e| AppError::with_data(StatusCode::CONFLICT, crate::error::codes::USER_USERNAME_TAKEN, serde_json::json!({"detail":e.to_string()})))?;
    if self_reg { crate::hooks::trigger(st.cfg.hooks.dir.as_deref(), crate::hooks::HookPoint::PostRegister, vec![u.id.clone()]).ok(); }
    Ok((StatusCode::CREATED, Json(public_user(&u))))
}

async fn list_users(State(st): State<AppState>, _admin: Admin, Query(q): Query<std::collections::HashMap<String,String>>) -> Result<impl IntoResponse, AppError> {
    let us = st.store.list_users().await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    let page: i64 = q.get("page").and_then(|s| s.parse().ok()).unwrap_or(1);
    let per: i64 = q.get("per_page").and_then(|s| s.parse().ok()).unwrap_or(20).clamp(1,200);
    let total = us.len() as i64;
    let items: Vec<_> = us.into_iter().skip(((page-1)*per).max(0) as usize).take(per as usize).map(|u| public_user(&u)).collect();
    Ok(Json(serde_json::json!({"items":items,"total":total,"page":page,"per_page":per})))
}

async fn get_user(State(st): State<AppState>, Admin(_): Admin, Path(id): Path<String>) -> Result<impl IntoResponse, AppError> {
    let u = st.store.get_user(&id).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?
        .ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    Ok(Json(public_user(&u)))
}

async fn me_user(Auth(c): Auth, State(st): State<AppState>) -> Result<impl IntoResponse, AppError> {
    let u = st.store.get_user(&c.sub).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?
        .ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    Ok(Json(public_user(&u)))
}

#[derive(Deserialize)] struct PatchMeBody { username: Option<String>, nickname: Option<String>, email: Option<String> }
async fn patch_me(Auth(c): Auth, State(st): State<AppState>, Json(b): Json<PatchMeBody>) -> Result<impl IntoResponse, AppError> {
    let u = st.store.get_user(&c.sub).await.ok().flatten().ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    let pol = policy::engine::current(&st.store).await.unwrap_or_default();
    let mut up = UserUpdate::default();
    if let Some(ref nu) = b.username {
        if nu != &u.username {
            policy::engine::check_rename(&u,"username",&pol).map_err(|(code,data)| AppError::with_data(StatusCode::TOO_MANY_REQUESTS, code, data))?;
            if st.store.get_user_by_name(nu).await.ok().flatten().is_some() { return Err(AppError::code_only(StatusCode::CONFLICT, crate::error::codes::USER_USERNAME_TAKEN)); }
            up.username = Some(nu.clone()); policy::engine::bump_rename(&mut up,&u,"username");
        }
    }
    if let Some(ref nn) = b.nickname {
        if nn != &u.nickname.clone().unwrap_or_default() {
            policy::engine::check_rename(&u,"nickname",&pol).map_err(|(code,data)| AppError::with_data(StatusCode::TOO_MANY_REQUESTS, code, data))?;
            up.nickname = Some(nn.clone()); policy::engine::bump_rename(&mut up,&u,"nickname");
        }
    }
    up.email = b.email.clone();
    st.store.update_user_fields(&u.id,&up).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    Ok(Json(serde_json::json!({"ok":true})))
}

#[derive(Deserialize)] struct PatchUserBody { id: Option<String>, username: Option<String>, nickname: Option<String>, email: Option<String>, is_admin: Option<bool>, username_locked: Option<bool>, reset_username_changes: Option<bool>, reset_nickname_changes: Option<bool> }
async fn patch_user(Admin(_): Admin, State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<PatchUserBody>) -> Result<impl IntoResponse, AppError> {
    let u = st.store.get_user(&id).await.ok().flatten().ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    let mut up = UserUpdate { username: b.username.clone(), nickname: b.nickname.clone(), email: b.email.clone(), is_admin: b.is_admin, username_locked: b.username_locked, ..Default::default() };
    if b.reset_username_changes.unwrap_or(false) { up.username_changes = Some(0); up.username_window_start = Some(Some(chrono::Utc::now())); }
    if b.reset_nickname_changes.unwrap_or(false) { up.nickname_changes = Some(0); up.nickname_window_start = Some(Some(chrono::Utc::now())); }
    if up.username.as_ref() != Some(&u.username) && up.username.is_some() {
        if st.store.get_user_by_name(up.username.as_ref().unwrap()).await.ok().flatten().is_some() { return Err(AppError::code_only(StatusCode::CONFLICT, crate::error::codes::USER_USERNAME_TAKEN)); }
    }
    // 管理员可手动改用户 ID（永不可由用户自己更改）
    let target_id = b.id.clone().filter(|s| s != &u.id);
    if let Some(ref new_id) = target_id {
        if st.store.get_user(new_id).await.ok().flatten().is_some() { return Err(AppError::with_data(StatusCode::CONFLICT, crate::error::codes::USER_ID_TAKEN, serde_json::json!({"field":"id"}))); }
        st.store.update_user_id(&u.id, new_id).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    }
    let target = target_id.unwrap_or_else(|| u.id.clone());
    st.store.update_user_fields(&target, &up).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    Ok(Json(serde_json::json!({"ok":true})))
}

async fn delete_user(Admin(a): Admin, State(st): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, AppError> {
    if id == a.sub { return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::USER_NOT_FOUND)); }
    st.store.delete_user(&id).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- avatar ----------
async fn put_avatar(Auth(c): Auth, State(st): State<AppState>, body: axum::body::Bytes) -> Result<impl IntoResponse, AppError> {
    let max = st.cfg.avatar.max_bytes as usize;
    if body.len() > max { return Err(AppError::with_data(StatusCode::BAD_REQUEST, crate::error::codes::AVATAR_TOO_LARGE, serde_json::json!({"max_bytes":max}))); }
    let allow: Vec<String> = st.cfg.avatar.allow_formats.iter().map(|s| s.to_lowercase()).collect();
    // 按内容探测（不信任 Content-Type）；至少满足 magic 与声明格式之一
    let detected = match image::guess_format(&body) { Ok(f)=>Some(match f{image::ImageFormat::Png=>"png",image::ImageFormat::Jpeg=>"jpg",image::ImageFormat::WebP=>"webp",_=>"other"}), Err(_)=>None };
    let ext = match detected { Some(e @ ("png"|"jpg"|"webp")) if allow.iter().any(|a| a==e) => e, _ => return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::AVATAR_INVALID_FORMAT)), };
    let ct = ext;
    let dir = crate::config::resolve_avatar_dir(&st.cfg.storage);
    std::fs::create_dir_all(&dir).ok();
    for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let p = f.path(); if p.file_stem().and_then(|s| s.to_str()) == Some(&c.sub) && (p.extension().and_then(|s|s.to_str())==Some(ext)) { std::fs::remove_file(p).ok(); }
    }
    std::fs::write(dir.join(format!("{}.{}", c.sub, ext)), &body).map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    st.store.set_avatar(&c.sub, &format!("{}.{}", c.sub, ct)).await.ok();
    Ok(StatusCode::NO_CONTENT)
}

async fn del_avatar(Auth(c): Auth, State(st): State<AppState>) -> Result<impl IntoResponse, AppError> {
    let dir = crate::config::resolve_avatar_dir(&st.cfg.storage);
    for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let p = f.path(); if p.file_stem().and_then(|s| s.to_str()) == Some(&c.sub) { std::fs::remove_file(p).ok(); }
    }
    st.store.set_avatar(&c.sub, "").await.ok();
    Ok(StatusCode::NO_CONTENT)
}

async fn avatar_get(State(st): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, AppError> {
    let u = st.store.get_user(&id).await.ok().flatten().ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    let rel = u.avatar_path.ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    let base = crate::config::resolve_avatar_dir(&st.cfg.storage);
    let p = base.join(&rel);
    // 防目录穿越
    if !p.canonicalize().unwrap_or_default().starts_with(base.canonicalize().unwrap_or(base)) { return Err(AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND)); }
    let data = std::fs::read(p).map_err(|_| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::USER_NOT_FOUND))?;
    let mime = match rel.rsplit('.').next().unwrap_or("") { "jpg"|"jpeg" => "image/jpeg", "png"=>"image/png", "webp"=>"image/webp", _=>"application/octet-stream" };
    Ok(([(header::CONTENT_TYPE, mime)], data))
}

// ---------- clients ----------
#[derive(Deserialize)] struct ClientBody { name: Option<String>, redirect_uris: Option<Vec<String>>, client_id: Option<String>, client_secret: Option<String> }
fn client_json(c: &OAuthClient, with_secret: bool) -> serde_json::Value {
    let mut m = serde_json::json!({"id":c.id,"name":c.name,"redirect_uris":c.redirect_uris});
    if with_secret { if let Some(ref s)=c.client_secret { m["client_secret"]=serde_json::Value::String(s.clone()); } }
    m
}
async fn list_clients(Auth(c): Auth, State(st): State<AppState>, Query(q): Query<std::collections::HashMap<String,String>>) -> Result<impl IntoResponse, AppError> {
    let all = q.get("all").map(|s| s=="1"||s=="true").unwrap_or(false) && c.is_admin;
    let cs = if all { st.store.list_clients_all().await } else { st.store.list_clients_by_owner(&c.sub).await }.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    Ok(Json(serde_json::Value::Array(cs.iter().map(|x| client_json(x,true)).collect())))
}
async fn get_client(Auth(c): Auth, State(st): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, AppError> {
    let x = st.store.get_client(&id).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?.ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::CLIENT_NOT_FOUND))?;
    if x.owner_user_id.as_deref() != Some(&c.sub) && !c.is_admin { return Err(AppError::code_only(StatusCode::FORBIDDEN, crate::error::codes::CLIENT_NOT_OWNER)); }
    Ok(Json(client_json(&x,true)))
}
async fn create_client(Auth(c): Auth, State(st): State<AppState>, Json(b): Json<ClientBody>) -> Result<impl IntoResponse, AppError> {
    let name = b.name.filter(|s|!s.is_empty()).unwrap_or_else(|| "unnamed".into());
    let ru = b.redirect_uris.unwrap_or_default();
    if ru.is_empty() { return Err(AppError::code_only(StatusCode::BAD_REQUEST, crate::error::codes::CLIENT_REDIRECT_URI_INVALID)); }
    let id = b.client_id.filter(|s|!s.is_empty()).unwrap_or_else(|| gen_id_random_alnum(16));
    let secret = b.client_secret.filter(|s|!s.is_empty()).unwrap_or_else(|| gen_id_random_alnum(32));
    st.store.create_client(&OAuthClient{id:id.clone(),client_secret:Some(secret),name,redirect_uris:ru,owner_user_id:Some(c.sub.clone())}).await
        .map_err(|e| AppError::with_data(StatusCode::CONFLICT, crate::error::codes::CLIENT_NOT_FOUND, serde_json::json!({"detail":e.to_string()})))?;
    let x = st.store.get_client(&id).await.ok().flatten().unwrap();
    Ok((StatusCode::CREATED, Json(client_json(&x,true))))
}
async fn patch_client(Auth(c): Auth, State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<ClientBody>) -> Result<impl IntoResponse, AppError> {
    let x = st.store.get_client(&id).await.ok().flatten().ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::CLIENT_NOT_FOUND))?;
    if x.owner_user_id.as_deref() != Some(&c.sub) && !c.is_admin { return Err(AppError::code_only(StatusCode::FORBIDDEN, crate::error::codes::CLIENT_NOT_OWNER)); }
    st.store.update_client(&id, b.name.as_deref(), b.redirect_uris.as_deref()).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    Ok(Json(serde_json::json!({"ok":true})))
}
async fn delete_client(Auth(c): Auth, State(st): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, AppError> {
    let x = st.store.get_client(&id).await.ok().flatten().ok_or_else(|| AppError::code_only(StatusCode::NOT_FOUND, crate::error::codes::CLIENT_NOT_FOUND))?;
    if x.owner_user_id.as_deref() != Some(&c.sub) && !c.is_admin { return Err(AppError::code_only(StatusCode::FORBIDDEN, crate::error::codes::CLIENT_NOT_OWNER)); }
    st.store.delete_client(&id).await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- policy ----------
async fn get_policy(Admin(_): Admin, State(st): State<AppState>) -> Result<impl IntoResponse, AppError> {
    let kv = st.store.policy_all().await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    let p: crate::policy::PolicyFile = crate::policy::unfold(&kv.into_iter().collect());
    Ok(Json(serde_json::json!({"policy":p})))
}
async fn patch_policy(Admin(_): Admin, State(st): State<AppState>, Json(v): Json<serde_json::Value>) -> Result<impl IntoResponse, AppError> {
    let s = serde_json::to_string(&v).unwrap_or_default();
    let p: crate::policy::PolicyFile = toml::from_str(&s).map_err(|e| AppError::with_data(StatusCode::BAD_REQUEST, crate::error::codes::POLICY_APPLY_FAILED, serde_json::json!({"detail":e.to_string()})))?;
    let kv = p.flatten();
    st.store.policy_upsert(&kv).await.map_err(|e| AppError::with_data(StatusCode::BAD_REQUEST, crate::error::codes::POLICY_APPLY_FAILED, serde_json::json!({"detail":e.to_string()})))?;
    Ok(Json(serde_json::json!({"ok":true})))
}

async fn get_policy_sql(Admin(_): Admin, State(st): State<AppState>, q: Query<std::collections::HashMap<String,String>>) -> Result<impl IntoResponse, AppError> {
    let d = q.get("dialect").map(|s| s.as_str());
    let backend = match d { Some("mysql") => crate::policy::sqlgen::Dialect::MySql, Some("sqlite") => crate::policy::sqlgen::Dialect::Sqlite,
        None => match st.store.backend() { crate::storage::Backend::MySql => crate::policy::sqlgen::Dialect::MySql, _ => crate::policy::sqlgen::Dialect::Sqlite } };
    let kv = st.store.policy_all().await.map_err(|_| AppError::code_only(StatusCode::INTERNAL_SERVER_ERROR, crate::error::codes::INTERNAL_ERROR))?;
    let map: std::collections::BTreeMap<String,String> = kv.into_iter().collect();
    Ok(crate::policy::sqlgen::upsert_all(backend, &map))
}
// 预留：供 CLI 复用
#[allow(dead_code)]
pub(crate) type SharedInitToken = Arc<RwLock<String>>;
