//! SQLite 实装。建表在 migrate/init 时执行。

use anyhow::Result;
use sqlx::sqlite::SqlitePool;

use super::{AuthCode, OAuthClient, User, UserUpdate, NewUser};

pub struct SqliteStore(pub SqlitePool);

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  nickname TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  email TEXT,
  avatar_path TEXT,
  username_locked INTEGER NOT NULL DEFAULT 0,
  username_changes INTEGER NOT NULL DEFAULT 0,
  username_window_start TEXT,
  nickname_changes INTEGER NOT NULL DEFAULT 0,
  nickname_window_start TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_clients (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  redirect_uris TEXT NOT NULL,
  client_secret TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy (
  policy_key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_codes (
  code TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scope TEXT,
  code_challenge TEXT,
  code_challenge_method TEXT,
  expires_at INTEGER NOT NULL
);
"#;

impl SqliteStore {
    pub async fn migrate(&self) -> Result<()> {
        sqlx::query(SCHEMA).execute(&self.0).await?;
        Ok(())
    }

    pub async fn get_user_by_name(&self, username: &str) -> Result<Option<User>> {
        Ok(sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE username=?").bind(username).fetch_optional(&self.0).await?.map(Into::into))
    }
    pub async fn get_user(&self, id: &str) -> Result<Option<User>> {
        Ok(sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE id=?").bind(id).fetch_optional(&self.0).await?.map(Into::into))
    }
    pub async fn list_users(&self) -> Result<Vec<User>> {
        Ok(sqlx::query_as::<_, UserRow>("SELECT * FROM users ORDER BY created_at").fetch_all(&self.0).await?.into_iter().map(Into::into).collect())
    }
    pub async fn create_admin(&self, u: &NewUser) -> Result<User> {
        let id = u.id.clone().unwrap_or_else(|| crate::crypto::gen_id_random_alnum(12));
        let nick = u.nickname.clone().unwrap_or_else(|| u.username.clone());
        sqlx::query("INSERT INTO users (id,username,nickname,password_hash,is_admin,email,created_at) VALUES (?,?,?,?,1,?,CURRENT_TIMESTAMP)")
            .bind(&id).bind(&u.username).bind(&nick).bind(&u.password_hash).bind(&u.email.as_ref()).execute(&self.0).await?;
        Ok(self.get_user(&id).await?.unwrap())
    }

    pub async fn update_user_fields(&self, id: &str, up: &UserUpdate) -> Result<()> {
        if let Some(v) = &up.nickname { sqlx::query("UPDATE users SET nickname=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.username { sqlx::query("UPDATE users SET username=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.password_hash { sqlx::query("UPDATE users SET password_hash=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.is_admin { sqlx::query("UPDATE users SET is_admin=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.email { sqlx::query("UPDATE users SET email=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.avatar_path { sqlx::query("UPDATE users SET avatar_path=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.username_locked { sqlx::query("UPDATE users SET username_locked=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.username_changes { sqlx::query("UPDATE users SET username_changes=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.username_window_start { sqlx::query("UPDATE users SET username_window_start=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.nickname_changes { sqlx::query("UPDATE users SET nickname_changes=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        if let Some(v) = &up.nickname_window_start { sqlx::query("UPDATE users SET nickname_window_start=? WHERE id=?").bind(v).bind(id).execute(&self.0).await?; }
        Ok(())
    }

    pub async fn create_client(&self, c: &OAuthClient) -> Result<()> {
        sqlx::query("INSERT INTO oauth_clients (id,owner_user_id,name,redirect_uris,client_secret,created_at) VALUES (?,?,?,?,?,?)")
            .bind(&c.id).bind(&c.owner_user_id).bind(&c.name).bind(serde_json::to_string(&c.redirect_uris)?).bind(&c.client_secret).bind(c.created_at.to_rfc3339())
            .execute(&self.0).await?;
        Ok(())
    }
    pub async fn get_client(&self, id: &str) -> Result<Option<OAuthClient>> {
        Ok(sqlx::query_as::<_, ClientRow>("SELECT * FROM oauth_clients WHERE id=?").bind(id).fetch_optional(&self.0).await?.map(Into::into))
    }
    pub async fn list_clients_by_owner(&self, owner: &str) -> Result<Vec<OAuthClient>> {
        Ok(sqlx::query_as::<_, ClientRow>("SELECT * FROM oauth_clients WHERE owner_user_id=?").bind(owner).fetch_all(&self.0).await?.into_iter().map(Into::into).collect())
    }
    pub async fn list_clients_all(&self) -> Result<Vec<OAuthClient>> {
        Ok(sqlx::query_as::<_, ClientRow>("SELECT * FROM oauth_clients").fetch_all(&self.0).await?.into_iter().map(Into::into).collect())
    }
}

#[derive(sqlx::FromRow)]
struct UserRow {
    id: String, username: String, nickname: String, password_hash: String,
    is_admin: i64, email: Option<String>, avatar_path: Option<String>,
    username_locked: i64, username_changes: i64, username_window_start: Option<String>,
    nickname_changes: i64, nickname_window_start: Option<String>, created_at: String,
}
impl From<UserRow> for User {
    fn from(r: UserRow) -> Self {
        let p = |s: &str| chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&chrono::Utc));
        User {
            id: Some(r.id), username: r.username, nickname: Some(r.nickname), password_hash: r.password_hash,
            is_admin: r.is_admin != 0, email: r.email, avatar_path: r.avatar_path,
            username_locked: r.username_locked != 0, username_changes: r.username_changes,
            username_window_start: r.username_window_start.as_deref().and_then(p),
            nickname_changes: r.nickname_changes,
            nickname_window_start: r.nickname_window_start.as_deref().and_then(p),
            created_at: p(&r.created_at).unwrap_or_else(chrono::Utc::now),
        }
    }
}

#[derive(sqlx::FromRow)]
struct ClientRow { id: String, owner_user_id: String, name: String, redirect_uris: String, client_secret: String, created_at: String }
impl From<ClientRow> for OAuthClient {
    fn from(r: ClientRow) -> Self {
        OAuthClient {
            id: r.id, owner_user_id: Some(r.owner_user_id), name: r.name,
            redirect_uris: serde_json::from_str(&r.redirect_uris).unwrap_or_default(),
            client_secret: Some(r.client_secret),
            created_at: chrono::DateTime::parse_from_rfc3339(&r.created_at).map(|d| d.with_timezone(&chrono::Utc)).unwrap_or_else(|_| chrono::Utc::now()),
        }
    }
}

#[allow(dead_code)]
fn _assert_auth_code(_: &AuthCode) {}
