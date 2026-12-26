//! MySQL 实装。上层 database 必须已存在（init 不建库，只建表）。

use anyhow::Result;
use sqlx::mysql::MySqlPool;

use super::{OAuthClient, User, UserUpdate, NewUser};

pub struct MySqlStore(pub MySqlPool);

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(64) PRIMARY KEY,
  username VARCHAR(190) NOT NULL UNIQUE,
  nickname VARCHAR(190) NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  is_admin TINYINT(1) NOT NULL DEFAULT 0,
  email VARCHAR(255),
  avatar_path TEXT,
  username_locked TINYINT(1) NOT NULL DEFAULT 0,
  username_changes BIGINT NOT NULL DEFAULT 0,
  username_window_start DATETIME NULL,
  nickname_changes BIGINT NOT NULL DEFAULT 0,
  nickname_window_start DATETIME NULL,
  created_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS oauth_clients (
  id VARCHAR(64) PRIMARY KEY,
  owner_user_id VARCHAR(64) NOT NULL,
  name VARCHAR(190) NOT NULL,
  redirect_uris TEXT NOT NULL,
  client_secret TEXT NOT NULL,
  created_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS policy (
  policy_key VARCHAR(190) PRIMARY KEY,
  value TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS auth_codes (
  code VARCHAR(190) PRIMARY KEY,
  client_id VARCHAR(64) NOT NULL,
  user_id VARCHAR(64) NOT NULL,
  redirect_uri TEXT NOT NULL,
  scope TEXT,
  code_challenge TEXT,
  code_challenge_method TEXT,
  expires_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
"#;

impl MySqlStore {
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
        sqlx::query("INSERT INTO users (id,username,nickname,password_hash,is_admin,email,created_at) VALUES (?,?,?,?,1,?,NOW())")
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
    is_admin: i8, email: Option<String>, avatar_path: Option<String>,
    username_locked: i8, username_changes: i64, username_window_start: Option<chrono::NaiveDateTime>,
    nickname_changes: i64, nickname_window_start: Option<chrono::NaiveDateTime>, created_at: chrono::NaiveDateTime,
}
impl From<UserRow> for User {
    fn from(r: UserRow) -> Self {
        let tz = |n: chrono::NaiveDateTime| chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(n, chrono::Utc);
        User {
            id: Some(r.id), username: r.username, nickname: Some(r.nickname), password_hash: r.password_hash,
            is_admin: r.is_admin != 0, email: r.email, avatar_path: r.avatar_path,
            username_locked: r.username_locked != 0, username_changes: r.username_changes,
            username_window_start: r.username_window_start.map(tz),
            nickname_changes: r.nickname_changes, nickname_window_start: r.nickname_window_start.map(tz),
            created_at: tz(r.created_at),
        }
    }
}

#[derive(sqlx::FromRow)]
struct ClientRow { id: String, owner_user_id: String, name: String, redirect_uris: String, client_secret: String, created_at: chrono::NaiveDateTime }
impl From<ClientRow> for OAuthClient {
    fn from(r: ClientRow) -> Self {
        OAuthClient {
            id: r.id, owner_user_id: Some(r.owner_user_id), name: r.name,
            redirect_uris: serde_json::from_str(&r.redirect_uris).unwrap_or_default(),
            client_secret: Some(r.client_secret),
            created_at: chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(r.created_at, chrono::Utc),
        }
    }
}
