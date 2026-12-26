//! 存储层：SQLite + MySQL 实装；Postgres 占位（不实现）。
//! 策略存 KV 表 policy(policy_key PK, value)。

pub mod mysql;
pub mod sqlite;

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::StorageCfg;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend { Sqlite, MySql, Postgres }

impl Backend {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.to_lowercase().as_str() {
            "sqlite" => Backend::Sqlite,
            "mysql" => Backend::MySql,
            "postgres" | "postgresql" => Backend::Postgres,
            other => anyhow::bail!("unsupported storage backend: {}", other),
        })
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Backend::Sqlite => "sqlite",
            Backend::MySql => "mysql",
            Backend::Postgres => "postgres",
        }
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: Option<String>,
    pub username: String,
    pub nickname: Option<String>,
    pub password_hash: String,
    pub is_admin: bool,
    pub email: Option<String>,
    pub avatar_path: Option<String>,
    pub username_locked: bool,
    pub username_changes: i64,
    pub username_window_start: Option<DateTime<Utc>>,
    pub nickname_changes: i64,
    pub nickname_window_start: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: String,
    pub owner_user_id: Option<String>,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub client_secret: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewUser {
    pub id: Option<String>,
    pub username: String,
    pub nickname: Option<String>,
    pub password_hash: String,
    pub email: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UserUpdate {
    pub nickname: Option<String>,
    pub username: Option<String>,
    pub password_hash: Option<String>,
    pub is_admin: Option<bool>,
    pub email: Option<String>,
    pub avatar_path: Option<String>,
    pub username_locked: Option<bool>,
    pub username_changes: Option<i64>,
    pub username_window_start: Option<Option<DateTime<Utc>>>,
    pub nickname_changes: Option<i64>,
    pub nickname_window_start: Option<Option<DateTime<Utc>>>,
}

#[derive(Debug, Clone)]
pub struct AuthCode {
    pub code: String,
    pub client_id: String,
    pub user_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub expires_at: i64,
}

#[async_trait]
pub trait Store: Send + Sync {
    async fn migrate(&self) -> Result<()>;
    async fn count_admins(&self) -> Result<i64>;
    async fn count_users(&self) -> Result<i64>;
    async fn create_admin(&self, u: &NewUser) -> Result<User>;
    async fn get_user_by_name(&self, username: &str) -> Result<Option<User>>;
    async fn get_user(&self, id: &str) -> Result<Option<User>>;
    async fn list_users(&self) -> Result<Vec<User>>;
    async fn delete_user(&self, id: &str) -> Result<()>;
    async fn update_user_fields(&self, id: &str, up: &UserUpdate) -> Result<()>;
    async fn update_user_id(&self, old: &str, new: &str) -> Result<()>;
    async fn create_client(&self, c: &OAuthClient) -> Result<()>;
    async fn get_client(&self, id: &str) -> Result<Option<OAuthClient>>;
    async fn list_clients_by_owner(&self, owner: &str) -> Result<Vec<OAuthClient>>;
    async fn list_clients_all(&self) -> Result<Vec<OAuthClient>>;
    async fn delete_client(&self, id: &str) -> Result<()>;
    async fn update_client(&self, id: &str, name: Option<&str>, redirect_uris: Option<&[String]>) -> Result<()>;
    async fn save_auth_code(&self, c: &AuthCode) -> Result<()>;
    async fn consume_auth_code(&self, code: &str) -> Result<Option<AuthCode>>;
    async fn policy_all(&self) -> Result<Vec<(String, String)>>;
    async fn policy_upsert_map(&self, kv: &std::collections::BTreeMap<String, String>) -> Result<()>;
    async fn policy_delete_not_in(&self, keep: &[String]) -> Result<()>;
}

/// 统一连接池封装。
pub enum Pool {
    Sqlite(sqlx::SqlitePool),
    MySql(sqlx::MySqlPool),
}

impl Pool {
    pub async fn connect(cfg: &StorageCfg, backend: Backend) -> Result<(Pool, Backend)> {
        Ok(match backend {
            Backend::Sqlite => {
                let url = sqlite_url(cfg)?;
                let p = sqlx::SqlitePool::connect(&url).await?;
                (Pool::Sqlite(p), Backend::Sqlite)
            }
            Backend::MySql => {
                let url = mysql_url(cfg);
                let p = sqlx::MySqlPool::connect(&url).await?;
                (Pool::MySql(p), Backend::MySql)
            }
            Backend::Postgres => anyhow::bail!("postgres backend is reserved and not implemented"),
        })
    }

    async fn set_avatar(&self, id: &str, path: &str) -> Result<()> {
        let mut up = UserUpdate::default();
        up.avatar_path = Some(path.to_string());
        self.update_user_fields(id, &up).await
    }

    pub fn backend(&self) -> Backend { match self { Pool::Sqlite(_) => Backend::Sqlite, Pool::MySql(_) => Backend::MySql } }
    pub async fn update_client(&self, id: &str, name: Option<&str>, ru: Option<&[String]>) -> anyhow::Result<()> {
        match self {
            Pool::Sqlite(p) => {
                if let Some(n) = name { sqlx::query("UPDATE oauth_clients SET name=? WHERE id=?").bind(n).bind(id).execute(p).await?; }
                if let Some(r) = ru { sqlx::query("UPDATE oauth_clients SET redirect_uris=? WHERE id=?").bind(serde_json::to_string(r)?).bind(id).execute(p).await?; }
            }
            Pool::MySql(p) => {
                if let Some(n) = name { sqlx::query("UPDATE oauth_clients SET name=? WHERE id=?").bind(n).bind(id).execute(p).await?; }
                if let Some(r) = ru { sqlx::query("UPDATE oauth_clients SET redirect_uris=? WHERE id=?").bind(serde_json::to_string(r)?).bind(id).execute(p).await?; }
            }
        }
        Ok(())
    }
    pub async fn count_users(&self) -> Result<i64> {
        Ok(match self {
            Pool::Sqlite(p) => sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users").fetch_one(p).await?,
            Pool::MySql(p) => sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users").fetch_one(p).await?,
        })
    }
}

#[async_trait]
impl Store for Pool {
    async fn migrate(&self) -> Result<()> {
        match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).migrate().await,
            Pool::MySql(p) => MySqlStore(p.clone()).migrate().await,
        }
    }
    async fn count_admins(&self) -> Result<i64> {
        Ok(match self {
            Pool::Sqlite(p) => sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE is_admin=1").fetch_one(p).await?,
            Pool::MySql(p) => sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE is_admin=1").fetch_one(p).await?,
        })
    }
    async fn count_users(&self) -> Result<i64> { Pool::count_users(self).await }
    async fn create_admin(&self, u: &NewUser) -> Result<User> {
        let id = u.id.clone().unwrap_or_else(|| crate::crypto::gen_id_random_alnum(12));
        let nick = u.nickname.clone().unwrap_or_else(|| u.username.clone());
        match self {
            Pool::Sqlite(p) => {
                sqlx::query("INSERT INTO users (id,username,nickname,password_hash,is_admin,email,created_at) VALUES (?,?,?,?,1,?,CURRENT_TIMESTAMP)")
                    .bind(&id).bind(&u.username).bind(&nick).bind(&u.password_hash).bind(&u.email).execute(p).await?;
            }
            Pool::MySql(p) => {
                sqlx::query("INSERT INTO users (id,username,nickname,password_hash,is_admin,email,created_at) VALUES (?,?,?,?,1,?,NOW())")
                    .bind(&id).bind(&u.username).bind(&nick).bind(&u.password_hash).bind(&u.email).execute(p).await?;
            }
        }
        Ok(self.get_user(&id).await?.unwrap())
    }
    async fn get_user_by_name(&self, username: &str) -> Result<Option<User>> {
        Ok(match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).get_user_by_name(username).await?,
            Pool::MySql(p) => MySqlStore(p.clone()).get_user_by_name(username).await?,
        })
    }
    async fn get_user(&self, id: &str) -> Result<Option<User>> {
        Ok(match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).get_user(id).await?,
            Pool::MySql(p) => MySqlStore(p.clone()).get_user(id).await?,
        })
    }
    async fn list_users(&self) -> Result<Vec<User>> {
        Ok(match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).list_users().await?,
            Pool::MySql(p) => MySqlStore(p.clone()).list_users().await?,
        })
    }
    async fn delete_user(&self, id: &str) -> Result<()> {
        match self {
            Pool::Sqlite(p) => { sqlx::query("DELETE FROM users WHERE id=?").bind(id).execute(p).await?; }
            Pool::MySql(p) => { sqlx::query("DELETE FROM users WHERE id=?").bind(id).execute(p).await?; }
        }
        Ok(())
    }
    async fn update_user_fields(&self, id: &str, up: &UserUpdate) -> Result<()> {
        match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).update_user_fields(id, up).await,
            Pool::MySql(p) => MySqlStore(p.clone()).update_user_fields(id, up).await,
        }
    }
    async fn update_user_id(&self, old: &str, new: &str) -> Result<()> {
        match self {
            Pool::Sqlite(p) => { sqlx::query("UPDATE users SET id=? WHERE id=?").bind(new).bind(old).execute(p).await?; }
            Pool::MySql(p) => { sqlx::query("UPDATE users SET id=? WHERE id=?").bind(new).bind(old).execute(p).await?; }
        }
        Ok(())
    }
    async fn create_client(&self, c: &OAuthClient) -> Result<()> {
        match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).create_client(c).await,
            Pool::MySql(p) => MySqlStore(p.clone()).create_client(c).await,
        }
    }
    async fn get_client(&self, id: &str) -> Result<Option<OAuthClient>> {
        Ok(match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).get_client(id).await?,
            Pool::MySql(p) => MySqlStore(p.clone()).get_client(id).await?,
        })
    }
    async fn list_clients_by_owner(&self, owner: &str) -> Result<Vec<OAuthClient>> {
        Ok(match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).list_clients_by_owner(owner).await?,
            Pool::MySql(p) => MySqlStore(p.clone()).list_clients_by_owner(owner).await?,
        })
    }
    async fn list_clients_all(&self) -> Result<Vec<OAuthClient>> {
        Ok(match self {
            Pool::Sqlite(p) => SqliteStore(p.clone()).list_clients_all().await?,
            Pool::MySql(p) => MySqlStore(p.clone()).list_clients_all().await?,
        })
    }
    async fn delete_client(&self, id: &str) -> Result<()> {
        match self {
            Pool::Sqlite(p) => { sqlx::query("DELETE FROM oauth_clients WHERE id=?").bind(id).execute(p).await?; }
            Pool::MySql(p) => { sqlx::query("DELETE FROM oauth_clients WHERE id=?").bind(id).execute(p).await?; }
        }
        Ok(())
    }
    async fn update_client(&self, id: &str, name: Option<&str>, ru: Option<&[String]>) -> Result<()> {
        if let Some(n) = name {
            match self {
                Pool::Sqlite(p) => { sqlx::query("UPDATE oauth_clients SET name=? WHERE id=?").bind(n).bind(id).execute(p).await?; }
                Pool::MySql(p) => { sqlx::query("UPDATE oauth_clients SET name=? WHERE id=?").bind(n).bind(id).execute(p).await?; }
            }
        }
        if let Some(v) = ru {
            let s = serde_json::to_string(v)?;
            match self {
                Pool::Sqlite(p) => { sqlx::query("UPDATE oauth_clients SET redirect_uris=? WHERE id=?").bind(s).bind(id).execute(p).await?; }
                Pool::MySql(p) => { sqlx::query("UPDATE oauth_clients SET redirect_uris=? WHERE id=?").bind(s).bind(id).execute(p).await?; }
            }
        }
        Ok(())
    }
    async fn save_auth_code(&self, c: &AuthCode) -> Result<()> {
        match self {
            Pool::Sqlite(p) => { sqlx::query("INSERT OR REPLACE INTO auth_codes(code,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,expires_at) VALUES(?,?,?,?,?,?,?,?)")
                .bind(&c.code).bind(&c.client_id).bind(&c.user_id).bind(&c.redirect_uri).bind(&c.scope).bind(&c.code_challenge).bind(&c.code_challenge_method).bind(c.expires_at).execute(p).await?; }
            Pool::MySql(p) => { sqlx::query("INSERT INTO auth_codes(code,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,expires_at) VALUES(?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE code=VALUES(code)")
                .bind(&c.code).bind(&c.client_id).bind(&c.user_id).bind(&c.redirect_uri).bind(&c.scope).bind(&c.code_challenge).bind(&c.code_challenge_method).bind(c.expires_at).execute(p).await?; }
        }
        Ok(())
    }
    async fn consume_auth_code(&self, code: &str) -> Result<Option<AuthCode>> {
        let row: Option<(String, String, String, String, String, String, String, i64)> = match self {
            Pool::Sqlite(p) => sqlx::query_as("SELECT code,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,expires_at FROM auth_codes WHERE code=?").bind(code).fetch_optional(p).await?,
            Pool::MySql(p) => sqlx::query_as("SELECT code,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,expires_at FROM auth_codes WHERE code=?").bind(code).fetch_optional(p).await?,
        };
        let Some(r) = row else { return Ok(None) };
        match self {
            Pool::Sqlite(p) => { sqlx::query("DELETE FROM auth_codes WHERE code=?").bind(code).execute(p).await?; }
            Pool::MySql(p) => { sqlx::query("DELETE FROM auth_codes WHERE code=?").bind(code).execute(p).await?; }
        }
        Ok(Some(AuthCode { code: r.0, client_id: r.1, user_id: r.2, redirect_uri: r.3, scope: r.4, code_challenge: r.5, code_challenge_method: r.6, expires_at: r.7 }))
    }
    async fn policy_all(&self) -> Result<Vec<(String, String)>> {
        Ok(match self {
            Pool::Sqlite(p) => sqlx::query_as("SELECT policy_key, value FROM policy").fetch_all(p).await?,
            Pool::MySql(p) => sqlx::query_as("SELECT policy_key, value FROM policy").fetch_all(p).await?,
        })
    }
    async fn policy_upsert_map(&self, kv: &std::collections::BTreeMap<String, String>) -> Result<()> {
        for (k, v) in kv {
            match self {
                Pool::Sqlite(p) => { sqlx::query("INSERT INTO policy (policy_key,value) VALUES (?,?) ON CONFLICT(policy_key) DO UPDATE SET value=excluded.value").bind(k).bind(v).execute(p).await?; }
                Pool::MySql(p) => { sqlx::query("INSERT INTO policy (policy_key,value) VALUES (?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)").bind(k).bind(v).execute(p).await?; }
            }
        }
        Ok(())
    }
    async fn policy_delete_not_in(&self, keep: &[String]) -> Result<()> {
        if keep.is_empty() {
            match self {
                Pool::Sqlite(p) => { sqlx::query("DELETE FROM policy").execute(p).await?; }
                Pool::MySql(p) => { sqlx::query("DELETE FROM policy").execute(p).await?; }
            }
            return Ok(());
        }
        let mut q = String::from("DELETE FROM policy WHERE policy_key NOT IN (");
        for (i, _) in keep.iter().enumerate() { if i > 0 { q.push(','); } q.push('?'); }
        q.push(')');
        match self {
            Pool::Sqlite(p) => { let mut qy = sqlx::query(&q); for k in keep { qy = qy.bind(k); } qy.execute(p).await?; }
            Pool::MySql(p) => { let mut qy = sqlx::query(&q); for k in keep { qy = qy.bind(k); } qy.execute(p).await?; }
        }
        Ok(())
    }
}

pub fn sqlite_url(cfg: &StorageCfg) -> Result<String> {
    if let Some(u) = cfg.url.as_ref() { return Ok(u.clone()); }
    let f = cfg.database.as_ref().map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from("data/qxoidc.db"));
    Ok(format!("sqlite://{}?mode=rwc", f.display()))
}

pub fn mysql_url(cfg: &StorageCfg) -> String {
    if let Some(u) = cfg.url.as_ref() { return u.clone(); }
    let host = cfg.host.as_deref().unwrap_or("127.0.0.1");
    let port = cfg.port.unwrap_or(3306);
    let db = cfg.database.as_deref().unwrap_or("qxoidc");
    let user = cfg.username.as_deref().unwrap_or("qxoidc");
    let pass = cfg.password.as_deref().unwrap_or("");
    format!("mysql://{}:{}@{}:{}/{}", user, pass, host, port, db)
}

/// MySQL 服务可达性（区分“连不上”与“库不存在”）
pub async fn mysql_reachable(cfg: &StorageCfg) -> bool {
    let host = cfg.host.as_deref().unwrap_or("127.0.0.1");
    let port = cfg.port.unwrap_or(3306);
    let user = cfg.username.as_deref().unwrap_or("qxoidc");
    let pass = cfg.password.as_deref().unwrap_or("");
    sqlx::mysql::MySqlPool::connect(&format!("mysql://{}:{}@{}:{}/", user, pass, host, port))
        .await.is_ok()
}
