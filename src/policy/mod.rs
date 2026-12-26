//! 策略：真源在 DB（KV 表 policy_key TEXT PK, value TEXT）。
//! policy.toml 是声明式期望状态；apply-policy 推进 DB。
//! gen-policy 只从 DB 全量取，生成 SQL（纯 Rust，不外包 sqlite3/mysql CLI）。
//! export-policy DB -> stdout/文件。

pub mod sqlgen;
pub mod engine;

use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use std::collections::BTreeMap;

/// policy.toml 顶层。全部可选；缺省由 DB 已有值/默认补齐。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PolicyFile {
    #[serde(default)]
    pub user_id: UserIdPolicy,
    #[serde(default)]
    pub username: UsernamePolicy,
    #[serde(default)]
    pub nickname: NicknamePolicy,
}

impl Serialize for PolicyFile {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error> where S: Serializer {
        let mut st = s.serialize_struct("PolicyFile", 3)?;
        st.serialize_field("user_id", &self.user_id)?;
        st.serialize_field("username", &self.username)?;
        st.serialize_field("nickname", &self.nickname)?;
        st.end()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserIdPolicy {
    #[serde(default = "default_id_mode")]
    pub mode: String,
    #[serde(default = "default_random_len")]
    pub random_len: usize,
}
impl Default for UserIdPolicy {
    fn default() -> Self { Self { mode: default_id_mode(), random_len: default_random_len() } }
}
impl Serialize for UserIdPolicy {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error> where S: Serializer {
        let mut st = s.serialize_struct("UserIdPolicy", 2)?;
        st.serialize_field("mode", &self.mode)?;
        st.serialize_field("random_len", &self.random_len)?;
        st.end()
    }
}
fn default_id_mode() -> String { "autoincrement".into() }
fn default_random_len() -> usize { 12 }

#[derive(Debug, Clone, Deserialize)]
pub struct UsernamePolicy {
    #[serde(default = "default_true")]
    pub changeable: bool,
    #[serde(default = "default_username_max")]
    pub max_changes: i64,
    #[serde(default = "default_month_secs")]
    pub window_secs: i64,
}
impl Default for UsernamePolicy {
    fn default() -> Self {
        Self { changeable: true, max_changes: default_username_max(), window_secs: default_month_secs() }
    }
}
impl Serialize for UsernamePolicy {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error> where S: Serializer {
        let mut st = s.serialize_struct("UsernamePolicy", 3)?;
        st.serialize_field("changeable", &self.changeable)?;
        st.serialize_field("max_changes", &self.max_changes)?;
        st.serialize_field("window_secs", &self.window_secs)?;
        st.end()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NicknamePolicy {
    #[serde(default = "default_true")]
    pub changeable: bool,
    #[serde(default = "default_zero")]
    pub max_changes: i64,
    #[serde(default = "default_zero")]
    pub window_secs: i64,
}
impl Default for NicknamePolicy {
    fn default() -> Self { Self { changeable: true, max_changes: 0, window_secs: 0 } }
}
impl Serialize for NicknamePolicy {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error> where S: Serializer {
        let mut st = s.serialize_struct("NicknamePolicy", 3)?;
        st.serialize_field("changeable", &self.changeable)?;
        st.serialize_field("max_changes", &self.max_changes)?;
        st.serialize_field("window_secs", &self.window_secs)?;
        st.end()
    }
}

fn default_true() -> bool { true }
fn default_zero() -> i64 { 0 }
fn default_username_max() -> i64 { 5 }
fn default_month_secs() -> i64 { 2_592_000 }

/// 展平成 KV（点分 key），与 DB 行一一对应。
pub fn flatten(p: &PolicyFile) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("user_id.mode".into(), p.user_id.mode.clone());
    m.insert("user_id.random_len".into(), p.user_id.random_len.to_string());
    m.insert("username.changeable".into(), p.username.changeable.to_string());
    m.insert("username.max_changes".into(), p.username.max_changes.to_string());
    m.insert("username.window_secs".into(), p.username.window_secs.to_string());
    m.insert("nickname.changeable".into(), p.nickname.changeable.to_string());
    m.insert("nickname.max_changes".into(), p.nickname.max_changes.to_string());
    m.insert("nickname.window_secs".into(), p.nickname.window_secs.to_string());
    m
}

/// 从 KV 折叠回 PolicyFile（缺失键用默认）
pub fn unfold(kv: &BTreeMap<String, String>) -> PolicyFile {
    let mut p = PolicyFile::default();
    if let Some(v) = kv.get("user_id.mode") { p.user_id.mode = v.clone(); }
    if let Some(v) = kv.get("user_id.random_len") { p.user_id.random_len = v.parse().unwrap_or(12); }
    if let Some(v) = kv.get("username.changeable") { p.username.changeable = v.parse().unwrap_or(true); }
    if let Some(v) = kv.get("username.max_changes") { p.username.max_changes = v.parse().unwrap_or(5); }
    if let Some(v) = kv.get("username.window_secs") { p.username.window_secs = v.parse().unwrap_or(2_592_000); }
    if let Some(v) = kv.get("nickname.changeable") { p.nickname.changeable = v.parse().unwrap_or(true); }
    if let Some(v) = kv.get("nickname.max_changes") { p.nickname.max_changes = v.parse().unwrap_or(0); }
    if let Some(v) = kv.get("nickname.window_secs") { p.nickname.window_secs = v.parse().unwrap_or(0); }
    p
}

pub fn parse_toml(s: &str) -> anyhow::Result<PolicyFile> { Ok(toml::from_str(s)?) }

/// policy.toml 的所有合法 key（--force 严格同步时用于保留集）
pub const ALL_KEYS: &[&str] = &[
    "user_id.mode", "user_id.random_len",
    "username.changeable", "username.max_changes", "username.window_secs",
    "nickname.changeable", "nickname.max_changes", "nickname.window_secs",
];
