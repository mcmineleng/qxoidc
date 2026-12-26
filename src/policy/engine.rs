//! 策略引擎：自然月重置计数；用户名可改性与频率；ID 生成模式。

use chrono::{Utc, Datelike};
use crate::storage::{Pool, User, UserUpdate};
use super::PolicyFile;

pub fn month_key() -> String {
    let n = Utc::now();
    format!("{:04}-{:02}", n.year(), n.month())
}

/// 自然月重置：window_start 与当前不在同月 -> 计数归零
pub fn roll_month(count: i64, start: &Option<chrono::DateTime<Utc>>) -> (i64, bool) {
    let now = Utc::now();
    match start {
        Some(s) if s.year() == now.year() && s.month() == now.month() => (count, false),
        _ => (0, true),
    }
}

pub async fn next_user_id(store: &Pool, p: &PolicyFile) -> anyhow::Result<String> {
    Ok(match p.user_id.mode.as_str() {
        "autoincrement" => (store.count_users().await? + 1).to_string(),
        "random_num" => crate::crypto::gen_id_random_num(p.user_id.random_len),
        "random_alnum" => crate::crypto::gen_id_random_alnum(p.user_id.random_len),
        other => anyhow::bail!("unknown user_id.mode: {}", other),
    })
}

/// 检查改名是否允许；Err=(code, data)
pub fn check_rename(user: &User, field: &str, pol: &PolicyFile) -> Result<(), (&'static str, serde_json::Value)> {
    use crate::error::codes::*;
    let (changeable, max, count, start, locked) = match field {
        "username" => (pol.username.changeable, pol.username.max_changes, user.username_changes, &user.username_window_start, user.username_locked),
        "nickname" => (pol.nickname.changeable, pol.nickname.max_changes, user.nickname_changes, &user.nickname_window_start, false),
        _ => return Err((INTERNAL_ERROR, serde_json::json!({}))),
    };
    if field == "username" && locked {
        return Err((USER_USERNAME_LOCKED, serde_json::json!({"field": "username"})));
    }
    if !changeable {
        return Err((USER_USERNAME_LOCKED, serde_json::json!({"field": field, "reason": "policy_disabled"})));
    }
    let (c, _) = roll_month(count, start);
    if max > 0 && c >= max {
        return Err((USER_USERNAME_CHANGE_RATE_LIMITED,
            serde_json::json!({"field": field, "remaining": 0, "window": month_key(), "max": max})));
    }
    Ok(())
}

pub fn bump_rename(up: &mut UserUpdate, user: &User, field: &str) {
    let (c, reset) = if field == "username" {
        roll_month(user.username_changes, &user.username_window_start)
    } else {
        roll_month(user.nickname_changes, &user.nickname_window_start)
    };
    let now = Some(Utc::now());
    if field == "username" {
        up.username_changes = Some(c + 1);
        if reset { up.username_window_start = Some(now); }
    } else {
        up.nickname_changes = Some(c + 1);
        if reset { up.nickname_window_start = Some(now); }
    }
}

pub async fn current(store: &Pool) -> anyhow::Result<PolicyFile> {
    let kv = store.policy_all().await?;
    let map: BTreeMap<String, String> = kv.into_iter().collect();
    Ok(crate::policy::unfold(&map))
}
