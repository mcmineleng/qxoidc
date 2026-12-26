//! SQL 生成（纯 Rust，不调用外部 sqlite3/mysql）。
//! gen-policy 从 DB 全量取 KV，生成对应方言的 SQL 文本。

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
pub enum Dialect { Sqlite, MySql }

fn esc(d: Dialect, s: &str) -> String {
    match d {
        Dialect::Sqlite => s.replace('\'', "''"),
        Dialect::MySql => s.replace('\\', "\\\\").replace('\'', "\\'"),
    }
}

/// 建表语句（KV 策略表）。幂等。
pub fn create_table(d: Dialect) -> String {
    match d {
        Dialect::Sqlite => {
            "CREATE TABLE IF NOT EXISTS policy (\n  policy_key TEXT PRIMARY KEY,\n  value TEXT NOT NULL\n);".into()
        }
        Dialect::MySql => {
            "CREATE TABLE IF NOT EXISTS policy (\n  policy_key VARCHAR(190) PRIMARY KEY,\n  value TEXT NOT NULL\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;".into()
        }
    }
}

/// 从全量 KV 生成 upsert SQL。
pub fn upsert_all(d: Dialect, kv: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    out.push_str(&create_table(d));
    out.push_str("\n\n");
    for (k, v) in kv {
        let (k, v) = (esc(d, k), esc(d, v));
        let s = match d {
            Dialect::Sqlite => format!(
                "INSERT INTO policy (policy_key, value) VALUES ('{}', '{}') \
                 ON CONFLICT(policy_key) DO UPDATE SET value=excluded.value;",
                k, v
            ),
            Dialect::MySql => format!(
                "INSERT INTO policy (policy_key, value) VALUES ('{}', '{}') \
                 ON DUPLICATE KEY UPDATE value=VALUES(value);",
                k, v
            ),
        };
        out.push_str(&s);
        out.push('\n');
    }
    out
}

/// 严格同步（--force）：删除 DB 中不在 keep 集合里的 key
pub fn delete_not_in(d: Dialect, keep: &[String]) -> String {
    if keep.is_empty() {
        return "DELETE FROM policy;".into();
    }
    let list = keep.iter().map(|k| format!("'{}'", esc(d, k))).collect::<Vec<_>>().join(",");
    let _ = d;
    format!("DELETE FROM policy WHERE policy_key NOT IN ({});", list)
}
