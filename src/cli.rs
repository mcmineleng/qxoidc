//! CTL：纯 HTTP 客户端，读配置拿 address 调私有 API。不直连 DB。
use clap::Args;

fn base_url() -> String {
    let dir = crate::config::config_dir_path();
    let p = dir.join("config.toml");
    let addr = std::fs::read_to_string(&p).ok()
        .and_then(|s| toml::from_str::<crate::config::Config>(&s).ok())
        .map(|c| c.listen.address)
        .unwrap_or_else(|| "127.0.0.1:8080".into());
    let scheme = if crate::config::Config::load_ok().map(|c| c.listen.tls.is_some()).unwrap_or(false) { "https" } else { "http" };
    format!("{}://{}", scheme, addr)
}

async fn get(path: &str) -> anyhow::Result<serde_json::Value> {
    let u = format!("{}{}", base_url(), path);
    Ok(reqwest::get(&u).await?.json().await?)
}

#[derive(Args)] pub struct ApplyPolicyArgs { file: Option<String>, #[arg(long)] force: bool }
#[derive(Args)] pub struct GenPolicyArgs { file: Option<String> }
#[derive(Args)] pub struct ExportPolicyArgs { file: Option<String> }
#[derive(Args)] pub struct InitArgs { #[arg(long)] username: Option<String>, #[arg(long)] password: Option<String>, #[arg(long)] email: Option<String> }

pub async fn apply_policy(a: ApplyPolicyArgs) {
    let path = a.file.unwrap_or_else(|| "policy.toml".into());
    let body = std::fs::read_to_string(&path).expect("read policy file");
    let u = format!("{}/api/policy?force={}", base_url(), a.force);
    let c = reqwest::Client::new();
    match c.patch(&u).body(body).header("content-type","application/toml").send().await {
        Ok(r) => { println!("status={}", r.status()); println!("{}", r.text().await.unwrap_or_default()); }
        Err(e) => eprintln!("apply-policy failed: {}", e),
    }
}
pub async fn gen_policy(a: GenPolicyArgs) {
    // 只从 DB 取全量，生成 SQL（不碰 policy.toml）
    let v = get("/api/policy/sql").await.ok();
    let sql = v.and_then(|j| j.get("sql").and_then(|s| s.as_str().map(String::from))).unwrap_or_default();
    match a.file { Some(f) => { std::fs::write(&f, &sql).expect("write"); eprintln!("written: {}", f); } None => print!("{}", sql) }
}
pub async fn export_policy(a: ExportPolicyArgs) {
    let v = get("/api/policy").await.ok();
    let s = serde_json::to_string_pretty(&v).unwrap_or_default();
    match a.file { Some(f) => { std::fs::write(&f, &s).expect("write"); eprintln!("written: {}", f); } None => println!("{}", s) }
}
pub async fn init_cmd(a: InitArgs) {
    let st: serde_json::Value = get("/api/init/status").await.unwrap_or(serde_json::Value::Null);
    let token = st.get("inittoken").and_then(|t| t.as_str()).map(String::from);
    let token = match token { Some(t) if !t.is_empty() => t, _ => { eprintln!("already initialized or token unavailable"); return; } };
    let body = serde_json::json!({"token":token,"admin":{"username":a.username.unwrap_or_else(||"admin".into()),"password":a.password.unwrap_or_default(),"email":a.email}});
    let c = reqwest::Client::new();
    match c.post(format!("{}/api/init", base_url())).json(&body).send().await {
        Ok(r) => println!("status={} body={}", r.status(), r.text().await.unwrap_or_default()),
        Err(e) => eprintln!("init failed: {}", e),
    }
}
pub async fn init_status() {
    match get("/api/init/status").await { Ok(v)=>println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()), Err(e)=>eprintln!("{}",e) }
}
