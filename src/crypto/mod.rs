//! 口令哈希(argon2) + 随机 ID/token + 会话与 OIDC JWT(HS256)。

use argon2::{Argon2, PasswordVerifier, password_hash::{SaltString, PasswordHasher, PasswordHash}};
use rand::RngCore;
use rand::distributions::{Alphanumeric, Distribution};

pub fn hash_password(pw: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut rand::thread_rng());
    // argon2::password_hash::Error 未实现 std::error::Error，不能直接 `?` 进 anyhow
    Argon2::default().hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))
}
pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).and_then(|p| Argon2::default().verify_password(pw.as_bytes(), &p).map(|_| ())).is_ok()
}
fn key_path() -> std::path::PathBuf { std::path::PathBuf::from(env!("QXOIDC_DEFAULT_STORAGE_DIR")).join("qxoidc.key") }
pub fn session_secret() -> anyhow::Result<Vec<u8>> {
    let p = key_path();
    if p.exists() { Ok(std::fs::read(&p)?) }
    else { let mut k = [0u8; 32]; rand::thread_rng().fill_bytes(&mut k);
        if let Some(d) = p.parent() { std::fs::create_dir_all(d).ok(); }
        std::fs::write(&p, &k)?; Ok(k.to_vec()) }
}
#[derive(Debug, Clone)] pub struct SessionClaims { pub sub: String, pub username: String, pub is_admin: bool, pub exp: i64 }
pub fn gen_id_random_num(len: usize) -> String { let mut r = rand::thread_rng(); (0..len).map(|_| (b'0' + (r.next_u32()%10) as u8) as char).collect() }
pub fn gen_id_random_alnum(len: usize) -> String { let mut r = rand::thread_rng(); (0..len).map(|_| Alphanumeric.sample(&mut r) as char).collect() }
pub fn random_token(len: usize) -> String { let mut b = vec![0u8; len]; rand::thread_rng().fill_bytes(&mut b); hex::encode(b) }

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct JwtClaims { pub iss: String, pub sub: String, pub aud: String, pub exp: i64, pub iat: i64,
    #[serde(default)] pub typ: String, #[serde(default)] pub scope: String, #[serde(default)] pub username: String }
fn hs() -> anyhow::Result<Vec<u8>> { session_secret() }
fn enc(c: &JwtClaims) -> anyhow::Result<String> { use jsonwebtoken::{encode, Header, EncodingKey}; Ok(encode(&Header::default(), c, &EncodingKey::from_secret(&hs()?))?) }
pub fn verify_jwt(t: &str) -> anyhow::Result<JwtClaims> {
    use jsonwebtoken::{decode, DecodingKey, Validation};
    Ok(decode::<JwtClaims>(t, &DecodingKey::from_secret(&hs()?), &Validation::default())?.claims)
}
pub fn sign_access_token(kid: &str, iss: &str, cid: &str, uid: &str, scope: &str, ttl: i64) -> anyhow::Result<String> {
    let n = chrono::Utc::now().timestamp(); let _ = kid;
    enc(&JwtClaims { iss: iss.into(), sub: uid.into(), aud: cid.into(), exp: n+ttl, iat: n, typ: "access".into(), scope: scope.into(), username: String::new() })
}
pub fn sign_id_token(kid: &str, iss: &str, cid: &str, uid: &str, username: &str) -> anyhow::Result<String> {
    let n = chrono::Utc::now().timestamp(); let _ = kid;
    enc(&JwtClaims { iss: iss.into(), sub: uid.into(), aud: cid.into(), exp: n+3600, iat: n, typ: "id".into(), scope: String::new(), username: username.into() })
}
pub fn sign_refresh_token(iss: &str, cid: &str, uid: &str, scope: &str) -> anyhow::Result<String> {
    let n = chrono::Utc::now().timestamp();
    enc(&JwtClaims { iss: iss.into(), sub: uid.into(), aud: cid.into(), exp: n+86400*30, iat: n, typ: "refresh".into(), scope: scope.into(), username: String::new() })
}
pub fn sign_session(claims: &SessionClaims, _secret: &[u8]) -> anyhow::Result<String> {
    let n = chrono::Utc::now().timestamp();
    enc(&JwtClaims { iss: "qxoidc".into(), sub: claims.sub.clone(), aud: "session".into(), exp: claims.exp, iat: n,
        typ: if claims.is_admin { "admin" } else { "user" }.into(), scope: String::new(), username: claims.username.clone() })
}
pub fn verify_session(token: &str, _secret: &[u8]) -> anyhow::Result<SessionClaims> {
    let c = verify_jwt(token)?;
    if c.aud != "session" { anyhow::bail!("not a session token"); }
    Ok(SessionClaims { sub: c.sub, username: c.username, is_admin: c.typ == "admin", exp: c.exp })
}
