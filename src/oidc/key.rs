use std::path::Path;
use base64::Engine;
use sha2::Digest;
pub struct SigningKey { pub kid: String, pub pem: String }
pub fn ensure_keys(dir: &str) -> std::io::Result<()> {
    let p = Path::new(dir).join("qxoidc_rsa.pem");
    if p.exists() { return Ok(()); }
    if let Some(pp) = p.parent() { std::fs::create_dir_all(pp)?; }
    std::fs::write(p, rsa_generate())?;
    Ok(())
}
pub fn kid(dir: &str) -> String {
    load_or_gen_signing_key(dir).map(|k| k.kid).unwrap_or_else(|_| "default".into())
}
pub fn load_or_gen_signing_key(dir: &str) -> anyhow::Result<SigningKey> {
    let p = Path::new(dir).join("qxoidc_rsa.pem");
    let pem = if p.exists() { std::fs::read_to_string(&p)? } else { let s = rsa_generate(); std::fs::create_dir_all(Path::new(dir)).ok(); std::fs::write(&p,&s).ok(); s };
    let kid = format!("{:x}", sha2::Sha256::digest(pem.as_bytes()))[..16].to_string();
    Ok(SigningKey { kid, pem })
}
pub fn public_jwk(k: &SigningKey) -> anyhow::Result<serde_json::Value> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::traits::PublicKeyParts;
    let pk = rsa::RsaPrivateKey::from_pkcs8_pem(&k.pem)?.to_public_key();
    Ok(serde_json::json!({"kty":"RSA","use":"sig","alg":"RS256","kid":k.kid,
        "n":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.n().to_bytes_be()),
        "e":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.e().to_bytes_be())}))
}
fn rsa_generate() -> String {
    use rsa::pkcs8::EncodePrivateKey;
    let mut rng = rand::thread_rng();
    let sk = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
    sk.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).expect("pem").to_string()
}
