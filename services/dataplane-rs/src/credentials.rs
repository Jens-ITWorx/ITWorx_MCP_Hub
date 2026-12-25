//! Pinned, issuer-scoped JWKS. No endpoint or identity is selected by a JWT header.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as URL, Engine};
use ring::{hmac, signature};
use std::path::Path;

#[derive(Clone, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Credentials {
    providers: Vec<Provider>,
    demo: bool,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Provider {
    issuer: String,
    audience: String,
    jwks: Option<Jwks>,
    #[serde(default)]
    loopback_jwks: bool,
    #[serde(default = "default_ttl")]
    cache_ttl_seconds: u64,
    #[serde(skip)]
    cache: Arc<Cache>,
    #[serde(default = "default_skew")]
    clock_skew_seconds: u64,
}

fn default_ttl() -> u64 {
    300
}

#[derive(Default)]
struct Cache {
    keys: std::sync::RwLock<Option<(Instant, Arc<Jwks>)>>,
    refresh: tokio::sync::Mutex<Refresh>,
}

// Cache contents do not participate in snapshot policy equality.
impl PartialEq for Cache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

#[derive(Default)]
struct Refresh {
    forced: Option<Instant>,
    failed: Option<Instant>,
}

impl Provider {
    fn fresh(&self) -> Result<Option<Arc<Jwks>>, Failure> {
        let lock = self.cache.keys.read().map_err(|_| DOWN)?;
        let ttl = Duration::from_secs(self.cache_ttl_seconds.clamp(30, 900));
        Ok(lock
            .as_ref()
            .filter(|(at, _)| at.elapsed() < ttl)
            .map(|(_, keys)| keys.clone()))
    }

    async fn fetch(&self, client: &reqwest::Client) -> Result<Jwks, Failure> {
        // Only a trusted local mirror. No redirects, token URLs or caller-supplied headers.
        let issuer = format!("{:x}", Sha256::digest(self.issuer.as_bytes()));
        let mut response = client
            .get(format!("http://127.0.0.1:9001/{issuer}/jwks.json"))
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|_| DOWN)?;
        if response.status() != StatusCode::OK {
            return Err(DOWN);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| DOWN)? {
            if chunk.len() > 262144 - bytes.len() {
                return Err(DOWN);
            }
            bytes.extend_from_slice(&chunk);
        }
        let keys: Jwks = serde_json::from_slice(&bytes).map_err(|_| DOWN)?;
        let mut seen = std::collections::HashSet::new();
        if keys.keys.is_empty()
            || keys.keys.len() > 128
            || keys.keys.iter().any(|k| {
                k.kid.is_empty()
                    || !seen.insert(&k.kid)
                    || k.kty != "RSA"
                    || !decode(&k.n).is_ok_and(|n| (256..=1024).contains(&n.len()))
                    || !decode(&k.e).is_ok_and(|e| (1..=5).contains(&e.len()))
            })
        {
            return Err(DOWN);
        }
        Ok(keys)
    }

    async fn refresh(&self, kid: &str, client: &reqwest::Client) -> Result<(), Failure> {
        let known = |keys: &Jwks| keys.keys.iter().any(|k| k.kid == kid);
        if self.fresh()?.as_deref().is_some_and(known) {
            return Ok(());
        }
        let mut state = self.cache.refresh.lock().await;
        let cached = self.fresh()?;
        if cached.as_deref().is_some_and(known) {
            return Ok(());
        }
        if state
            .failed
            .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
        {
            return Err(DOWN);
        }
        if cached.is_some() {
            if state
                .forced
                .is_some_and(|at| at.elapsed() < Duration::from_secs(10))
            {
                return Err(TOKEN);
            }
            state.forced = Some(Instant::now());
        }
        let keys = self.fetch(client).await.map_err(|err| {
            state.failed = Some(Instant::now());
            err
        })?;
        state.failed = None;
        let found = known(&keys);
        *self.cache.keys.write().map_err(|_| DOWN)? = Some((Instant::now(), Arc::new(keys)));
        if !found {
            state.forced = Some(Instant::now());
            return Err(TOKEN);
        }
        Ok(())
    }
}

fn default_skew() -> u64 {
    60
}

#[derive(Clone, Deserialize, PartialEq)]
struct Jwks {
    keys: Vec<Key>,
}

#[derive(Clone, Deserialize, PartialEq)]
struct Key {
    kid: String,
    kty: String,
    n: String,
    e: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    crit: Option<Vec<String>>,
    b64: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
    #[serde(rename = "groups")]
    _groups: Option<Audience>,
    #[serde(rename = "roles")]
    _roles: Option<Audience>,
    #[serde(rename = "azp")]
    _azp: Option<String>,
    #[serde(rename = "client_id")]
    _client_id: Option<String>,
    #[serde(rename = "nonce")]
    _nonce: Option<String>,
}

impl Provider {
    fn expiry(&self, claims: &Claims, time: u64) -> Result<u64, Failure> {
        let skew = self.clock_skew_seconds;
        let expiry = claims.exp.checked_add(skew).ok_or(TOKEN)?;
        let audience = match &claims.aud {
            Audience::One(a) => a == &self.audience,
            Audience::Many(a) => a.contains(&self.audience),
        };
        if !audience
            || self.audience.is_empty()
            || claims.iss != self.issuer
            || !self.issuer.starts_with("https://")
            || self.issuer.contains('@')
            || self.issuer.chars().count() > 2048
            || !(1..=512).contains(&claims.sub.chars().count())
            || skew > 120
            || expiry <= time
            || claims.exp > 253402300799
            || claims.iat > time.saturating_add(skew)
            || claims.nbf.is_some_and(|t| t > time.saturating_add(skew))
        {
            return Err(TOKEN);
        }
        Ok(expiry)
    }
}

fn decode(data: &str) -> Result<Vec<u8>, Failure> {
    URL.decode(data).map_err(|_| TOKEN)
}

impl Credentials {
    pub fn rotating(&self) -> bool {
        self.providers.iter().any(|p| p.loopback_jwks)
    }

    pub async fn refresh(&self, token: &str, client: &reqwest::Client) -> Result<(), Failure> {
        if !self.rotating() {
            return Ok(());
        }
        let token = token.strip_prefix("Bearer ").ok_or(TOKEN)?.trim();
        if token.starts_with("demo_") || !token.contains('.') {
            return Ok(());
        }
        if token.len() > 65536 {
            return Err(TOKEN);
        }
        let (signed, sig) = token.rsplit_once('.').ok_or(TOKEN)?;
        if !(256..=1024).contains(&decode(sig)?.len()) {
            return Err(TOKEN);
        }
        let (header, payload) = signed.split_once('.').ok_or(TOKEN)?;
        let h: Header = serde_json::from_slice(&decode(header)?).map_err(|_| TOKEN)?;
        if h.alg != "RS256" || h.kid.is_empty() || h.crit.is_some() || h.b64 == Some(false) {
            return Err(TOKEN);
        }
        let c: Claims = serde_json::from_slice(&decode(payload)?).map_err(|_| TOKEN)?;
        let mut providers = self.providers.iter().filter(|p| p.issuer == c.iss);
        let provider = providers.next().ok_or(TOKEN)?;
        if providers.next().is_some() {
            return Err(TOKEN);
        }
        if provider.loopback_jwks {
            if provider.jwks.is_some() {
                return Err(TOKEN);
            }
            provider.expiry(&c, now())?;
            provider.refresh(&h.kid, client).await?;
        }
        Ok(())
    }

    pub fn verify(&self, token: &str) -> Result<(String, String, u64), Failure> {
        let token = token.strip_prefix("Bearer ").ok_or(TOKEN)?.trim();
        if token.len() > 65536 || token.is_empty() {
            return Err(TOKEN);
        }
        if let Some(body) = token.strip_prefix("demo_") {
            if !self.demo {
                return Err(TOKEN);
            }
            let key =
                std::fs::read_to_string("/run/hub/demo_token_signing_key").map_err(|_| TOKEN)?;
            return demo(
                body,
                key.trim().as_bytes(),
                Path::new("/run/hub/demo-token-revocations.json"),
            );
        }
        let (signed, sig) = token.rsplit_once('.').ok_or(TOKEN)?;
        let (header, payload) = signed.split_once('.').ok_or(TOKEN)?;
        let h: Header = serde_json::from_slice(&decode(header)?).map_err(|_| TOKEN)?;
        if h.alg != "RS256" || h.kid.is_empty() || h.crit.is_some() || h.b64 == Some(false) {
            return Err(TOKEN);
        }
        let c: Claims = serde_json::from_slice(&decode(payload)?).map_err(|_| TOKEN)?;
        let mut providers = self.providers.iter().filter(|p| p.issuer == c.iss);
        let provider = providers.next().ok_or(TOKEN)?;
        let cached;
        let source = if provider.loopback_jwks {
            if provider.jwks.is_some() {
                return Err(TOKEN);
            }
            cached = provider.fresh()?.ok_or(DOWN)?;
            cached.as_ref()
        } else {
            provider.jwks.as_ref().ok_or(TOKEN)?
        };
        let mut keys = source.keys.iter().filter(|k| k.kid == h.kid);
        let k = keys.next().ok_or(TOKEN)?;
        if providers.next().is_some()
            || keys.next().is_some()
            || k.kty != "RSA"
            || k.alg.as_deref().is_some_and(|a| a != "RS256")
            || k.usage.as_deref().is_some_and(|u| u != "sig")
            || k.key_ops
                .as_ref()
                .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
        {
            return Err(TOKEN);
        }
        let public = signature::RsaPublicKeyComponents {
            n: decode(&k.n)?,
            e: decode(&k.e)?,
        };
        public
            .verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                signed.as_bytes(),
                &decode(sig)?,
            )
            .map_err(|_| TOKEN)?;
        let expiry = provider.expiry(&c, now())?;
        Ok((c.iss, c.sub, expiry))
    }
}

#[derive(Deserialize)]
struct DemoClaims {
    jti: String,
    exp: u64,
    iat: u64,
}

#[derive(Deserialize)]
struct Revocations {
    #[serde(rename = "revokedJtis")]
    ids: Vec<String>,
}

fn demo(body: &str, key: &[u8], path: &Path) -> Result<(String, String, u64), Failure> {
    if key.len() < 32 {
        return Err(TOKEN);
    }
    let (payload, sig) = body.split_once('.').ok_or(TOKEN)?;
    let mac = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&mac, payload.as_bytes(), &decode(sig)?).map_err(|_| TOKEN)?;
    let claims: DemoClaims = serde_json::from_slice(&decode(payload)?).map_err(|_| TOKEN)?;
    if !(1..=64).contains(&claims.jti.chars().count())
        || claims.exp <= now()
        || claims.exp > 253402300799
        || claims.iat > 253402300799
    {
        return Err(TOKEN);
    }
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => {
            let bytes = std::fs::read(path).map_err(|_| TOKEN)?;
            let list: Revocations = serde_json::from_slice(&bytes).map_err(|_| TOKEN)?;
            if list.ids.contains(&claims.jti) {
                return Err(TOKEN);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(TOKEN),
    }
    Ok((
        "itworx-mcp-hub:demo-token".into(),
        "mobilityops-demo".into(),
        claims.exp,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audience_and_skew_boundaries() {
        let provider: Provider = serde_json::from_value(json!({
            "issuer":"https://issuer.invalid", "audience":"hub", "jwks":{"keys":[]}
        }))
        .unwrap();
        let mut claims: Claims = serde_json::from_value(json!({
            "iss":"https://issuer.invalid","sub":"subject","aud":["extra","hub"],
            "iat":100,"exp":200,"nbf":100
        }))
        .unwrap();
        assert_eq!(provider.expiry(&claims, 259), Ok(260));
        assert_eq!(provider.expiry(&claims, 260), Err(TOKEN));
        assert_eq!(provider.expiry(&claims, 39), Err(TOKEN));
        claims.nbf = Some(161);
        assert_eq!(provider.expiry(&claims, 100), Err(TOKEN));
        claims.nbf = None;
        claims.aud = Audience::One("other".into());
        assert_eq!(provider.expiry(&claims, 100), Err(TOKEN));
    }

    #[test]
    fn demo_identity_and_revocations() {
        let path = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let key = [42; 32];
        let exp = now() + 600;
        let payload =
            URL.encode(json!({"jti":"one","iat":now(),"exp":exp,"sub":"other"}).to_string());
        let mac = hmac::Key::new(hmac::HMAC_SHA256, &key);
        let sig = URL.encode(hmac::sign(&mac, payload.as_bytes()).as_ref());
        let body = format!("{payload}.{sig}");
        assert_eq!(
            demo(&body, &key, &path),
            Ok((
                "itworx-mcp-hub:demo-token".into(),
                "mobilityops-demo".into(),
                exp
            ))
        );
        assert_eq!(demo(&body, &[43; 32], &path), Err(TOKEN));
        std::fs::write(&path, br#"{"revokedJtis":["one"]}"#).unwrap();
        assert_eq!(demo(&body, &key, &path), Err(TOKEN));
        std::fs::write(&path, b"{}").unwrap();
        assert_eq!(demo(&body, &key, &path), Err(TOKEN));
        std::fs::remove_file(path).unwrap();
    }
}
