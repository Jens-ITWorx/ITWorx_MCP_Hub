use super::*;
use hmac::{Hmac, Mac};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub catalog: bool,
    #[serde(skip)]
    pub cached: std::sync::Mutex<Option<Instant>>,
    pub aliases: Vec<Alias>,
    #[serde(default)]
    pub credentials: credentials::Credentials,
    #[serde(default)]
    pub skills: skills::Skills,
    #[serde(default)]
    pub rules: Option<rules::Rules>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    principals: Vec<Principal>,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub queue_ms: u64,
}
#[derive(Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    digest: String,
    pub client: String,
    pub issuer: String,
    pub subject: String,
    expires: u64,
    kind: String,
}
#[derive(Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Alias {
    pub project: String,
    pub env: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub server_id: String,
    #[serde(default)]
    pub gateway_id: String,
    enabled: bool,
    pub client: String,
    pub issuer: String,
    pub subject: String,
    #[serde(default)]
    pub(crate) gateway_token: Arc<str>,
    #[serde(default)]
    pub(crate) key: Arc<str>,
    #[serde(skip)]
    pub policy_names: Arc<HashMap<String, String>>,
    pub tools: Arc<HashMap<String, String>>,
    methods: Vec<String>,
    #[serde(default)]
    pub names: Arc<HashMap<String, String>>,
    #[serde(default)]
    pub connectors: Arc<HashMap<String, String>>,
    #[serde(default)]
    bindings: Vec<Binding>,
}

#[derive(Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Binding {
    client: String,
    issuer: String,
    subject: String,
    enabled: bool,
}

impl Config {
    pub fn load(networked: bool) -> Option<Self> {
        let bytes = std::fs::read("/run/hub/snapshot.json").ok()?;
        let mut c: Config = serde_json::from_slice(&bytes).ok()?;
        if c.catalog {
            catalog::project(&mut c, std::path::Path::new("/catalog"))?;
        }
        if networked {
            network::configure(&mut c)?;
        }
        if !(1..=256).contains(&c.concurrency)
            || !(1..=30000).contains(&c.timeout_ms)
            || !(100..=30000).contains(&c.queue_ms)
        {
            return None;
        }
        let mut seen = std::collections::HashSet::new();
        let mut digests = std::collections::HashSet::new();
        let mut identities = std::collections::HashSet::new();
        if c.limit.is_some_and(|x| !(1..=10000).contains(&x))
            || c.workspace.as_ref().is_some_and(|w| {
                Uuid::parse_str(w).is_err() || c.rules.is_none() || c.limit.is_none()
            })
        {
            return None;
        }
        for p in &c.principals {
            if Uuid::parse_str(&p.client).is_err()
                || p.subject.is_empty()
                || p.issuer.is_empty()
                || (p.digest.is_empty() && !identities.insert((&p.issuer, &p.subject)))
                || (!p.digest.is_empty()
                    && (c.workspace.is_some()
                        || p.digest.len() != 64
                        || !digests.insert(&p.digest)))
                || (p.issuer == "itworx-mcp-hub:demo-token"
                    && (p.client != DEMO
                        || p.subject != "mobilityops-demo"
                        || !p.digest.is_empty()))
                || (p.client == DEMO && p.issuer != "itworx-mcp-hub:demo-token")
            {
                return None;
            }
        }
        for a in &c.aliases {
            if c.workspace.is_some()
                && (Uuid::parse_str(&a.server_id).is_err() || !valid(&a.gateway_id, 256, "_-."))
            {
                return None;
            }
            if !seen.insert((&a.project, &a.env))
                || !valid(&a.project, 63, "-")
                || a.project.starts_with('-')
                || a.project.bytes().any(|b| b.is_ascii_uppercase())
                || !matches!(a.env.as_str(), "dev" | "test" | "staging" | "prod")
                || a.key.len() < 32
                || a.gateway_token.is_empty()
                || a.subject.is_empty()
                || a.issuer.is_empty()
                || Uuid::parse_str(&a.client).is_err()
            {
                return None;
            }
            // The pilot may never send to an address chosen by a caller or reach production.
            if !networked && !matches!(
                a.url.as_str(),
                "http://127.0.0.1:9000/mcp" | "http://127.0.0.1:9000/second"
            ) {
                return None;
            }
        }
        Some(c)
    }
    pub fn cache_fresh(&self, refresh: bool) -> bool {
        let Ok(mut at) = self.cached.lock() else {
            return false;
        };
        let ttl = Duration::from_secs(if self.workspace.is_some() { 5 } else { 30 });
        let fresh = at.is_some_and(|t| t.elapsed() < ttl);
        if refresh && !fresh {
            *at = Some(Instant::now());
        }
        fresh
    }
    pub fn route(&self, c: &Call) -> Result<&Alias, Failure> {
        self.aliases
            .iter()
            .find(|a| a.project == c.project && a.env == c.env)
            .ok_or(MISSING)
    }
    pub fn authenticate(&self, token: &str) -> Result<Principal, Failure> {
        if !token.starts_with("Bearer ") || token.len() <= 7 {
            return Err(TOKEN);
        }
        if !token.starts_with("Bearer demo_") && self.workspace.is_none() {
            let hash = format!("{:x}", Sha256::digest(token.as_bytes()));
            if let Some(p) = self
                .principals
                .iter()
                .find(|p| bool::from(p.digest.as_bytes().ct_eq(hash.as_bytes())))
            {
                return if p.expires > now() {
                    Ok(p.clone())
                } else {
                    Err(TOKEN)
                };
            }
        }
        let (issuer, subject, expires) = self.credentials.verify(token)?;
        let mut p = self
            .principals
            .iter()
            .find(|p| p.digest.is_empty() && p.subject == subject && p.issuer == issuer)
            .ok_or(TOKEN)?
            .clone();
        p.expires = p.expires.min(expires);
        if p.expires <= now() {
            return Err(TOKEN);
        }
        Ok(p)
    }
}
pub const DEMO: &str = "27f07c8b-e547-56d5-9876-abb165064642";
impl Alias {
    pub fn authorize(&self, p: &Principal, c: &Call) -> Result<(), Failure> {
        if !self.enabled
            || p.kind != "machine_client"
            || p.expires <= now()
            || (c.project == "rombuilder" && c.env != "prod")
            || !((self.client == p.client && self.issuer == p.issuer && self.subject == p.subject)
                || self.bindings.iter().any(|b| {
                    b.enabled
                        && b.client == p.client
                        && b.issuer == p.issuer
                        && b.subject == p.subject
                }))
        {
            return Err(DENIED);
        }
        if let Some(method) = &c.method {
            if !self.methods.contains(method) {
                return Err(DENIED);
            }
            if method == "tools/call"
                && !c.name.as_ref().is_some_and(|n| {
                    self.tools.get(n).is_some_and(|v| {
                        matches!(v.as_str(), "R1" | "R2" | "R3")
                            || (v == "R0" && self.policy_names.contains_key(n))
                    })
                })
            {
                return Err(DENIED);
            }
        }
        Ok(())
    }
    pub fn sign(&self, h: &mut HeaderMap, p: &Principal, c: &Call) -> Result<(), Failure> {
        let t = now();
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_bytes()).map_err(|_| DENIED)?;
        mac.update(
            format!(
                "v1\n{t}\n{}\n{}\n{}\n{}",
                self.project, self.env, p.client, c.trace
            )
            .as_bytes(),
        );
        let signature = format!("v1:{t}:{:x}", mac.finalize().into_bytes());
        for (k, v) in [
            ("x-itworx-project", self.project.as_str()),
            ("x-itworx-environment", &self.env),
            ("x-itworx-client-id", &p.client),
            ("x-itworx-identity-assertion", &signature),
            ("accept-encoding", "identity"),
            ("authorization", &format!("Bearer {}", self.gateway_token)),
        ] {
            h.insert(k, HeaderValue::from_str(v).map_err(|_| DENIED)?);
        }
        Ok(())
    }
}
