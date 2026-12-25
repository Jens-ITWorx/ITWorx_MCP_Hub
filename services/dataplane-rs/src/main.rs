//! Local standalone dataplane. No runtime fallback into a Python process.
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{watch, Semaphore};
use uuid::Uuid;
mod activation;
mod catalog;
mod credentials;
mod encoding;
mod governance;
mod network;
mod policy;
mod rules;
mod skills;
mod tools;
const RATE: Failure = (
    429,
    "RATE_LIMITED",
    "The invocation rate limit was exceeded.",
);
use policy::*;

const LIMIT: usize = 4 * 1024 * 1024;
type Failure = (u16, &'static str, &'static str);
const INVALID: Failure = (
    400,
    "VALIDATION_FAILED",
    "The request did not meet the protocol limits.",
);
const MISSING: Failure = (
    404,
    "RESOURCE_NOT_REGISTERED",
    "The requested endpoint is not registered.",
);
const AUTH: Failure = (
    401,
    "AUTHENTICATION_REQUIRED",
    "Authentication is required.",
);
const TOKEN: Failure = (401, "TOKEN_INVALID", "The supplied credential is invalid.");
const DENIED: Failure = (403, "ACCESS_DENIED", "Access to this endpoint is denied.");
const BIG: Failure = (
    502,
    "RESULT_TOO_LARGE",
    "The gateway response exceeded the output budget.",
);
const TIMEOUT: Failure = (504, "TIMEOUT", "The trusted gateway timed out.");
const BUSY: Failure = (
    503,
    "OVERLOADED",
    "The gateway is at capacity; retry shortly.",
);
const DOWN: Failure = (
    503,
    "TARGET_UNAVAILABLE",
    "The trusted gateway is unavailable.",
);

struct Hub {
    config: watch::Receiver<Arc<Config>>,
    client: reqwest::Client,
    slots: Semaphore,
    db: sqlx::PgPool,
    pending: watch::Receiver<()>,
    audit_failed: Arc<std::sync::atomic::AtomicUsize>,
    windows: governance::Windows,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn valid(s: &str, n: usize, extra: &str) -> bool {
    !s.is_empty()
        && s.len() <= n
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(b as char))
}
fn header<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k)?.to_str().ok()
}
fn safe(h: &HeaderMap, trace: &str) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in h {
        let name = k.as_str();
        if name.starts_with("x-forwarded-")
            || name.starts_with("x-itworx-")
            || matches!(
                name,
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "host"
                    | "content-length"
                    | "date"
                    | "server"
                    | "authorization"
                    | "mcp-session-id"
                    | "forwarded"
                    | "x-real-ip"
            )
        {
            continue;
        }
        out.insert(k, v.clone());
    }
    out.insert("x-itworx-trace-id", trace.parse().unwrap());
    out
}

struct Call {
    trace: String,
    project: String,
    env: String,
    method: Option<String>,
    name: Option<String>,
    protocol: String,
    id: Value,
    retry: bool,
    event: Option<governance::Event>,
    start: Instant,
}
impl Drop for Call {
    fn drop(&mut self) {
        if let Some(event) = self.event.take() {
            tokio::spawn(async move {
                event.finish("error", Some("CANCELLED")).await;
            });
        }
    }
}
impl Call {
    fn error(&self, (status, code, message): Failure) -> Response {
        if status == 429 {
            let mut resp=(StatusCode::TOO_MANY_REQUESTS, Json(json!({"error":{"code":code,"message":message,"retryable":true,"traceId":self.trace}}))).into_response();
            resp.headers_mut()
                .insert("x-trace-id", self.trace.parse().unwrap());
            return resp;
        }
        let retryable = matches!(status, 503 | 504);
        let retry = code == "OVERLOADED" || self.retry && retryable;
        let mut resp=(StatusCode::from_u16(status).unwrap(),Json(json!({"error":{
 "code":code,"message":message,"category":if retryable{"transient"}else{"permanent"},
 "operation":self.name.as_ref().or(self.method.as_ref()),"subsystem":"dataplane-router",
 "retryable":retryable,"safeToRetry":retry,"traceId":self.trace,"sessionId":null,"upstreamStatus":null,
 "expectedState":null,"actualState":null,"recoveryHint":if retry{"Retry the same operation; the stateless MCP session remains usable."}else{"Correct the request or authorization before retrying."}
 }}))).into_response();
        let h = resp.headers_mut();
        h.insert("x-trace-id", self.trace.parse().unwrap());
        if code == "OVERLOADED" {
            h.insert("retry-after", HeaderValue::from_static("1"));
        }
        if status == 401 {
            let challenge=format!("Bearer resource_metadata=\"https://hub.invalid/.well-known/oauth-protected-resource/mcp/{}/{}\", scope=\"openid profile email offline_access\"",self.project,self.env);
            if let Ok(value) = challenge.parse() {
                h.insert("www-authenticate", value);
            }
        }
        resp
    }
}

// Keep only the four JSON-RPC fields used by audit. Borrow raw values to
// validate nested JSON and UTF-8 without materializing a result tree.
#[derive(Deserialize)]
#[serde(field_identifier)]
enum Field {
    #[serde(rename = "jsonrpc")]
    Version,
    #[serde(rename = "id")]
    Id,
    #[serde(rename = "result")]
    Result,
    #[serde(rename = "error")]
    Error,
    #[serde(other)]
    Other,
}

#[derive(Default)]
struct Envelope<'a> {
    version: Option<&'a RawValue>,
    id: Option<&'a RawValue>,
    result: bool,
    error: bool,
}

struct EnvelopeVisitor;

impl<'de> serde::de::Visitor<'de> for EnvelopeVisitor {
    type Value = Envelope<'de>;

    fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("a JSON-RPC object")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut envelope = Envelope::default();
        while let Some(field) = map.next_key::<Field>()? {
            let raw: &'de RawValue = map.next_value()?;
            // Match Python's last-key-wins semantics for duplicate keys.
            match field {
                Field::Version => envelope.version = Some(raw),
                Field::Id => envelope.id = Some(raw),
                Field::Result => envelope.result = true,
                Field::Error => envelope.error = true,
                Field::Other => {}
            }
        }
        Ok(envelope)
    }
}

fn contract(data: &[u8], id: &Value) -> (bool, Option<bool>, &'static str) {
    use serde::Deserializer;
    let unknown = (false, None, "unknown");
    let Some(data) = encoding::utf8(data) else {
        return unknown;
    };
    let mut decoder = serde_json::Deserializer::from_slice(&data);
    let Ok(envelope) = (&mut decoder).deserialize_map(EnvelopeVisitor) else {
        return unknown;
    };
    if decoder.end().is_err() {
        return unknown;
    }
    let scalar = |raw: Option<&RawValue>| {
        raw.and_then(|v| serde_json::from_str::<Value>(v.get()).ok()).unwrap_or_default()
    };
    if scalar(envelope.version) != "2.0" {
        return unknown;
    }
    (
        true,
        Some(encoding::equivalent(&scalar(envelope.id), id)),
        match (envelope.result, envelope.error) {
            (true, false) => "result",
            (false, true) => "error",
            _ => "unknown",
        },
    )
}

struct Audit {
    call: Call,
    status: u16,
    body: Bytes,
    content_type: String,
    sent: usize,
}
impl Drop for Audit {
    fn drop(&mut self) {
        let complete = self.sent == self.body.len();
        if let Some(event) = self.call.event.take() {
            let outcome = if !complete || self.status >= 400 {
                "error"
            } else {
                "success"
            };
            let code = if !complete {
                Some("CANCELLED".to_owned())
            } else if self.status >= 400 {
                Some(format!("UPSTREAM_{}", self.status))
            } else {
                None
            };
            tokio::spawn(async move {
                event.finish(outcome, code.as_deref()).await;
            });
        }
        let c = &self.call;
        let (rpc, matched, shape) = contract(&self.body, &c.id);
        let line = json!({"event":"mcp.response.completed","traceId":c.trace,"project":c.project,
 "mcpMethod":c.method,"mcpName":c.name,"protocolRevision":c.protocol,"responseStatus":self.status,
 "responseBytes":self.sent,"responseContentType":self.content_type,"jsonrpcResponse":rpc,
 "responseIdMatches":matched,"responseShape":shape,"durationMs":c.start.elapsed().as_millis().min(120000)});
        use std::io::Write;
        let _ = writeln!(std::io::stdout().lock(), "{line}");
        if !complete {
            tracing::warn!(trace_id=%c.trace,"cancelled");
        }
    }
}
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Bytes,
}
impl Reply {
    fn respond(self, call: Call) -> Response {
        let content_type = header(&self.headers, "content-type")
            .unwrap_or("")
            .to_string();
        let mut audit = Audit {
            call,
            status: self.status.as_u16(),
            body: self.bytes.clone(),
            content_type,
            sent: 0,
        };
        let stream = async_stream::stream! {
        let mut offset=0;
        while offset<self.bytes.len(){
        let end=(offset+65536).min(self.bytes.len());
        audit.sent=end;
        yield Ok::<_,std::convert::Infallible>(self.bytes.slice(offset..end));
        offset=end;
        }

        drop(audit);
        };
        let mut resp = Response::new(Body::from_stream(stream));
        *resp.headers_mut() = self.headers;
        *resp.status_mut() = self.status;
        resp
    }
}

async fn gateway(
    hub: &Hub,
    route: &Alias,
    call: &Call,
    method: &Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Reply, Failure> {
    let classify = |err: reqwest::Error| if err.is_timeout() { TIMEOUT } else { DOWN };
    let timeout = Duration::from_millis(hub.config.borrow().timeout_ms);
    let mut r = tokio::time::timeout(
        timeout,
        hub.client
            .request(method.clone(), &route.url)
            .headers(headers)
            .body(body)
            .send(),
    )
    .await
    .map_err(|_| TIMEOUT)?
    .map_err(classify)?;
    let status = r.status();
    if r.headers()
        .get("content-encoding")
        .is_some_and(|v| v != "identity")
    {
        return Err(DOWN);
    }
    let mut headers = safe(r.headers(), &call.trace);
    for k in ["content-encoding", "content-md5", "digest", "etag"] {
        headers.remove(k);
    }
    // Keep a single transport buffer intact. Never reserve memory based solely
    // on a peer's advertised length. Still read through EOF to catch late errors.
    let mut first = Bytes::new();
    let mut joined = Vec::new();
    while let Some(chunk) = tokio::time::timeout(timeout, r.chunk())
        .await
        .map_err(|_| TIMEOUT)?
        .map_err(classify)?
    {
        if chunk.is_empty() {
            continue;
        }
        let used = first.len() + joined.len();
        if chunk.len() > LIMIT - used {
            return Err(BIG);
        }
        if used == 0 {
            first = chunk;
            continue;
        }
        let needed = used + chunk.len();
        if needed > joined.capacity() {
            let hint = r.content_length().unwrap_or(0).min(LIMIT as u64) as usize;
            let target = needed.max(joined.capacity() * 2).max(hint.min(needed * 2)).min(LIMIT);
            joined.reserve_exact(target - joined.len());
        }
        if !first.is_empty() {
            joined.extend_from_slice(&first);
            first = Bytes::new();
        }
        joined.extend_from_slice(&chunk);
    }
    let bytes = if joined.is_empty() { first } else { Bytes::from(joined) };
    headers.insert("content-length", bytes.len().into());
    Ok(Reply { status, headers, bytes })
}

async fn dispatch(hub: &Hub, call: &mut Call, req: Request) -> Result<Reply, Failure> {
    let config = hub.config.borrow().clone();
    let route = config.route(call)?;
    config.cache_fresh(true);
    let (parts, stream) = req.into_parts();
    let h = &parts.headers;
    if h.get_all("authorization").iter().count() > 1 {
        return Err(TOKEN);
    }
    let token = header(h, "authorization").ok_or(AUTH)?;
    config.credentials.refresh(token, &hub.client).await?;
    let principal = &config.authenticate(token)?;
    if hub.audit_failed.load(std::sync::atomic::Ordering::Acquire) > 0 {
        return Err(DOWN);
    }
    if h.get_all("mcp-protocol-version").iter().count() > 1 {
        return Err(INVALID);
    }
    let protocol = header(h, "mcp-protocol-version").unwrap_or("2025-11-25");
    if !matches!(protocol, "2025-11-25" | "2026-07-28") {
        return Err(INVALID);
    }
    call.protocol = protocol.to_owned();
    let body = to_bytes(stream, LIMIT).await.map_err(|_| INVALID)?;
    let mut document = None;
    if !body.is_empty() {
        let doc = serde_json::from_slice::<Value>(&encoding::utf8(&body).ok_or(INVALID)?)
            .map_err(|_| INVALID)?;
        if !doc.is_object() {
            return Err(INVALID);
        }
        call.id = doc["id"].clone();
        call.method = doc["method"]
            .as_str()
            .filter(|x| {
                valid(x, 128, "_/.-")
                    && x.as_bytes()[0].is_ascii_lowercase()
                    && !x.bytes().any(|b| b.is_ascii_uppercase())
            })
            .map(str::to_owned);
        call.name = doc["params"]["name"]
            .as_str()
            .filter(|x| valid(x, 256, "._:/-") && x.as_bytes()[0].is_ascii_alphanumeric())
            .map(str::to_owned);
        if doc.get("method").is_some() && call.method.is_none() {
            return Err(INVALID);
        }
        document = Some(doc);
    }
    let mut permission = route.authorize(principal, call);
    let server = if let Some(w) = &config.workspace {
        match governance::binding(&hub.db, w, call, principal).await {
            Ok(v) if v == format!("{}:{}", route.server_id, route.gateway_id) => Some(v),
            Ok(_) => {
                permission = Err(DENIED);
                None
            }
            Err(e) => {
                permission = Err(e);
                None
            }
        }
    } else {
        None
    };
    if config.rules.is_some() || config.limit.is_some() {
        let tool = call
            .name
            .clone()
            .unwrap_or_else(|| format!("mcp.{}", call.method.as_deref().unwrap_or("request")));
        let is_tool = call.method.as_deref() == Some("tools/call");
        let policy_tool = if is_tool {
            route.policy_names.get(&tool).unwrap_or(&tool)
        } else {
            &tool
        };
        if let Some(rules) = &config.rules {
            let ctx = json!({"workspace":config.workspace,"project":call.project,"environment":call.env,"client_id":principal.client,
        "principal":principal.subject,"principal_type":"machine","tool":policy_tool,"origin":"mcp",
        "connector":if is_tool{route.connectors.get(&tool).map(String::as_str).unwrap_or("unknown")}else{"dataplane-router"},
        "risk_class":if is_tool{route.tools.get(&tool).map(String::as_str).unwrap_or("RX")}else{"R1"},
        "resource_type":if is_tool{"tool"}else{"mcp-request"},"environment_classification":if call.env=="prod"{"production"}else{"development"},
        "binding_present":permission.is_ok(),"client_enabled":permission.is_ok(),"trace_id":call.trace,
        "arguments":{"method":parts.method.as_str(),"mcpMethod":call.method,"mcpName":call.name}});
            let (allowed, trace) = rules.evaluate(&ctx);
            if config.workspace.is_some() {
                call.event = Some(governance::Event {
                    db: hub.db.clone(),
                    _pending: hub.pending.clone(),
                    failed: hub.audit_failed.clone(),
                    id: Uuid::new_v4().to_string(),
                    ctx,
                    trace,
                    issuer: principal.issuer.clone(),
                    started: call.start,
                }.prepare().await?);
            }
            if !allowed && permission.is_ok() {
                return Err(DENIED);
            }
        }
        permission?;
        if let Some(limit) = config.limit {
            let n = if principal.client == DEMO {
                limit.min(10)
            } else {
                limit
            };
            if !hub.windows.allow(
                (
                    principal.client.clone(),
                    call.project.clone(),
                    policy_tool.clone(),
                ),
                n,
                Instant::now(),
            ) {
                return Err(RATE);
            }
        }
    }
    permission?;
    let revalidate = |call: &Call| -> Result<(), Failure> {
        if hub.audit_failed.load(std::sync::atomic::Ordering::Acquire) > 0 {
            return Err(DOWN);
        }
        let current = hub.config.borrow().clone();
        if !Arc::ptr_eq(&config, &current)
            && (current.workspace != config.workspace
                || current.rules != config.rules
                || current.skills != config.skills
                || current.limit != config.limit
                || current.route(call).ok() != Some(route)
                || current.authenticate(token).as_ref().ok() != Some(principal))
        {
            return Err(DENIED);
        }
        if (principal.client == DEMO || current.credentials.rotating())
            && &current.authenticate(token)? != principal
        {
            return Err(DENIED);
        }
        route.authorize(principal, call)
    };
    if call.project == "rombuilder" {
        activation::require_active(&hub.db).await?;
    }
    revalidate(call)?;
    if let Some(doc) = document {
        if let Some(value) = config.skills.handle(&call.project, &doc)? {
            let bytes = Bytes::from(serde_json::to_vec(&value).map_err(|_| DOWN)?);
            if bytes.len() > LIMIT {
                return Err(BIG);
            }
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert("x-itworx-trace-id", call.trace.parse().unwrap());
            headers.insert("content-length", bytes.len().into());
            return Ok(Reply {
                bytes,
                headers,
                status: StatusCode::OK,
            });
        }
    }
    let _permit = tokio::time::timeout(Duration::from_millis(config.queue_ms), hub.slots.acquire())
        .await
        .map_err(|_| BUSY)?
        .map_err(|_| DOWN)?;
    call.retry = matches!(
        call.method.as_deref(),
        Some(
            "initialize"
                | "ping"
                | "tools/list"
                | "resources/list"
                | "resources/read"
                | "prompts/list"
                | "prompts/get"
        )
    ) || (call.method.as_deref() == Some("tools/call")
        && call
            .name
            .as_ref()
            .is_some_and(|n| route.tools.get(n).is_some_and(|risk| risk == "R1")));
    for attempt in 0..=u8::from(call.retry) {
        if let Some(w) = &config.workspace {
            if Some(governance::binding(&hub.db, w, call, principal).await?) != server {
                return Err(DENIED);
            }
        }
        if call.project == "rombuilder" {
            activation::require_active(&hub.db).await?;
        }
        config.credentials.refresh(token, &hub.client).await?;
        revalidate(call)?;
        let mut headers = safe(h, &call.trace);
        route.sign(&mut headers, principal, call)?;
        let result = gateway(hub, route, call, &parts.method, headers, body.clone()).await;
        if attempt == 0
            && call.retry
            && match &result {
                Ok(r) => matches!(r.status.as_u16(), 502..=504),
                Err(e) => *e == TIMEOUT || *e == DOWN,
            }
        {
            continue;
        }
        let mut reply = result?;
        match call.method.as_deref() {
            Some("tools/list") => {
                reply.bytes = tools::rewrite(
                    reply.bytes,
                    &route.names,
                    call.project == "knowledge-hub" && call.env == "prod",
                )
            }
            Some("initialize") => {
                reply.bytes = config.skills.augment(
                    &call.project,
                    reply.bytes,
                    header(&reply.headers, "content-type").unwrap_or(""),
                )
            }
            _ => {}
        }
        if reply.bytes.len() > LIMIT {
            return Err(BIG);
        }
        reply
            .headers
            .insert("content-length", reply.bytes.len().into());
        reply
            .headers
            .insert("x-itworx-upstream-retries", u16::from(attempt).into());
        return Ok(reply);
    }
    Err(DOWN)
}

async fn handle(
    State(hub): State<Arc<Hub>>,
    Path((project, env)): Path<(String, String)>,
    req: Request,
) -> Response {
    if !matches!(
        *req.method(),
        Method::GET
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
            | Method::HEAD
    ) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({"detail":"Method Not Allowed"})),
        )
            .into_response();
    }
    let trace = header(req.headers(), "x-trace-id")
        .filter(|s| valid(s, 128, "._:-"))
        .map(str::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
    let mut call = Call {
        project,
        env,
        trace,
        start: Instant::now(),
        protocol: String::new(),
        id: Value::Null,
        name: None,
        method: None,
        retry: false,
        event: None,
    };
    match dispatch(&hub, &mut call, req).await {
        Ok(reply) => reply.respond(call),
        Err(e) => {
            if let Some(event) = call.event.take() {
                event
                    .finish(
                        match e.0 {
                            403 => "denied",
                            429 => "rate_limited",
                            _ => "error",
                        },
                        Some(e.1),
                    )
                    .await;
            }
            call.error(e)
        }
    }
}
async fn health() -> Json<Value> {
    Json(json!({"component":"dataplane-router","status":"healthy"}))
}
async fn ready(State(h): State<Arc<Hub>>) -> Response {
    let config = h.config.borrow().clone();
    let mut n = config.aliases.len();
    if let Some(w) = &config.workspace {
        let rows=sqlx::query_as::<_,(String,String,String,String)>("SELECT DISTINCT j.slug::text,e.name::text,v.id::text,v.gateway_external_id::text FROM projects j JOIN environments e ON e.workspace_id=j.workspace_id AND e.project_id=j.id JOIN virtual_servers v ON v.workspace_id=j.workspace_id AND v.project_id=j.id AND v.environment_id=e.id WHERE j.workspace_id=$1::text::uuid AND v.enabled AND v.health_state IN ('healthy','degraded') AND v.gateway_external_id<>'' AND has_table_privilege('audit_events','INSERT')")
        .bind(w).fetch_all(&h.db).await.unwrap_or_default();
        n = config
            .aliases
            .iter()
            .filter(|a| {
                rows.iter().any(|(j, e, id, g)| {
                    j == &a.project && e == &a.env && id == &a.server_id && g == &a.gateway_id
                })
            })
            .count();
    }
    if h.audit_failed.load(std::sync::atomic::Ordering::Acquire) > 0
        || !Arc::ptr_eq(&config, &h.config.borrow())
    {
        n = 0;
    }
    let cached = if config.cache_fresh(false) { n } else { 0 };
    (if n>0{StatusCode::OK}else{StatusCode::SERVICE_UNAVAILABLE},Json(json!({"component":"dataplane-router","status":if n>0{"ready"}else{"not-ready"},"registered_aliases":n,"cached_aliases":cached}))).into_response()
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .init();
    let (governed, networked) = match std::env::args().nth(1).as_deref() {
        None => (false, false),
        Some("--governed") => (true, false),
        Some("--hub-test") => (true, true),
        Some(_) => panic!("unsupported router mode"),
    };
    let config = Config::load(networked).expect("invalid snapshot or runtime files");
    if governed {
        assert!(config.workspace.is_some() && config.catalog && config.rules.is_some(),
                "governed mode requires workspace, catalog and policy");
    }
    let workspace = config.workspace.clone();
    let concurrency = config.concurrency;
    let slots = Semaphore::new(concurrency);
    let (tx, rx) = watch::channel(Arc::new(config));
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (drain, pending) = watch::channel(());
    let hub = Arc::new(Hub {
        pending,
        audit_failed: Arc::default(),
        config: rx,
        client,
        slots,
        db: governance::database(networked),
        windows: governance::Windows::default(),
    });
    if let Some(w) = &workspace {
        governance::recover(&hub, w)
            .await
            .expect("audit recovery failed");
    }
    let mut reload =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap();
    tokio::spawn(async move {
        while reload.recv().await.is_some() {
            let loaded = tokio::task::spawn_blocking(move || Config::load(networked))
                .await
                .ok()
                .flatten();
            // A workspace change requires its own audit recovery and a fresh process.
            tx.send_replace(Arc::new(
                loaded
                    .filter(|c| {
                        c.workspace == workspace
                            && c.concurrency == concurrency
                            && (!governed || (c.catalog && c.rules.is_some()))
                    })
                    .unwrap_or_default(),
            ));
        }
    });
    let app = Router::new()
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/ready", get(ready))
        .route("/health/ready", get(ready))
        .route("/mcp/{project}/{environment}", any(handle))
        .with_state(hub);
    let bind = if networked { "0.0.0.0:8080" } else { "127.0.0.1:8000" };
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .unwrap();
    let mut term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    use axum::serve::ListenerExt;
    axum::serve(
        listener.tap_io(|socket| {
            let _ = socket.set_nodelay(true);
        }),
        app,
    )
    .with_graceful_shutdown(async move {
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
    })
    .await
    .unwrap();
    drain.closed().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_handles_extensions_and_trailing_data() {
        let extra = br#"{"jsonrpc":"1","jsonrpc":"2.0","id":null,"extension":[1],"result":null}"#;
        assert_eq!(contract(extra, &Value::Null), (true, Some(true), "result"));
        let invalid = br#"{"jsonrpc":"2.0","id":null,"result":true} []"#;
        assert_eq!(contract(invalid, &Value::Null), (false, None, "unknown"));
    }

    #[test]
    fn nested_keys_do_not_change_envelope() {
        assert_eq!(
            contract(
                br#"{"jsonrpc":"2.0","id":1,"result":[{"error":1}]}"#,
                &json!(1)
            ),
            (true, Some(true), "result")
        );
        assert_eq!(
            contract(
                br#"{"jsonrpc":"2.0","id":1,"id":2,"error":null}"#,
                &json!(1)
            ),
            (true, Some(false), "error")
        );
        for input in [
            r#"{"jsonrpc":"2.0","result":[{]}"#,
            r#"{"jsonrpc":"2.0"} trailing"#,
            "[]",
        ] {
            assert_eq!(
                contract(input.as_bytes(), &Value::Null),
                (false, None, "unknown")
            );
        }
    }
    #[test]
    fn untrusted_headers_do_not_cross_the_boundary() {
        let mut h = HeaderMap::new();
        for k in [
            "authorization",
            "x-forwarded-for",
            "x-itworx-project",
            "mcp-session-id",
            "x-itworx-identity-assertion",
            "host",
            "connection",
        ] {
            h.insert(k, HeaderValue::from_static("spoof"));
        }
        let out = safe(&h, "valid");
        assert_eq!(out.len(), 1);
        assert_eq!(out["x-itworx-trace-id"], "valid");
    }
}
