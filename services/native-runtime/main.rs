use axum::{body::{Body,to_bytes},extract::{Request,State},http::{header,StatusCode,Method},
 response::{Response,IntoResponse},Json,Router};
use std::{env,path::PathBuf,sync::Arc,time::Duration};
use serde_json::{json,Value};
use percent_encoding::percent_decode_str;
mod worker;

struct Web {
    control:String, worker:String, client:reqwest::Client, root:PathBuf,
    slots:tokio::sync::Semaphore, metadata:Value, origin:String,
}
// The largest request the router accepts as well; this process holds bodies in memory.
const MAX_BODY:usize=4*1024*1024;
// Same list as SECURITY_HEADERS in services/runtime/web.py; tests/test_web_security_headers.py compares them.
const SECURITY_HEADERS:[(&str,&str);6]=[
    ("content-security-policy","default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    ("strict-transport-security","max-age=31536000"),
    ("x-content-type-options","nosniff"),
    ("x-frame-options","DENY"),
    ("referrer-policy","same-origin"),
    ("permissions-policy","camera=(), geolocation=(), microphone=()"),
];
fn setting(k:&str,d:&str)->String {env::var(k).unwrap_or_else(|_|d.to_owned())}
fn response(code:u16,value:Value)->Response {
    (StatusCode::from_u16(code).unwrap(),Json(value)).into_response()
}
fn unavailable(connect:bool)->Response {
    let mut r=response(if connect{503}else{502},json!({"detail":"The control API is unavailable."}));
    r.headers_mut().insert(header::CACHE_CONTROL,"no-store".parse().unwrap());
    r
}
async fn proxy(w:&Web, req:Request)->Response {
    let (parts,body)=req.into_parts();
    let path=parts.uri.path();
    if !matches!(parts.method,Method::GET|Method::POST|Method::PUT|Method::PATCH|Method::DELETE){
        return response(405,json!({"detail":"Method Not Allowed"}))
    }
    let retry=parts.method==Method::GET && (path.starts_with("/api/") ||
        matches!(path,"/auth/login"|"/auth/session"));
    let Ok(Ok(_slot))=tokio::time::timeout(Duration::from_secs(30),w.slots.acquire()).await else{return unavailable(true)};
    let Ok(bytes)=to_bytes(body,MAX_BODY).await else{return response(413,json!({"detail":"Request body is too large"}))};
    let mut headers=parts.headers;
    for name in ["host","content-length","connection","transfer-encoding","upgrade","te","expect","accept-encoding","proxy-authorization"]{
        headers.remove(name);
    }
    headers.insert(header::ACCEPT_ENCODING,"identity".parse().unwrap());
    let target=format!("{}{}",w.control,parts.uri.path_and_query().unwrap());
    let Ok(url)=reqwest::Url::parse(&target) else{return response(400,json!({"detail":"Invalid request"}))};
    if !(url.path().starts_with("/api/") || url.path().starts_with("/auth/")) {
        return response(400,json!({"detail":"Invalid path"}))
    }
    for i in 0..2 {
        let reply=w.client.request(parts.method.clone(),url.clone()).headers(headers.clone()).body(bytes.clone()).send().await;
        match reply {
            Ok(up)=>{
                let mut out=Response::builder().status(up.status());
                for (key,value) in up.headers(){
                    if matches!(key.as_str(),"cache-control"|"content-type"|"expires"|"location"|"pragma"|"set-cookie"|"www-authenticate"|"x-trace-id"){
                        out=out.header(key,value);
                    }
                }
                let Ok(data)=up.bytes().await else{return unavailable(false)};
                return out.body(Body::from(data)).unwrap()
            }
            Err(e) if retry && i==0 && !e.is_timeout() && !e.is_connect() && e.is_request()=>continue,
            Err(e)=>return unavailable(e.is_connect()),
        }
    }
    unavailable(false)
}
fn static_file(root:&PathBuf,path:&str,range:Option<String>)->Response {
    let decoded=percent_decode_str(path).decode_utf8_lossy();
    let file=root.join(decoded.trim_start_matches('/')).canonicalize().ok()
        .filter(|f| f.starts_with(root)&&f.is_file()).unwrap_or_else(||root.join("index.html"));
    let kind=match file.extension().and_then(|v|v.to_str()).unwrap_or("") {
        "html"=>"text/html; charset=utf-8","css"=>"text/css; charset=utf-8","js"=>"text/javascript; charset=utf-8",
        "svg"=>"image/svg+xml","png"=>"image/png","woff2"=>"font/woff2","json"=>"application/json",
        _=>"application/octet-stream"
    };
    let cache=if file.starts_with(root.join("assets")){"public, max-age=31536000, immutable"}else{"no-cache"};
    let Ok(data)=std::fs::read(&file) else{return StatusCode::NOT_FOUND.into_response()};
    let mut out=Response::builder().header("Content-Type",kind).header("Cache-Control",cache).header("Accept-Ranges","bytes");
    if let Ok(when)=file.metadata().and_then(|m|m.modified()){
        out=out.header("Last-Modified",httpdate::fmt_http_date(when));
    }
    let n=data.len();
    if let Some((a,b))=range.as_deref().and_then(|s|s.strip_prefix("bytes=")).and_then(|s|s.split_once('-')){
        let start=if a.is_empty(){b.parse::<usize>().ok().map(|k|n.saturating_sub(k))}else{a.parse().ok()};
        let end=if b.is_empty()||a.is_empty(){Some(n)}else{b.parse::<usize>().ok().map(|k|k.saturating_add(1).min(n))};
        if let (Some(x),Some(y))=(start,end){
            if x<y{return out.status(206).header("Content-Range",format!("bytes {x}-{}/{n}",y-1)).body(Body::from(data[x..y].to_vec())).unwrap()}
            return out.status(416).header("Content-Range",format!("bytes */{n}")).body(Body::empty()).unwrap()
        }
    }
    out.body(Body::from(data)).unwrap()
}
async fn web(state:State<Arc<Web>>,req:Request)->Response {
    let mut reply=route(state,req).await;
    for (name,value) in SECURITY_HEADERS {
        reply.headers_mut().insert(header::HeaderName::from_static(name),header::HeaderValue::from_static(value));
    }
    reply
}
async fn route(State(w):State<Arc<Web>>,req:Request)->Response {
    let path=req.uri().path();
    if path.starts_with("/api/")||path.starts_with("/auth/"){return proxy(&w,req).await}
    if req.method()!=Method::GET{return response(405,json!({"detail":"Method Not Allowed"}))}
    match path {
        "/health"|"/healthz"=>response(200,json!({"status":"healthy","component":"web"})),
        "/ready"|"/health/ready"=>{
            for url in [format!("{}/ready",w.control),format!("{}/health/ready",w.worker)]{
                if !w.client.get(url).send().await.is_ok_and(|r|r.status()==200){
                    return response(503,json!({"status":"not-ready","component":"web"}))
                }
            }
            response(200,json!({"status":"ready","component":"web"}))
        }
        "/version"=>response(200,json!({"version":setting("HUB_RELEASE_VERSION","1.0.0")})),
        "/.well-known/oauth-protected-resource"=>response(200,w.metadata.clone()),
        _=>{
            if let Some(key)=path.strip_prefix("/.well-known/oauth-protected-resource/mcp/"){
                let mut meta=w.metadata.clone();
                if key.split('/').count()==2 && key.split('/').all(|s| (1..=63).contains(&s.len()) &&
                    !s.starts_with('-')&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')){
                    meta["resource"]=json!(format!("{}/mcp/{key}",w.origin));
                }
                return response(200,meta)
            }
            let p=path.to_owned();
            let range=req.headers().get("range").and_then(|h|h.to_str().ok()).map(str::to_owned);
            tokio::task::spawn_blocking(move||static_file(&w.root,&p,range)).await.unwrap()
        }
    }
}
#[tokio::main(flavor="current_thread")]
async fn main(){
    let app=match env::args().nth(1).as_deref(){
        Some("web")=>{
            let state=Web{
                control:setting("HUB_CONTROL_URL","http://control-api:8080").trim_end_matches('/').into(),
                worker:setting("HUB_WORKER_URL","http://worker:8080").trim_end_matches('/').into(),
                root:PathBuf::from(setting("HUB_WEB_ROOT","/opt/hub/web-dist")).canonicalize().unwrap(),
                origin:env::var("HUB_NATIVE_ORIGIN").unwrap(),
                metadata:serde_json::from_str(&env::var("HUB_NATIVE_METADATA").unwrap()).unwrap(),
                slots:tokio::sync::Semaphore::new(100),
                client:reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
                    .pool_idle_timeout(Duration::from_secs(2)).pool_max_idle_per_host(4)
                    .connect_timeout(Duration::from_secs(30)).read_timeout(Duration::from_secs(30)).build().unwrap(),
            };
            Router::new().fallback(web).with_state(Arc::new(state))
        }
        Some("worker")=>worker::router(),
        _=>panic!("unsupported service"),
    };
    let listener=tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    let mut term=tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    axum::serve(listener,app).with_graceful_shutdown(async move{term.recv().await;}).await.unwrap();
}
