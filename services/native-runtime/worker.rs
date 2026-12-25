use super::*;
use std::io::{BufRead,BufReader,Write};
use std::process::{Command,Stdio};
use std::sync::Mutex;

type Health=Arc<Mutex<(bool,String)>>;
fn scheduler(state: Health) {
    let mut child=Command::new("python").args(["-u","-m","services.runtime.native_cycle"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("sync helper");
    let mut reader=BufReader::new(child.stdout.take().unwrap());
    loop {
        if child.stdin.as_mut().unwrap().write_all(b"sync\n").is_err(){break}
        let mut line=String::new();
        if !matches!(reader.read_line(&mut line),Ok(1..=256)){break}
        let result=match line.trim_end(){
            "ok"=>(true,"runtime state, gateways and connector synthetic checks passed".to_owned()),
            e if e.starts_with("runtime-reconciliation:")=>(false,e.to_owned()),
            _=>break,
        };
        *state.lock().unwrap()=result;
        for _ in 0..30 {
            std::thread::sleep(Duration::from_secs(1));
            if !matches!(child.try_wait(),Ok(None)){std::process::exit(1)}
        }
    }
    let _=child.kill();
    let _=child.wait();
    std::process::exit(1)
}
async fn health(State(s):State<Health>,req:Request)->Response{
    if req.method()!=Method::GET{return response(405,json!({"detail":"Method Not Allowed"}))}
    match req.uri().path(){
        "/health"|"/healthz"=>response(200,json!({"status":"healthy","component":"worker"})),
        "/ready"|"/health/ready"=>{
            let (ok,detail)=s.lock().unwrap().clone();
            response(if ok{200}else{503},json!({"status":if ok{"ready"}else{"not-ready"},"detail":detail}))
        }
        _=>response(404,json!({"detail":"Not Found"})),
    }
}
pub fn router()->Router{
    let state:Health=Arc::new(Mutex::new((false,"bootstrap pending".to_owned())));
    let shared=state.clone();
    std::thread::spawn(move||scheduler(shared));
    Router::new().fallback(health).with_state(state)
}
