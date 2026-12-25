use super::*;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::collections::VecDeque;
use std::sync::Mutex;

pub fn database(networked: bool) -> PgPool {
    if networked {
        use sqlx::postgres::{PgConnectOptions, PgSslMode};
        let password = network::secret("hub_database_password").expect("invalid database secret");
        let options = PgConnectOptions::new()
            .host("postgres")
            .port(5432)
            .database("itworx_mcp_hub")
            .username("itworx_mcp_hub")
            .password(&password)
            .ssl_mode(PgSslMode::Disable);
        return PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(2))
            .connect_lazy_with(options);
    }
    PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy("postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable")
        .unwrap()
}
pub async fn binding(db: &PgPool, w: &str, c: &Call, p: &Principal) -> Result<String, Failure> {
    // The local snapshot is an upper bound. Re-read active bindings on every dispatch.
    let rows=sqlx::query_as::<_,(String,String)>(r#"
    SELECT DISTINCT v.id::text, v.gateway_external_id::text
    FROM projects j JOIN environments e ON e.project_id=j.id AND e.workspace_id=j.workspace_id
    JOIN virtual_servers v ON v.workspace_id=j.workspace_id AND v.project_id=j.id AND v.environment_id=e.id
    JOIN client_bindings b ON b.workspace_id=j.workspace_id AND b.virtual_server_id=v.id
    JOIN clients x ON x.workspace_id=j.workspace_id AND x.id=b.client_id
    WHERE j.workspace_id=$1::text::uuid AND j.slug=$2 AND e.name=$3
      AND v.enabled AND v.health_state IN ('healthy','degraded') AND v.gateway_external_id <> ''
      AND b.enabled AND x.status='active' AND x.id=$4::text::uuid AND x.issuer=$5 AND x.subject=$6 LIMIT 2"#)
    .bind(w).bind(&c.project).bind(&c.env).bind(&p.client).bind(&p.issuer).bind(&p.subject)
    .fetch_all(db).await.map_err(|_|DOWN)?;
    match rows.as_slice() {
        [(id, gateway)] => Ok(format!("{id}:{gateway}")),
        _ => Err(DENIED),
    }
}

#[derive(Default)]
struct Buckets {
    queues: HashMap<(String, String, String), VecDeque<Instant>>,
    earliest: Option<Instant>,
    swept: Option<Instant>,
}

#[derive(Default)]
pub struct Windows(Mutex<Buckets>);
impl Windows {
    pub fn allow(&self, key: (String, String, String), limit: usize, at: Instant) -> bool {
        let Ok(mut state) = self.0.lock() else {
            return false;
        };
        let recent = |t: &Instant| at.saturating_duration_since(*t) < Duration::from_secs(60);
        let full = state.queues.len() >= 4096 && !state.queues.contains_key(&key);
        // Remember the earliest possible expiry. A saturated table should not
        // induce a full scan for each accepted request or denied new identity.
        if state.earliest.is_some_and(|t| !recent(&t))
            && (full || state.swept.is_none_or(|t| !recent(&t)))
        {
            let mut earliest = None;
            state.queues.retain(|_, q| {
                while q.front().is_some_and(|t| !recent(t)) {
                    q.pop_front();
                }
                let Some(&last) = q.back() else { return false };
                earliest = Some(last.min(earliest.unwrap_or(last)));
                if q.capacity() > 128 && q.len() * 4 < q.capacity() {
                    q.shrink_to(q.len().max(16));
                }
                true
            });
            state.earliest = earliest;
            state.swept = Some(at);
        }
        if full && state.queues.len() >= 4096 {
            return false;
        }
        state.earliest = Some(at.min(state.earliest.unwrap_or(at)));
        let q = state.queues.entry(key).or_default();
        while q.front().is_some_and(|t| !recent(t)) {
            q.pop_front();
        }
        if q.len() >= limit {
            return false;
        }
        q.push_back(at);
        true
    }
}

pub struct Event {
    pub failed: Arc<std::sync::atomic::AtomicUsize>,
    pub id: String,
    pub _pending: watch::Receiver<()>,
    pub db: PgPool,
    pub ctx: Value,
    pub trace: Value,
    pub issuer: String,
    pub started: Instant,
}

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const DIRECTORY: &str = "/pending-audit";
const MAX_PENDING: u64 = 1024 * 1024;

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    id: String,
    ctx: Value,
    trace: Value,
    issuer: String,
    outcome: String,
    code: Option<String>,
    duration: i32,
    occurred: f64,
}

fn private_directory() -> io::Result<File> {
    let m = fs::symlink_metadata(DIRECTORY)?;
    if !m.is_dir() || m.mode() & 0o777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    File::open(DIRECTORY)
}

fn location(id: &str) -> PathBuf {
    Path::new(DIRECTORY).join(format!("{id}.json"))
}

fn persist(record: Pending) -> io::Result<()> {
    let directory = private_directory()?;
    let data = serde_json::to_vec(&record)?;
    if data.len() as u64 > MAX_PENDING {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let path = location(&record.id);
    let temp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    f.write_all(&data)?;
    f.sync_all()?;
    fs::rename(temp, path)?;
    directory.sync_all()
}

async fn clear(id: String) -> Result<(), Failure> {
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        let directory = private_directory()?;
        fs::remove_file(location(&id))?;
        directory.sync_all()
    })
    .await
    .map_err(|_| DOWN)?
    .map_err(|_| DOWN)
}

fn load_record(path: PathBuf) -> Option<Pending> {
    let m = path.symlink_metadata().ok()?;
    if !m.is_file()
        || m.mode() & 0o777 != 0o600
        || m.nlink() != 1
        || m.uid() != private_directory().ok()?.metadata().ok()?.uid()
    {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(&path)
        .ok()?
        .take(MAX_PENDING + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_PENDING {
        return None;
    }
    let record: Pending = serde_json::from_slice(&bytes).ok()?;
    let uuid = Uuid::parse_str(&record.id).ok()?;
    if uuid.to_string() != record.id
        || uuid.get_version_num() != 4
        || !(0..=120000).contains(&record.duration)
        || record.occurred <= 0.0
    {
        return None;
    }
    let dest = location(&record.id);
    if path == dest.with_extension("tmp") {
        // A crash before rename may leave a fully written file. A partial write
        // or a conflicting final file must block admission for manual review.
        if dest.try_exists().ok()? {
            return None;
        }
        File::open(&path).ok()?.sync_all().ok()?;
        fs::rename(path, dest).ok()?;
        private_directory().ok()?.sync_all().ok()?;
    } else if path != dest {
        return None;
    }
    Some(record)
}

/// Called before serving SQL-backed requests. This directory has a single writer.
pub async fn recover(hub: &Hub, workspace: &str) -> Result<(), Failure> {
    let paths = tokio::task::spawn_blocking(|| -> io::Result<Vec<PathBuf>> {
        private_directory()?;
        fs::read_dir(DIRECTORY)?
            .map(|e| e.map(|entry| entry.path()))
            .collect()
    })
    .await
    .map_err(|_| DOWN)?
    .map_err(|_| DOWN)?;
    for path in paths {
        let r = tokio::task::spawn_blocking(move || load_record(path))
            .await
            .map_err(|_| DOWN)?
            .ok_or(DOWN)?;
        if r.ctx["workspace"] != workspace {
            return Err(DOWN);
        }
        let event = Event {
            failed: hub.audit_failed.clone(),
            id: r.id,
            _pending: hub.pending.clone(),
            db: hub.db.clone(),
            ctx: r.ctx,
            trace: r.trace,
            issuer: r.issuer,
            started: Instant::now(),
        };
        tokio::time::timeout(
            Duration::from_secs(3),
            event.append(&r.outcome, r.code.as_deref(), r.duration, r.occurred),
        )
        .await
        .map_err(|_| DOWN)?
        .map_err(|_| DOWN)?;
        clear(event.id).await?;
    }
    Ok(())
}

impl Event {
    async fn append(
        &self,
        outcome: &str,
        code: Option<&str>,
        duration: i32,
        occurred: f64,
    ) -> Result<(), sqlx::Error> {
        let c = &self.ctx;
        let t = &self.trace;
        let a = &c["arguments"];
        let canonical = format!(
            r#"{{"mcpMethod": {}, "mcpName": {}, "method": {}}}"#,
            a["mcpMethod"], a["mcpName"], a["method"]
        );
        let result=sqlx::query(r#"INSERT INTO audit_events
  (id,occurred_at,trace_id,workspace_id,project_id,environment_id,event_type,principal_issuer,principal_subject,
   client_id,tool_name,policy_decision,matched_rule_ids,policy_trace,arguments_hash,sanitized_arguments,duration_ms,outcome,error_code,retention_until)
  SELECT $17::text::uuid,to_timestamp($18::double precision),$1,j.workspace_id,j.id,e.id,'mcp.tool.invoked',$2,$3,$4::text::uuid,$5,$6,$7,$8,$9,$10,$11,$12,$13,to_timestamp($18::double precision)+interval '30 days'
  FROM projects j JOIN environments e ON e.workspace_id=j.workspace_id AND e.project_id=j.id
  WHERE j.workspace_id=$14::text::uuid AND j.slug=$15 AND e.name=$16 ON CONFLICT(id) DO NOTHING"#)
  .bind(c["trace_id"].as_str()).bind(&self.issuer).bind(c["principal"].as_str()).bind(c["client_id"].as_str())
  .bind(c["tool"].as_str()).bind(t["decision"].as_str()).bind(&t["matchedRuleIds"]).bind(&t["policyTrace"])
  .bind(format!("{:x}",Sha256::digest(canonical.as_bytes()))).bind(a).bind(duration)
  .bind(outcome).bind(code).bind(c["workspace"].as_str()).bind(c["project"].as_str()).bind(c["environment"].as_str()).bind(&self.id).bind(occurred)
  .execute(&self.db).await?;
        if result.rows_affected() != 1
            && !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM audit_events WHERE id=$1::text::uuid AND trace_id=$2 AND workspace_id=$3::text::uuid AND client_id=$4::text::uuid)",
            )
            .bind(&self.id)
            .bind(c["trace_id"].as_str())
            .bind(c["workspace"].as_str())
            .bind(c["client_id"].as_str())
            .fetch_one(&self.db)
            .await?
        {
            return Err(sqlx::Error::RowNotFound);
        }
        Ok(())
    }
    async fn save(&self, outcome: &str, code: Option<&str>, duration: i32, occurred: f64) -> Result<(), Failure> {
        // Explicit allowlist: never persist the token, signing material,
        // upstream content, request body or tool arguments.
        let c = &self.ctx;
        let a = &c["arguments"];
        let record = Pending {
            id: self.id.clone(),
            issuer: self.issuer.clone(),
            outcome: outcome.to_owned(),
            code: code.map(str::to_owned),
            duration,
            occurred,
            ctx: json!({"workspace":c["workspace"],"project":c["project"],
                "environment":c["environment"],"client_id":c["client_id"],
                "trace_id":c["trace_id"],"principal":c["principal"],"tool":c["tool"],
                "arguments":{"method":a["method"],"mcpMethod":a["mcpMethod"],"mcpName":a["mcpName"]}}),
            trace: json!({"decision":self.trace["decision"],"matchedRuleIds":self.trace["matchedRuleIds"],
                "policyTrace":self.trace["policyTrace"]}),
        };
        tokio::task::spawn_blocking(move || persist(record)).await.map_err(|_| DOWN)?.map_err(|_| DOWN)
    }

    // No dispatch until the intent is durable. A crash cannot prove upstream success.
    pub async fn prepare(self) -> Result<Self, Failure> {
        struct Prepared(Option<Event>);
        impl Drop for Prepared {
            fn drop(&mut self) {
                if let Some(event) = self.0.take() {
                    tokio::spawn(async move {
                        event.finish("error", Some("CANCELLED")).await;
                    });
                }
            }
        }
        tokio::spawn(async move {
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            if self.save("error", Some("OUTCOME_UNKNOWN"), 0, at).await.is_err() {
                self.failed.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                tracing::error!(event_id=%self.id,"audit intent unavailable, admission suspended");
                return Err(DOWN);
            }
            Ok(Prepared(Some(self)))
        })
        .await
        .map_err(|_| DOWN)??
        .0.take().ok_or(DOWN)
    }

    pub async fn finish(self, outcome: &str, code: Option<&str>) {
        use std::sync::atomic::Ordering;
        let duration = self.started.elapsed().as_millis().min(120000) as i32;
        let occurred = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        // Preserve the known result even if the first SQL transaction is interrupted.
        if self.save(outcome, code, duration, occurred).await.is_err() {
            self.failed.fetch_add(1, Ordering::AcqRel);
            tracing::error!(event_id=%self.id,"audit persistence failed, admission suspended");
            return;
        }
        for attempt in 0..=6 {
            if matches!(
                tokio::time::timeout(
                    Duration::from_secs(3),
                    self.append(outcome, code, duration, occurred)
                )
                .await,
                Ok(Ok(()))
            ) {
                if clear(self.id.clone()).await.is_err() {
                    self.failed.fetch_add(1, Ordering::AcqRel);
                    tracing::error!(event_id=%self.id,"audit cleanup failed, admission suspended");
                    return;
                }
                if attempt > 0 {
                    self.failed.fetch_sub(1, Ordering::AcqRel);
                }
                return;
            }
            if attempt == 0 {
                self.failed.fetch_add(1, Ordering::AcqRel);
                tracing::error!(event_id=%self.id,"audit unavailable");
            }
            if attempt < 6 {
                tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
            }
        }
        tracing::error!(event_id=%self.id,"audit incomplete, admission suspended");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saturated_windows_reclaim_only_expired_keys() {
        let w = Windows::default();
        let at = Instant::now();
        let key = |n: usize| ("client".to_owned(), "project".to_owned(), n.to_string());
        for n in 0..4096 {
            assert!(w.allow(key(n), 2, at));
        }
        assert!(!w.allow(key(4096), 2, at));
        assert!(w.allow(key(0), 2, at + Duration::from_secs(59)));
        assert!(w.0.lock().unwrap().swept.is_none());
        let next = at + Duration::from_secs(60);
        assert!(w.allow(key(4096), 2, next));
        assert_eq!(w.0.lock().unwrap().queues.len(), 2);
        assert!(w.allow(key(0), 2, next));
        assert!(!w.allow(key(0), 2, next));
    }

    #[test]
    fn sliding_window_is_scoped() {
        let w = Windows::default();
        let at = Instant::now();
        let k = |t: &str| ("c".into(), "p".into(), t.into());
        assert!(w.allow(k("a"), 1, at));
        assert!(!w.allow(k("a"), 1, at + Duration::from_secs(59)));
        assert!(w.allow(k("b"), 1, at));
        assert!(w.allow(k("a"), 1, at + Duration::from_secs(60)));
    }
}
