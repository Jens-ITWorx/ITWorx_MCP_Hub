//! Trusted endpoints for the opt-in isolated Hub network.
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

pub fn secret(name: &str) -> Option<String> {
    let path = Path::new("/run/secrets").join(name);
    if path.canonicalize().ok()? != path || !path.is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        || meta.uid() != 10001 || meta.gid() != 10001 || meta.len() > 8194
    {
        return None;
    }
    let mut value = String::new();
    file.take(8195).read_to_string(&mut value).ok()?;
    let len = value.trim_end_matches(['\r', '\n']).len();
    if len == 0 || len > 8192 || value.len() > 8194 {
        return None;
    }
    value.truncate(len);
    (!value.contains(['\0', '\n', '\r'])).then_some(value)
}

fn destination(id: &str) -> Option<String> {
    (id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| format!("http://contextforge-control:4444/servers/{id}/mcp"))
}

pub fn configure(c: &mut super::Config) -> Option<()> {
    if !c.catalog || c.workspace.is_none() || c.rules.is_none() || c.aliases.is_empty() {
        return None;
    }
    let token: Arc<str> = secret("contextforge_api_token")?.into();
    let key: Arc<str> = secret("connector_identity_signing_key")?.into();
    let mut intake: Option<Arc<str>> = None;
    for alias in &mut c.aliases {
        if !matches!(alias.env.as_str(), "dev" | "test") || !alias.url.is_empty()
            || !alias.gateway_token.is_empty() || !alias.key.is_empty()
        {
            return None;
        }
        alias.url = destination(&alias.gateway_id)?;
        alias.gateway_token = token.clone();
        alias.key = if alias.project == "knowledge-hub" {
            if intake.is_none() {
                intake = Some(secret("knowledge_hub_ingestion_identity_key")?.into());
            }
            intake.clone()?
        } else {
            key.clone()
        };
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_internal_server_ids() {
        for id in ["", "..", "https://example.org", &"A".repeat(32), &"1".repeat(31)] {
            assert!(destination(id).is_none());
        }
        let id = "a".repeat(32);
        assert_eq!(destination(&id).unwrap(), format!("http://contextforge-control:4444/servers/{id}/mcp"));
    }
}
