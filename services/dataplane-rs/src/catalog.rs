//! Project the Hub's JSON-formatted .yaml catalog into one snapshot generation.
use super::*;
use std::path::Path;

#[derive(Deserialize)]
struct Document {
    spec: Tool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tool {
    canonical_name: String,
    connector_type: String,
    risk_class: String,
    #[serde(default)]
    exposed_names: Vec<String>,
}

#[derive(Default)]
struct Projection {
    tools: HashMap<String, String>,
    connectors: HashMap<String, String>,
    policy_names: HashMap<String, String>,
    names: HashMap<String, String>,
}

fn read<T: serde::de::DeserializeOwned>(dir: &Path) -> Option<Vec<T>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            if !entry.file_type().ok()?.is_file() {
                return None;
            }
            files.push(path);
        }
    }
    files.sort();
    files
        .into_iter()
        .map(|file| serde_json::from_slice(&std::fs::read(file).ok()?).ok())
        .collect()
}

fn project_tools(documents: Vec<Document>) -> Option<Projection> {
    let mut out = Projection::default();
    for document in documents {
        let Tool {
            canonical_name,
            connector_type,
            risk_class,
            exposed_names,
        } = document.spec;
        if connector_type.is_empty() || risk_class.is_empty() {
            return None;
        }
        let published = format!(
            "itworx-{connector_type}-{}",
            canonical_name.replace('.', "-")
        );
        for name in [canonical_name.clone(), published]
            .into_iter()
            .chain(exposed_names)
        {
            // The request validator only accepts ASCII tool names. Do not silently
            // approximate Python casefold for names outside that repertoire.
            if name.is_empty() || !name.is_ascii() || out.tools.contains_key(&name) {
                return None;
            }
            let slug = name
                .split(|ch: char| !ch.is_ascii_alphanumeric())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("-")
                .to_ascii_lowercase();
            let internal = format!("itworx-{connector_type}-{slug}");
            if out.names.insert(internal, name.clone()).is_some() {
                return None;
            }
            out.tools.insert(name.clone(), risk_class.clone());
            out.connectors.insert(name.clone(), connector_type.clone());
            out.policy_names.insert(name, canonical_name.clone());
        }
    }
    (!out.tools.is_empty()).then_some(out)
}

pub fn project(c: &mut Config, root: &Path) -> Option<()> {
    let docs: Vec<Value> = read(&root.join("policies"))?;
    let rules: rules::Rules = serde_json::from_value(Value::Array(docs)).ok()?;
    let projection = project_tools(read(&root.join("tools"))?)?;
    // Never partially refresh a live generation on parse or validation failure.
    c.rules = Some(rules);
    let policy_names = Arc::new(projection.policy_names);
    let names = Arc::new(projection.names);
    let connectors = Arc::new(projection.connectors);
    let tools = Arc::new(projection.tools);
    for route in &mut c.aliases {
        route.policy_names = policy_names.clone();
        route.names = names.clone();
        route.connectors = connectors.clone();
        route.tools = tools.clone();
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Document {
        serde_json::from_value(json!({"spec":{
            "canonicalName":"demo.repo.read", "connectorType":"demo", "riskClass":"R1",
            "exposedNames":["Read__Repo"]
        }}))
        .unwrap()
    }

    #[test]
    fn published_and_configured_names_keep_canonical_policy_identity() {
        let p = project_tools(vec![sample()]).unwrap();
        for name in ["demo.repo.read", "itworx-demo-demo-repo-read", "Read__Repo"] {
            assert_eq!(p.policy_names[name], "demo.repo.read");
            assert_eq!(p.connectors[name], "demo");
            assert_eq!(p.tools[name], "R1");
        }
        assert_eq!(p.names["itworx-demo-read-repo"], "Read__Repo");
        assert_eq!(p.names["itworx-demo-demo-repo-read"], "demo.repo.read");
    }

    #[test]
    fn reject_empty_or_ambiguous_metadata() {
        assert!(project_tools(vec![]).is_none());
        assert!(project_tools(vec![sample(), sample()]).is_none());
        let mut d = sample();
        d.spec.exposed_names.push("read-repo".into());
        assert!(project_tools(vec![d]).is_none());
    }

    #[test]
    #[ignore = "requires repository catalog mounted read-only at /catalog"]
    fn repository_catalog() {
        let root = Path::new("/catalog");
        let documents: Vec<Value> = read(&root.join("policies")).unwrap();
        assert_eq!(documents.len(), 18);
        let tools: Vec<Document> = read(&root.join("tools")).unwrap();
        assert_eq!(tools.len(), 242);
        let mut config: Config = serde_json::from_value(json!({
            "aliases":[{"project":"demo","env":"test","url":"http://127.0.0.1:9000/mcp",
            "enabled":true,"client":"demo","issuer":"demo","subject":"demo",
            "gateway_token":"fixture","key":"fixture","tools":{},"methods":[]}],
            "principals":[],"concurrency":1,"timeout_ms":500,"queue_ms":500
        }))
        .unwrap();
        project(&mut config, root).unwrap();
        assert!(config.rules.is_some());
        let route = &config.aliases[0];
        let mut metadata: Vec<_> = route
            .tools
            .iter()
            .map(|(name, risk)| {
                (
                    name,
                    (&route.connectors[name], risk, &route.policy_names[name]),
                )
            })
            .collect();
        let mut aliases: Vec<_> = route.names.iter().collect();
        metadata.sort();
        aliases.sort();
        // SHA-256 of compact JSON [sorted(metadata.items()),sorted(aliases.items())]
        // from the Python runtime and proxy on this catalog revision.
        let bytes = serde_json::to_vec(&(metadata, aliases)).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(bytes)),
            "580173d08a4ce9bbd3b2599fd518b3c084dd6016ceac5cd77adbe837f779d0f7"
        );
    }
}
