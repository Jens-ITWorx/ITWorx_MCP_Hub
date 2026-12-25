//! Local public Gitea extension. Snapshot paths are identifiers, never filesystem paths.
use super::*;
use std::collections::HashSet;

#[derive(Deserialize, Default, PartialEq)]
#[serde(try_from = "Snapshot")]
pub struct Skills {
    entries: Vec<Value>,
    resources: HashMap<String, Value>,
    widgets: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    catalog: Vec<Entry>,
    #[serde(default)]
    widgets: Vec<Widget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    frontmatter: Value,
    files: Vec<File>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Widget {
    uri: String,
    name: String,
    title: String,
    description: String,
    mime_type: String,
    text: String,
    #[serde(rename = "_meta")]
    meta: Value,
}

fn mime(path: &str) -> &'static str {
    match path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("md") => "text/markdown",
        Some("yml" | "yaml") => "application/yaml",
        Some("json") => "application/json",
        _ => "text/plain",
    }
}

impl TryFrom<Snapshot> for Skills {
    type Error = &'static str;

    fn try_from(snapshot: Snapshot) -> Result<Self, Self::Error> {
        let mut out = Self::default();
        let mut names = HashSet::new();
        if !(1..=5).contains(&snapshot.catalog.len()) || snapshot.widgets.len() > 6 {
            return Err("invalid snapshot size");
        }
        for entry in snapshot.catalog {
            let name = entry.frontmatter["name"].as_str().ok_or("missing name")?;
            if !valid(name, 128, "-_")
                || !names.insert(name.to_owned())
                || !entry.frontmatter["description"].is_string()
                || entry.files.len() > 100
            {
                return Err("invalid skill");
            }
            let uri = format!("skill://itworx-gitea/{name}/SKILL.md");
            let mut resources = Vec::new();
            let mut total = 0;
            for file in entry.files {
                let path = file.path;
                let max = if path == "SKILL.md" {
                    256 * 1024
                } else {
                    1024 * 1024
                };
                total += file.text.len();
                if path.len() > 1800
                    || path
                        .split('/')
                        .any(|p| p == "." || p == ".." || !valid(p, 255, "._-"))
                    || file.text.len() > max
                    || total > 5 * 1024 * 1024
                {
                    return Err("invalid skill file");
                }
                let id = format!("skill://itworx-gitea/{name}/{path}");
                let digest = format!("sha256:{:x}", Sha256::digest(file.text.as_bytes()));
                resources.push(json!({"uri":id,"digest":digest}));
                let content = json!({"uri":id,"mimeType":mime(&path),"text":file.text});
                if out.resources.insert(id, content).is_some() {
                    return Err("duplicate skill file");
                }
            }
            if !out.resources.contains_key(&uri) {
                return Err("missing SKILL.md");
            }
            out.entries
                .push(json!({"uri":uri,"frontmatter":entry.frontmatter,"resources":resources}));
        }
        for w in snapshot.widgets {
            if !w
                .uri
                .strip_prefix("ui://itworx-gitea/")
                .is_some_and(|s| valid(s, 255, "._-") && s.ends_with(".html"))
                || w.text.len() > LIMIT
                || !w.meta.is_object()
            {
                return Err("invalid widget");
            }
            out.widgets
                .push(json!({"uri":w.uri,"name":w.name,"title":w.title,
                "description":w.description,"mimeType":w.mime_type,"_meta":w.meta}));
            let mut content = json!({"uri":w.uri,"mimeType":w.mime_type,"text":w.text});
            if w.meta != json!({}) {
                content["_meta"] = w.meta;
            }
            if out.resources.insert(w.uri, content).is_some() {
                return Err("duplicate widget");
            }
        }
        Ok(out)
    }
}

impl Skills {
    pub fn handle(&self, project: &str, doc: &Value) -> Result<Option<Value>, Failure> {
        if project != "gitea-all" || self.entries.is_empty() {
            return Ok(None);
        }
        let Some(method) = doc["method"].as_str() else {
            return Ok(None);
        };
        let params = &doc["params"];
        let keys = params
            .as_object()
            .into_iter()
            .flat_map(|m| m.keys())
            .filter(|k| k.as_str() != "_meta");
        let list = keys.clone().all(|k| k == "cursor") && params["cursor"].is_null();
        let get = keys.map(String::as_str).eq(["uri"]);
        let uri = params["uri"].as_str().unwrap_or("");
        let widgets = !self.widgets.is_empty();
        let result = if !params["_meta"].is_null() && !params["_meta"].is_object() {
            None
        } else {
            match method {
                "skills/list" => list.then(|| json!({"skills":self.entries})),
                "resources/list" if widgets => list.then(|| json!({"resources":self.widgets})),
                "skills/get" => self
                    .entries
                    .iter()
                    .find(|e| get && e["uri"] == uri)
                    .map(|e| json!({"skill":e})),
                "resources/read"
                    if uri.starts_with("skill://")
                        || (widgets && uri.starts_with("ui://itworx-gitea/")) =>
                {
                    self.resources
                        .get(uri)
                        .filter(|_| get)
                        .map(|r| json!({"contents":[r]}))
                }
                _ => return Ok(None),
            }
        };
        let mut response = json!({"jsonrpc":"2.0","id":doc["id"]});
        if let Some(value) = result {
            response["result"] = value;
        } else {
            response["error"] = json!({"code":-32602,"message":"Invalid extension parameters"});
        }
        Ok(Some(response))
    }

    pub fn augment(&self, project: &str, body: Bytes, content_type: &str) -> Bytes {
        if project != "gitea-all" || self.entries.is_empty() {
            return body;
        }
        let patch = |payload: &[u8]| -> Option<Vec<u8>> {
            let mut doc: Value = serde_json::from_slice(payload).ok()?;
            if let Some(result) = doc.get_mut("result").and_then(Value::as_object_mut) {
                if let Some(caps) = result
                    .entry("capabilities")
                    .or_insert(json!({}))
                    .as_object_mut()
                {
                    if let Some(ext) = caps
                        .entry("extensions")
                        .or_insert(json!({}))
                        .as_object_mut()
                    {
                        ext.entry("io.modelcontextprotocol/skills")
                            .or_insert(json!({}));
                    }
                    if !self.widgets.is_empty() {
                        if let Some(r) =
                            caps.entry("resources").or_insert(json!({})).as_object_mut()
                        {
                            r.entry("listChanged").or_insert(json!(false));
                        }
                    }
                }
            }
            serde_json::to_vec(&doc).ok()
        };
        if !content_type
            .to_ascii_lowercase()
            .contains("text/event-stream")
        {
            return patch(&body).map(Bytes::from).unwrap_or(body);
        }
        let mut output = Vec::new();
        for line in body.split_inclusive(|b| *b == b'\n') {
            if let Some(payload) = line.strip_prefix(b"data:") {
                let Some(data) = patch(payload) else {
                    return body;
                };
                output.extend_from_slice(b"data: ");
                output.extend(data);
                output.extend_from_slice(if line.ends_with(b"\r\n") {
                    b"\r\n"
                } else {
                    b"\n"
                });
            } else {
                output.extend_from_slice(line);
            }
        }
        output.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        json!({"catalog":[{"frontmatter":{"name":"demo","description":"Demo"},
            "files":[{"path":"SKILL.md","text":"Demo"}]}],
            "widgets":[{"uri":"ui://itworx-gitea/demo.html","name":"demo","title":"Demo",
            "description":"Demo","mimeType":"text/html","text":"demo","_meta":{}}]})
    }

    #[test]
    fn local_scope_and_uris() {
        let s: Skills = serde_json::from_value(fixture()).unwrap();
        let call = |method: &str, params: Value| {
            s.handle(
                "gitea-all",
                &json!({"id":7,"method":method,"params":params}),
            )
            .unwrap()
            .unwrap()
        };
        let list = call("skills/list", json!({"_meta":{}}));
        let skill = &list["result"]["skills"][0];
        let params = json!({"uri":skill["uri"]});
        assert_eq!(
            &call("skills/get", params.clone())["result"]["skill"],
            skill
        );
        assert_eq!(
            call("resources/read", params)["result"]["contents"][0]["text"],
            "Demo"
        );
        assert_eq!(
            call("resources/list", json!({}))["result"]["resources"][0]["name"],
            "demo"
        );
        assert_eq!(
            call("skills/list", json!({"cursor":"no"}))["error"]["code"],
            -32602
        );
        assert_eq!(
            call("resources/read", json!({"uri":"skill://other"}))["error"]["code"],
            -32602
        );
        assert!(s
            .handle("other", &json!({"method":"skills/list"}))
            .unwrap()
            .is_none());
    }

    #[test]
    fn sse_atomic_and_capabilities_preserved() {
        let s: Skills = serde_json::from_value(fixture()).unwrap();
        let event =
            "data: {\"result\":{\"capabilities\":{\"resources\":{\"listChanged\":true}}}}\r\n\r\n";
        let out = s.augment("gitea-all", event.into(), "text/event-stream");
        let doc: Value = serde_json::from_slice(&out[6..]).unwrap();
        let caps = &doc["result"]["capabilities"];
        assert_eq!(caps["resources"]["listChanged"], true);
        assert!(caps["extensions"]["io.modelcontextprotocol/skills"].is_object());
        let bad = Bytes::from(format!("{event}data: invalid\n"));
        assert_eq!(
            s.augment("gitea-all", bad.clone(), "text/event-stream"),
            bad
        );
    }

    #[test]
    fn reject_unregistered_paths() {
        let mut snapshot = fixture();
        snapshot["catalog"][0]["files"][0]["path"] = json!("../SKILL.md");
        assert!(serde_json::from_value::<Skills>(snapshot).is_err());
    }
}
