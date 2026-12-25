//! Translate gateway names before inferring attachment metadata.
use super::*;
use std::collections::HashSet;

fn resolve<'a>(root: &'a Value, mut node: &'a Value) -> Option<&'a Value> {
    let mut seen = HashSet::new();
    while let Some(reference) = node.as_object()?.get("$ref") {
        let path = reference.as_str()?.strip_prefix('#')?;
        if node.as_object()?.len() != 1 || !path.starts_with('/') || !seen.insert(path) {
            return None;
        }
        // Value::pointer accepts invalid escape sequences as literal tokens.
        for (i, _) in path.match_indices('~') {
            if !matches!(path.as_bytes().get(i + 1), Some(b'0' | b'1')) {
                return None;
            }
        }
        node = root.pointer(path)?;
    }
    Some(node)
}

fn attachment(tool: &Value) -> Option<()> {
    if !matches!(
        tool["name"].as_str()?,
        "analyze_knowledge_files" | "extract_knowledge_files"
    ) {
        return None;
    }
    let schema = &tool["inputSchema"];
    let root = resolve(schema, schema)?;
    let files = resolve(root, &root["properties"]["files"])?;
    let item = resolve(root, &files["items"])?;
    let properties = item["properties"].as_object()?;
    let required = item["required"].as_array()?;
    (files["type"] == "array"
        && item["type"] == "object"
        && properties.len() == 4
        && ["download_url", "file_id", "mime_type", "file_name"]
            .iter()
            .all(|key| properties.get(*key).is_some_and(|p| p["type"] == "string"))
        && required.len() == 2
        && required.iter().any(|v| v == "download_url")
        && required.iter().any(|v| v == "file_id"))
    .then_some(())
}

fn has_tools(body: &[u8]) -> Option<()> {
    // Skip unrelated result payloads without allocating their object graphs.
    let doc: HashMap<String, &RawValue> = serde_json::from_slice(body).ok()?;
    let result: HashMap<String, &RawValue> = serde_json::from_str(doc.get("result")?.get()).ok()?;
    result.get("tools")?.get().starts_with('[').then_some(())
}

pub fn rewrite(body: Bytes, aliases: &HashMap<String, String>, knowledge: bool) -> Bytes {
    if (aliases.is_empty() && !knowledge) || has_tools(&body).is_none() {
        return body;
    }
    let Ok(mut doc) = serde_json::from_slice::<Value>(&body) else {
        return body;
    };
    let Some(tools) = doc
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    else {
        return body;
    };
    let mut changed = false;
    for tool in tools {
        if let Some(name) = tool["name"].as_str().and_then(|key| aliases.get(key)) {
            tool["name"] = Value::String(name.clone());
            changed = true;
        }
        if knowledge && attachment(tool).is_some() {
            if !tool["_meta"].is_object() {
                tool["_meta"] = json!({});
            }
            tool["_meta"]["openai/fileParams"] = json!(["files"]);
            changed = true;
        }
    }
    if changed {
        if let Ok(encoded) = serde_json::to_vec(&doc) {
            return encoded.into();
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({"result":{"tools":[{"name":"internal","_meta":{"keep":true},
            "inputSchema":{"properties":{"files":{"type":"array","items":{"$ref":"#/defs/a~1b~0/0"}}},
                "defs":{"a/b~":[{"type":"object","required":["file_id","download_url"],
                    "properties":{"download_url":{"type":"string"},"file_id":{"type":"string"},
                        "mime_type":{"type":"string"},"file_name":{"type":"string"}}}]}}}]}})
    }

    #[test]
    fn canonical_name_precedes_project_specific_binding() {
        let aliases = HashMap::from([("internal".into(), "analyze_knowledge_files".into())]);
        for knowledge in [true, false] {
            let bytes = rewrite(fixture().to_string().into(), &aliases, knowledge);
            let doc: Value = serde_json::from_slice(&bytes).unwrap();
            let tool = &doc["result"]["tools"][0];
            assert_eq!(tool["name"], "analyze_knowledge_files");
            assert_eq!(tool["_meta"]["keep"], true);
            assert_eq!(tool["_meta"].get("openai/fileParams").is_some(), knowledge);
        }
    }

    #[test]
    fn refuse_ambiguous_or_untrusted_schemas() {
        let mut doc = fixture();
        let tool = &mut doc["result"]["tools"][0];
        tool["name"] = json!("extract_knowledge_files");
        assert!(attachment(tool).is_some());
        for reference in [
            json!({"$ref":"#/properties/files/items"}),
            json!({"$ref":"https://example.invalid"}),
            json!({"$ref":"#/defs/a~1b~0/0","type":"object"}),
            json!({"$ref":"#/defs/a~1b~0/00"}),
            json!({"$ref":"#/defs/a~1b~/0"}),
        ] {
            tool["inputSchema"]["properties"]["files"]["items"] = reference;
            assert!(attachment(tool).is_none());
        }
    }

    #[test]
    fn untouched_bytes_are_reused() {
        for raw in [
            "bad",
            r#"{"result":{"tools":[null, 1, {}]}}"#,
            r#"{"result":[{}]}"#,
        ] {
            let body = Bytes::from_static(raw.as_bytes());
            assert_eq!(
                rewrite(body.clone(), &HashMap::new(), true).as_ptr(),
                body.as_ptr()
            );
        }
    }
}
