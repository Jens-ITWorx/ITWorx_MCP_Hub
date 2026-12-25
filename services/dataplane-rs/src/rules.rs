//! Catalog policy precedence and governance decision. Rate limiting and audit
//! persistence happen in the caller, including for rejected invocations.
use super::*;

#[derive(Deserialize, Default, PartialEq)]
#[serde(try_from = "Vec<Document>")]
pub struct Rules(Vec<Document>);

#[derive(Deserialize, PartialEq)]
struct Document {
    metadata: Metadata,
    spec: Spec,
}

#[derive(Deserialize, PartialEq)]
struct Metadata {
    slug: String,
}

#[derive(Deserialize, PartialEq)]
struct Spec {
    description: String,
    #[serde(default)]
    priority: u32,
    workspace: Option<String>,
    project: Option<String>,
    #[serde(default, rename = "match")]
    selectors: HashMap<String, Value>,
    #[serde(default)]
    conditions: HashMap<String, Value>,
    #[serde(default = "deny")]
    decision: String,
    #[serde(default)]
    terminal: bool,
    #[serde(default = "enabled")]
    enabled: bool,
}

fn deny() -> String {
    "deny".into()
}
fn enabled() -> bool {
    true
}

fn field<'a>(c: &'a Value, key: &str) -> Option<&'a str> {
    let get = |name: &str| c.get(name).and_then(Value::as_str);
    Some(match key {
        "workspace" | "workspaceId" => get("workspace").unwrap_or(""),
        "project" | "projectId" | "projectSlugs" | "projects" => get("project").unwrap_or(""),
        "environment" | "environments" => get("environment").unwrap_or(""),
        "environmentClassifications" => get("environment_classification")
            .filter(|s| !s.is_empty())
            .or_else(|| get("environment"))
            .unwrap_or(""),
        "resourceType" | "resourceTypes" => get("resource_type").unwrap_or(""),
        "client" | "clientId" | "clientIds" => get("client_id").unwrap_or(""),
        "principal" => get("principal").unwrap_or(""),
        "principalType" => get("principal_type").unwrap_or("machine"),
        "virtualServer" => get("virtual_server").unwrap_or(""),
        // The reference accepts this selector but has no corresponding value.
        "virtualServers" => "",
        "capability" | "capabilities" => get("capability").unwrap_or(""),
        "tool" | "tools" | "toolPatterns" => get("tool").unwrap_or(""),
        "connector" | "connectors" => get("connector").unwrap_or(""),
        "riskClass" | "riskClasses" => get("risk_class").unwrap_or("R1"),
        "origin" | "origins" => get("origin").unwrap_or("mcp"),
        _ => return None,
    })
}

fn values(v: &Value) -> &[Value] {
    if let Value::Array(a) = v {
        a
    } else {
        std::slice::from_ref(v)
    }
}

impl TryFrom<Vec<Document>> for Rules {
    type Error = &'static str;
    fn try_from(mut docs: Vec<Document>) -> Result<Self, Self::Error> {
        for d in &docs {
            let slug = &d.metadata.slug;
            let s = &d.spec;
            if !valid(slug, 63, "-")
                || slug.starts_with('-')
                || slug.bytes().any(|b| b.is_ascii_uppercase())
                || s.priority > 100000
                || s.description.is_empty()
                || s.description.chars().count() > 1000
                || s.selectors.len() > 32
                || s.conditions.len() > 32
                || !matches!(
                    s.decision.as_str(),
                    "allow"
                        | "allow_with_preview"
                        | "allow_with_approval"
                        | "allow_if_conditions"
                        | "enforce"
                        | "deny"
                        | "deny_and_alert"
                )
            {
                return Err("invalid policy rule");
            }
            for (key, v) in &s.selectors {
                if field(&Value::Null, key).is_none()
                    || values(v).iter().any(|item| {
                        item.as_str()
                            .is_none_or(|p| key == "toolPatterns" && p.contains('['))
                    })
                {
                    return Err("unsupported selector or tool pattern");
                }
            }
            for (key, v) in &s.conditions {
                match key.as_str() {
                    "requireEnabledClient" | "requireBinding" if v.is_boolean() => (),
                    "maxArgumentBytes" if v.is_u64() => (),
                    "requireScope"
                    | "requireCapabilityPack"
                    | "requireConnectorBinding"
                    | "requireInputValidation"
                    | "requireOutputValidation"
                    | "requireRedaction"
                    | "allEqual"
                    | "requiredClaims"
                    | "maxDefaultBytes"
                    | "maxDefaultItems"
                    | "redactionProfile" => (),
                    _ => return Err("unsupported policy condition"),
                }
            }
        }
        docs.retain(|d| d.spec.enabled);
        if !docs
            .iter()
            .any(|d| d.metadata.slug == "global-deny" && d.spec.denies())
        {
            return Err("missing global-deny");
        }
        docs.sort_by(|a, b| {
            b.spec
                .priority
                .cmp(&a.spec.priority)
                .then(a.metadata.slug.cmp(&b.metadata.slug))
        });
        Ok(Self(docs))
    }
}

// Catalog tool names are ASCII. Reject bracket syntax on load instead of
// silently treating an unsupported deny pattern as a literal.
fn glob(pattern: &str, name: &str) -> bool {
    let p = pattern.as_bytes();
    let n = name.as_bytes();
    let (mut i, mut j, mut star, mut back) = (0, 0, None, 0);
    while j < n.len() {
        if p.get(i) == Some(&b'*') {
            i += 1;
            star = Some(i);
            back = j;
        } else if p.get(i).is_some_and(|b| *b == b'?' || *b == n[j]) {
            i += 1;
            j += 1;
        } else if let Some(next) = star {
            back += 1;
            j = back;
            i = next;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|b| *b == b'*')
}

// Python counts the UTF-8 bytes of str(dict(arguments)). Router arguments
// contain only validated method/name strings or None.
fn argument_bytes(c: &Value) -> Option<u64> {
    let Some(args) = c.get("arguments") else {
        return Some(2);
    };
    let args = args.as_object()?;
    let mut size = 2 + args.len().saturating_sub(1) * 2;
    for (name, value) in args {
        size += name.len()
            + 4
            + match value {
                Value::String(s)
                    if s.bytes()
                        .all(|b| b.is_ascii_graphic() && b != 39 && b != 92) =>
                {
                    s.len() + 2
                }
                Value::Null | Value::Bool(true) => 4,
                Value::Bool(false) => 5,
                Value::Number(n) => n.to_string().len(),
                _ => return None,
            };
    }
    Some(size as u64)
}

impl Spec {
    fn denies(&self) -> bool {
        matches!(self.decision.as_str(), "deny" | "deny_and_alert")
    }
    fn matches(&self, c: &Value) -> bool {
        self.workspace
            .as_deref()
            .is_none_or(|w| c["workspace"] == w)
            && self.project.as_deref().is_none_or(|p| c["project"] == p)
            && self.selectors.iter().all(|(key, expected)| {
                let Some(actual) = field(c, key) else {
                    return false;
                };
                values(expected).iter().filter_map(Value::as_str).any(|s| {
                    if key == "toolPatterns" {
                        glob(s, actual)
                    } else {
                        s == actual
                    }
                })
            })
    }
    fn satisfied(&self, c: &Value) -> bool {
        self.conditions
            .iter()
            .all(|(key, value)| match key.as_str() {
                "requireEnabledClient" => value == false || c["client_enabled"] == true,
                "requireBinding" => value == false || c["binding_present"] == true,
                "maxArgumentBytes" => argument_bytes(c)
                    .zip(value.as_u64())
                    .is_some_and(|(n, max)| n <= max),
                // These flags are enforced by the connector layer in the reference.
                "requireScope"
                | "requireCapabilityPack"
                | "requireConnectorBinding"
                | "requireInputValidation"
                | "requireOutputValidation"
                | "requireRedaction" => true,
                _ => false,
            })
    }
}

fn result(decision: &str, reason: &str, rule: Option<&str>, steps: Vec<Value>) -> (bool, Value) {
    let allowed = matches!(
        decision,
        "allow" | "allow_with_preview" | "allow_if_conditions"
    );
    (
        allowed,
        json!({"decision":decision, "matchedRuleIds":rule.into_iter().collect::<Vec<_>>(),
        "policyTrace":steps, "reasonCode":reason}),
    )
}

impl Rules {
    pub fn evaluate(&self, context: &Value) -> (bool, Value) {
        if context["binding_present"] != true {
            return result(
                "deny",
                "MISSING_BINDING",
                None,
                vec![json!({
                    "phase":"identity","rule":null,"matched":false,"reason":"client/project binding is required"
                })],
            );
        }
        let mut steps = Vec::new();
        let mut matched_rules = Vec::new();
        for d in &self.0 {
            let slug = &d.metadata.slug;
            let s = &d.spec;
            let matched = s.matches(context);
            let global = s.project.is_none();
            steps.push(json!({"phase":if global {"global-deny"} else {"match"},
                "rule":slug,"matched":matched,"reason":if matched {"selector matched"} else {"selector did not match"}}));
            if matched && global && s.denies() && s.terminal {
                return result(&s.decision, "GLOBAL_DENY", Some(slug), steps);
            }
            if matched {
                matched_rules.push(d);
            }
        }
        for d in &matched_rules {
            if d.metadata.slug != "global-deny" && d.spec.denies() {
                return result(
                    &d.spec.decision,
                    "EXPLICIT_DENY",
                    Some(&d.metadata.slug),
                    steps,
                );
            }
        }
        for d in matched_rules {
            let s = &d.spec;
            if s.denies() || s.decision == "enforce" {
                continue;
            }
            let matched = s.satisfied(context);
            steps.push(
                json!({"phase":"conditions","rule":d.metadata.slug,"matched":matched,
                "reason":if matched {"conditions satisfied"} else {"conditions not satisfied"}}),
            );
            if matched {
                let code = if s.decision == "allow_with_approval" {
                    "APPROVAL_UNAVAILABLE"
                } else {
                    "ALLOW_RULE"
                };
                return result(&s.decision, code, Some(&d.metadata.slug), steps);
            }
        }
        result("deny", "DEFAULT_DENY", None, steps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn catalog() -> Value {
        json!([
            {"metadata":{"slug":"global-deny"},"spec":{"description":"fallback","decision":"deny"}},
            {"metadata":{"slug":"read"},"spec":{"description":"read","priority":20,"decision":"allow",
                "match":{"toolPatterns":["demo.*.ge?"],"environmentClassifications":["production"]},
                "conditions":{"requireEnabledClient":true,"maxArgumentBytes":18}}}
        ])
    }
    fn context() -> Value {
        json!({"binding_present":true,"client_enabled":true,"environment_classification":"production",
            "tool":"demo.repo.get","arguments":{"method":"POST"}})
    }
    #[test]
    fn precedence_and_binding() {
        let mut docs = catalog();
        docs.as_array_mut()
            .unwrap()
            .push(json!({"metadata":{"slug":"stop"},
            "spec":{"description":"stop","decision":"deny_and_alert"}}));
        let rules: Rules = serde_json::from_value(docs.clone()).unwrap();
        assert_eq!(rules.evaluate(&context()).1["reasonCode"], "EXPLICIT_DENY");
        assert_eq!(
            rules.evaluate(&json!({})).1["reasonCode"],
            "MISSING_BINDING"
        );
        docs[2]["spec"]["terminal"] = json!(true);
        let rules: Rules = serde_json::from_value(docs).unwrap();
        assert_eq!(rules.evaluate(&context()).1["reasonCode"], "GLOBAL_DENY");
    }
    #[test]
    fn approval_and_byte_limit() {
        let mut docs = catalog();
        let rules: Rules = serde_json::from_value(docs.clone()).unwrap();
        assert!(rules.evaluate(&context()).0);
        let mut c = context();
        c["arguments"]["method"] = json!("PATCH");
        assert_eq!(rules.evaluate(&c).1["reasonCode"], "DEFAULT_DENY");
        docs[1]["spec"]["decision"] = json!("allow_with_approval");
        let rules: Rules = serde_json::from_value(docs).unwrap();
        let (ok, trace) = rules.evaluate(&context());
        assert!(!ok);
        assert_eq!(trace["reasonCode"], "APPROVAL_UNAVAILABLE");
        assert_eq!(trace["matchedRuleIds"], json!(["read"]));
    }
    #[test]
    fn invalid_selector_rejects_catalog() {
        let mut docs = catalog();
        docs[1]["spec"]["match"]["unknown"] = json!(true);
        assert!(serde_json::from_value::<Rules>(docs).is_err());
    }
}
