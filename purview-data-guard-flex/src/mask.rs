// Copyright 2026 The purview-data-guard authors. Licensed under Apache-2.0.
//! Classification-driven field masking. Purview Data Map tells us WHICH columns of an asset
//! carry WHICH classification; mask rules say WHAT to do per classification. The masking is
//! applied to JSON fields whose key equals a classified column name (case-insensitive),
//! anywhere in the document — including JSON that MCP servers wrap inside `content[].text`.

use std::collections::HashMap;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Redact,
    Null,
    Last4,
    Hash,
    Remove,
    Block,
}

impl Action {
    pub fn parse(s: &str) -> Option<Action> {
        Some(match s {
            "redact" => Action::Redact,
            "null" => Action::Null,
            "last4" => Action::Last4,
            "hash" => Action::Hash,
            "remove" => Action::Remove,
            "block" => Action::Block,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub pattern: String,
    pub action: Action,
}

impl Rule {
    pub fn matches(&self, classification: &str) -> bool {
        match self.pattern.strip_suffix('*') {
            Some(prefix) => classification.starts_with(prefix),
            None => classification == self.pattern,
        }
    }
}

/// column name (lower-case) -> classifications
pub type ColumnClasses = HashMap<String, Vec<String>>;

/// For each classified column, resolve the action (first matching rule wins, rules in
/// configured order; a column with several classifications takes the strictest action).
/// A classification that no rule matches gets `default` (`defaultClassifiedAction`); `None`
/// keeps the 1.0.0 behaviour (such a classification is passed through).
pub fn resolve(
    columns: &ColumnClasses,
    rules: &[Rule],
    default: Option<&Action>,
) -> HashMap<String, (Action, String)> {
    let mut out = HashMap::new();
    for (col, classes) in columns {
        let mut best: Option<(Action, String)> = None;
        for c in classes {
            let action = rules
                .iter()
                .find(|r| r.matches(c))
                .map(|r| &r.action)
                .or(default);
            if let Some(a) = action {
                let stricter = match &best {
                    None => true,
                    Some((b, _)) => rank(a) > rank(b),
                };
                if stricter {
                    best = Some((a.clone(), c.clone()));
                }
            }
        }
        if let Some(b) = best {
            out.insert(col.to_ascii_lowercase(), b);
        }
    }
    out
}

fn rank(a: &Action) -> u8 {
    match a {
        Action::Last4 => 1,
        Action::Hash => 2,
        Action::Redact => 3,
        Action::Null => 4,
        Action::Remove => 5,
        Action::Block => 6,
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    pub masked: usize,
    /// Classification that triggered a 'block' rule (kept internal: logs only).
    pub block: Option<String>,
}

pub struct Masker<'a> {
    pub plan: &'a HashMap<String, (Action, String)>,
    pub hash_key: &'a str,
    /// Strict mode: every column the catalog knows (classified or not, lower-case). Scalar
    /// fields under any OTHER key are nulled, so a renamed / aliased column cannot carry a
    /// classified value past the gateway (red-team A12 / DA R04).
    pub known: Option<&'a std::collections::HashSet<String>>,
}

/// Protocol envelope keys (MCP / JSON-RPC / A2A content items) never treated as data columns.
const ENVELOPE: &[&str] = &[
    "jsonrpc",
    "id",
    "type",
    "kind",
    "text",
    "iserror",
    "mimetype",
    "uri",
    "code",
    "message",
    "nextcursor",
    "annotations",
    "audience",
    "priority",
    "lastmodified",
    "role",
    "messageid",
    "contextid",
    "taskid",
    "state",
];

impl Masker<'_> {
    fn scalar_string(v: &Value) -> Option<String> {
        match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn apply(&self, action: &Action, v: &Value) -> Option<Value> {
        // None = remove the key
        match action {
            Action::Redact => Some(Value::String("[REDACTED]".into())),
            Action::Null | Action::Block => Some(Value::Null),
            Action::Remove => None,
            Action::Last4 => {
                let s = Self::scalar_string(v).unwrap_or_default();
                let chars: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
                if chars.len() <= 4 {
                    return Some(Value::String("****".into()));
                }
                let tail: String = chars[chars.len() - 4..].iter().collect();
                Some(Value::String(format!("****{tail}")))
            }
            Action::Hash => {
                let s = Self::scalar_string(v).unwrap_or_else(|| v.to_string());
                let mut h = Sha256::new();
                h.update(self.hash_key.as_bytes());
                h.update([0u8]);
                h.update(s.as_bytes());
                Some(Value::String(format!(
                    "tok_{}",
                    &hex::encode(h.finalize())[..16]
                )))
            }
        }
    }

    fn walk_obj(&self, o: &mut Map<String, Value>, out: &mut Outcome, depth: usize) {
        let keys: Vec<String> = o.keys().cloned().collect();
        for k in keys {
            if let Some((action, class)) = self.plan.get(&k.to_ascii_lowercase()) {
                if *action == Action::Block && out.block.is_none() {
                    out.block = Some(class.clone());
                }
                let cur = o.get(&k).cloned().unwrap_or(Value::Null);
                if cur.is_null() {
                    continue;
                }
                match self.apply(action, &cur) {
                    Some(nv) => {
                        o.insert(k.clone(), nv);
                    }
                    None => {
                        o.remove(&k);
                    }
                }
                out.masked += 1;
            } else if let Some(child) = o.get_mut(&k) {
                let lk = k.to_ascii_lowercase();
                let unknown = self
                    .known
                    .is_some_and(|kn| !kn.contains(&lk) && !ENVELOPE.contains(&lk.as_str()));
                let embedded_json = child.as_str().is_some_and(|t| {
                    let t = t.trim_start();
                    (t.starts_with('{') || t.starts_with('['))
                        && serde_json::from_str::<Value>(child.as_str().unwrap_or("")).is_ok()
                });
                if unknown
                    && !embedded_json
                    && matches!(child, Value::String(_) | Value::Number(_) | Value::Bool(_))
                {
                    *child = Value::Null;
                    out.masked += 1;
                } else {
                    self.walk(child, out, depth + 1);
                }
            }
        }
    }

    /// Walks the document. JSON embedded in strings (MCP `content[].text`) is parsed,
    /// masked and re-serialised. Depth-limited (no stack exhaustion on hostile input).
    pub fn walk(&self, v: &mut Value, out: &mut Outcome, depth: usize) {
        if depth > 32 {
            return;
        }
        match v {
            Value::Object(o) => self.walk_obj(o, out, depth),
            Value::Array(a) => a.iter_mut().for_each(|x| self.walk(x, out, depth + 1)),
            Value::String(s) => {
                let t = s.trim_start();
                if (t.starts_with('{') || t.starts_with('[')) && s.len() <= 4 * 1024 * 1024 {
                    if let Ok(mut inner) = serde_json::from_str::<Value>(s) {
                        let before = out.masked;
                        let had_block = out.block.is_some();
                        self.walk(&mut inner, out, depth + 1);
                        if out.masked > before || (!had_block && out.block.is_some()) {
                            *s = inner.to_string();
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
pub fn mask_document(
    doc: &mut Value,
    plan: &HashMap<String, (Action, String)>,
    hash_key: &str,
) -> Outcome {
    mask_document_strict(doc, plan, hash_key, None)
}

pub fn mask_document_strict(
    doc: &mut Value,
    plan: &HashMap<String, (Action, String)>,
    hash_key: &str,
    known: Option<&std::collections::HashSet<String>>,
) -> Outcome {
    let mut out = Outcome::default();
    if plan.is_empty() && known.is_none() {
        return out;
    }
    Masker {
        plan,
        hash_key,
        known,
    }
    .walk(doc, &mut out, 0);
    out
}

pub const WITHHELD_ERROR: &str = "[withheld by data protection policy: error detail]";

pub const WITHHELD: &str = "[withheld by data protection policy: unstructured tool output]";

/// MCP result text blocks that are not JSON cannot be masked field by field: withhold them.
/// Returns the number of withheld blocks.
pub fn withhold_unstructured(doc: &mut Value) -> usize {
    let mut n = 0;
    // JSON-RPC error messages of masked tools are free text too (red-team A11).
    if let Some(m) = doc.pointer_mut("/error/message") {
        if m.as_str()
            .is_some_and(|t| !t.trim().is_empty() && t != WITHHELD_ERROR)
        {
            *m = Value::String(WITHHELD_ERROR.into());
            n += 1;
        }
    }
    if let Some(content) = doc
        .pointer_mut("/result/content")
        .and_then(Value::as_array_mut)
    {
        for c in content.iter_mut() {
            if let Some(t) = c.get("text").and_then(Value::as_str) {
                let trimmed = t.trim_start();
                let is_json = (trimmed.starts_with('{') || trimmed.starts_with('['))
                    && serde_json::from_str::<Value>(t).is_ok();
                if !is_json && !t.trim().is_empty() {
                    c["text"] = Value::String(WITHHELD.into());
                    n += 1;
                }
            }
            if c.get("type").and_then(Value::as_str) == Some("resource") {
                if let Some(r) = c.get_mut("resource").and_then(Value::as_object_mut) {
                    if r.remove("text").is_some() || r.remove("blob").is_some() {
                        r.insert("text".into(), Value::String(WITHHELD.into()));
                        n += 1;
                    }
                }
            }
        }
    }
    n
}

#[cfg(test)]
mod t {
    use super::*;
    use serde_json::json;

    fn rules() -> Vec<Rule> {
        vec![
            Rule {
                pattern: "MICROSOFT.FINANCIAL.CREDIT_CARD_NUMBER".into(),
                action: Action::Last4,
            },
            Rule {
                pattern: "MICROSOFT.FINANCIAL.*".into(),
                action: Action::Null,
            },
            Rule {
                pattern: "MICROSOFT.PERSONAL.EMAIL".into(),
                action: Action::Hash,
            },
            Rule {
                pattern: "MICROSOFT.PERSONAL.*".into(),
                action: Action::Redact,
            },
            Rule {
                pattern: "CUSTOM.TRADE_SECRET".into(),
                action: Action::Block,
            },
        ]
    }

    fn cols() -> ColumnClasses {
        let mut c = ColumnClasses::new();
        c.insert(
            "card".into(),
            vec!["MICROSOFT.FINANCIAL.CREDIT_CARD_NUMBER".into()],
        );
        c.insert("iban".into(), vec!["MICROSOFT.FINANCIAL.EU.IBAN".into()]);
        c.insert("email".into(), vec!["MICROSOFT.PERSONAL.EMAIL".into()]);
        c.insert("name".into(), vec!["MICROSOFT.PERSONAL.NAME".into()]);
        c.insert("region".into(), vec![]);
        c
    }

    #[test]
    fn prefix_and_first_match() {
        let plan = resolve(&cols(), &rules(), None);
        assert_eq!(plan["card"].0, Action::Last4);
        assert_eq!(plan["iban"].0, Action::Null);
        assert_eq!(plan["email"].0, Action::Hash);
        assert_eq!(plan["name"].0, Action::Redact);
        assert!(!plan.contains_key("region"));
    }

    #[test]
    fn strictest_action_wins_for_multi_classified_column() {
        let mut c = ColumnClasses::new();
        c.insert(
            "x".into(),
            vec![
                "MICROSOFT.FINANCIAL.CREDIT_CARD_NUMBER".into(),
                "MICROSOFT.PERSONAL.NAME".into(),
            ],
        );
        let plan = resolve(&c, &rules(), None);
        assert_eq!(plan["x"].0, Action::Redact);
    }

    #[test]
    fn masks_nested_and_case_insensitive_keys() {
        let plan = resolve(&cols(), &rules(), None);
        let mut doc = json!({"rows":[{"Name":"Anna Muster","IBAN":"CH9300762011623852957","card":"4111 1111 1111 1234","email":"a@x.ch","region":"CH"}]});
        let o = mask_document(&mut doc, &plan, "k");
        assert_eq!(o.masked, 4);
        let r = &doc["rows"][0];
        assert_eq!(r["Name"], "[REDACTED]");
        assert_eq!(r["IBAN"], Value::Null);
        assert_eq!(r["card"], "****1234");
        assert!(r["email"].as_str().unwrap().starts_with("tok_"));
        assert_eq!(r["region"], "CH");
    }

    #[test]
    fn masks_json_embedded_in_mcp_text_content() {
        let plan = resolve(&cols(), &rules(), None);
        let inner = json!([{"iban":"DE89370400440532013000","region":"DE"}]).to_string();
        let mut doc =
            json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":inner}]}});
        let o = mask_document(&mut doc, &plan, "k");
        assert_eq!(o.masked, 1);
        let t = doc["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!t.contains("DE89370400440532013000"));
        assert!(t.contains("\"region\":\"DE\""));
    }

    #[test]
    fn hash_is_stable_and_keyed() {
        let mut plan = HashMap::new();
        plan.insert("email".into(), (Action::Hash, "c".into()));
        let mut a = json!({"email":"a@x.ch"});
        let mut b = json!({"email":"a@x.ch"});
        let mut c = json!({"email":"a@x.ch"});
        mask_document(&mut a, &plan, "k1");
        mask_document(&mut b, &plan, "k1");
        mask_document(&mut c, &plan, "k2");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn block_rule_reports_classification_and_still_masks() {
        let mut c = cols();
        c.insert("recipe".into(), vec!["CUSTOM.TRADE_SECRET".into()]);
        let plan = resolve(&c, &rules(), None);
        let mut doc = json!({"recipe":"secret formula"});
        let o = mask_document(&mut doc, &plan, "");
        assert_eq!(o.block.as_deref(), Some("CUSTOM.TRADE_SECRET"));
        assert_eq!(doc["recipe"], Value::Null);
    }

    #[test]
    fn remove_and_last4_short_values_and_depth_limit() {
        let mut plan = HashMap::new();
        plan.insert("pin".into(), (Action::Last4, "c".into()));
        plan.insert("ssn".into(), (Action::Remove, "c".into()));
        let mut d = json!({"pin":"12","ssn":"756.1234.5678.97"});
        mask_document(&mut d, &plan, "");
        assert_eq!(d, json!({"pin":"****"}));
        // hostile nesting: must not overflow
        let mut deep = json!("x");
        for _ in 0..200 {
            deep = json!({"a": deep});
        }
        let _ = mask_document(&mut deep, &plan, "");
    }

    #[test]
    fn withholds_only_unstructured_text() {
        let mut d = json!({"result":{"content":[{"type":"text","text":"IBAN CH93 0076 2011 6238 5295 7"},{"type":"text","text":"[{\"a\":1}]"}]}});
        assert_eq!(withhold_unstructured(&mut d), 1);
        assert_eq!(d["result"]["content"][0]["text"], WITHHELD);
        assert_eq!(d["result"]["content"][1]["text"], "[{\"a\":1}]");
    }

    #[test]
    fn empty_plan_is_noop() {
        let mut d = json!({"iban":"x"});
        assert_eq!(
            mask_document(&mut d, &HashMap::new(), ""),
            Outcome::default()
        );
        assert_eq!(d["iban"], "x");
    }
}
