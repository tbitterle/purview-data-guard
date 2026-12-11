// Copyright 2026 The purview-data-guard authors. Licensed under Apache-2.0.
//! Wire formats for Microsoft Entra (client-credentials token), Microsoft Graph Purview
//! data-security APIs (protectionScopes/compute, processContent) and the Purview Data Map
//! (Atlas v2 entity lookup). Pure builders and parsers, without I/O.
//!
//! API references (learn.microsoft.com, verified in research/01-purview.md):
//!  - POST /users/{id}/dataSecurityAndGovernance/protectionScopes/compute
//!  - POST /users/{id}/dataSecurityAndGovernance/processContent
//!  - GET  {account}/datamap/api/atlas/v2/entity/uniqueAttribute/type/{type}?attr:qualifiedName=

use std::collections::HashMap;

use serde_json::{json, Value};

use crate::mask::ColumnClasses;

pub const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";
pub const PURVIEW_SCOPE: &str = "https://purview.azure.net/.default";

/// RFC 3986 unreserved percent-encoding for query/form values.
pub fn pct(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                o.push(b as char)
            }
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// A tenant or object ID must be a GUID: no path injection into the Graph URL.
pub fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

pub fn token_path(tenant: &str) -> String {
    format!("/{tenant}/oauth2/v2.0/token")
}

pub fn token_form(client_id: &str, secret: &str, scope: &str) -> String {
    format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
        pct(client_id),
        pct(secret),
        pct(scope)
    )
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub access_token: String,
    pub expires_in: u64,
}

pub fn parse_token(body: &[u8]) -> Result<Token, String> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "token: invalid json".to_string())?;
    let at = v
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or("token: no access_token")?;
    let exp = v
        .get("expires_in")
        .and_then(|e| {
            e.as_u64()
                .or_else(|| e.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(300);
    Ok(Token {
        access_token: at.to_string(),
        expires_in: exp,
    })
}

pub fn scopes_path(ver: &str, user: &str) -> String {
    format!("/{ver}/users/{user}/dataSecurityAndGovernance/protectionScopes/compute")
}

pub fn activities_path(ver: &str, user: &str) -> String {
    format!("/{ver}/users/{user}/dataSecurityAndGovernance/activities/contentActivities")
}

pub fn process_path(ver: &str, user: &str) -> String {
    format!("/{ver}/users/{user}/dataSecurityAndGovernance/processContent")
}

fn app_location(app_id: &str) -> Value {
    json!({"@odata.type": "microsoft.graph.policyLocationApplication", "value": app_id})
}

fn device_metadata() -> Value {
    json!({
        "deviceType": "Unmanaged",
        "operatingSystemSpecifications": {"operatingSystemPlatform": "Omni Gateway", "operatingSystemVersion": "1"}
    })
}

fn integrated_app() -> Value {
    json!({"name": "purview-data-guard (Omni Gateway policy)", "version": env!("CARGO_PKG_VERSION")})
}

/// protectionScopes/compute body. Same device + integrated-app metadata as processContent, so
/// device- or app-scoped policies resolve consistently (reference client does the same).
pub fn scopes_body(app_id: &str) -> String {
    json!({
        "activities": "uploadText,downloadText",
        "locations": [app_location(app_id)],
        "deviceMetadata": device_metadata(),
        "integratedAppMetadata": integrated_app()
    })
    .to_string()
}

/// Which activities the tenant's policies cover for this user + app, and how.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct Scope {
    pub upload: bool,
    pub download: bool,
    /// evaluateInline (wait for the verdict) vs evaluateOffline (report only).
    pub inline_upload: bool,
    pub inline_download: bool,
    /// evaluateOffline scope that already carries restrictAccess: restrict right away
    /// (Microsoft guidance table, research/01-purview.md 1.2).
    #[serde(default)]
    pub restrict_upload: bool,
    #[serde(default)]
    pub restrict_download: bool,
    pub etag: Option<String>,
}

fn location_matches(scope: &Value, app_id: &str) -> bool {
    match scope.get("locations").and_then(Value::as_array) {
        None => true, // no location filter returned: applies tenant-wide
        Some(ls) if ls.is_empty() => true,
        Some(ls) => ls.iter().any(|l| {
            let v = l.get("value").and_then(Value::as_str).unwrap_or("");
            v.eq_ignore_ascii_case(app_id) || v == "*"
        }),
    }
}

/// A policy action that withholds content. Graph v1.0 `dlpActionInfo.action` = `blockAccess`,
/// or a `restrictAccessAction` whose `restrictionAction` is `block` (warn/audit do not block).
/// Deliberately stricter than the reference client: a restrictAccess action WITHOUT a
/// restrictionAction is treated as block (fail closed on an incomplete verdict).
pub fn is_block_action(pa: &Value) -> bool {
    let action = pa.get("action").and_then(Value::as_str).unwrap_or("");
    let ty = pa.get("@odata.type").and_then(Value::as_str).unwrap_or("");
    if action.eq_ignore_ascii_case("blockAccess") {
        return true;
    }
    let restriction = pa
        .get("restrictionAction")
        .and_then(Value::as_str)
        .unwrap_or("block");
    (action.eq_ignore_ascii_case("restrictAccess") || ty.ends_with("restrictAccessAction"))
        && restriction.eq_ignore_ascii_case("block")
}

/// ETag from protectionScopes/compute, as sent back in `If-None-Match` and `scopeIdentifier`.
/// Surrounding quotes are stripped, matching Microsoft's reference client.
pub fn normalize_etag(e: &str) -> String {
    let t = e.trim();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t)
        .to_string()
}

pub fn parse_scopes(body: &[u8], app_id: &str, etag: Option<String>) -> Result<Scope, String> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "scopes: invalid json".to_string())?;
    let arr = v
        .get("value")
        .and_then(Value::as_array)
        .ok_or("scopes: no value[]")?;
    let mut s = Scope {
        etag,
        ..Default::default()
    };
    for sc in arr.iter().filter(|sc| location_matches(sc, app_id)) {
        let acts = sc
            .get("activities")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        // executionMode is an evolvable enum: only an explicit evaluateOffline skips inline
        // evaluation; missing or unknown values fail closed to inline (same rule as the
        // Microsoft Agent Framework Purview middleware, docs/4-sources.md).
        let inline = !sc
            .get("executionMode")
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("evaluateOffline"));
        let restrict = sc
            .get("policyActions")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(is_block_action));
        // most restrictive wins when an activity appears in several scopes
        if acts.contains("uploadtext") {
            s.upload = true;
            s.inline_upload |= inline;
            s.restrict_upload |= restrict && !inline;
        }
        if acts.contains("downloadtext") {
            s.download = true;
            s.inline_download |= inline;
            s.restrict_download |= restrict && !inline;
        }
    }
    Ok(s)
}

#[derive(Clone, Copy)]
pub struct ProcessInput<'a> {
    pub activity: &'a str, // uploadText | downloadText
    pub text: &'a str,
    pub truncated: bool,
    pub correlation_id: &'a str,
    pub sequence: u32,
    pub identifier: &'a str,
    pub name: &'a str,
    pub now_rfc3339: &'a str,
    pub app_id: &'a str,
    pub app_name: &'a str,
    pub app_version: &'a str,
    /// (blueprintId, instanceId, name) of an Entra Agent ID agent, if configured.
    pub agent: Option<(&'a str, &'a str, &'a str)>,
    /// false = contentActivities (audit metadata only, no content).
    pub with_content: bool,
}

/// contentActivities body: Graph v1.0 `contentActivity` entity
/// `{id, userId, scopeIdentifier, contentMetadata: processContentRequest}`. Metadata only: the
/// content entry carries no `content`. (The Learn example shows `contentToProcess`; the CSDL and
/// Microsoft's reference client use `contentMetadata`, which we follow. See docs/4-sources.md.)
pub fn activities_body(p: &ProcessInput, user_id: &str, scope_identifier: Option<&str>) -> String {
    let mut inner: Value = serde_json::from_str(&process_body(&ProcessInput {
        with_content: false,
        ..*p
    }))
    .unwrap_or(Value::Null);
    let meta = inner
        .get_mut("contentToProcess")
        .map(Value::take)
        .unwrap_or(Value::Null);
    let mut v = json!({"id": p.identifier, "userId": user_id, "contentMetadata": meta});
    if let Some(s) = scope_identifier.filter(|s| !s.is_empty()) {
        v["scopeIdentifier"] = json!(s);
    }
    v.to_string()
}

pub fn process_body(p: &ProcessInput) -> String {
    let mut v = json!({
        "contentToProcess": {
            "contentEntries": [{
                "@odata.type": "microsoft.graph.processConversationMetadata",
                "identifier": p.identifier,
                "content": {"@odata.type": "microsoft.graph.textContent", "data": p.text},
                "name": p.name,
                "correlationId": p.correlation_id,
                "sequenceNumber": p.sequence,
                "isTruncated": p.truncated,
                "createdDateTime": p.now_rfc3339,
                "modifiedDateTime": p.now_rfc3339
            }],
            "activityMetadata": {"activity": p.activity},
            "deviceMetadata": device_metadata(),
            "protectedAppMetadata": {
                "name": p.app_name,
                "version": p.app_version,
                "applicationLocation": app_location(p.app_id)
            },
            "integratedAppMetadata": integrated_app()
        }
    });
    if let Some(entry) = v
        .pointer_mut("/contentToProcess/contentEntries/0")
        .and_then(Value::as_object_mut)
    {
        if !p.with_content {
            entry.remove("content");
        }
        if let Some((bp, id, name)) = p.agent {
            let mut a = json!({"@odata.type": "microsoft.graph.aiAgentInfo", "blueprintId": bp, "name": name});
            if !id.is_empty() {
                a["identifier"] = json!(id);
            }
            entry.insert("agents".into(), json!([a]));
        }
    }
    v.to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub block: bool,
    /// Purview signals that the tenant's protection scopes changed: re-compute them.
    pub scope_modified: bool,
    pub errors: usize,
}

pub fn parse_process(body: &[u8]) -> Result<Verdict, String> {
    let v: Value =
        serde_json::from_slice(body).map_err(|_| "processContent: invalid json".to_string())?;
    if !v.is_object() {
        return Err("processContent: not an object".into());
    }
    let block = v
        .get("policyActions")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(is_block_action));
    let scope_modified = v
        .get("protectionScopeState")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("modified"));
    let errors = v
        .get("processingErrors")
        .and_then(Value::as_array)
        .map_or(0, |a| a.len());
    Ok(Verdict {
        block,
        scope_modified,
        errors,
    })
}

pub fn atlas_path(type_name: &str, qualified_name: &str, api_version: &str) -> String {
    format!(
        "/datamap/api/atlas/v2/entity/uniqueAttribute/type/{}?attr:qualifiedName={}&ignoreRelationships=false&api-version={}",
        pct(type_name),
        pct(qualified_name),
        pct(api_version)
    )
}

fn class_names(e: &Value) -> Vec<String> {
    e.get("classifications")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|c| c.get("typeName").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Column name -> classifications, from an Atlas `AtlasEntityWithExtInfo` response. Columns
/// are taken from `referredEntities` (with or without a schema entity in between).
pub fn parse_atlas_columns(body: &[u8]) -> Result<ColumnClasses, String> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "atlas: invalid json".to_string())?;
    if v.get("entity").is_none() {
        return Err("atlas: no entity".into());
    }
    let mut out: ColumnClasses = HashMap::new();
    if let Some(refs) = v.get("referredEntities").and_then(Value::as_object) {
        for e in refs.values() {
            let ty = e.get("typeName").and_then(Value::as_str).unwrap_or("");
            if !(ty.ends_with("_column") || ty == "column" || ty.ends_with("_field")) {
                continue;
            }
            let name = e
                .pointer("/attributes/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let classes = class_names(e);
            // unclassified columns are kept (empty list): strict mode needs the full column set
            if !name.is_empty() {
                out.entry(name.to_ascii_lowercase())
                    .or_default()
                    .extend(classes);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod t {
    use super::*;

    #[test]
    fn guid_and_pct() {
        assert!(is_guid("6a0a0c3e-6a8e-4f6c-9a71-3c2f5b1a9e10"));
        assert!(!is_guid("../../me"));
        assert!(!is_guid("6a0a0c3e-6a8e-4f6c-9a71-3c2f5b1a9e1/"));
        assert_eq!(pct("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn token_roundtrip() {
        let f = token_form("cid", "s&cr=t", GRAPH_SCOPE);
        assert!(f.contains("client_secret=s%26cr%3Dt"));
        let t = parse_token(br#"{"token_type":"Bearer","expires_in":3599,"access_token":"abc"}"#)
            .unwrap();
        assert_eq!(
            t,
            Token {
                access_token: "abc".into(),
                expires_in: 3599
            }
        );
        assert!(parse_token(br#"{"error":"invalid_client"}"#).is_err());
    }

    #[test]
    fn scopes_parsing() {
        let b = br#"{"value":[
          {"activities":"uploadText","executionMode":"evaluateInline","locations":[{"@odata.type":"microsoft.graph.policyLocationApplication","value":"APP"}],"policyActions":[]},
          {"activities":"downloadText","executionMode":"evaluateOffline","locations":[{"value":"APP"}]},
          {"activities":"uploadText,downloadText","executionMode":"evaluateInline","locations":[{"value":"OTHER"}]}
        ]}"#;
        let s = parse_scopes(b, "app", Some("W/\"1\"".into())).unwrap();
        assert!(s.upload && s.inline_upload);
        assert!(s.download && !s.inline_download);
        let none = parse_scopes(br#"{"value":[]}"#, "APP", None).unwrap();
        assert!(!none.upload && !none.download);
        assert!(parse_scopes(b"[]", "APP", None).is_err());
    }

    #[test]
    fn process_parsing() {
        let block = br##"{"protectionScopeState":"notModified","policyActions":[{"@odata.type":"#microsoft.graph.restrictAccessAction","action":"restrictAccess","restrictionAction":"block"}],"processingErrors":[]}"##;
        assert_eq!(
            parse_process(block).unwrap(),
            Verdict {
                block: true,
                scope_modified: false,
                errors: 0
            }
        );
        let allow =
            br#"{"protectionScopeState":"modified","policyActions":[],"processingErrors":[]}"#;
        assert_eq!(
            parse_process(allow).unwrap(),
            Verdict {
                block: false,
                scope_modified: true,
                errors: 0
            }
        );
        let warn = br#"{"policyActions":[{"action":"restrictAccess","restrictionAction":"warn"}]}"#;
        assert!(!parse_process(warn).unwrap().block);
        assert!(parse_process(b"null").is_err());
        assert!(parse_process(b"<html>").is_err());
    }

    #[test]
    fn process_body_shape() {
        let b = process_body(&ProcessInput {
            activity: "uploadText",
            text: "hi \"quoted\"",
            truncated: false,
            correlation_id: "c",
            sequence: 0,
            identifier: "i",
            name: "n",
            now_rfc3339: "2026-12-09T00:00:00Z",
            app_id: "A",
            app_name: "N",
            app_version: "1",
            agent: Some(("bp-1", "", "Order agent")),
            with_content: true,
        });
        let v: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(
            v["contentToProcess"]["activityMetadata"]["activity"],
            "uploadText"
        );
        assert_eq!(
            v["contentToProcess"]["contentEntries"][0]["content"]["data"],
            "hi \"quoted\""
        );
        assert_eq!(
            v["contentToProcess"]["protectedAppMetadata"]["applicationLocation"]["value"],
            "A"
        );
        assert_eq!(
            v["contentToProcess"]["contentEntries"][0]["agents"][0]["blueprintId"],
            "bp-1"
        );
        assert!(v["contentToProcess"]["contentEntries"][0]["agents"][0]
            .get("identifier")
            .is_none());
        let a = process_body(&ProcessInput {
            activity: "uploadText",
            text: "SECRET",
            truncated: false,
            correlation_id: "c",
            sequence: 0,
            identifier: "i",
            name: "n",
            now_rfc3339: "t",
            app_id: "A",
            app_name: "N",
            app_version: "1",
            agent: None,
            with_content: false,
        });
        assert!(
            !a.contains("SECRET"),
            "contentActivities must not carry content"
        );
    }

    #[test]
    fn offline_restrict_scope() {
        let b = br##"{"value":[{"activities":"uploadText","executionMode":"evaluateOffline","locations":[{"value":"APP"}],
          "policyActions":[{"@odata.type":"#microsoft.graph.restrictAccessAction","action":"restrictAccess","restrictionAction":"block"}]}]}"##;
        let s = parse_scopes(b, "APP", None).unwrap();
        assert!(s.upload && !s.inline_upload && s.restrict_upload && !s.restrict_download);
    }

    #[test]
    fn etag_and_block_actions() {
        assert_eq!(normalize_etag("\"abc\""), "abc");
        assert_eq!(normalize_etag(" abc "), "abc");
        assert_eq!(normalize_etag("W/\"abc\""), "W/\"abc\"");
        assert!(is_block_action(&json!({"action":"blockAccess"})));
        assert!(is_block_action(
            &json!({"action":"restrictAccess","restrictionAction":"block"})
        ));
        assert!(
            is_block_action(&json!({"action":"restrictAccess"})),
            "incomplete verdict fails closed"
        );
        assert!(!is_block_action(
            &json!({"action":"restrictAccess","restrictionAction":"warn"})
        ));
        assert!(!is_block_action(&json!({"action":"notifyUser"})));
        assert!(!is_block_action(&json!({"action":"policyTip"})));
    }

    #[test]
    fn activities_body_shape() {
        let p = ProcessInput {
            activity: "uploadText",
            text: "SECRET",
            truncated: false,
            correlation_id: "c",
            sequence: 0,
            identifier: "c-0",
            name: "op",
            now_rfc3339: "2026-01-01T00:00:00Z",
            app_id: "A",
            app_name: "n",
            app_version: "1",
            agent: None,
            with_content: true,
        };
        let v: Value = serde_json::from_str(&activities_body(&p, "u1", Some("e1"))).unwrap();
        assert_eq!(v["userId"], "u1");
        assert_eq!(v["scopeIdentifier"], "e1");
        assert_eq!(v["id"], "c-0");
        assert!(v.get("contentToProcess").is_none());
        assert!(v["contentMetadata"]["contentEntries"][0]
            .get("content")
            .is_none());
        assert!(!v.to_string().contains("SECRET"));
        let v: Value = serde_json::from_str(&activities_body(&p, "u1", None)).unwrap();
        assert!(v.get("scopeIdentifier").is_none());
    }

    #[test]
    fn atlas_columns() {
        let b = br#"{"entity":{"typeName":"azure_sql_table","attributes":{"qualifiedName":"q"}},
          "referredEntities":{
            "g1":{"typeName":"azure_sql_column","attributes":{"name":"IBAN"},"classifications":[{"typeName":"MICROSOFT.FINANCIAL.EU.IBAN"}]},
            "g2":{"typeName":"azure_sql_column","attributes":{"name":"region"},"classifications":[]},
            "g3":{"typeName":"azure_sql_schema","attributes":{"name":"dbo"},"classifications":[{"typeName":"X"}]}
          }}"#;
        let c = parse_atlas_columns(b).unwrap();
        assert_eq!(c.len(), 2, "unclassified columns are kept for strict mode");
        assert!(c["region"].is_empty());
        assert_eq!(c["iban"], vec!["MICROSOFT.FINANCIAL.EU.IBAN".to_string()]);
        assert!(parse_atlas_columns(br#"{"errorCode":"ATLAS-404"}"#).is_err());
        assert!(
            atlas_path("azure_sql_table", "mssql://s/db/dbo/t", "2023-09-01")
                .contains("qualifiedName=mssql%3A%2F%2Fs%2Fdb%2Fdbo%2Ft")
        );
    }
}
