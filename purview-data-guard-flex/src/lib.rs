// Copyright 2026 The purview-data-guard authors. Licensed under Apache-2.0.
// Community policy (p4a). NOT a MuleSoft product, NOT supported by MuleSoft or Microsoft.
//! # Purview Data Guard
//!
//! Runtime data-security for agent traffic on Omni Gateway, with Microsoft Purview as the
//! policy decision point and the system of record:
//!
//! | step | where     | Purview call                                    | effect                          |
//! |------|-----------|-------------------------------------------------|---------------------------------|
//! | 1    | request   | protectionScopes/compute (cached per user)      | skip when no policy applies     |
//! | 2    | request   | processContent, activity uploadText              | block prompt / tool args (DLP)  |
//! | 3    | response  | Data Map column classifications (cached/asset)  | mask fields per classification  |
//! | 4    | response  | processContent, activity downloadText (masked)  | block tool result / completion  |
//!
//! processContent also writes the interaction to Purview audit, so DSPM for AI, eDiscovery
//! and Insider Risk see it. The gateway is only the enforcement point.

mod generated;
pub(crate) mod mask;
pub(crate) mod proto;
pub(crate) mod purview;

#[cfg(test)]
mod tests;

use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use base64::Engine;
use pdk::authentication::{Authentication, AuthenticationHandler};
use pdk::cache::{Cache, CacheBuilder};
use pdk::data_storage::{DataStorage, DataStorageBuilder, RemoteDataStorage, StoreMode};
use pdk::hl::timer::{Clock, Timer};
use pdk::hl::*;
use pdk::logger;
use pdk::policy_violation::PolicyViolations;
use serde_json::{json, Value};

use crate::generated::config::Config;
use crate::mask::{Action, ColumnClasses, Rule};
use crate::proto::{Proto, ReqInfo};
use crate::purview::{Scope, Token};

const TAG: &str = "[purview-data-guard]";

// ------------------------------------------------------------------------------------------
// Settings
// ------------------------------------------------------------------------------------------

pub struct Mapping {
    tool: String,
    type_name: String,
    qualified_name: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClassSource {
    DataMap,
    Static,
    None,
}

/// One configuration problem: the field name and a reason, never the configured value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigIssue {
    pub field: String,
    pub reason: String,
}

impl ConfigIssue {
    pub fn new(field: impl Into<String>, reason: impl Into<String>) -> Self {
        ConfigIssue {
            field: field.into(),
            reason: reason.into(),
        }
    }
}

/// Names the config fields that were invalid or normalised (never their values).
pub(crate) const CONFIG_ERROR_HEADER: &str = "x-p4a-config-error";

/// Unique, comma separated field names for the response header.
pub fn issue_fields(issues: &[ConfigIssue]) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for i in issues {
        if !seen.contains(&i.field.as_str()) {
            seen.push(&i.field);
        }
    }
    seen.join(",")
}

/// One structured `config_invalid` line: field + reason per issue, never the values.
pub fn config_issue_line(issues: &[ConfigIssue], mode: &str) -> String {
    let list: Vec<Value> = issues
        .iter()
        .map(|i| json!({"field": i.field, "reason": i.reason}))
        .collect();
    json!({"event": "config_invalid", "mode": mode, "issues": list}).to_string()
}

/// Enum value check: `None` / empty = documented default (no warning); an unknown value is
/// replaced by the default and reported.
fn enum_or(
    warnings: &mut Vec<ConfigIssue>,
    field: &str,
    value: &Option<String>,
    allowed: &[&str],
    default: &str,
) -> String {
    match value.as_deref().map(str::trim) {
        None | Some("") => default.to_string(),
        Some(v) if allowed.contains(&v) => v.to_string(),
        Some(_) => {
            warnings.push(ConfigIssue::new(
                field,
                format!("not one of {}, using '{default}'", allowed.join("|")),
            ));
            default.to_string()
        }
    }
}

fn range_or(
    warnings: &mut Vec<ConfigIssue>,
    field: &str,
    v: Option<i64>,
    d: i64,
    lo: i64,
    hi: i64,
) -> i64 {
    match v {
        None => d,
        Some(x) if (lo..=hi).contains(&x) => x,
        Some(x) => {
            warnings.push(ConfigIssue::new(
                field,
                format!("outside {lo}..{hi}, clamped"),
            ));
            x.clamp(lo, hi)
        }
    }
}

pub struct StaticClass {
    tool: String,
    field: String,
    classification: String,
}

pub struct Settings {
    tenant: String,
    client_id: String,
    client_secret: String,
    token_svc: Service,
    graph_svc: Service,
    graph_ver: String,
    purview_svc: Option<Service>,
    purview_ver: String,
    app_id: String,
    app_name: String,
    app_version: String,
    agent_blueprint: String,
    agent_instance: String,
    audit_without_scope: bool,
    user_claim: String,
    fallback_user: Option<String>,
    enforce: bool,
    inspect_req: bool,
    inspect_res: bool,
    fail_closed: bool,
    timeout: Duration,
    scope_ttl: u64,
    class_ttl: u64,
    cache_remote: bool,
    max_inspect: usize,
    max_buffer: usize,
    oversize_block: bool,
    block_uninspectable: bool,
    force_json: bool,
    protocol: String,
    block_message: String,
    mcp_tool_result: bool,
    mappings: Vec<Mapping>,
    withhold_unstructured: bool,
    unmapped_redact: bool,
    class_source: ClassSource,
    statics: Vec<StaticClass>,
    rules: Vec<Rule>,
    hash_key: String,
    exempt: Vec<String>,
    /// Action for a classification that no mask rule matches (None = pass through, as 1.0.0).
    default_class: Option<Action>,
    /// Non-fatal problems: value replaced by the documented default or clamped.
    warnings: Vec<ConfigIssue>,
}

fn opt_str(o: &Option<String>, d: &str) -> String {
    o.as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(d)
        .to_string()
}

impl Settings {
    pub fn from_config(c: &Config) -> std::result::Result<Settings, Vec<ConfigIssue>> {
        let mut errs: Vec<ConfigIssue> = vec![];
        let mut warnings: Vec<ConfigIssue> = vec![];
        if !purview::is_guid(c.tenant_id.trim()) {
            errs.push(ConfigIssue::new("tenantId", "must be a GUID"));
        }
        if c.client_id.trim().is_empty() {
            errs.push(ConfigIssue::new("clientId", "is required"));
        }
        if c.client_secret.is_empty() {
            errs.push(ConfigIssue::new("clientSecret", "is required"));
        }
        if c.protected_app_id.trim().is_empty() {
            errs.push(ConfigIssue::new("protectedAppId", "is required"));
        }
        let fallback_user = c
            .fallback_user_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if let Some(f) = &fallback_user {
            if !purview::is_guid(f) {
                errs.push(ConfigIssue::new(
                    "fallbackUserId",
                    "must be an Entra object ID (GUID)",
                ));
            }
        }
        let graph_ver = opt_str(&c.graph_api_version, "v1.0");
        if graph_ver != "v1.0" {
            errs.push(ConfigIssue::new(
                "graphApiVersion",
                "only v1.0 (GA) is supported",
            ));
        }
        let mut rules = vec![];
        for (i, r) in c
            .mask_rules
            .clone()
            .unwrap_or_default()
            .into_iter()
            .enumerate()
        {
            match Action::parse(&r.action) {
                Some(a) if !r.classification.trim().is_empty() => rules.push(Rule {
                    pattern: r.classification.trim().to_string(),
                    action: a,
                }),
                Some(_) => errs.push(ConfigIssue::new(
                    format!("maskRules[{i}].classification"),
                    "must not be empty",
                )),
                None => errs.push(ConfigIssue::new(
                    format!("maskRules[{i}].action"),
                    "not one of redact|null|last4|hash|remove|block",
                )),
            }
        }
        let mappings: Vec<Mapping> = c
            .asset_mappings
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|m| Mapping {
                tool: m.tool,
                type_name: m.type_name,
                qualified_name: m.qualified_name,
            })
            .collect();
        let class_source = match opt_str(&c.classification_source, "purviewDataMap").as_str() {
            "static" => ClassSource::Static,
            "none" => ClassSource::None,
            "purviewDataMap" => ClassSource::DataMap,
            _ => {
                errs.push(ConfigIssue::new(
                    "classificationSource",
                    "not one of purviewDataMap|static|none",
                ));
                ClassSource::None
            }
        };
        if class_source == ClassSource::DataMap
            && !mappings.is_empty()
            && c.purview_service.is_none()
        {
            errs.push(ConfigIssue::new("assetMappings", "require purviewService"));
        }
        let statics: Vec<StaticClass> = c
            .static_classifications
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|x| StaticClass {
                tool: x.tool,
                field: x.field.to_ascii_lowercase(),
                classification: x.classification,
            })
            .collect();
        let (token_svc, graph_svc) = match (c.token_service.clone(), c.graph_service.clone()) {
            (Some(t), Some(g)) => (t, g),
            _ => {
                errs.push(ConfigIssue::new(
                    "tokenService",
                    "tokenService and graphService must be set",
                ));
                return Err(errs);
            }
        };
        if !errs.is_empty() {
            return Err(errs);
        }
        // Enums and ranges: the API Manager form / Flex enforce the schema, but the policy can also
        // be configured through the API. Never silent: the documented default (or the nearest
        // limit) is used and the field is reported (log line + response header).
        let mode = enum_or(
            &mut warnings,
            "mode",
            &c.mode,
            &["enforce", "audit"],
            "enforce",
        );
        let failure_mode = enum_or(
            &mut warnings,
            "failureMode",
            &c.failure_mode,
            &["open", "closed"],
            "closed",
        );
        let cache_store = enum_or(
            &mut warnings,
            "cacheStore",
            &c.cache_store,
            &["local", "remote"],
            "local",
        );
        let oversize = enum_or(
            &mut warnings,
            "oversizeContent",
            &c.oversize_content,
            &["truncate", "block"],
            "block",
        );
        let uninspectable = enum_or(
            &mut warnings,
            "uninspectableResponses",
            &c.uninspectable_responses,
            &["allow", "block"],
            "allow",
        );
        let protocol = enum_or(
            &mut warnings,
            "protocol",
            &c.protocol,
            &["auto", "mcp", "a2a", "llm", "http"],
            "auto",
        );
        let block_style = enum_or(
            &mut warnings,
            "mcpBlockStyle",
            &c.mcp_block_style,
            &["toolResult", "jsonRpcError"],
            "toolResult",
        );
        let unstructured = enum_or(
            &mut warnings,
            "unstructuredText",
            &c.unstructured_text,
            &["allow", "withhold"],
            "withhold",
        );
        let unmapped = enum_or(
            &mut warnings,
            "unmappedFields",
            &c.unmapped_fields,
            &["auto", "allow", "redact"],
            "auto",
        );
        let default_class = enum_or(
            &mut warnings,
            "defaultClassifiedAction",
            &c.default_classified_action,
            &[
                "redact", "null", "last4", "hash", "remove", "block", "allow",
            ],
            "redact",
        );
        let timeout = range_or(&mut warnings, "timeoutMs", c.timeout_ms, 1500, 100, 10_000);
        let scope_ttl = range_or(
            &mut warnings,
            "scopeCacheTtlSeconds",
            c.scope_cache_ttl_seconds,
            300,
            0,
            3600,
        );
        let class_ttl = range_or(
            &mut warnings,
            "classificationCacheTtlSeconds",
            c.classification_cache_ttl_seconds,
            900,
            0,
            86_400,
        );
        let max_inspect = range_or(
            &mut warnings,
            "maxInspectBytes",
            c.max_inspect_bytes,
            65_536,
            1024,
            1_048_576,
        );
        let max_buffer = range_or(
            &mut warnings,
            "maxBufferBytes",
            c.max_buffer_bytes,
            1_048_576,
            1024,
            8_388_608,
        );
        Ok(Settings {
            tenant: c.tenant_id.trim().to_ascii_lowercase(),
            client_id: c.client_id.trim().to_string(),
            client_secret: c.client_secret.clone(),
            token_svc,
            graph_svc,
            graph_ver,
            purview_svc: c.purview_service.clone(),
            purview_ver: opt_str(&c.purview_api_version, "2023-09-01"),
            app_id: c.protected_app_id.trim().to_string(),
            app_name: opt_str(&c.protected_app_name, "Omni Gateway governed agent"),
            app_version: opt_str(&c.protected_app_version, "1.0"),
            agent_blueprint: c
                .agent_blueprint_id
                .clone()
                .unwrap_or_default()
                .trim()
                .to_string(),
            agent_instance: c
                .agent_instance_id
                .clone()
                .unwrap_or_default()
                .trim()
                .to_string(),
            audit_without_scope: c.audit_without_scope.unwrap_or(true),
            user_claim: opt_str(&c.user_id_claim, "oid"),
            fallback_user,
            enforce: mode != "audit",
            inspect_req: c.inspect_requests.unwrap_or(true),
            inspect_res: c.inspect_responses.unwrap_or(true),
            fail_closed: failure_mode != "open",
            timeout: Duration::from_millis(timeout as u64),
            scope_ttl: scope_ttl as u64,
            class_ttl: class_ttl as u64,
            cache_remote: cache_store == "remote",
            max_inspect: max_inspect as usize,
            max_buffer: max_buffer as usize,
            oversize_block: oversize == "block",
            block_uninspectable: uninspectable == "block",
            force_json: c.force_json_responses.unwrap_or(false),
            protocol,
            block_message: opt_str(
                &c.block_message,
                "This request was blocked by your organization's data protection policy.",
            ),
            mcp_tool_result: block_style == "toolResult",
            mappings,
            withhold_unstructured: unstructured == "withhold",
            unmapped_redact: match unmapped.as_str() {
                "redact" => true,
                "allow" => false,
                _ => class_source == ClassSource::DataMap,
            },
            class_source,
            statics,
            rules,
            hash_key: c.hash_key.clone().unwrap_or_default(),
            exempt: c.exempt_client_ids.clone().unwrap_or_default(),
            default_class: Action::parse(&default_class),
            warnings,
        })
    }

    fn mapping_for(&self, operation: &str, path: &str) -> Option<&Mapping> {
        if self.class_source != ClassSource::DataMap {
            return None;
        }
        self.mappings
            .iter()
            .find(|m| tool_matches(&m.tool, operation, path))
    }

    fn static_columns(&self, operation: &str, path: &str) -> Option<ColumnClasses> {
        if self.class_source != ClassSource::Static {
            return None;
        }
        let mut out = ColumnClasses::new();
        for x in self
            .statics
            .iter()
            .filter(|x| tool_matches(&x.tool, operation, path))
        {
            out.entry(x.field.clone())
                .or_default()
                .push(x.classification.clone());
        }
        (!out.is_empty()).then_some(out)
    }

    fn masks_operation(&self, operation: &str, path: &str) -> bool {
        self.mapping_for(operation, path).is_some()
            || self.static_columns(operation, path).is_some()
    }
}

fn tool_matches(tool: &str, operation: &str, path: &str) -> bool {
    if tool.starts_with('/') {
        let base = tool.trim_end_matches('/');
        path == tool
            || path == base
            || path.starts_with(&format!("{base}/"))
            || path.starts_with(&format!("{base}?"))
    } else {
        // MCP tool names are case-sensitive on the wire, but a lenient server must not let a
        // case variant slip past the mapping (red-team R9).
        tool.eq_ignore_ascii_case(operation)
    }
}

impl Settings {
    /// Value of `x-p4a-config-error` for a running configuration with warnings.
    fn config_error_header(&self) -> Option<String> {
        (!self.warnings.is_empty()).then(|| issue_fields(&self.warnings))
    }
}

// ------------------------------------------------------------------------------------------
// Runtime core: caches + outbound calls
// ------------------------------------------------------------------------------------------

pub struct Core {
    s: Settings,
    tokens: Box<dyn Cache>,
    scopes: Tier,
    classes: Tier,
}

/// Rule T8 / Tommaso #3: protection scopes and column classifications live in a per-replica
/// in-memory cache (L1). With `cacheStore: remote` they are also written to the gateway's
/// remote DataStorage (Shared Storage), so all replicas share one compute result and a
/// `protectionScopeState: modified` invalidation reaches every replica. Entra tokens are never
/// written to remote storage. Any remote error is treated as a cache miss (the policy then
/// calls Graph), so a missing or broken Shared Storage never weakens enforcement.
pub struct Tier {
    local: Box<dyn Cache>,
    remote: Option<RemoteDataStorage>,
}

impl Tier {
    async fn get(&self, key: &str) -> Option<Vec<u8>> {
        if let Some(b) = self.local.get(key) {
            return Some(b);
        }
        let r = self.remote.as_ref()?;
        match r.get::<String>(key).await {
            Ok(Some((v, _))) => {
                let b = v.into_bytes();
                let _ = self.local.save(key, b.clone());
                Some(b)
            }
            Ok(None) => None,
            Err(e) => {
                logger::debug!("{TAG} remote cache get failed, treated as miss: {e:?}");
                None
            }
        }
    }

    async fn save(&self, key: &str, b: Vec<u8>) {
        let _ = self.local.save(key, b.clone());
        if let (Some(r), Ok(v)) = (self.remote.as_ref(), String::from_utf8(b)) {
            if let Err(e) = r.store(key, &StoreMode::Always, &v).await {
                logger::debug!("{TAG} remote cache store failed: {e:?}");
            }
        }
    }

    async fn delete(&self, key: &str) {
        let _ = self.local.delete(key);
        if let Some(r) = self.remote.as_ref() {
            if let Err(e) = r.delete(key).await {
                logger::debug!("{TAG} remote cache delete failed: {e:?}");
            }
        }
    }
}

fn class_key(type_name: &str, qualified_name: &str) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(format!("{type_name}|{qualified_name}").as_bytes());
    format!("c_{}", hex::encode(&d[..16]))
}

#[derive(Debug)]
enum Fail {
    Upstream(String),
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fail::Upstream(m) => write!(f, "{m}"),
        }
    }
}

/// Cache keys show up in PDK trace logs: never put the raw oid in a key (found by L21).
fn scope_key(user: &str, app: &str) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(format!("{user}|{app}").as_bytes());
    format!("s_{}", hex::encode(&d[..16]))
}

/// Prefix the service's own base path (e.g. Graph behind an API proxy or a mock with a path prefix).
fn with_base(svc: &Service, p: &str) -> String {
    let raw = svc.uri().path();
    let base = raw
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    format!("{base}{p}")
}

/// Evidence detail for a non-success Graph status. 402 = the tenant has not enabled Purview
/// pay-as-you-go billing for this app; 429 = throttled (no retry in the request path).
fn graph_status(api: &str, st: u32) -> String {
    match st {
        402 => format!("{api}: HTTP 402 payment required (Purview pay-as-you-go billing not enabled for this app)"),
        401 | 403 => format!("{api}: HTTP {st} (check Graph application permissions and admin consent)"),
        429 => format!("{api}: HTTP 429 throttled"),
        _ => format!("{api}: HTTP {st}"),
    }
}

fn epoch(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rfc3339(t: SystemTime) -> String {
    let dt: chrono::DateTime<chrono::Utc> = t.into();
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl Core {
    async fn token(
        &self,
        client: &HttpClient,
        scope: &str,
        now: u64,
    ) -> std::result::Result<String, Fail> {
        if let Some(b) = self.tokens.get(scope) {
            if let Ok(v) = serde_json::from_slice::<Value>(&b) {
                if v["exp"].as_u64().unwrap_or(0) > now {
                    if let Some(t) = v["t"].as_str() {
                        return Ok(t.to_string());
                    }
                }
            }
        }
        let form = purview::token_form(&self.s.client_id, &self.s.client_secret, scope);
        let path = purview::token_path(&self.s.tenant);
        let resp = client
            .request(&self.s.token_svc)
            .path(&with_base(&self.s.token_svc, &path))
            .headers(vec![
                ("content-type", "application/x-www-form-urlencoded"),
                ("accept", "application/json"),
            ])
            .body(form.as_bytes())
            .timeout(self.s.timeout)
            .post()
            .await
            .map_err(|e| Fail::Upstream(format!("entra token: {e}")))?;
        if resp.status_code() != 200 {
            return Err(Fail::Upstream(format!(
                "entra token: HTTP {}",
                resp.status_code()
            )));
        }
        let Token {
            access_token,
            expires_in,
        } = purview::parse_token(resp.body()).map_err(Fail::Upstream)?;
        // refresh 120 s early; never cache a token that expires within that margin
        if expires_in > 180 {
            let entry = json!({"t": access_token, "exp": now + expires_in - 120}).to_string();
            let _ = self.tokens.save(scope, entry.into_bytes());
        }
        Ok(access_token)
    }

    async fn scope(
        &self,
        client: &HttpClient,
        user: &str,
        now: u64,
    ) -> std::result::Result<Scope, Fail> {
        let key = scope_key(user, &self.s.app_id);
        if self.s.scope_ttl > 0 {
            if let Some(b) = self.scopes.get(&key).await {
                if let Ok((exp, sc)) = serde_json::from_slice::<(u64, Scope)>(&b) {
                    if exp > now {
                        return Ok(sc);
                    }
                }
            }
        }
        let tok = self.token(client, purview::GRAPH_SCOPE, now).await?;
        let auth = format!("Bearer {tok}");
        let path = purview::scopes_path(&self.s.graph_ver, user);
        let body = purview::scopes_body(&self.s.app_id);
        let resp = client
            .request(&self.s.graph_svc)
            .path(&with_base(&self.s.graph_svc, &path))
            .headers(vec![
                ("authorization", auth.as_str()),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ])
            .body(body.as_bytes())
            .timeout(self.s.timeout)
            .post()
            .await
            .map_err(|e| Fail::Upstream(format!("protectionScopes: {e}")))?;
        if resp.status_code() != 200 {
            return Err(Fail::Upstream(graph_status(
                "protectionScopes",
                resp.status_code(),
            )));
        }
        let sc = purview::parse_scopes(
            resp.body(),
            &self.s.app_id,
            resp.header("etag").map(|e| purview::normalize_etag(e)),
        )
        .map_err(Fail::Upstream)?;
        if self.s.scope_ttl > 0 {
            self.scopes
                .save(
                    &key,
                    serde_json::to_vec(&(now + self.s.scope_ttl, &sc)).unwrap_or_default(),
                )
                .await;
        }
        Ok(sc)
    }

    /// contentActivities: audit metadata only (no content), never blocks, errors only logged.
    #[allow(clippy::too_many_arguments)]
    async fn audit_only(
        &self,
        client: &HttpClient,
        user: &str,
        activity: &str,
        corr: &str,
        seq: u32,
        op: &str,
        scope_id: Option<&str>,
        now: SystemTime,
    ) -> std::result::Result<(), Fail> {
        let tok = self.token(client, purview::GRAPH_SCOPE, epoch(now)).await?;
        let auth = format!("Bearer {tok}");
        let ts = rfc3339(now);
        let ident = format!("{corr}-{seq}");
        let body = purview::activities_body(
            &purview::ProcessInput {
                activity,
                text: "",
                truncated: false,
                correlation_id: corr,
                sequence: seq,
                identifier: &ident,
                name: op,
                now_rfc3339: &ts,
                app_id: &self.s.app_id,
                app_name: &self.s.app_name,
                app_version: &self.s.app_version,
                agent: self.agent(),
                with_content: false,
            },
            user,
            scope_id,
        );
        let path = purview::activities_path(&self.s.graph_ver, user);
        let resp = client
            .request(&self.s.graph_svc)
            .path(&with_base(&self.s.graph_svc, &path))
            .headers(vec![
                ("authorization", auth.as_str()),
                ("content-type", "application/json"),
                ("client-request-id", corr),
            ])
            .body(body.as_bytes())
            .timeout(self.s.timeout)
            .post()
            .await
            .map_err(|e| Fail::Upstream(format!("contentActivities: {e}")))?;
        match resp.status_code() {
            200 | 201 | 202 | 204 => Ok(()),
            st => Err(Fail::Upstream(graph_status("contentActivities", st))),
        }
    }

    fn agent(&self) -> Option<(&str, &str, &str)> {
        (!self.s.agent_blueprint.is_empty()).then_some({
            (
                self.s.agent_blueprint.as_str(),
                self.s.agent_instance.as_str(),
                self.s.app_name.as_str(),
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn process(
        &self,
        client: &HttpClient,
        user: &str,
        activity: &str,
        text: &str,
        corr: &str,
        seq: u32,
        op: &str,
        scope: &Scope,
        now: SystemTime,
    ) -> std::result::Result<purview::Verdict, Fail> {
        let tok = self.token(client, purview::GRAPH_SCOPE, epoch(now)).await?;
        let auth = format!("Bearer {tok}");
        let (t, truncated) = proto::truncate(text, self.s.max_inspect);
        let ts = rfc3339(now);
        let ident = format!("{corr}-{seq}");
        let body = purview::process_body(&purview::ProcessInput {
            activity,
            text: &t,
            truncated,
            correlation_id: corr,
            sequence: seq,
            identifier: &ident,
            name: op,
            now_rfc3339: &ts,
            app_id: &self.s.app_id,
            app_name: &self.s.app_name,
            app_version: &self.s.app_version,
            agent: self.agent(),
            with_content: true,
        });
        let path = purview::process_path(&self.s.graph_ver, user);
        let mut headers = vec![
            ("authorization", auth.as_str()),
            ("content-type", "application/json"),
            ("accept", "application/json"),
            ("client-request-id", corr),
        ];
        if let Some(e) = scope.etag.as_deref() {
            headers.push(("if-none-match", e));
        }
        // inline scope: ask Graph to evaluate synchronously (reference client behaviour)
        let inline = if activity == "uploadText" {
            scope.inline_upload
        } else {
            scope.inline_download
        };
        if inline {
            headers.push(("prefer", "evaluateInline"));
        }
        let resp = client
            .request(&self.s.graph_svc)
            .path(&with_base(&self.s.graph_svc, &path))
            .headers(headers)
            .body(body.as_bytes())
            .timeout(self.s.timeout)
            .post()
            .await
            .map_err(|e| Fail::Upstream(format!("processContent: {e}")))?;
        if resp.status_code() != 200 {
            return Err(Fail::Upstream(graph_status(
                "processContent",
                resp.status_code(),
            )));
        }
        let v = purview::parse_process(resp.body()).map_err(Fail::Upstream)?;
        if v.scope_modified {
            self.scopes.delete(&scope_key(user, &self.s.app_id)).await;
        }
        Ok(v)
    }

    async fn columns(
        &self,
        client: &HttpClient,
        m: &Mapping,
        now: u64,
    ) -> std::result::Result<ColumnClasses, Fail> {
        let svc = self
            .s
            .purview_svc
            .as_ref()
            .ok_or_else(|| Fail::Upstream("purviewService not configured".into()))?;
        let key = class_key(&m.type_name, &m.qualified_name);
        if self.s.class_ttl > 0 {
            if let Some(b) = self.classes.get(&key).await {
                if let Ok((exp, c)) = serde_json::from_slice::<(u64, ColumnClasses)>(&b) {
                    if exp > now {
                        return Ok(c);
                    }
                }
            }
        }
        let tok = self.token(client, purview::PURVIEW_SCOPE, now).await?;
        let auth = format!("Bearer {tok}");
        let path = purview::atlas_path(&m.type_name, &m.qualified_name, &self.s.purview_ver);
        let resp = client
            .request(svc)
            .path(&with_base(svc, &path))
            .headers(vec![
                ("authorization", auth.as_str()),
                ("accept", "application/json"),
            ])
            .timeout(self.s.timeout)
            .get()
            .await
            .map_err(|e| Fail::Upstream(format!("datamap: {e}")))?;
        if resp.status_code() != 200 {
            return Err(Fail::Upstream(format!(
                "datamap: HTTP {}",
                resp.status_code()
            )));
        }
        let c = purview::parse_atlas_columns(resp.body()).map_err(Fail::Upstream)?;
        if self.s.class_ttl > 0 {
            self.classes
                .save(
                    &key,
                    serde_json::to_vec(&(now + self.s.class_ttl, &c)).unwrap_or_default(),
                )
                .await;
        }
        Ok(c)
    }
}

// ------------------------------------------------------------------------------------------
// Identity
// ------------------------------------------------------------------------------------------

struct Caller {
    client_id: Option<String>,
    user: Option<String>,
    user_source: &'static str,
}

fn claim_from_bearer(authz: Option<String>, claim: &str) -> Option<String> {
    let tok = authz?.strip_prefix("Bearer ").or(None)?.trim().to_string();
    let payload = tok.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get(claim).and_then(Value::as_str).map(String::from)
}

fn caller(auth: &Authentication, authz: Option<String>, s: &Settings) -> Caller {
    let a = auth.authentication();
    let client_id = a.as_ref().and_then(|a| a.client_id.clone());
    // 1) claims propagated by an upstream authentication policy (JWT Validation)
    let from_props = a.as_ref().and_then(|a| {
        let p = a.properties.as_object()?;
        p.get(&s.user_claim)
            .and_then(|v| v.as_str())
            .or_else(|| {
                p.get("claims")
                    .and_then(|c| c.as_object())
                    .and_then(|c| c.get(&s.user_claim))
                    .and_then(|v| v.as_str())
            })
            .map(String::from)
    });
    let mut user_source = "authentication";
    let mut user = from_props;
    // 2) bearer token payload — ONLY when an authentication policy ran before this one,
    //    i.e. the token was validated. An unauthenticated caller can never pick its oid.
    if user.is_none() && a.is_some() {
        user = claim_from_bearer(authz, &s.user_claim);
        user_source = "bearer";
    }
    let user = user
        .filter(|u| purview::is_guid(u))
        .map(|u| u.to_ascii_lowercase());
    match user {
        Some(u) => Caller {
            client_id,
            user: Some(u),
            user_source,
        },
        None => Caller {
            client_id,
            user: s.fallback_user.clone(),
            user_source: if s.fallback_user.is_some() {
                "fallback"
            } else {
                "none"
            },
        },
    }
}

fn user_ref(u: &Option<String>) -> String {
    // pseudonymous reference for gateway logs (the oid itself goes only to Purview)
    match u {
        Some(u) => {
            use sha2::Digest;
            let d = sha2::Sha256::digest(u.as_bytes());
            format!("u_{}", &hex::encode(d)[..12])
        }
        None => "none".into(),
    }
}

// ------------------------------------------------------------------------------------------
// Evidence + violations
// ------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn evidence(
    dir: &str,
    proto: Proto,
    op: &str,
    outcome: &str,
    c: &Caller,
    detail: Option<&str>,
    masked: usize,
    corr: &str,
) {
    let line = json!({
        "direction": dir,
        "protocol": proto.as_str(),
        "operation": op.chars().take(128).collect::<String>(),
        "outcome": outcome,
        "clientId": c.client_id,
        "userRef": user_ref(&c.user),
        "identitySource": c.user_source,
        "maskedFields": masked,
        "detail": detail,
        "correlationId": corr,
    });
    match outcome {
        "error-open" | "uninspected" | "exempt" => logger::warn!("{TAG} {line}"),
        _ => logger::info!("{TAG} {line}"),
    }
}

fn violation(pv: &PolicyViolations, c: &Caller) {
    if pv.policy_violation().is_some() {
        return;
    }
    match &c.client_id {
        Some(id) => pv.generate_policy_violation_for_client_app(String::new(), id.clone()),
        None => pv.generate_policy_violation(),
    }
}

// ------------------------------------------------------------------------------------------
// Filters
// ------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct Ctx {
    active: bool,
    proto: Option<Proto>,
    operation: String,
    path: String,
    user: Option<String>,
    client_id: Option<String>,
    user_source: &'static str,
    corr: String,
    rpc_id: Option<Value>,
    /// Fields reported by the configuration check; set on every forwarded response.
    config_error: Option<String>,
}

fn reply_response(r: proto::Reply, cfg_err: Option<String>) -> Response {
    let len = r.body.len().to_string();
    let mut headers = vec![
        ("content-type".to_string(), r.content_type.to_string()),
        ("cache-control".to_string(), "no-store".to_string()),
        ("content-length".to_string(), len),
    ];
    if let Some(f) = cfg_err {
        headers.push((CONFIG_ERROR_HEADER.to_string(), f));
    }
    Response::new(r.status)
        .with_headers(headers)
        .with_body(r.body)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BodyGate {
    /// JSON-ish (or no content-type) and within the cap: buffer and inspect.
    Buffer,
    /// A content type that is neither JSON nor text: never buffered.
    NonJson,
    /// Declared Content-Length above maxBufferBytes with oversizeContent: block.
    TooLarge,
}

/// Rule T2: only JSON-ish bodies are buffered. `text/*` stays buffered on purpose: JSON sent
/// as text/plain is still inspected (red-team A18), and an absent content-type is buffered so
/// a missing header cannot be used to skip inspection.
pub(crate) fn classify_body(
    content_type: Option<&str>,
    content_length: Option<usize>,
    max_buffer: usize,
    oversize_block: bool,
) -> BodyGate {
    let ct = content_type.unwrap_or("").trim().to_ascii_lowercase();
    let jsonish = ct.is_empty() || ct.contains("json") || ct.starts_with("text/");
    if !jsonish {
        return BodyGate::NonJson;
    }
    if oversize_block && content_length.is_some_and(|n| n > max_buffer) {
        return BodyGate::TooLarge;
    }
    BodyGate::Buffer
}

fn body_gate(h: &dyn HeadersHandler, max_buffer: usize, oversize_block: bool) -> BodyGate {
    let len = h
        .header("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok());
    if len == Some(0) {
        return BodyGate::Buffer;
    }
    classify_body(
        h.header("content-type").as_deref(),
        len,
        max_buffer,
        oversize_block,
    )
}

fn correlation(h: &dyn HeadersHandler, now: SystemTime) -> String {
    h.header("x-correlation-id")
        .or_else(|| h.header("x-request-id"))
        .filter(|v| {
            v.len() <= 128
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .unwrap_or_else(|| {
            format!(
                "pdg-{}",
                now.duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            )
        })
}

async fn request_filter(
    state: RequestState,
    auth: Authentication,
    client: HttpClient,
    core: Rc<Core>,
    timer: &Timer,
    pv: &PolicyViolations,
) -> Flow<Ctx> {
    let cfg_err = core.s.config_error_header();
    match request_filter_inner(state, auth, client, core, timer, pv).await {
        Flow::Continue(mut c) => {
            c.config_error = cfg_err;
            Flow::Continue(c)
        }
        other => other,
    }
}

async fn request_filter_inner(
    state: RequestState,
    auth: Authentication,
    client: HttpClient,
    core: Rc<Core>,
    timer: &Timer,
    pv: &PolicyViolations,
) -> Flow<Ctx> {
    let s = &core.s;
    // Tommaso review #2 / Rule T2: decide from the headers whether the body is worth buffering.
    // Only JSON-ish bodies (json, +json, text/*, or no content-type) below the buffer cap are
    // read. Binary uploads (multipart, octet-stream, images, ...) take the headers-only path.
    let hs = state.into_headers_state().await;
    let gate = body_gate(hs.handler(), s.max_buffer, s.oversize_block);
    let hb_state;
    let h_state;
    let (h, raw): (&dyn HeadersHandler, Vec<u8>) = if gate == BodyGate::Buffer {
        hb_state = hs.into_headers_body_state().await;
        let raw = if hb_state.contains_body() {
            hb_state.handler().body()
        } else {
            Vec::new()
        };
        (hb_state.handler(), raw)
    } else {
        h_state = hs;
        (h_state.handler(), Vec::new())
    };
    let now = timer.now();
    let path = h.header(":path").unwrap_or_default();
    let corr = correlation(h, now);
    let authz = h.header("authorization");
    let is_json = h
        .header("content-type")
        .is_some_and(|t| t.to_ascii_lowercase().contains("json"));
    let encoded = h
        .header("content-encoding")
        .is_some_and(|e| !e.trim().is_empty() && !e.eq_ignore_ascii_case("identity"));
    let parsed = if raw.is_empty() || encoded {
        None
    } else {
        Some(proto::parse_strict(&raw))
    };
    let mut malformed: Option<&'static str> = None;
    if encoded && (!raw.is_empty() || gate != BodyGate::Buffer) {
        // A compressed request body cannot be inspected but the upstream may decompress it
        // (red-team A09).
        malformed = Some("encoded-request-not-supported");
    }
    let body: Option<Value> = match parsed {
        Some(Ok(v)) if proto::is_jsonrpc_batch(&v) => {
            malformed = Some("batch-not-supported");
            None
        }
        Some(Ok(v)) => Some(v),
        Some(Err(e)) if e.contains("duplicate key") => {
            malformed = Some("malformed-request");
            None
        }
        Some(Err(_))
            if is_json
                || matches!(s.protocol.as_str(), "mcp" | "a2a" | "llm")
                || proto::looks_like_json(&raw) =>
        {
            // Bodies the policy cannot parse but a lenient upstream might (UTF-8 BOM, JSON
            // under text/plain, trailing garbage) never pass uninspected (red-team A08).
            malformed = Some("malformed-request");
            None
        }
        _ => None,
    };
    let info = ReqInfo {
        path: &path,
        mcp_header: h.header("mcp-protocol-version").is_some()
            || h.header("mcp-session-id").is_some(),
        a2a_header: h.header("a2a-version").is_some(),
        body: body.as_ref(),
    };
    let p = proto::detect(&s.protocol, &info);
    let ex = proto::extract_request(p, &path, body.as_ref());
    let c = caller(&auth, authz, s);
    let rpc_id = body.as_ref().and_then(|b| b.get("id")).cloned();

    if let Some(cid) = &c.client_id {
        if s.exempt.iter().any(|e| e == cid) {
            evidence("request", p, &ex.operation, "exempt", &c, None, 0, &corr);
            return Flow::Continue(Ctx::default());
        }
    }
    let mcp_path = {
        let pp = path
            .split('?')
            .next()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        pp.ends_with("/mcp")
            || pp.ends_with("/a2a")
            || pp.ends_with("/message:send")
            || pp.ends_with("/message:stream")
    };
    if malformed.is_none()
        && gate != BodyGate::Buffer
        && (p != Proto::Http || mcp_path || s.masks_operation(&ex.operation, &path))
    {
        // MCP, A2A and LLM are JSON protocols: a body we refuse to buffer (binary content type,
        // or larger than maxBufferBytes) must not reach the upstream uninspected.
        let (reason, status) = if gate == BodyGate::TooLarge {
            ("content-too-large", 413)
        } else {
            ("uninspectable", 415)
        };
        evidence(
            "request",
            p,
            &ex.operation,
            "blocked",
            &c,
            Some(reason),
            0,
            &corr,
        );
        violation(pv, &c);
        let r = proto::block_reply(p, None, &s.block_message, reason, false, "request");
        return Flow::Break(reply_response(
            proto::with_status(r, status),
            s.config_error_header(),
        ));
    }
    if malformed.is_none() && gate == BodyGate::TooLarge {
        // plain HTTP JSON above the buffer cap with oversizeContent: block
        evidence(
            "request",
            p,
            &ex.operation,
            "blocked",
            &c,
            Some("content-too-large"),
            0,
            &corr,
        );
        violation(pv, &c);
        let r = proto::block_reply(
            p,
            None,
            &s.block_message,
            "content-too-large",
            false,
            "request",
        );
        return Flow::Break(reply_response(
            proto::with_status(r, 413),
            s.config_error_header(),
        ));
    }
    if let Some(reason) = malformed {
        // Ambiguous or uninspectable request bodies never reach the upstream.
        evidence(
            "request",
            p,
            &ex.operation,
            "blocked",
            &c,
            Some(reason),
            0,
            &corr,
        );
        violation(pv, &c);
        let looks_rpc = raw.windows(9).any(|w| w == b"\"jsonrpc\"");
        let rp = if looks_rpc && p == Proto::Http {
            Proto::Mcp
        } else {
            p
        };
        let r = proto::block_reply(rp, None, &s.block_message, reason, false, "request");
        return Flow::Break(reply_response(
            proto::with_status(r, 400),
            s.config_error_header(),
        ));
    }
    let masks = s.masks_operation(&ex.operation, &path);
    if p == Proto::Mcp
        && s.force_json
        && h.header("accept")
            .is_some_and(|a| a.contains("text/event-stream"))
    {
        // Opt-in only. MCP Streamable HTTP requires clients to accept both JSON and SSE, and
        // spec-strict servers answer 406 to a JSON-only Accept (found against the A2D mock,
        // 2026-12-10). Masked tools no longer need it: the SSE answer to a JSON-RPC POST is
        // parsed and masked per event, and an unparseable stream fails closed (red-team R8).
        h.set_header("accept", "application/json");
    }
    if (s.inspect_res || masks) && h.header("accept-encoding").is_some() {
        // A compressed response cannot be inspected; the client must not be able to force one
        // (red-team R6). Envoy can still compress downstream after this policy.
        h.remove_header("accept-encoding");
    }
    let ctx = Ctx {
        active: ex.inspect || masks,
        proto: Some(p),
        operation: ex.operation.clone(),
        path: path.clone(),
        user: c.user.clone(),
        client_id: c.client_id.clone(),
        user_source: c.user_source,
        corr: corr.clone(),
        rpc_id: rpc_id.clone(),
        config_error: None,
    };
    if !ex.inspect || !s.inspect_req || ex.text.trim().is_empty() {
        return Flow::Continue(ctx);
    }
    // A JSON-RPC body under a method the policy does not model (e.g. "TOOLS/CALL") is inspected as
    // generic HTTP, but the caller still speaks JSON-RPC: answer with a JSON-RPC error.
    let reply_proto =
        if p == Proto::Http && body.as_ref().is_some_and(|b| b.get("jsonrpc").is_some()) {
            Proto::A2a
        } else {
            p
        };
    let block = |reason: &str| {
        Flow::Break(reply_response(
            proto::block_reply(
                reply_proto,
                rpc_id.as_ref(),
                &s.block_message,
                reason,
                s.mcp_tool_result,
                "request",
            ),
            s.config_error_header(),
        ))
    };
    if s.oversize_block && ex.text.len() > s.max_inspect {
        evidence(
            "request",
            p,
            &ex.operation,
            "blocked",
            &c,
            Some("content-too-large"),
            0,
            &corr,
        );
        violation(pv, &c);
        return block("content-too-large");
    }

    let user = match &c.user {
        Some(u) => u.clone(),
        None => {
            evidence(
                "request",
                p,
                &ex.operation,
                if s.fail_closed {
                    "blocked"
                } else {
                    "error-open"
                },
                &c,
                Some("no user identity"),
                0,
                &corr,
            );
            if s.fail_closed {
                violation(pv, &c);
                return block("identity-required");
            }
            return Flow::Continue(ctx);
        }
    };
    let result = async {
        let sc = core.scope(&client, &user, epoch(now)).await?;
        if !sc.upload {
            return Ok::<_, Fail>(Err(sc.etag));
        }
        if sc.restrict_upload {
            // evaluateOffline + restrictAccess: restrict right away, report for audit
            let _ = core
                .process(
                    &client,
                    &user,
                    "uploadText",
                    &ex.text,
                    &corr,
                    0,
                    &ex.operation,
                    &sc,
                    now,
                )
                .await;
            return Ok(Ok((
                purview::Verdict {
                    block: true,
                    scope_modified: false,
                    errors: 0,
                },
                true,
            )));
        }
        let v = core
            .process(
                &client,
                &user,
                "uploadText",
                &ex.text,
                &corr,
                0,
                &ex.operation,
                &sc,
                now,
            )
            .await?;
        Ok(Ok((v, sc.inline_upload)))
    }
    .await;
    match result {
        Ok(Err(scope_id)) => {
            let mut detail = None;
            if s.audit_without_scope {
                if let Err(e) = core
                    .audit_only(
                        &client,
                        &user,
                        "uploadText",
                        &corr,
                        0,
                        &ex.operation,
                        scope_id.as_deref(),
                        now,
                    )
                    .await
                {
                    detail = Some(e.to_string());
                }
            }
            evidence(
                "request",
                p,
                &ex.operation,
                "no-scope",
                &c,
                detail.as_deref(),
                0,
                &corr,
            );
            Flow::Continue(ctx)
        }
        Ok(Ok((v, inline))) => {
            if v.block && s.enforce && inline {
                evidence(
                    "request",
                    p,
                    &ex.operation,
                    "blocked",
                    &c,
                    Some("purview-dlp"),
                    0,
                    &corr,
                );
                violation(pv, &c);
                block("purview-dlp")
            } else {
                let outcome = if v.block { "would-block" } else { "allowed" };
                evidence("request", p, &ex.operation, outcome, &c, None, 0, &corr);
                Flow::Continue(ctx)
            }
        }
        Err(e) => {
            let msg = e.to_string();
            if s.fail_closed {
                evidence(
                    "request",
                    p,
                    &ex.operation,
                    "error-closed",
                    &c,
                    Some(&msg),
                    0,
                    &corr,
                );
                block("purview-unavailable")
            } else {
                evidence(
                    "request",
                    p,
                    &ex.operation,
                    "error-open",
                    &c,
                    Some(&msg),
                    0,
                    &corr,
                );
                Flow::Continue(ctx)
            }
        }
    }
}

enum ResOutcome {
    Pass {
        masked: usize,
        detail: Option<String>,
        outcome: &'static str,
    },
    Block {
        reason: &'static str,
        detail: String,
        outcome: &'static str,
    },
}

/// Adds the config-error header on a response the policy otherwise leaves untouched.
async fn tag_config_error(state: ResponseState, fields: Option<String>) {
    if let Some(f) = fields {
        let hs = state.into_headers_state().await;
        hs.handler().set_header(CONFIG_ERROR_HEADER, &f);
    }
}

async fn response_filter(
    state: ResponseState,
    data: RequestData<Ctx>,
    client: HttpClient,
    core: Rc<Core>,
    timer: &Timer,
) {
    let ctx = match data {
        RequestData::Continue(c) if c.active => c,
        RequestData::Continue(c) if c.config_error.is_some() => {
            tag_config_error(state, c.config_error).await;
            return;
        }
        _ => return,
    };
    let s = &core.s;
    let p = ctx.proto.unwrap_or(Proto::Http);
    let c = Caller {
        client_id: ctx.client_id.clone(),
        user: ctx.user.clone(),
        user_source: ctx.user_source,
    };
    let mapping = s.mapping_for(&ctx.operation, &ctx.path);
    let statics = s.static_columns(&ctx.operation, &ctx.path);
    let dlp = s.inspect_res;
    if mapping.is_none() && statics.is_none() && !dlp {
        tag_config_error(state, ctx.config_error.clone()).await;
        return;
    }
    let masked_tool = mapping.is_some() || statics.is_some();
    let hs = state.into_headers_state().await;
    if let Some(f) = &ctx.config_error {
        hs.handler().set_header(CONFIG_ERROR_HEADER, f);
    }
    let status = hs.status_code();
    let ok_status = (200..300).contains(&status);
    if !ok_status && !masked_tool {
        return; // upstream errors of unmasked operations pass untouched
    }
    let (ctype, len, enc) = {
        let h = hs.handler();
        (
            h.header("content-type")
                .unwrap_or_default()
                .to_ascii_lowercase(),
            h.header("content-length")
                .and_then(|v| v.parse::<usize>().ok()),
            h.header("content-encoding")
                .filter(|e| !e.eq_ignore_ascii_case("identity")),
        )
    };
    let mime = ctype.split(';').next().unwrap_or("").trim().to_string();
    let is_json_ct = mime == "application/json" || mime.ends_with("+json");
    // The SSE answer to a JSON-RPC POST (MCP Streamable HTTP, A2A streaming) terminates, so it
    // can be buffered and inspected event by event (red-team A14/A15).
    let is_sse = mime == "text/event-stream" && ctx.rpc_id.is_some();
    // A missing content-length (chunked) is fine: the body is buffered and sized afterwards.
    let inspectable =
        (is_json_ct || is_sse) && enc.is_none() && len.is_none_or(|l| l <= s.max_buffer);
    if !inspectable {
        let why = if mime == "text/event-stream" {
            "sse"
        } else if enc.is_some() {
            "compressed"
        } else if !is_json_ct {
            "non-json"
        } else {
            "size-unknown-or-too-large"
        };
        // Tools with masking configured always fail closed: an unmasked stream is a leak.
        if (s.block_uninspectable || masked_tool) && s.enforce {
            evidence(
                "response",
                p,
                &ctx.operation,
                "blocked",
                &c,
                Some(why),
                0,
                &ctx.corr,
            );
            let r = proto::block_reply(
                p,
                ctx.rpc_id.as_ref(),
                &s.block_message,
                "uninspectable",
                s.mcp_tool_result,
                "response",
            );
            hs.send_response(reply_response(r, s.config_error_header()));
        } else {
            evidence(
                "response",
                p,
                &ctx.operation,
                "uninspected",
                &c,
                Some(why),
                0,
                &ctx.corr,
            );
        }
        return;
    }
    let hb = hs.into_headers_body_state().await;
    let h = hb.handler();
    let raw = h.body();
    let block_now = |why: &str, outcome: &str| {
        evidence(
            "response",
            p,
            &ctx.operation,
            outcome,
            &c,
            Some(why),
            0,
            &ctx.corr,
        );
        let r = proto::block_reply(
            p,
            ctx.rpc_id.as_ref(),
            &s.block_message,
            "uninspectable",
            s.mcp_tool_result,
            "response",
        );
        h.set_header(":status", &r.status.to_string());
        h.set_header("content-type", r.content_type);
        h.set_header("content-length", &r.body.len().to_string());
        let _ = h.set_body(&r.body);
    };
    if raw.len() > s.max_buffer {
        if (s.block_uninspectable || masked_tool) && s.enforce {
            block_now("size-too-large", "blocked");
        } else {
            evidence(
                "response",
                p,
                &ctx.operation,
                "uninspected",
                &c,
                Some("size-too-large"),
                0,
                &ctx.corr,
            );
        }
        return;
    }
    // One JSON document, or one per SSE event.
    let parsed: Option<(Vec<proto::SseEvent>, Vec<Value>)> = if is_sse {
        proto::parse_sse(&raw).and_then(|evs| {
            let docs: Option<Vec<Value>> = evs
                .iter()
                .map(|e| serde_json::from_str::<Value>(&e.data).ok())
                .collect();
            docs.map(|d| (evs, d))
        })
    } else {
        serde_json::from_slice::<Value>(&raw)
            .ok()
            .map(|v| (vec![], vec![v]))
    };
    let (events, mut docs) = match parsed {
        Some(x) => x,
        None => {
            let why = if is_sse {
                "sse-unparseable"
            } else {
                "invalid-json"
            };
            if (masked_tool || s.block_uninspectable) && s.enforce {
                block_now(why, "blocked");
            } else {
                evidence(
                    "response",
                    p,
                    &ctx.operation,
                    "uninspected",
                    &c,
                    Some(why),
                    0,
                    &ctx.corr,
                );
            }
            return;
        }
    };
    let now = timer.now();

    let outcome: ResOutcome = async {
        // 1) classification-driven masking (before DLP, so Purview sees what the agent sees)
        let mut masked = 0;
        let cols: Option<std::result::Result<ColumnClasses, Fail>> = match (mapping, statics) {
            (Some(m), _) => Some(core.columns(&client, m, epoch(now)).await),
            (None, Some(st)) => Some(Ok(st)),
            _ => None,
        };
        if let Some(cols) = cols {
            match cols {
                Ok(cols) => {
                    let plan = mask::resolve(&cols, &s.rules, s.default_class.as_ref());
                    let known: Option<std::collections::HashSet<String>> = s
                        .unmapped_redact
                        .then(|| cols.keys().map(|k| k.to_ascii_lowercase()).collect());
                    for doc in docs.iter_mut() {
                        if s.enforce {
                            let o =
                                mask::mask_document_strict(doc, &plan, &s.hash_key, known.as_ref());
                            masked += o.masked;
                            if s.withhold_unstructured && p == Proto::Mcp {
                                masked += mask::withhold_unstructured(doc);
                            }
                            if let Some(cl) = o.block {
                                return ResOutcome::Block {
                                    reason: "classified-data",
                                    detail: cl,
                                    outcome: "blocked",
                                };
                            }
                        } else {
                            let mut probe = doc.clone();
                            masked += mask::mask_document_strict(
                                &mut probe,
                                &plan,
                                &s.hash_key,
                                known.as_ref(),
                            )
                            .masked;
                        }
                    }
                }
                Err(e) => {
                    if s.fail_closed {
                        return ResOutcome::Block {
                            reason: "purview-unavailable",
                            detail: e.to_string(),
                            outcome: "error-closed",
                        };
                    }
                    evidence(
                        "response",
                        p,
                        &ctx.operation,
                        "error-open",
                        &c,
                        Some(&e.to_string()),
                        0,
                        &ctx.corr,
                    );
                }
            }
        }
        // 2) Purview DLP on the (masked) result
        if dlp {
            let text = docs
                .iter()
                .map(|d| proto::extract_response(p, d))
                .filter(|t| !t.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            if !text.trim().is_empty() {
                let user = match &ctx.user {
                    Some(u) => u.clone(),
                    None => {
                        return if s.fail_closed {
                            ResOutcome::Block {
                                reason: "identity-required",
                                detail: "no user identity".into(),
                                outcome: "blocked",
                            }
                        } else {
                            ResOutcome::Pass {
                                masked,
                                detail: Some("no user identity".into()),
                                outcome: "error-open",
                            }
                        };
                    }
                };
                let r = async {
                    let sc = core.scope(&client, &user, epoch(now)).await?;
                    if !sc.download {
                        if s.audit_without_scope {
                            let _ = core
                                .audit_only(
                                    &client,
                                    &user,
                                    "downloadText",
                                    &ctx.corr,
                                    1,
                                    &ctx.operation,
                                    sc.etag.as_deref(),
                                    now,
                                )
                                .await;
                        }
                        return Ok::<_, Fail>(None);
                    }
                    if sc.restrict_download {
                        let _ = core
                            .process(
                                &client,
                                &user,
                                "downloadText",
                                &text,
                                &ctx.corr,
                                1,
                                &ctx.operation,
                                &sc,
                                now,
                            )
                            .await;
                        return Ok(Some((
                            purview::Verdict {
                                block: true,
                                scope_modified: false,
                                errors: 0,
                            },
                            true,
                        )));
                    }
                    let v = core
                        .process(
                            &client,
                            &user,
                            "downloadText",
                            &text,
                            &ctx.corr,
                            1,
                            &ctx.operation,
                            &sc,
                            now,
                        )
                        .await?;
                    Ok(Some((v, sc.inline_download)))
                }
                .await;
                match r {
                    Ok(Some((v, inline))) if v.block && s.enforce && inline => {
                        return ResOutcome::Block {
                            reason: "purview-dlp",
                            detail: "purview-dlp".into(),
                            outcome: "blocked",
                        }
                    }
                    Ok(Some((v, _))) if v.block => {
                        return ResOutcome::Pass {
                            masked,
                            detail: None,
                            outcome: "would-block",
                        }
                    }
                    Ok(_) => {}
                    Err(e) if s.fail_closed => {
                        return ResOutcome::Block {
                            reason: "purview-unavailable",
                            detail: e.to_string(),
                            outcome: "error-closed",
                        }
                    }
                    Err(e) => {
                        return ResOutcome::Pass {
                            masked,
                            detail: Some(e.to_string()),
                            outcome: "error-open",
                        }
                    }
                }
            }
        }
        let outcome = if masked > 0 {
            if s.enforce {
                "masked"
            } else {
                "would-mask"
            }
        } else {
            "allowed"
        };
        ResOutcome::Pass {
            masked,
            detail: None,
            outcome,
        }
    }
    .await;

    match outcome {
        ResOutcome::Pass {
            masked,
            detail,
            outcome,
        } => {
            evidence(
                "response",
                p,
                &ctx.operation,
                outcome,
                &c,
                detail.as_deref(),
                masked,
                &ctx.corr,
            );
            if masked > 0 && s.enforce {
                let nb = if is_sse {
                    proto::render_sse(&events, &docs)
                } else {
                    docs[0].to_string()
                };
                h.remove_header("content-length");
                h.set_header("content-length", &nb.len().to_string());
                if let Err(e) = h.set_body(nb.as_bytes()) {
                    logger::error!("{TAG} could not write masked body: {e:?}");
                }
            }
        }
        ResOutcome::Block {
            reason,
            detail,
            outcome,
        } => {
            evidence(
                "response",
                p,
                &ctx.operation,
                outcome,
                &c,
                Some(&detail),
                0,
                &ctx.corr,
            );
            let r = proto::block_reply(
                p,
                ctx.rpc_id.as_ref(),
                &s.block_message,
                reason,
                s.mcp_tool_result,
                "response",
            );
            h.set_header(":status", &r.status.to_string());
            h.set_header("content-type", r.content_type);
            h.set_header("cache-control", "no-store");
            h.set_header("content-length", &r.body.len().to_string());
            if let Err(e) = h.set_body(&r.body) {
                logger::error!("{TAG} could not write block body: {e:?}");
            }
        }
    }
}

/// Redacted description of a configuration parse failure.
///
/// The configuration carries secrets, and serde_json's `Display` text quotes the offending value
/// (`invalid type: string "..."`), so the error text is built ONLY from the error category and the
/// line/column. Never put `e`'s Display text or the raw configuration bytes in a message.
fn config_parse_error(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let category = match e.classify() {
        Category::Io => "I/O error",
        Category::Syntax => "syntax error",
        Category::Data => "value of the wrong type or shape",
        Category::Eof => "unexpected end of input",
    };
    format!(
        "cannot parse configuration: {category} at line {} column {} (value withheld)",
        e.line(),
        e.column()
    )
}

#[entrypoint]
async fn configure(
    launcher: Launcher,
    Configuration(bytes): Configuration,
    clock: Clock,
    cache_builder: CacheBuilder,
    store_builder: DataStorageBuilder,
    policy_violations: PolicyViolations,
) -> Result<()> {
    let config: Config = serde_json::from_slice(&bytes)
        .map_err(|e| anyhow!("purview-data-guard: {}", config_parse_error(&e)))?;
    let timer = clock.period(Duration::from_secs(1));
    let settings = match Settings::from_config(&config) {
        Ok(s) => s,
        Err(errors) => {
            // A broken configuration must never silently disable a data-protection control:
            // fail CLOSED with a generic 503. Never silent: one `config_invalid` line (field +
            // reason, no values) and `x-p4a-config-error: <fields>` on the 503.
            logger::error!("{TAG} {}", config_issue_line(&errors, "fail-closed"));
            let fields = issue_fields(&errors);
            let filter = on_request(move |rs: RequestState| {
                let fields = fields.clone();
                async move {
                    let _ = rs.into_headers_state().await;
                    let body = br#"{"title":"Data protection policy misconfigured","status":503}"#
                        .to_vec();
                    Flow::<()>::Break(
                        Response::new(503)
                            .with_headers(vec![
                                (
                                    "content-type".to_string(),
                                    "application/problem+json".to_string(),
                                ),
                                ("content-length".to_string(), body.len().to_string()),
                                (CONFIG_ERROR_HEADER.to_string(), fields),
                            ])
                            .with_body(body),
                    )
                }
            });
            launcher.launch(filter).await?;
            return Ok(());
        }
    };
    if !settings.warnings.is_empty() {
        logger::warn!(
            "{TAG} {}",
            config_issue_line(&settings.warnings, "normalised")
        );
    }
    // remote stores: ttl = the cache TTL (entries also carry their own expiry)
    let (remote_scopes, remote_classes) = if settings.cache_remote {
        logger::info!(
            "{TAG} cacheStore=remote: scopes and classifications shared via remote DataStorage"
        );
        (
            Some(store_builder.remote(
                "pdg-scopes",
                (settings.scope_ttl.max(1) * 1000).min(u32::MAX as u64) as u32,
            )),
            Some(store_builder.remote(
                "pdg-classes",
                (settings.class_ttl.max(1) * 1000).min(u32::MAX as u64) as u32,
            )),
        )
    } else {
        (None, None)
    };
    let core = Rc::new(Core {
        s: settings,
        tokens: Box::new(
            cache_builder
                .new("pdg-tokens".to_string())
                .max_entries(8)
                .build(),
        ),
        scopes: Tier {
            local: Box::new(
                cache_builder
                    .new("pdg-scopes".to_string())
                    .max_entries(5000)
                    .build(),
            ),
            remote: remote_scopes,
        },
        classes: Tier {
            local: Box::new(
                cache_builder
                    .new("pdg-classes".to_string())
                    .max_entries(500)
                    .build(),
            ),
            remote: remote_classes,
        },
    });
    let c_req = Rc::clone(&core);
    let c_res = Rc::clone(&core);
    let filter = on_request(|rs, auth, client: HttpClient| {
        request_filter(
            rs,
            auth,
            client,
            Rc::clone(&c_req),
            &timer,
            &policy_violations,
        )
    })
    .on_response(|rs, data, client: HttpClient| {
        response_filter(rs, data, client, Rc::clone(&c_res), &timer)
    });
    launcher.launch(filter).await?;
    Ok(())
}
