// Copyright 2026 The purview-data-guard authors. Licensed under Apache-2.0.
//! pdk-unit lifecycle tests (no Envoy, no Docker). Entra, Graph and Purview Data Map are
//! mocked as PDK services, and every outbound call is recorded so the tests can assert
//! call counts (caching), request shapes and that the upstream is (not) called.

#[allow(clippy::module_inception)] // file module + inner test module, kept for the pdk-unit layout
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use pdk::authentication::AuthenticationData;
    use pdk_unit::{
        TraceBackend, UnitHttpMessage, UnitHttpRequest, UnitHttpResponse, UnitTest, UnitTestBuilder,
    };
    use serde_json::{json, Value};

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const OID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const FALLBACK: &str = "99999999-8888-7777-6666-555555555555";
    const IBAN: &str = "CH9300762011623852957";

    #[derive(Clone)]
    struct Scenario {
        token_status: u32,
        token_expires: u64,
        scopes_status: u32,
        scopes: Value,
        process_status: u32,
        process_upload: Value,
        process_download: Value,
        atlas_status: u32,
        atlas: Value,
    }

    impl Default for Scenario {
        fn default() -> Self {
            Scenario {
                token_status: 200,
                token_expires: 3599,
                scopes_status: 200,
                scopes: json!({"value":[{"activities":"uploadText,downloadText","executionMode":"evaluateInline","locations":[{"@odata.type":"#microsoft.graph.policyLocationApplication","value":"app-1"}],"policyActions":[]}]}),
                process_status: 200,
                process_upload: allow(),
                process_download: allow(),
                atlas_status: 200,
                atlas: json!({"entity":{"typeName":"azure_sql_table","attributes":{"qualifiedName":"mssql://db/dbo/customers"}},
                    "referredEntities":{
                        "c1":{"typeName":"azure_sql_column","attributes":{"name":"iban"},"classifications":[{"typeName":"MICROSOFT.FINANCIAL.EU.IBAN"}]},
                        "c2":{"typeName":"azure_sql_column","attributes":{"name":"email"},"classifications":[{"typeName":"MICROSOFT.PERSONAL.EMAIL"}]},
                        "c3":{"typeName":"azure_sql_column","attributes":{"name":"region"},"classifications":[]}}}),
            }
        }
    }

    fn allow() -> Value {
        json!({"protectionScopeState":"notModified","policyActions":[],"processingErrors":[]})
    }
    fn deny() -> Value {
        json!({"protectionScopeState":"notModified","policyActions":[{"@odata.type":"#microsoft.graph.restrictAccessAction","action":"restrictAccess","restrictionAction":"block"}],"processingErrors":[]})
    }

    #[derive(Default)]
    struct Rec {
        token: usize,
        scopes: usize,
        process: Vec<Value>,
        process_paths: Vec<String>,
        atlas: usize,
        activities: Vec<Value>,
        token_forms: Vec<String>,
        /// (if-none-match, prefer) per processContent call
        process_hdrs: Vec<(Option<String>, Option<String>)>,
    }

    struct Mocks {
        rec: Rc<RefCell<Rec>>,
        scen: Rc<RefCell<Scenario>>,
    }

    fn json_resp(status: u32, v: &Value) -> UnitHttpResponse {
        let b = v.to_string();
        UnitHttpResponse::new(status)
            .with_header("content-type", "application/json")
            .with_header("content-length", b.len().to_string())
            .with_body(b)
    }

    fn base_cfg(extra: Value) -> String {
        let mut c = json!({
            "tenantId": TENANT, "clientId": "gw-client", "clientSecret": "s3cr3t",
            "tokenService": "http://login.mock", "graphService": "http://graph.mock",
            "purviewService": "http://purview.mock",
            "protectedAppId": "app-1", "protectedAppName": "Demo agent",
            "maskRules": [
                {"classification":"MICROSOFT.FINANCIAL.*","action":"null"},
                {"classification":"MICROSOFT.PERSONAL.EMAIL","action":"hash"}
            ],
            "assetMappings": [{"tool":"get_customer","typeName":"azure_sql_table","qualifiedName":"mssql://db/dbo/customers"}],
            "hashKey": "k"
        });
        if let (Some(o), Some(e)) = (c.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                o.insert(k.clone(), v.clone());
            }
        }
        c.to_string()
    }

    fn tester(
        cfg: String,
        upstream: Rc<TraceBackend<UnitHttpResponse>>,
        scen: Scenario,
    ) -> (UnitTest, Mocks) {
        let rec = Rc::new(RefCell::new(Rec::default()));
        let scen = Rc::new(RefCell::new(scen));
        let (r1, s1) = (Rc::clone(&rec), Rc::clone(&scen));
        let login = move |req: UnitHttpRequest| {
            let mut r = r1.borrow_mut();
            r.token += 1;
            r.token_forms
                .push(String::from_utf8_lossy(req.body()).to_string());
            let s = s1.borrow();
            json_resp(
                s.token_status,
                &json!({"token_type":"Bearer","expires_in":s.token_expires,"access_token":format!("tok-{}", r.token)}),
            )
        };
        let (r2, s2) = (Rc::clone(&rec), Rc::clone(&scen));
        let graph = move |req: UnitHttpRequest| {
            let path = req.header(":path").unwrap_or("").to_string();
            let s = s2.borrow();
            let mut r = r2.borrow_mut();
            if path.ends_with("/protectionScopes/compute") {
                r.scopes += 1;
                return json_resp(s.scopes_status, &s.scopes).with_header("etag", "\"scope-1\"");
            }
            if path.ends_with("/activities/contentActivities") {
                r.activities
                    .push(serde_json::from_slice(req.body()).unwrap_or(Value::Null));
                return json_resp(201, &json!({"id":"a1"}));
            }
            if path.ends_with("/processContent") {
                let body: Value = serde_json::from_slice(req.body()).unwrap_or(Value::Null);
                let act = body
                    .pointer("/contentToProcess/activityMetadata/activity")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                r.process.push(body);
                r.process_paths.push(path);
                r.process_hdrs.push((
                    req.header("if-none-match").map(str::to_string),
                    req.header("prefer").map(str::to_string),
                ));
                let v = if act == "downloadText" {
                    &s.process_download
                } else {
                    &s.process_upload
                };
                return json_resp(s.process_status, v);
            }
            json_resp(404, &json!({"error":"nf"}))
        };
        let (r3, s3) = (Rc::clone(&rec), Rc::clone(&scen));
        let purview = move |_req: UnitHttpRequest| {
            r3.borrow_mut().atlas += 1;
            let s = s3.borrow();
            json_resp(s.atlas_status, &s.atlas)
        };
        let t = UnitTestBuilder::default()
            .with_config(cfg)
            .with_backend(upstream)
            .with_http_upstream_from_authority("login.mock", login)
            .with_http_upstream_from_authority("graph.mock", graph)
            .with_http_upstream_from_authority("purview.mock", purview)
            .with_entrypoint(crate::configure);
        (t, Mocks { rec, scen })
    }

    fn upstream(body: &Value) -> Rc<TraceBackend<UnitHttpResponse>> {
        Rc::new(TraceBackend::new(json_resp(200, body)))
    }

    fn mcp_result(inner: &Value) -> Value {
        json!({"jsonrpc":"2.0","id":42,"result":{"content":[{"type":"text","text":inner.to_string()}],"isError":false}})
    }

    fn auth(props: Value) -> AuthenticationData {
        AuthenticationData::new(
            Some("user@contoso.example".to_string()),
            Some("agent-client-1".to_string()),
            Some("Agent".to_string()),
            props,
        )
    }

    fn call(tool: &str, args: Value) -> UnitHttpRequest {
        UnitHttpRequest::post()
            .with_path("/mcp")
            .with_header("content-type", "application/json")
            .with_header("mcp-protocol-version", "2025-06-18")
            .with_header("x-request-id", "req-1")
            .with_body(json!({"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":tool,"arguments":args}}).to_string())
            .with_authentication_data(auth(json!({"oid": OID})))
    }

    fn body(r: &UnitHttpResponse) -> Value {
        serde_json::from_slice(r.body()).expect("json body")
    }

    // L01 — allow path: scopes + processContent(upload) + processContent(download); untouched
    #[test]
    fn l01_allow_path_calls_purview_and_forwards() {
        let up = upstream(&mcp_result(&json!({"status":"ok"})));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(call("search_docs", json!({"q":"quarterly report"})));
        assert_eq!(r.status_code(), 200);
        assert!(up.next().is_some(), "upstream must be called");
        let rec = m.rec.borrow();
        assert_eq!(rec.scopes, 1);
        assert_eq!(rec.process.len(), 2, "upload + download");
        assert!(rec.process_paths[0].contains(&format!(
            "/v1.0/users/{OID}/dataSecurityAndGovernance/processContent"
        )));
        assert_eq!(
            rec.process[0]["contentToProcess"]["contentEntries"][0]["content"]["data"],
            "q: quarterly report"
        );
        assert_eq!(
            rec.process[1]["contentToProcess"]["activityMetadata"]["activity"],
            "downloadText"
        );
        assert_eq!(
            rec.process[0]["contentToProcess"]["protectedAppMetadata"]["applicationLocation"]
                ["value"],
            "app-1"
        );
        assert!(rec.token_forms[0].contains("scope=https%3A%2F%2Fgraph.microsoft.com%2F.default"));
        assert_eq!(body(&r)["result"]["isError"], false);
    }

    // L02 — Purview DLP blocks the prompt: upstream NOT called, agent-readable, no echo
    #[test]
    fn l02_request_block_upstream_not_called_no_echo() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let r = t.request(call("send_payment", json!({"iban": IBAN})));
        assert_eq!(r.status_code(), 200);
        assert!(up.next().is_none(), "upstream must NOT be called");
        let b = body(&r);
        assert_eq!(b["id"], 42);
        assert_eq!(b["result"]["isError"], true);
        assert!(
            !String::from_utf8_lossy(r.body()).contains(IBAN),
            "no echo of blocked content"
        );
        assert_eq!(
            b["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-dlp"
        );
    }

    // L03 — audit mode: Purview says block, traffic still flows
    #[test]
    fn l03_audit_mode_never_blocks() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            process_upload: deny(),
            process_download: deny(),
            ..Default::default()
        };
        let (mut t, m) = tester(base_cfg(json!({"mode":"audit"})), Rc::clone(&up), scen);
        let r = t.request(call("send_payment", json!({"iban": IBAN})));
        assert_eq!(r.status_code(), 200);
        assert!(up.next().is_some());
        assert_eq!(body(&r)["result"]["isError"], false);
        assert_eq!(
            m.rec.borrow().process.len(),
            2,
            "still reported to Purview audit"
        );
        assert!(t.logs().iter().any(|l| l.contains("would-block")));
    }

    // L04 — Graph down + failureMode closed: blocked with a generic reason
    #[test]
    fn l04_fail_closed_on_graph_error() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            scopes_status: 503,
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert!(up.next().is_none());
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-unavailable"
        );
    }

    // L05 — Graph down + failureMode open: forwarded, warning logged
    #[test]
    fn l05_fail_open_on_graph_error() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            process_status: 429,
            ..Default::default()
        };
        let (mut t, _m) = tester(
            base_cfg(json!({"failureMode":"open"})),
            Rc::clone(&up),
            scen,
        );
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert!(up.next().is_some());
        assert_eq!(body(&r)["result"]["isError"], false);
        assert!(t
            .logs()
            .iter()
            .any(|l| l.contains("error-open") && l.contains("HTTP 429")));
    }

    // L06 — no protection scope for the app: processContent is skipped (Microsoft guidance)
    #[test]
    fn l06_no_scope_skips_process_content() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            scopes: json!({"value":[]}),
            ..Default::default()
        };
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        t.request(call("search_docs", json!({"q":"secret x"})));
        assert_eq!(m.rec.borrow().process.len(), 0);
        assert!(up.next().is_some());
        // Microsoft guidance: still audit via contentActivities, metadata only
        let rec = m.rec.borrow();
        assert_eq!(rec.activities.len(), 2, "upload + download audited");
        assert!(!rec.activities[0].to_string().contains("secret x"));
    }

    // L07 — token + scope caching across requests
    #[test]
    fn l07_token_and_scope_are_cached() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(
            base_cfg(json!({"inspectResponses":false,"assetMappings":[]})),
            Rc::clone(&up),
            Scenario::default(),
        );
        for _ in 0..3 {
            t.request(call("search_docs", json!({"q":"x"})));
        }
        let rec = m.rec.borrow();
        assert_eq!(rec.token, 1, "one token for three calls");
        assert_eq!(rec.scopes, 1, "one scope computation for three calls");
        assert_eq!(rec.process.len(), 3);
    }

    // L08 — protectionScopeState=modified invalidates the scope cache
    #[test]
    fn l08_scope_modified_invalidates_cache() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            process_upload: json!({"protectionScopeState":"modified","policyActions":[]}),
            ..Default::default()
        };
        let (mut t, m) = tester(
            base_cfg(json!({"inspectResponses":false,"assetMappings":[]})),
            Rc::clone(&up),
            scen,
        );
        t.request(call("search_docs", json!({"q":"x"})));
        t.request(call("search_docs", json!({"q":"y"})));
        assert_eq!(m.rec.borrow().scopes, 2);
    }

    // L09 — classification-driven masking of an MCP tool result (JSON inside content[].text)
    #[test]
    fn l09_masks_classified_fields_in_tool_result() {
        let rows =
            json!([{"name":"Anna","iban":IBAN,"email":"anna@contoso.example","region":"CH"}]);
        let up = upstream(&mcp_result(&rows));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"42"})));
        assert_eq!(r.status_code(), 200);
        let raw = String::from_utf8_lossy(r.body()).to_string();
        assert!(!raw.contains(IBAN), "IBAN must be masked");
        assert!(
            !raw.contains("anna@contoso.example"),
            "email must be tokenised"
        );
        let inner: Value =
            serde_json::from_str(body(&r)["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(inner[0]["iban"], Value::Null);
        assert!(inner[0]["email"].as_str().unwrap().starts_with("tok_"));
        assert_eq!(inner[0]["region"], "CH");
        assert_eq!(
            r.header("content-length")
                .map(|l| l.parse::<usize>().unwrap()),
            Some(r.body().len())
        );
        let rec = m.rec.borrow();
        assert_eq!(rec.atlas, 1);
        // Purview DLP saw the MASKED result, not the raw IBAN
        let dl = rec.process[1]["contentToProcess"]["contentEntries"][0]["content"]["data"]
            .as_str()
            .unwrap();
        assert!(!dl.contains(IBAN));
        assert!(rec
            .token_forms
            .iter()
            .any(|f| f.contains("purview.azure.net")));
    }

    // L10 — Purview DLP blocks the tool result (downloadText)
    #[test]
    fn l10_response_block_by_dlp() {
        let up = upstream(&mcp_result(&json!({"doc":"board minutes"})));
        let scen = Scenario {
            process_download: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let r = t.request(call("search_docs", json!({"q":"minutes"})));
        let b = body(&r);
        assert_eq!(b["result"]["isError"], true);
        assert!(!String::from_utf8_lossy(r.body()).contains("board minutes"));
        assert_eq!(
            b["result"]["_meta"]["purview-data-guard"]["direction"],
            "response"
        );
    }

    // L11 — 'block' mask rule on a classification blocks the whole result
    #[test]
    fn l11_block_rule_on_classification() {
        let up = upstream(&mcp_result(&json!([{"iban":IBAN}])));
        let cfg = base_cfg(
            json!({"maskRules":[{"classification":"MICROSOFT.FINANCIAL.EU.IBAN","action":"block"}]}),
        );
        let (mut t, _m) = tester(cfg, Rc::clone(&up), Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"1"})));
        let b = body(&r);
        assert_eq!(b["result"]["isError"], true);
        assert_eq!(
            b["result"]["_meta"]["purview-data-guard"]["reason"],
            "classified-data"
        );
        assert!(
            !String::from_utf8_lossy(r.body()).contains("MICROSOFT.FINANCIAL"),
            "classification name not disclosed"
        );
    }

    // L12 — SSE answer to a JSON-RPC call is inspected (DLP sees it, body unchanged when clean);
    //        SSE whose data is not JSON follows uninspectableResponses
    #[test]
    fn l12_sse_inspected_or_uninspectable() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"fine\"}]}}\n\n";
        let mk = |b: &'static str| {
            Rc::new(TraceBackend::new(
                UnitHttpResponse::new(200)
                    .with_header("content-type", "text/event-stream")
                    .with_body(b),
            ))
        };
        let (mut t, m) = tester(base_cfg(json!({})), mk(sse), Scenario::default());
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(String::from_utf8_lossy(r.body()), sse);
        assert_eq!(
            m.rec.borrow().process.len(),
            2,
            "download DLP ran on the SSE event"
        );
        let bad = "event: message\ndata: not json\n\n";
        let (mut t1, _m1) = tester(base_cfg(json!({})), mk(bad), Scenario::default());
        let r1 = t1.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(String::from_utf8_lossy(r1.body()), bad);
        assert!(t1
            .logs()
            .iter()
            .any(|l| l.contains("uninspected") && l.contains("sse-unparseable")));
        let (mut t2, _m2) = tester(
            base_cfg(json!({"uninspectableResponses":"block"})),
            mk(bad),
            Scenario::default(),
        );
        let r2 = t2.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(
            body(&r2)["result"]["_meta"]["purview-data-guard"]["reason"],
            "uninspectable"
        );
    }

    // L13 — no user identity: fail closed blocks; fallbackUserId is used when configured
    #[test]
    fn l13_identity_required_and_fallback() {
        let noid = || {
            UnitHttpRequest::post()
                .with_path("/mcp")
                .with_header("content-type", "application/json")
                .with_body(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"x"}}}).to_string())
        };
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(noid());
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "identity-required"
        );
        assert!(up.next().is_none());
        let up2 = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t2, m2) = tester(
            base_cfg(json!({"fallbackUserId": FALLBACK})),
            Rc::clone(&up2),
            Scenario::default(),
        );
        t2.request(noid());
        assert!(up2.next().is_some());
        assert!(m2.rec.borrow().process_paths[0].contains(FALLBACK));
    }

    // L14 — a forged bearer token WITHOUT an upstream auth policy is never trusted
    #[test]
    fn l14_unvalidated_bearer_is_ignored() {
        let payload = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            json!({"oid": OID}).to_string(),
        );
        let req = UnitHttpRequest::post()
            .with_path("/mcp")
            .with_header("content-type", "application/json")
            .with_header("authorization", format!("Bearer eyJhbGciOiJub25lIn0.{payload}.x"))
            .with_body(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"x"}}}).to_string());
        let up = upstream(&json!({}));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(req);
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "identity-required"
        );
        assert_eq!(m.rec.borrow().process.len(), 0);
    }

    // L15 — bearer claim IS used when an auth policy ran (Authentication present, no claims)
    #[test]
    fn l15_bearer_claim_after_auth_policy() {
        let payload = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            json!({"oid": OID}).to_string(),
        );
        let req = UnitHttpRequest::post()
            .with_path("/mcp")
            .with_header("content-type", "application/json")
            .with_header("authorization", format!("Bearer eyJhbGciOiJSUzI1NiJ9.{payload}.sig"))
            .with_body(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"x"}}}).to_string())
            .with_authentication_data(auth(json!({})));
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        t.request(req);
        assert!(m.rec.borrow().process_paths[0].contains(OID));
        assert!(t
            .logs()
            .iter()
            .any(|l| l.contains("\"identitySource\":\"bearer\"")));
    }

    // L16 — path injection via a non-GUID oid is rejected
    #[test]
    fn l16_non_guid_oid_rejected() {
        let req = call("search_docs", json!({"q":"x"}))
            .with_authentication_data(auth(json!({"oid":"../../../me/drive"})));
        let up = upstream(&json!({}));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(req);
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "identity-required"
        );
        assert_eq!(m.rec.borrow().scopes, 0);
    }

    // L17 — exempt client: no Purview calls, exemption logged
    #[test]
    fn l17_exempt_client() {
        let up = upstream(&mcp_result(&json!({"iban":IBAN})));
        let (mut t, m) = tester(
            base_cfg(json!({"exemptClientIds":["agent-client-1"]})),
            Rc::clone(&up),
            Scenario::default(),
        );
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(String::from_utf8_lossy(r.body()).contains(IBAN));
        let rec = m.rec.borrow();
        assert_eq!(
            (rec.token, rec.scopes, rec.process.len(), rec.atlas),
            (0, 0, 0, 0)
        );
        assert!(t
            .logs()
            .iter()
            .any(|l| l.contains("\"outcome\":\"exempt\"")));
    }

    // L18 — invalid configuration fails CLOSED with 503
    #[test]
    fn l18_invalid_config_fails_closed() {
        let up = upstream(&json!({}));
        let (mut t, _m) = tester(
            base_cfg(json!({"tenantId":"not-a-guid"})),
            Rc::clone(&up),
            Scenario::default(),
        );
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(r.status_code(), 503);
        assert!(up.next().is_none());
        assert!(
            !String::from_utf8_lossy(r.body()).contains("tenantId"),
            "no config details to the caller"
        );
    }

    // L19 — discovery calls (tools/list) are not sent to Purview
    #[test]
    fn l19_discovery_not_inspected() {
        let up = upstream(&json!({"jsonrpc":"2.0","id":1,"result":{"tools":[]}}));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let req = UnitHttpRequest::post()
            .with_path("/mcp")
            .with_header("content-type", "application/json")
            .with_body(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string())
            .with_authentication_data(auth(json!({"oid": OID})));
        assert_eq!(t.request(req).status_code(), 200);
        assert_eq!(m.rec.borrow().process.len(), 0);
    }

    // L20 — LLM chat completion blocked with an OpenAI-compatible 403
    #[test]
    fn l20_llm_block_is_openai_compatible() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let req = UnitHttpRequest::post()
            .with_path("/v1/chat/completions")
            .with_header("content-type", "application/json")
            .with_body(json!({"model":"gpt-x","messages":[{"role":"user","content":format!("pay to {IBAN}")}]}).to_string())
            .with_authentication_data(auth(json!({"oid": OID})));
        let r = t.request(req);
        assert_eq!(r.status_code(), 403);
        assert_eq!(body(&r)["error"]["code"], "content_blocked");
        assert!(up.next().is_none());
    }

    // L21 — evidence logs carry neither prompt text, nor raw oid, nor tokens/secrets
    #[test]
    fn l21_logs_are_clean() {
        let up = upstream(&mcp_result(&json!([{"iban":IBAN}])));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        t.request(call("get_customer", json!({"q":"secret prompt words"})));
        let logs = t.logs().join("\n");
        assert!(logs.contains("[purview-data-guard]"));
        for bad in ["secret prompt words", IBAN, OID, "s3cr3t", "tok-1"] {
            assert!(!logs.contains(bad), "log leaked {bad}");
        }
    }

    // L22 — upstream errors of unmasked tools pass untouched; masked tools are masked even on 5xx
    #[test]
    fn l22_upstream_errors() {
        let mk = || {
            Rc::new(TraceBackend::new(json_resp(
                500,
                &json!({"error":"boom","iban":IBAN}),
            )))
        };
        let (mut t, m) = tester(base_cfg(json!({})), mk(), Scenario::default());
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(r.status_code(), 500);
        assert!(
            String::from_utf8_lossy(r.body()).contains(IBAN),
            "unmasked tool: untouched"
        );
        assert_eq!(m.rec.borrow().atlas, 0);
        let (mut t2, m2) = tester(base_cfg(json!({})), mk(), Scenario::default());
        let r2 = t2.request(call("get_customer", json!({"id":"1"})));
        assert_eq!(r2.status_code(), 500);
        assert!(
            !String::from_utf8_lossy(r2.body()).contains(IBAN),
            "masked tool: rows in an error body are masked"
        );
        assert_eq!(m2.rec.borrow().atlas, 1);
    }

    // L23 — short-lived tokens are not cached; Entra failure → fail closed
    #[test]
    fn l23_token_edge_cases() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            token_expires: 60,
            ..Default::default()
        };
        let (mut t, m) = tester(
            base_cfg(json!({"inspectResponses":false,"assetMappings":[]})),
            Rc::clone(&up),
            scen,
        );
        t.request(call("search_docs", json!({"q":"a"})));
        t.request(call("search_docs", json!({"q":"b"})));
        assert!(
            m.rec.borrow().token >= 3,
            "short-lived token must not be cached"
        );
        m.scen.borrow_mut().token_status = 401;
        let up2 = upstream(&json!({}));
        let (mut t2, _m2) = tester(
            base_cfg(json!({})),
            Rc::clone(&up2),
            Scenario {
                token_status: 401,
                ..Default::default()
            },
        );
        let r = t2.request(call("search_docs", json!({"q":"a"})));
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-unavailable"
        );
        assert!(up2.next().is_none());
    }

    // L24 — oversize prompt is truncated and flagged isTruncated
    #[test]
    fn l24_truncation_flag() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(
            base_cfg(
                json!({"maxInspectBytes":1024,"inspectResponses":false,"oversizeContent":"truncate"}),
            ),
            Rc::clone(&up),
            Scenario::default(),
        );
        t.request(call("search_docs", json!({"q":"x".repeat(5000)})));
        let rec = m.rec.borrow();
        let e = &rec.process[0]["contentToProcess"]["contentEntries"][0];
        assert_eq!(e["isTruncated"], true);
        assert!(e["content"]["data"].as_str().unwrap().len() <= 1024);
    }

    // L25 — Data Map down + fail closed blocks a mapped tool; fail open forwards unmasked
    #[test]
    fn l25_datamap_failure_modes() {
        let rows = json!([{"iban":IBAN}]);
        let (mut t, _m) = tester(
            base_cfg(json!({})),
            upstream(&mcp_result(&rows)),
            Scenario {
                atlas_status: 503,
                ..Default::default()
            },
        );
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-unavailable"
        );
        let (mut t2, _m2) = tester(
            base_cfg(json!({"failureMode":"open"})),
            upstream(&mcp_result(&rows)),
            Scenario {
                atlas_status: 503,
                ..Default::default()
            },
        );
        let r2 = t2.request(call("get_customer", json!({"id":"1"})));
        assert_eq!(body(&r2)["result"]["isError"], false);
    }

    // L26 — classification cache: two calls, one Data Map lookup
    #[test]
    fn l26_classification_cache() {
        let up = upstream(&mcp_result(&json!([{"iban":IBAN}])));
        let (mut t, m) = tester(
            base_cfg(json!({"inspectResponses":false})),
            Rc::clone(&up),
            Scenario::default(),
        );
        t.request(call("get_customer", json!({"id":"1"})));
        t.request(call("get_customer", json!({"id":"2"})));
        assert_eq!(m.rec.borrow().atlas, 1);
    }

    // L27 — A2A message/send blocked as JSON-RPC error
    #[test]
    fn l27_a2a_block() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let req = UnitHttpRequest::post()
            .with_path("/a2a")
            .with_header("content-type", "application/json")
            .with_body(json!({"jsonrpc":"2.0","id":"t1","method":"message/send","params":{"message":{"role":"user","messageId":"m1","parts":[{"kind":"text","text":format!("IBAN {IBAN}")}]}}}).to_string())
            .with_authentication_data(auth(json!({"oid": OID})));
        let r = t.request(req);
        let b = body(&r);
        assert_eq!(b["id"], "t1");
        assert_eq!(b["error"]["code"], -32010);
        assert!(up.next().is_none());
    }

    // L28 — classificationSource=static (Data Map retirement path): no Data Map call, still masked
    #[test]
    fn l28_static_classification_source() {
        let rows = json!([{"iban":IBAN,"region":"CH"}]);
        let cfg = base_cfg(
            json!({"classificationSource":"static","purviewService":Value::Null,"assetMappings":[],
            "staticClassifications":[{"tool":"get_customer","field":"IBAN","classification":"MICROSOFT.FINANCIAL.EU.IBAN"}]}),
        );
        let (mut t, m) = tester(cfg, upstream(&mcp_result(&rows)), Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
        assert_eq!(m.rec.borrow().atlas, 0);
        // classificationSource=none: no masking, DLP still runs
        let cfg2 = base_cfg(json!({"classificationSource":"none"}));
        let (mut t2, m2) = tester(cfg2, upstream(&mcp_result(&rows)), Scenario::default());
        let r2 = t2.request(call("get_customer", json!({"id":"1"})));
        assert!(String::from_utf8_lossy(r2.body()).contains(IBAN));
        assert_eq!(m2.rec.borrow().process.len(), 2);
    }

    // P01 — performance probe (native, policy CPU only; Purview latency is mocked as 0 ms).
    // Run: cargo test --release p01 -- --nocapture --ignored
    #[test]
    #[ignore]
    fn p01_perf_probe() {
        use std::time::Instant;
        let rows: Vec<Value> = (0..2000).map(|i| json!({"id":i,"name":format!("N{i}"),"iban":IBAN,"email":format!("u{i}@x.example"),"region":"CH"})).collect();
        let big = mcp_result(&Value::Array(rows));
        let size = big.to_string().len();
        let (mut t, m) = tester(
            base_cfg(json!({"inspectResponses":false})),
            upstream(&big),
            Scenario::default(),
        );
        let t0 = Instant::now();
        let r = t.request(call("get_customer", json!({"id":"1"})));
        let first = t0.elapsed();
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
        let n = 50;
        let t1 = Instant::now();
        for _ in 0..n {
            t.request(call("get_customer", json!({"id":"1"})));
        }
        let per_big = t1.elapsed() / n;
        let small = mcp_result(&json!({"ok":1}));
        let (mut t2, m2) = tester(base_cfg(json!({})), upstream(&small), Scenario::default());
        let k = 1000;
        let t2s = Instant::now();
        for i in 0..k {
            t2.request(call("search_docs", json!({"q": format!("query {i}")})));
        }
        let per_small = t2s.elapsed() / k;
        let rec2 = m2.rec.borrow();
        eprintln!("PERF masked body {size} bytes (2000 rows x 2 classified fields): first {:?}, steady {:?}/req", first, per_big);
        eprintln!(
            "PERF small MCP call incl. 2 processContent builds/parses: {:?}/req over {k} reqs",
            per_small
        );
        eprintln!(
            "PERF burst {k}: token calls {}, scope calls {}, processContent {}",
            rec2.token,
            rec2.scopes,
            rec2.process.len()
        );
        assert_eq!(rec2.token, 1);
        assert_eq!(rec2.scopes, 1);
        assert_eq!(m.rec.borrow().atlas, 1);
    }

    // ---------------- red-team (R*) ----------------

    fn mcp_raw(body: &str) -> UnitHttpRequest {
        UnitHttpRequest::post()
            .with_path("/mcp")
            .with_header("content-type", "application/json")
            .with_body(body.to_string())
            .with_authentication_data(auth(json!({"oid": OID})))
    }

    // R04 — renamed key evades column masking, but Purview DLP on the result still blocks it
    #[test]
    fn r04_renamed_key_caught_by_dlp_defense_in_depth() {
        let up = upstream(&mcp_result(&json!([{"bank_acct": IBAN}])));
        let scen = Scenario {
            process_download: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), up, scen);
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert_eq!(body(&r)["result"]["isError"], true);
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
    }

    // R05 — padding sensitive content past maxInspectBytes is rejected with oversizeContent=block
    #[test]
    fn r05_oversize_block() {
        let up = upstream(&json!({}));
        let (mut t, m) = tester(
            base_cfg(json!({"maxInspectBytes":1024,"oversizeContent":"block"})),
            Rc::clone(&up),
            Scenario::default(),
        );
        let r = t.request(call(
            "search_docs",
            json!({"q": format!("{} {IBAN}", "x".repeat(2000))}),
        ));
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "content-too-large"
        );
        assert!(up.next().is_none());
        assert_eq!(m.rec.borrow().process.len(), 0);
    }

    // R06 — client cannot force a compressed (uninspectable) response
    #[test]
    fn r06_accept_encoding_stripped() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        t.request(
            call("get_customer", json!({"id":"1"})).with_header("accept-encoding", "gzip, br"),
        );
        let seen = up.next().expect("upstream called");
        assert!(seen.header("accept-encoding").is_none());
    }

    // R07 — chunked JSON (no content-length) is still buffered and masked
    #[test]
    fn r07_chunked_response_is_masked() {
        let b = mcp_result(&json!([{"iban": IBAN}])).to_string();
        let up = Rc::new(TraceBackend::new(
            UnitHttpResponse::new(200)
                .with_header("content-type", "application/json")
                .with_body(b),
        ));
        let (mut t, _m) = tester(base_cfg(json!({})), up, Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
    }

    // R08 — masked tool: the client's Accept is kept (MCP servers may 406 a JSON-only Accept);
    // the SSE answer is masked in place, never streamed unmasked. forceJsonResponses still rewrites.
    #[test]
    fn r08_masked_tool_never_streams_unmasked() {
        let sse = format!("event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{IBAN}\"}}]}}}}\n\n");
        let up = Rc::new(TraceBackend::new(
            UnitHttpResponse::new(200)
                .with_header("content-type", "text/event-stream")
                .with_body(sse),
        ));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(
            call("get_customer", json!({"id":"1"}))
                .with_header("accept", "application/json, text/event-stream"),
        );
        assert_eq!(
            up.next().unwrap().header("accept"),
            Some("application/json, text/event-stream")
        );
        let out = String::from_utf8_lossy(r.body()).to_string();
        assert!(!out.contains(IBAN), "unmasked stream must not pass");
        assert!(
            out.starts_with("event: message\ndata: ") && out.contains(crate::mask::WITHHELD),
            "SSE answer is masked in place: {out}"
        );
        let (mut t2, _m2) = tester(
            base_cfg(json!({"forceJsonResponses": true})),
            Rc::clone(&up),
            Scenario::default(),
        );
        t2.request(
            call("get_customer", json!({"id":"1"}))
                .with_header("accept", "application/json, text/event-stream"),
        );
        assert_eq!(
            up.next().unwrap().header("accept"),
            Some("application/json"),
            "opt-in rewrite"
        );
    }

    // R09 — tool-name case variant still hits the mapping
    #[test]
    fn r09_case_variant_tool_name() {
        let up = upstream(&mcp_result(&json!([{"iban": IBAN}])));
        let (mut t, _m) = tester(base_cfg(json!({})), up, Scenario::default());
        let r = t.request(call("GET_Customer", json!({"id":"1"})));
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
    }

    // R10 — duplicate JSON keys (parser differential) are rejected before the upstream
    #[test]
    fn r10_duplicate_keys_rejected() {
        let up = upstream(&json!({}));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(mcp_raw(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_customer","name":"search_docs","arguments":{}}}"#));
        assert_eq!(r.status_code(), 400);
        assert!(up.next().is_none());
        assert_eq!(m.rec.borrow().process.len(), 0);
    }

    // R11 — JSON-RPC batches are rejected (they would hide tools/call from inspection)
    #[test]
    fn r11_batch_rejected() {
        let up = upstream(&json!({}));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(mcp_raw(r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_customer","arguments":{}}}]"#));
        assert_eq!(r.status_code(), 400);
        assert!(up.next().is_none());
        assert_eq!(body(&r)["error"]["data"]["reason"], "batch-not-supported");
    }

    // R12 — masked tool returning non-JSON is blocked, not passed through unmasked
    #[test]
    fn r12_masked_tool_invalid_json_blocked() {
        let up = Rc::new(TraceBackend::new(
            UnitHttpResponse::new(200)
                .with_header("content-type", "application/json")
                .with_body(format!("{{not json {IBAN}")),
        ));
        let (mut t, _m) = tester(base_cfg(json!({})), up, Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
    }

    // R13 — malformed JSON with a JSON content-type is rejected (no blind pass-through)
    #[test]
    fn r13_malformed_json_rejected() {
        let up = upstream(&json!({}));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(mcp_raw(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"q":"IBAN"}"#));
        assert_eq!(r.status_code(), 400);
        assert!(up.next().is_none());
    }

    // R14 — injection-looking tool arguments are passed to Purview as data (JSON-escaped), never interpolated
    #[test]
    fn r14_injection_strings_are_data() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(base_cfg(json!({})), up, Scenario::default());
        let evil = "\"},\"policyActions\":[],\"x\":{\"";
        t.request(call("search_docs", json!({"q": evil})));
        let rec = m.rec.borrow();
        assert_eq!(
            rec.process[0]["contentToProcess"]["contentEntries"][0]["content"]["data"],
            format!("q: {evil}")
        );
        assert!(rec.process_paths[0].ends_with("/processContent"));
    }

    // L29 — evaluateOffline + restrictAccess in the scope: blocked immediately
    #[test]
    fn l29_offline_restrict_blocks() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            scopes: json!({"value":[{"activities":"uploadText","executionMode":"evaluateOffline",
            "locations":[{"value":"app-1"}],"policyActions":[{"@odata.type":"#microsoft.graph.restrictAccessAction","action":"restrictAccess","restrictionAction":"block"}]}]}),
            ..Default::default()
        };
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-dlp"
        );
        assert!(up.next().is_none());
        assert_eq!(m.rec.borrow().process.len(), 1, "still reported to Purview");
    }

    // L30 — evaluateOffline without restriction: forwarded even if processContent says block
    #[test]
    fn l30_offline_never_blocks_on_verdict() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            scopes: json!({"value":[{"activities":"uploadText","executionMode":"evaluateOffline","locations":[{"value":"app-1"}],"policyActions":[]}]}),
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(
            base_cfg(json!({"inspectResponses":false})),
            Rc::clone(&up),
            scen,
        );
        t.request(call("search_docs", json!({"q":"x"})));
        assert!(up.next().is_some());
    }

    // L31 — Entra Agent ID metadata is attached when configured
    #[test]
    fn l31_agent_metadata() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(
            base_cfg(
                json!({"agentBlueprintId":"bp-42","agentInstanceId":"ag-7","inspectResponses":false}),
            ),
            up,
            Scenario::default(),
        );
        t.request(call("search_docs", json!({"q":"x"})));
        let a = &m.rec.borrow().process[0]["contentToProcess"]["contentEntries"][0]["agents"][0];
        assert_eq!(a["blueprintId"], "bp-42");
        assert_eq!(a["identifier"], "ag-7");
    }

    // L32 — masked tool returning free text: withheld by default, allowed when configured
    #[test]
    fn l32_unstructured_text_withheld() {
        let up = || {
            Rc::new(TraceBackend::new(json_resp(
                200,
                &json!({"jsonrpc":"2.0","id":42,"result":{"content":[{"type":"text","text":format!("Customer IBAN is {IBAN}")}]}}),
            )))
        };
        let (mut t, _m) = tester(base_cfg(json!({})), up(), Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
        assert_eq!(
            body(&r)["result"]["content"][0]["text"],
            crate::mask::WITHHELD
        );
        let (mut t2, _m2) = tester(
            base_cfg(json!({"unstructuredText":"allow"})),
            up(),
            Scenario::default(),
        );
        let r2 = t2.request(call("get_customer", json!({"id":"1"})));
        assert!(String::from_utf8_lossy(r2.body()).contains(IBAN));
    }

    // L33 — service base path is preserved (Graph behind a proxy / mock with path prefix)
    #[test]
    fn l33_service_base_path_prefixed() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(
            base_cfg(json!({"graphService":"http://graph.mock/proxy/ms/"})),
            Rc::clone(&up),
            Scenario::default(),
        );
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(r.status_code(), 200);
        let rec = m.rec.borrow();
        assert!(
            rec.process_paths[0].starts_with(&format!("/proxy/ms/v1.0/users/{OID}/")),
            "{}",
            rec.process_paths[0]
        );
    }

    // R15 — UTF-8 BOM + text/plain: unparseable for the policy, parseable for lenient upstreams
    #[test]
    fn r15_bom_body_rejected() {
        let up = upstream(&json!({}));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let mut b = b"\xef\xbb\xbf".to_vec();
        b.extend(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_payment","arguments":{"iban":IBAN}}}).to_string().into_bytes());
        let r = t.request(
            UnitHttpRequest::post()
                .with_path("/mcp")
                .with_header("content-type", "text/plain")
                .with_body(b)
                .with_authentication_data(auth(json!({"oid": OID}))),
        );
        assert_eq!(r.status_code(), 400);
        assert!(up.next().is_none());
    }

    // R16 — compressed request body is rejected
    #[test]
    fn r16_encoded_request_rejected() {
        let up = upstream(&json!({}));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let r = t.request(
            UnitHttpRequest::post()
                .with_path("/mcp")
                .with_header("content-type", "application/octet-stream")
                .with_header("content-encoding", "gzip")
                .with_body(vec![0x1f, 0x8b, 8, 0, 1, 2, 3]),
        );
        assert_eq!(r.status_code(), 400);
        assert!(up.next().is_none());
    }

    // R17 — masked tool: free text in a JSON-RPC error is withheld, error.data masked
    #[test]
    fn r17_rpc_error_message_withheld() {
        let up = Rc::new(TraceBackend::new(json_resp(
            200,
            &json!({"jsonrpc":"2.0","id":42,"error":{"code":-32000,"message":format!("lookup failed for {IBAN}"),"data":{"iban":IBAN}}}),
        )));
        let (mut t, _m) = tester(base_cfg(json!({})), up, Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
        assert_eq!(body(&r)["error"]["message"], crate::mask::WITHHELD_ERROR);
        assert_eq!(body(&r)["error"]["code"], -32000);
    }

    // R18 — strict mode (auto with Data Map): a value under an unknown key is nulled; known
    //        unclassified columns survive; 'allow' keeps the old behaviour
    #[test]
    fn r18_unmapped_fields_strict() {
        let rows = json!([{"acct": IBAN, "region": "CH"}]);
        let atlas = json!({"entity":{"typeName":"azure_sql_table","attributes":{"qualifiedName":"q"}},"referredEntities":{
            "c1":{"typeName":"azure_sql_column","attributes":{"name":"iban"},"classifications":[{"typeName":"MICROSOFT.FINANCIAL.EU.IBAN"}]},
            "c2":{"typeName":"azure_sql_column","attributes":{"name":"region"},"classifications":[]}}});
        let (mut t, _m) = tester(
            base_cfg(json!({})),
            upstream(&mcp_result(&rows)),
            Scenario {
                atlas: atlas.clone(),
                ..Default::default()
            },
        );
        let r = t.request(call("get_customer", json!({"id":"1"})));
        let txt = String::from_utf8_lossy(r.body()).to_string();
        assert!(!txt.contains(IBAN), "{txt}");
        assert!(txt.contains("CH"), "known column kept: {txt}");
        let (mut t2, _m2) = tester(
            base_cfg(json!({"unmappedFields":"allow"})),
            upstream(&mcp_result(&rows)),
            Scenario {
                atlas,
                ..Default::default()
            },
        );
        let r2 = t2.request(call("get_customer", json!({"id":"1"})));
        assert!(
            String::from_utf8_lossy(r2.body()).contains(IBAN),
            "allow = classified columns only"
        );
    }

    // R19 — +json media types are inspected (DLP), not waved through as non-JSON
    #[test]
    fn r19_plus_json_inspected() {
        let b = mcp_result(&json!({"memo":"x"})).to_string();
        let up = Rc::new(TraceBackend::new(
            UnitHttpResponse::new(200)
                .with_header("content-type", "application/problem+json")
                .with_body(b),
        ));
        let scen = Scenario {
            process_download: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), up, scen);
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-dlp"
        );
    }

    // R20 — SSE answer of an unmasked tool goes through response DLP
    #[test]
    fn r20_sse_dlp_block() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"memo\"}]}}\n\n";
        let up = Rc::new(TraceBackend::new(
            UnitHttpResponse::new(200)
                .with_header("content-type", "text/event-stream")
                .with_body(sse),
        ));
        let scen = Scenario {
            process_download: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), up, scen);
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-dlp"
        );
    }

    // R21 — padding past maxInspectBytes is blocked by default (oversizeContent=block)
    #[test]
    fn r21_padding_blocked_by_default() {
        let up = upstream(&json!({}));
        let (mut t, m) = tester(
            base_cfg(json!({"maxInspectBytes":1024})),
            Rc::clone(&up),
            Scenario::default(),
        );
        let r = t.request(call(
            "search_docs",
            json!({"q": format!("{} {IBAN}", "a".repeat(5000))}),
        ));
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "content-too-large"
        );
        assert!(up.next().is_none());
        assert_eq!(m.rec.borrow().process.len(), 0);
    }

    // ---- Graph v1.0 contract (CSDL $metadata + Microsoft Agent Framework reference client) ----

    // C01 — contentActivities posts a contentActivity entity: contentMetadata (not contentToProcess),
    // userId, scopeIdentifier (= compute ETag without quotes), id; no content
    #[test]
    fn c01_content_activities_contract() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            scopes: json!({"value":[]}),
            ..Default::default()
        };
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        t.request(call("search_docs", json!({"q":"secret x"})));
        let rec = m.rec.borrow();
        assert_eq!(rec.activities.len(), 2);
        let a = &rec.activities[0];
        assert!(
            a.get("contentToProcess").is_none(),
            "wrapper must be contentMetadata"
        );
        assert_eq!(
            a["userId"], "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "authenticated oid, same as the URL user"
        );
        assert_eq!(a["scopeIdentifier"], "scope-1");
        assert!(a["id"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(
            a["contentMetadata"]["activityMetadata"]["activity"],
            "uploadText"
        );
        assert!(a["contentMetadata"]["contentEntries"][0]
            .get("content")
            .is_none());
        assert_eq!(
            rec.activities[1]["contentMetadata"]["activityMetadata"]["activity"],
            "downloadText"
        );
    }

    // C02 — processContent carries If-None-Match (unquoted ETag) and Prefer: evaluateInline for inline scopes
    #[test]
    fn c02_process_content_headers_inline() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        t.request(call("search_docs", json!({"q":"x"})));
        let rec = m.rec.borrow();
        assert_eq!(rec.process_hdrs.len(), 2);
        for (inm, prefer) in &rec.process_hdrs {
            assert_eq!(inm.as_deref(), Some("scope-1"));
            assert_eq!(prefer.as_deref(), Some("evaluateInline"));
        }
    }

    // C03 — evaluateOffline scope: no Prefer header, verdict reported but not enforced
    #[test]
    fn c03_offline_scope_no_prefer_not_enforced() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let scen = Scenario {
            scopes: json!({"value":[{"activities":"uploadText,downloadText","executionMode":"evaluateOffline","locations":[{"value":"app-1"}],"policyActions":[]}]}),
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        t.request(call("search_docs", json!({"q":"x"})));
        assert!(
            up.next().is_some(),
            "offline evaluation never blocks inline"
        );
        assert!(m.rec.borrow().process_hdrs.iter().all(|(_, p)| p.is_none()));
    }

    // C04 — unknown (evolvable) executionMode fails closed to inline
    #[test]
    fn c04_unknown_execution_mode_is_inline() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            scopes: json!({"value":[{"activities":"uploadText,downloadText","executionMode":"unknownFutureValue","locations":[{"value":"app-1"}]}]}),
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert!(up.next().is_none());
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-dlp"
        );
    }

    // C05 — dlpAction blockAccess blocks; restrictAccess+warn/audit does not
    #[test]
    fn c05_block_access_action() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            process_upload: json!({"policyActions":[{"@odata.type":"#microsoft.graph.dlpActionInfo","action":"blockAccess"}],"processingErrors":[],"protectionScopeState":"notModified"}),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert!(up.next().is_none());
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-dlp"
        );
        for ra in ["warn", "audit"] {
            let up = upstream(&mcp_result(&json!({"ok":1})));
            let scen = Scenario {
                process_upload: json!({"policyActions":[{"@odata.type":"#microsoft.graph.restrictAccessAction","action":"restrictAccess","restrictionAction":ra}],"processingErrors":[],"protectionScopeState":"notModified"}),
                ..Default::default()
            };
            let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
            t.request(call("search_docs", json!({"q":"x"})));
            assert!(up.next().is_some(), "{ra} must not block");
        }
    }

    // C06 — HTTP 402 (pay-as-you-go billing not enabled): fail closed with an explicit evidence detail
    #[test]
    fn c06_payment_required_is_explicit() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            process_status: 402,
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert!(up.next().is_none());
        assert_eq!(
            body(&r)["result"]["_meta"]["purview-data-guard"]["reason"],
            "purview-unavailable"
        );
        assert!(t
            .logs()
            .iter()
            .any(|l| l.contains("HTTP 402 payment required")));
    }

    // Dumps the policy's real outbound Graph bodies for the CSDL contract check
    // (playground/contract/graph_contract.py). Run: PDG_DUMP=path cargo test dump_contract -- --ignored
    #[test]
    #[ignore]
    fn dump_contract_payloads() {
        let out =
            std::env::var("PDG_DUMP").unwrap_or_else(|_| "target/contract-payloads.json".into());
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let cfg = base_cfg(
            json!({"agentBlueprintId":"11111111-2222-3333-4444-555555555555","agentInstanceId":"66666666-7777-8888-9999-000000000000"}),
        );
        let (mut t, m) = tester(cfg.clone(), Rc::clone(&up), Scenario::default());
        t.request(call("search_docs", json!({"q":"x"})));
        let up2 = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t2, m2) = tester(
            cfg,
            Rc::clone(&up2),
            Scenario {
                scopes: json!({"value":[]}),
                ..Default::default()
            },
        );
        t2.request(call("search_docs", json!({"q":"x"})));
        let dump = json!({
            "compute": [serde_json::from_str::<Value>(&crate::purview::scopes_body("app-1")).unwrap()],
            "processContent": m.rec.borrow().process.clone(),
            "contentActivities": m2.rec.borrow().activities.clone(),
        });
        std::fs::write(&out, serde_json::to_string_pretty(&dump).unwrap()).unwrap();
    }

    // ---------------- 2026-12-10: Tommaso review checklist (Rule 3) ----------------

    // T2a — binary REST upload: headers-only path, no Purview call, forwarded untouched
    #[test]
    fn t2a_binary_upload_not_buffered_no_purview_call() {
        let up = upstream(&json!({"ok":true}));
        let (mut t, m) = tester(
            base_cfg(json!({"assetMappings":[]})),
            Rc::clone(&up),
            Scenario::default(),
        );
        let req = UnitHttpRequest::post()
            .with_path("/files/upload")
            .with_header("content-type", "multipart/form-data; boundary=xyz")
            .with_body(b"--xyz\r\nContent-Disposition: form-data; name=f\r\n\r\nCH9300762011623852957\r\n--xyz--".to_vec())
            .with_authentication_data(auth(json!({"oid": OID})));
        let r = t.request(req);
        assert_eq!(r.status_code(), 200);
        assert!(up.next().is_some(), "binary REST upload must be forwarded");
        let rec = m.rec.borrow();
        assert_eq!(
            rec.process.len(),
            0,
            "no processContent for a body that was never buffered"
        );
    }

    // T2b — binary body on an MCP route: uninspectable, rejected without buffering (415)
    #[test]
    fn t2b_binary_body_on_mcp_rejected() {
        let up = upstream(&json!({}));
        let (mut t, m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let req = UnitHttpRequest::post()
            .with_path("/mcp")
            .with_header("content-type", "application/octet-stream")
            .with_header("mcp-protocol-version", "2025-06-18")
            .with_body(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_payment","arguments":{"iban":IBAN}}}).to_string())
            .with_authentication_data(auth(json!({"oid": OID})));
        let r = t.request(req);
        assert_eq!(r.status_code(), 415);
        assert!(up.next().is_none(), "upstream must NOT be called");
        assert_eq!(m.rec.borrow().scopes, 0);
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN));
    }

    // T2b' — same with protocol auto and no MCP headers: the /mcp path still counts as MCP
    #[test]
    fn t2b2_binary_body_on_mcp_path_without_headers_rejected() {
        let up = upstream(&json!({}));
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), Scenario::default());
        let req = UnitHttpRequest::post()
            .with_path("/api/mcp/")
            .with_header("content-type", "application/x-protobuf")
            .with_body(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\"}".to_vec())
            .with_authentication_data(auth(json!({"oid": OID})));
        let r = t.request(req);
        assert_eq!(r.status_code(), 415);
        assert!(up.next().is_none());
    }

    // T2c — the body gate decision table
    #[test]
    fn t2c_body_gate_classification() {
        use crate::{classify_body, BodyGate};
        assert_eq!(
            classify_body(Some("application/json"), Some(10), 1024, true),
            BodyGate::Buffer
        );
        assert_eq!(
            classify_body(
                Some("application/vnd.api+json; charset=utf-8"),
                None,
                1024,
                true
            ),
            BodyGate::Buffer
        );
        assert_eq!(
            classify_body(Some("text/plain"), Some(10), 1024, true),
            BodyGate::Buffer,
            "JSON under text/plain stays inspected (A18)"
        );
        assert_eq!(
            classify_body(None, Some(10), 1024, true),
            BodyGate::Buffer,
            "a missing content-type cannot skip inspection"
        );
        assert_eq!(
            classify_body(
                Some("multipart/form-data; boundary=x"),
                Some(10),
                1024,
                true
            ),
            BodyGate::NonJson
        );
        assert_eq!(
            classify_body(Some("application/octet-stream"), None, 1024, true),
            BodyGate::NonJson
        );
        assert_eq!(
            classify_body(Some("image/png"), Some(5_000_000), 1024, true),
            BodyGate::NonJson
        );
        assert_eq!(
            classify_body(Some("application/json"), Some(5_000), 1024, true),
            BodyGate::TooLarge
        );
        assert_eq!(
            classify_body(Some("application/json"), Some(5_000), 1024, false),
            BodyGate::Buffer,
            "truncate mode still buffers"
        );
    }

    // T3a — A2A v0.3 tasks/* without an a2a-version header is detected by method
    #[test]
    fn t3a_a2a_v03_detected_by_method_without_header() {
        use crate::proto::{detect, Proto, ReqInfo};
        for m in [
            "message/send",
            "message/stream",
            "tasks/get",
            "tasks/cancel",
            "agent/getAuthenticatedExtendedCard",
        ] {
            let b = json!({"jsonrpc":"2.0","id":1,"method":m,"params":{}});
            let info = ReqInfo {
                path: "/",
                mcp_header: false,
                a2a_header: false,
                body: Some(&b),
            };
            assert_eq!(detect("auto", &info), Proto::A2a, "{m}");
        }
    }

    // T3b — A2A v1.0 PascalCase methods are detected; SendMessage is blocked as JSON-RPC error
    #[test]
    fn t3b_a2a_v10_detected_and_blocked() {
        use crate::proto::{detect, Proto, ReqInfo};
        for m in [
            "SendMessage",
            "SendStreamingMessage",
            "GetTask",
            "ListTasks",
            "CancelTask",
            "SubscribeToTask",
            "GetExtendedAgentCard",
        ] {
            let b = json!({"jsonrpc":"2.0","id":1,"method":m,"params":{}});
            let info = ReqInfo {
                path: "/",
                mcp_header: false,
                a2a_header: false,
                body: Some(&b),
            };
            assert_eq!(detect("auto", &info), Proto::A2a, "{m}");
        }
        let up = upstream(&json!({}));
        let scen = Scenario {
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(base_cfg(json!({})), Rc::clone(&up), scen);
        let req = UnitHttpRequest::post()
            .with_path("/")
            .with_header("content-type", "application/json")
            .with_body(json!({"jsonrpc":"2.0","id":"v1","method":"SendMessage","params":{"message":{"role":"ROLE_USER","messageId":"m1","parts":[{"text":format!("IBAN {IBAN}")}]}}}).to_string())
            .with_authentication_data(auth(json!({"oid": OID})));
        let r = t.request(req);
        let b = body(&r);
        assert_eq!(b["id"], "v1");
        assert_eq!(b["error"]["code"], -32010);
        assert!(up.next().is_none());
    }

    // T8 — cacheStore=remote without Shared Storage: remote errors count as a miss, nothing breaks,
    // and the per-replica L1 cache still serves repeat calls
    #[test]
    fn t8_remote_cache_without_shared_storage_is_safe() {
        let up = upstream(&mcp_result(&json!({"ok":1})));
        let (mut t, m) = tester(
            base_cfg(json!({"inspectResponses":false,"assetMappings":[],"cacheStore":"remote"})),
            Rc::clone(&up),
            Scenario::default(),
        );
        for _ in 0..3 {
            let r = t.request(call("search_docs", json!({"q":"x"})));
            assert_eq!(r.status_code(), 200);
        }
        let rec = m.rec.borrow();
        assert_eq!(rec.scopes, 1, "L1 still caches the scope");
        assert_eq!(rec.process.len(), 3);
    }

    // T8b — cacheStore=remote still blocks (a storage error never weakens enforcement)
    #[test]
    fn t8b_remote_cache_still_blocks() {
        let up = upstream(&json!({}));
        let scen = Scenario {
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(
            base_cfg(json!({"cacheStore":"remote"})),
            Rc::clone(&up),
            scen,
        );
        let r = t.request(call("send_payment", json!({"iban": IBAN})));
        assert_eq!(body(&r)["result"]["isError"], true);
        assert!(up.next().is_none());
    }

    // T1 — Policy Violations only on real enforcement: allowed, masked and audit-mode calls raise none
    #[test]
    fn t1_violation_only_on_block() {
        let ok =
            json!({"jsonrpc":"2.0","id":42,"result":{"content":[{"type":"text","text":"fine"}]}});
        let (mut t, _m) = tester(base_cfg(json!({})), upstream(&ok), Scenario::default());
        let r = t.request(call("search_docs", json!({"q": "x"})));
        assert_eq!(r.status_code(), 200);
        assert!(
            r.violation().is_none(),
            "allowed call must not raise a violation"
        );

        let rows = json!({"jsonrpc":"2.0","id":42,"result":{"content":[{"type":"text","text":format!("[{{\"iban\":\"{IBAN}\",\"region\":\"CH\"}}]")}]}});
        let (mut t, _m) = tester(base_cfg(json!({})), upstream(&rows), Scenario::default());
        let r = t.request(call("get_customer", json!({"id": "1"})));
        assert!(!String::from_utf8_lossy(r.body()).contains(IBAN), "masked");
        assert!(
            r.violation().is_none(),
            "masked call must not raise a violation"
        );

        let scen = Scenario {
            process_upload: deny(),
            ..Default::default()
        };
        let (mut t, _m) = tester(
            base_cfg(json!({"mode": "audit"})),
            upstream(&ok),
            scen.clone(),
        );
        let r = t.request(call("send_payment", json!({"iban": IBAN})));
        assert!(
            r.violation().is_none(),
            "audit mode (would-block) must not raise a violation"
        );

        let (mut t, _m) = tester(base_cfg(json!({})), upstream(&ok), scen);
        let r = t.request(call("send_payment", json!({"iban": IBAN})));
        assert_eq!(body(&r)["result"]["isError"], true);
        assert!(
            r.violation().is_some(),
            "a real block raises exactly the violation"
        );
    }

    // ---- 1.0.1: defaultClassifiedAction (F8) and loud configuration errors (X4) ----

    const CFG_ERR: &str = "x-p4a-config-error";

    /// Atlas answer with a classification type no mask rule covers (a new Purview type).
    fn health_atlas() -> Value {
        json!({"entity":{"typeName":"azure_sql_table","attributes":{"qualifiedName":"mssql://db/dbo/customers"}},"referredEntities":{
            "c1":{"typeName":"azure_sql_column","attributes":{"name":"iban"},"classifications":[{"typeName":"MICROSOFT.FINANCIAL.EU.IBAN"}]},
            "c2":{"typeName":"azure_sql_column","attributes":{"name":"diagnosis"},"classifications":[{"typeName":"MICROSOFT.HEALTH.DIAGNOSIS"}]},
            "c3":{"typeName":"azure_sql_column","attributes":{"name":"region"},"classifications":[]}}})
    }

    fn masked_text(cfg_extra: Value) -> String {
        let rows = json!([{"iban": IBAN, "diagnosis": "F32.1 depressive episode", "region": "CH"}]);
        let (mut t, _m) = tester(
            base_cfg(cfg_extra),
            upstream(&mcp_result(&rows)),
            Scenario {
                atlas: health_atlas(),
                ..Default::default()
            },
        );
        let r = t.request(call("get_customer", json!({"id":"1"})));
        String::from_utf8_lossy(r.body()).to_string()
    }

    // t50 - F8: an unknown classification (HEALTH.*) is masked by default (redact)
    #[test]
    fn t50_unmatched_classification_redacted_by_default() {
        let txt = masked_text(json!({}));
        assert!(!txt.contains("depressive"), "{txt}");
        assert!(txt.contains("REDACTED"), "{txt}");
        assert!(txt.contains("CH"), "unclassified column untouched: {txt}");
    }

    // t51 - 'allow' keeps the 1.0.0 behaviour (pass through), the explicit opt-out
    #[test]
    fn t51_allow_keeps_1_0_0_behaviour() {
        let txt = masked_text(json!({"defaultClassifiedAction": "allow"}));
        assert!(txt.contains("depressive"), "{txt}");
        assert!(!txt.contains(IBAN), "ruled column still masked: {txt}");
    }

    // t52 - other default actions work and a matching rule still wins over the default
    #[test]
    fn t52_default_action_variants_and_rule_precedence() {
        let t = masked_text(json!({"defaultClassifiedAction": "null"}));
        assert!(t.contains("\\\"diagnosis\\\":null"), "{t}");
        // the IBAN rule (null) is not weakened by a weaker default
        let t = masked_text(json!({"defaultClassifiedAction": "last4"}));
        assert!(t.contains("\\\"iban\\\":null"), "{t}");
        assert!(!t.contains("depressive episode"), "{t}");
        // a rule for the new type wins over the default
        let t = masked_text(json!({
            "defaultClassifiedAction": "redact",
            "maskRules": [{"classification":"MICROSOFT.HEALTH.*","action":"remove"},
                          {"classification":"MICROSOFT.FINANCIAL.*","action":"null"}]
        }));
        assert!(!t.contains("diagnosis"), "removed: {t}");
    }

    // t53 - a catch-all rule and the default agree; strictest action wins for a multi-class column
    #[test]
    fn t53_strictest_wins_with_default() {
        use crate::mask::{resolve, Action, ColumnClasses, Rule};
        let mut cols = ColumnClasses::new();
        cols.insert("x".into(), vec!["KNOWN.A".into(), "NEW.UNKNOWN".into()]);
        let rules = vec![Rule {
            pattern: "KNOWN.A".into(),
            action: Action::Last4,
        }];
        // without a default the unknown class is ignored (1.0.0)
        assert_eq!(resolve(&cols, &rules, None)["x"].0, Action::Last4);
        // with 'redact' the stricter default wins over the weak rule
        assert_eq!(
            resolve(&cols, &rules, Some(&Action::Redact))["x"],
            (Action::Redact, "NEW.UNKNOWN".to_string())
        );
        // a weaker default never weakens a stricter rule
        let strict = vec![Rule {
            pattern: "KNOWN.A".into(),
            action: Action::Remove,
        }];
        assert_eq!(
            resolve(&cols, &strict, Some(&Action::Last4))["x"].0,
            Action::Remove
        );
    }

    // t54 - static classifications get the default too
    #[test]
    fn t54_static_source_uses_default() {
        let rows = json!([{"ssn": "756.1234.5678.97", "region": "CH"}]);
        let cfg = base_cfg(json!({
            "classificationSource": "static", "assetMappings": [],
            "staticClassifications": [{"tool":"get_customer","field":"ssn","classification":"CUSTOM.NEW_TYPE"}]
        }));
        let (mut t, _m) = tester(cfg, upstream(&mcp_result(&rows)), Scenario::default());
        let r = t.request(call("get_customer", json!({"id":"1"})));
        let txt = String::from_utf8_lossy(r.body()).to_string();
        assert!(!txt.contains("756.1234"), "{txt}");
    }

    // t55 - invalid default value: reported, redact is used
    #[test]
    fn t55_invalid_default_reported_and_redact() {
        let rows = json!([{"iban": IBAN, "diagnosis": "F32.1 depressive episode", "region": "CH"}]);
        let (mut t, _m) = tester(
            base_cfg(json!({"defaultClassifiedAction": "mask-it"})),
            upstream(&mcp_result(&rows)),
            Scenario {
                atlas: health_atlas(),
                ..Default::default()
            },
        );
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert_eq!(r.header(CFG_ERR), Some("defaultClassifiedAction"));
        assert!(!String::from_utf8_lossy(r.body()).contains("depressive"));
    }

    // t56 - fail-closed 503 on invalid config names the field in a header and one log line
    #[test]
    fn t56_invalid_config_503_header_and_log_line() {
        let up = upstream(&json!({}));
        let (mut t, _m) = tester(
            base_cfg(json!({"tenantId": "SECRET-NOT-A-GUID"})),
            Rc::clone(&up),
            Scenario::default(),
        );
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(r.status_code(), 503);
        assert_eq!(r.header(CFG_ERR), Some("tenantId"));
        assert!(up.next().is_none());
        let logs = t.logs();
        assert!(
            logs.iter().any(|l| l.contains("config_invalid")
                && l.contains("tenantId")
                && l.contains("fail-closed")),
            "{logs:?}"
        );
        assert!(
            !logs.iter().any(|l| l.contains("SECRET-NOT-A-GUID")),
            "the configured value must never be logged"
        );
        assert!(!String::from_utf8_lossy(r.body()).contains("tenantId"));
    }

    // t57 - bad mask rule action / empty classification: field names the rule index
    #[test]
    fn t57_bad_mask_rule_names_index() {
        let (mut t, _m) = tester(
            base_cfg(json!({"maskRules": [
                {"classification":"A.*","action":"redact"},
                {"classification":"B.*","action":"scramble"}]})),
            upstream(&json!({})),
            Scenario::default(),
        );
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(r.status_code(), 503);
        assert_eq!(r.header(CFG_ERR), Some("maskRules[1].action"));
        let (mut t, _m) = tester(
            base_cfg(json!({"maskRules": [{"classification":" ","action":"redact"}]})),
            upstream(&json!({})),
            Scenario::default(),
        );
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(r.header(CFG_ERR), Some("maskRules[0].classification"));
    }

    // t58 - graphApiVersion beta is no longer accepted (GA only)
    #[test]
    fn t58_graph_beta_rejected() {
        let (mut t, _m) = tester(
            base_cfg(json!({"graphApiVersion": "beta"})),
            upstream(&json!({})),
            Scenario::default(),
        );
        let r = t.request(call("search_docs", json!({"q":"x"})));
        assert_eq!(r.status_code(), 503);
        assert_eq!(r.header(CFG_ERR), Some("graphApiVersion"));
    }

    // t59 - out-of-range / out-of-enum values: running, normalised, header on forwarded responses
    #[test]
    fn t59_normalised_values_reported_on_responses() {
        let up = upstream(&json!({"jsonrpc":"2.0","id":42,"result":{"tools":[]}}));
        let (mut t, _m) = tester(
            base_cfg(
                json!({"timeoutMs": 5, "failureMode": "maybe", "protocol": "soap",
                            "maxInspectBytes": 1, "mode": "enforcee"}),
            ),
            Rc::clone(&up),
            Scenario::default(),
        );
        let list = UnitHttpRequest::post()
            .with_path("/mcp")
            .with_header("content-type", "application/json")
            .with_header("mcp-protocol-version", "2025-06-18")
            .with_body(json!({"jsonrpc":"2.0","id":42,"method":"tools/list"}).to_string())
            .with_authentication_data(auth(json!({"oid": OID})));
        let r = t.request(list);
        assert_eq!(r.status_code(), 200);
        let h = r.header(CFG_ERR).expect("header on a forwarded response");
        for f in [
            "timeoutMs",
            "failureMode",
            "protocol",
            "maxInspectBytes",
            "mode",
        ] {
            assert!(h.split(',').any(|x| x == f), "{f} missing in {h}");
        }
        assert!(t
            .logs()
            .iter()
            .any(|l| l.contains("config_invalid") && l.contains("normalised")));
        // unknown enum values fall back to the safe default (enforce, closed)
        let (mut t2, _m2) = tester(
            base_cfg(json!({"mode": "enforcee", "failureMode": "maybe"})),
            upstream(&json!({})),
            Scenario {
                scopes_status: 500,
                ..Default::default()
            },
        );
        let r2 = t2.request(call("search_docs", json!({"q":"x"})));
        assert_ne!(r2.status_code(), 0);
        assert_eq!(body(&r2)["result"]["isError"], true, "fail closed");
    }

    // t60 - a valid configuration never carries the header; empty optional strings are defaults
    #[test]
    fn t60_valid_config_has_no_header() {
        let up = upstream(&mcp_result(&json!([{"region":"CH"}])));
        let (mut t, _m) = tester(
            base_cfg(json!({"fallbackUserId": "", "defaultClassifiedAction": "", "protocol": ""})),
            up,
            Scenario::default(),
        );
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(r.header(CFG_ERR).is_none());
    }

    // t61 - issue helpers
    #[test]
    fn t61_issue_helpers() {
        use crate::{config_issue_line, issue_fields, ConfigIssue};
        let v = vec![
            ConfigIssue::new("a", "x"),
            ConfigIssue::new("b", "y"),
            ConfigIssue::new("a", "z"),
        ];
        assert_eq!(issue_fields(&v), "a,b");
        let l = config_issue_line(&v, "normalised");
        assert!(l.contains("config_invalid") && l.contains("normalised"));
    }

    // t62 - empty list fields are meaningful (no masking / no bypass), not replaced by a default
    #[test]
    fn t62_empty_lists_stay_empty() {
        let rows = json!([{"iban": IBAN}]);
        let (mut t, _m) = tester(
            base_cfg(
                json!({"maskRules": [], "exemptClientIds": [], "defaultClassifiedAction": "allow"}),
            ),
            upstream(&mcp_result(&rows)),
            Scenario::default(),
        );
        let r = t.request(call("get_customer", json!({"id":"1"})));
        assert!(
            String::from_utf8_lossy(r.body()).contains(IBAN),
            "no rules + allow = no masking"
        );
        assert!(r.header(CFG_ERR).is_none());
    }

    #[test]
    fn config_parse_error_never_echoes_config_values() {
        const CANARY: &str = "CANARY-SECRET-7f3a";
        // A string where a number is expected: serde_json's Display quotes the value.
        let cfg = format!("{{\n  \"clientSecret\": \"{CANARY}\",\n  \"classificationCacheTtlSeconds\": \"{CANARY}\"\n}}");
        let err = serde_json::from_slice::<crate::generated::config::Config>(cfg.as_bytes())
            .expect_err("a string in a numeric field must not parse");
        // Sanity: the raw serde_json text really does echo the value, so this test is meaningful.
        assert!(
            err.to_string().contains(CANARY),
            "premise: Display echoes the value"
        );
        let msg = crate::config_parse_error(&err);
        assert!(
            !msg.contains(CANARY),
            "secret leaked into error text: {msg}"
        );
        assert!(!msg.contains("clientSecret"), "{msg}");
        assert!(
            msg.contains("line 3 column"),
            "position info missing: {msg}"
        );
        assert!(msg.contains("wrong type"), "category missing: {msg}");
        // Syntax / EOF failures are redacted the same way.
        let bad = serde_json::from_slice::<crate::generated::config::Config>(
            format!("{{\"clientSecret\": \"{CANARY}\" \"x\"").as_bytes(),
        )
        .expect_err("syntax error");
        let msg = crate::config_parse_error(&bad);
        assert!(
            !msg.contains(CANARY) && msg.contains("syntax error at line 1"),
            "{msg}"
        );
    }
}
