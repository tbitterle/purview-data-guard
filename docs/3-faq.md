# FAQ and see also

**What if Purview adds a new classification type?**
With `defaultClassifiedAction: redact` (default from 1.0.1) any classified column that no `maskRules` entry matches is redacted, so a new type such as `MICROSOFT.HEALTH.*` fails safe. The classification is picked up from the Data Map within `classificationCacheTtlSeconds` (900 s default). Set `allow` to keep the 1.0.0 pass-through. See *Three layers* in the Configuration tab.

**What is live and what is static?**
DLP verdicts are live on every call (the protection-scope list is cached, 300 s). Column classifications are live but cached (900 s). Mappings, static classifications and mask rules only change when you edit the policy.

**Why does DLP block a whole result, but masking works per field?**
Purview's runtime API returns allow or block for the text it sees, never a field-level mask. Field masking is done by the gateway from the column classification and your rule. Masking runs first, so Purview evaluates what the agent will actually see.

**What does a bad configuration look like?**
Invalid: a generic 503, one `config_invalid` log line and `x-p4a-config-error: <field>`. Out of range or out of enum: the policy runs with the default or nearest limit and reports the field the same way. Values are never logged.

**Why don't I see every log line in Log Search?**
Log Search is a convenient view. On config reloads, forwarding on managed GW stopped twice in our tests and resumed after Apply changes. For audit, use Telemetry Exporter / SIEM; Policy Violations in Monitoring stayed reliable.

**Does Purview do the masking?**
No. Purview's runtime API (`processContent`) returns only policy actions (block = `blockAccess`, or `restrictAccess` with `restrictionAction: block`) or nothing. It doesn't return the matched sensitive types or their positions. The policy masks fields from column classifications (Purview Data Map or a static list) and lets Purview decide allow or block on what remains.

**Why mask before the DLP check on responses?**
So Purview evaluates exactly what the agent will receive, and so unnecessary sensitive data isn't sent to another service. Purview audit then reflects the masked result.

**What does the agent see when something is blocked?**
A protocol-native error with a generic message and a coarse reason (`purview-dlp`, `classified-data`, `identity-required`, `purview-unavailable`, `uninspectable`, `content-too-large`, `malformed-request`, `batch-not-supported`). It never echoes the content and never names the classification, so the error can't be used as a classification oracle.

**Does the data leave our boundary?**
Prompt and result text goes to Microsoft Graph (your Purview tenant) for evaluation. That is the point of the integration. When no protection scope applies, only metadata is sent (`contentActivities`). Check the Purview data residency of your tenant against your requirements. If text must not leave, use `mode: audit` with `inspectRequests: false` and rely on masking, or use an included PII detection policy instead.

**What about agents without a human user?**
Purview evaluates per user. Use `fallbackUserId` (the agent's Entra identity or a service account) so that DLP policies can target it. Otherwise `failureMode: closed` blocks unidentified calls.

**Can a caller pick someone else's identity?**
No. The `oid` comes from the authenticated principal. The bearer token payload is read only when an authentication policy has already run, and it must be a GUID. Headers are never used for identity.

**What can a caller do to evade inspection?**
These are handled:
- Duplicate JSON keys and JSON-RPC batches are rejected.
- Bodies the policy can't parse but a lenient upstream could (UTF-8 BOM, JSON under `text/plain`, `jsonrpc` in a malformed body) are rejected with 400.
- Compressed request bodies (`Content-Encoding`) are rejected.
- `Accept-Encoding` is removed. An SSE answer to a JSON-RPC call is parsed and masked or inspected per event; an SSE stream that can't be parsed is blocked for masked tools.
- Binary or oversize request bodies on MCP, A2A and LLM routes are rejected (415 / 413) without being buffered, so they can't smuggle content past the inspection.
- `+json` media types (`application/problem+json`, `application/vnd.*+json`) are inspected as JSON.
- Masked tools are also masked on 4xx/5xx bodies, and their JSON-RPC `error.message` text is withheld.
- Renamed or aliased columns are nulled (`unmappedFields: redact`).
- Tool names are matched case-insensitively. JSON-RPC bodies under unknown method names are still inspected.
- Padding past the inspected window is blocked (`oversizeContent: block`, the default).

Not handled:
- Encoded or obfuscated secrets inside free text (e.g. base64). Purview SITs won't match them. Combine with a semantic guardrail.
- Response keys that differ from the catalog's column names **when `unmappedFields: allow`** (the default with static classifications). Use `redact` and list every column, or rely on the DLP check on the result.
- Sensitive values split across several fields (e.g. `BLOCK` + `ME`). Whether that matches is up to Purview's classifiers.
- An upstream that sends a multi-valued `Content-Type` (e.g. `application/json, text/event-stream`). It is treated as non-JSON: masked tools fail closed; other tools follow `uninspectableResponses`.

**Latency and cost?**
Per governed call: up to 2 `processContent` calls, plus cached token, scope and classification lookups. Microsoft publishes no SLA or Purview-specific throttling limits, so load-test in your region. Purview PAYG meters each evaluated prompt and response. `auditWithoutScope` adds a metadata-only call when no scope applies.

**Purview Data Map is being retired. Is this policy obsolete?**
No. The DLP path (`protectionScopes` / `processContent` / `contentActivities`) is GA and actively developed. Only the optional catalog lookup is affected: Microsoft announced end of support for Purview Data Governance on 2027-11-12. Switch to `classificationSource: static`. Adapters for other catalogs (e.g. Informatica CDGC) are planned, not implemented.

**How many Policy Violation events does it raise?**
One per block, and only for blocks: DLP block, classified-data block, fail-closed error, uninspectable or oversize body, malformed request. Allowed, masked, audit-mode and no-scope calls raise none, so the violation count in Anypoint Monitoring equals the number of blocks. There is no option to raise violations on forwarded calls.

**What happens with several gateway replicas?**
By default each replica caches tokens, protection scopes and classifications in memory. That is safe (`processContent` is never cached) but multiplies the `compute` and Data Map calls. Set `cacheStore: remote` to share scopes and classifications through Shared Storage (Redis). Tokens stay local. A Redis error is treated as a cache miss. The minimum runtime is Omni/Flex Gateway 1.12.1.

**Has it been tested against a live Purview tenant?**
Not yet, and we say so on purpose. Verified so far:
- Every outbound body against the public Graph v1.0 CSDL (contract check plus mutation self-test).
- Unit tests in the PDK test harness.
- End to end on a managed Omni Gateway (1.14.4) and in Local Mode, with A2D mocks as MCP server, A2A v0.3 and v1.0 agents and LLM, and an A2D mock of the Entra, Graph and Purview endpoints (DLP verdicts, throttling, errors, timeouts).

Still open: real Purview verdicts, latency and throttling, weak ETags and how DSPM for AI shows gateway traffic. A Microsoft 365 E5 developer tenant is needed for that. Run your own pilot in `mode: audit` first (Examples tab).

**Is this a MuleSoft or Microsoft product?**
No. This is a community policy, not supported by MuleSoft or Microsoft. Issues go to the GitHub repository.

## See Also

**Related P4A policies**
- <a href="https://www.p4a.ai/dashboard/policies/bd429051-aa6f-4206-8041-d353bb52d4a6" target="_self">MCP Tool Response Field Masking</a>: static tool + JSON-path masking, no external service. Use it when the paths are fixed and there is no Purview.
- <a href="https://www.p4a.ai/dashboard/policies/35407fa9-1176-4ebd-8f52-46511984baf4" target="_self">MCP Tool Response Field Entitlement Filter</a> and <a href="https://www.p4a.ai/dashboard/policies/84649c81-443f-44a1-a089-a28ae6ca7aa1" target="_self">Field-Level Entitlement Filter</a>: the same projection pattern with Informatica CDGC as the source of field sensitivity.
- <a href="https://www.p4a.ai/dashboard/policies/50066fe4-7860-4798-a304-45a7e1602102" target="_self">MCP Cloud Data Access Enforcement</a>: Informatica CDAM data-access policies on MCP tool results; the Informatica counterpart to this policy.
- <a href="https://www.p4a.ai/dashboard/policies/23c662bd-24df-410c-9182-6ddd8dcd9a29" target="_self">IDMC Data Classification Gate</a>, <a href="https://www.p4a.ai/dashboard/policies/d9c36290-cda8-4e4d-980c-bb9818e08797" target="_self">CDGC Purpose Binding</a>, <a href="https://www.p4a.ai/dashboard/policies/39c67cb2-beeb-4436-8334-97956d0696dd" target="_self">CDGC Semantic Contract</a>: CDGC-based gating and annotation; they can run in the same chain.

**MuleSoft included policies**
- [MCP Support](https://docs.mulesoft.com/gateway/latest/policies-included-mcp-support): required on MCP server instances, runs first.
- [LLM PII Detection](https://docs.mulesoft.com/gateway/latest/policies-included-llm-pii-detection) and [A2A PII Detector](https://docs.mulesoft.com/gateway/latest/policies-included-a2a-pii-detector): PII detection in the gateway, no Purview licence.
- [Azure Content Safety](https://docs.mulesoft.com/gateway/latest/policies-included-azure-content-safety): harmful content, jailbreak and related checks on LLM traffic.

**Specifications and Microsoft docs**
- [MCP specification](https://modelcontextprotocol.io/specification/2025-06-18) and [A2A protocol](https://a2a-protocol.org/latest/specification/).
- Graph: [protectionScopes/compute](https://learn.microsoft.com/en-us/graph/api/userprotectionscopecontainer-compute?view=graph-rest-1.0), [processContent](https://learn.microsoft.com/en-us/graph/api/userdatasecurityandgovernance-processcontent?view=graph-rest-1.0), [contentActivities](https://learn.microsoft.com/en-us/graph/api/activitiescontainer-post-contentactivities?view=graph-rest-1.0) (each page lists the permissions).
- [Entra client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow).
- [Purview for Entra-registered AI apps](https://learn.microsoft.com/en-us/purview/ai-entra-registered).

**Framework**
- [PDK documentation](https://docs.mulesoft.com/pdk/latest/) and [Shared Storage](https://docs.mulesoft.com/gateway/latest/flex-conn-shared-storage-config).
