# FAQ and see also

**Does Purview do the masking?**
No. Purview's runtime API (`processContent`) returns only policy actions (block = `blockAccess`, or `restrictAccess` with `restrictionAction: block`) or nothing. It doesn't return the matched sensitive types or their positions. The policy masks fields from column classifications (Purview Data Map or a static list) and lets Purview decide allow or block on what remains.

**Why mask before the DLP check on responses?**
So Purview evaluates exactly what the agent will receive, and so unnecessary sensitive data isn't sent to another service. Purview audit then reflects the masked result.

**What does the agent see when something is blocked?**
A protocol-native error with a generic message and a coarse reason (`purview-dlp`, `classified-data`, `identity-required`, `purview-unavailable`, `uninspectable`, `content-too-large`, `malformed-request`, `batch-not-supported`). It never echoes the content and never names the classification, so the error can't be used as a classification oracle.

**Does the data leave our boundary?**
Prompt and result text goes to Microsoft Graph (your Purview tenant) for evaluation. That is the point of the integration. When no protection scope applies, only metadata is sent (`contentActivities`). Check the Purview data residency of your tenant against your requirements. If text must not leave, use `mode: audit` with `inspectRequests: false` and rely on masking, or use regex PII Detection instead.

**What about agents without a human user?**
Purview evaluates per user. Use `fallbackUserId` (the agent's Entra identity or a service account) so that DLP policies can target it. Otherwise `failureMode: closed` blocks unidentified calls.

**Can a caller pick someone else's identity?**
No. The `oid` comes from the authenticated principal. The bearer token payload is read only when an authentication policy has already run, and it must be a GUID. Headers are never used for identity.

**What can a caller do to evade inspection?**
These are handled:
- Duplicate JSON keys and JSON-RPC batches are rejected.
- Bodies the policy can't parse but a lenient upstream could (UTF-8 BOM, JSON under `text/plain`, `jsonrpc` in a malformed body) are rejected with 400.
- Compressed request bodies (`Content-Encoding`) are rejected.
- `Accept-Encoding` is removed. SSE is downgraded to JSON for masked tools, and an SSE answer to a JSON-RPC call is inspected per event.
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
No. The DLP path (`protectionScopes` / `processContent` / `contentActivities`) is GA and actively developed. Only the optional catalog lookup is affected: Microsoft announced end of support for Purview Data Governance on 2027-11-12. Switch to `classificationSource: static` or a future adapter (OneLake catalog, Informatica CDGC).

**How does it relate to the included policies?**
It complements them:
- **PII Detection** is regex-based, for LLM and A2A, and needs no licence.
- **Azure AI Content Safety / Bedrock / Model Armor** cover harmful content and topics.
- **MCP attribute-based access control** decides who may call which tool.

This policy brings *your Purview DLP rules and classifications* to MCP, A2A and LLM traffic. The Informatica counterpart is the community **MCP CDAM Data Access Enforcement** policy.

**Support.**
This is a community policy, not supported by MuleSoft or Microsoft. Issues go to the GitHub repository.
