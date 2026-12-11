# Purview Data Guard: overview

**Purview Data Guard** lets Microsoft Purview decide what agent traffic on Omni Gateway may carry, and lets the gateway enforce it at runtime on every call:

| Step | Leg | Purview call | Effect |
|---|---|---|---|
| 1 | request | `protectionScopes/compute` (cached per user) | Skip all checks when no DLP-for-AI policy targets this app or user |
| 2 | request | `processContent`, activity `uploadText` | Block a prompt or tool arguments that Purview DLP restricts |
| 3 | response | Column classifications (Purview Data Map, or a static export) | **Mask fields** per classification: `null`, `redact`, `last4`, `hash`, `remove` or `block` |
| 4 | response | `processContent`, activity `downloadText`, on the **masked** result | Block a tool result or completion that Purview DLP restricts |

Purview stays the **policy decision point and the system of record**. Every `processContent` call is an AI interaction in Purview audit, so DSPM for AI, Activity Explorer, eDiscovery and Insider Risk see agent traffic that never touched Microsoft 365. The gateway is only the **enforcement point**. Purview returns allow or block only; field masking is what this policy adds.

Covered protocols: **MCP** (`tools/call`, `prompts/get`, `resources/read`), **A2A** (v0.3 and v1 JSON-RPC, HTTP+JSON), **LLM** (OpenAI-compatible chat and Responses) and plain **REST/JSON**. Blocks are agent-readable:
- MCP: a tool result with `isError:true` (or a JSON-RPC error, -32010).
- A2A: a JSON-RPC error.
- LLM: an OpenAI-compatible 403.
- REST: problem+json.

Block replies never echo the blocked content and never name the classification that triggered them.

> **Community policy.** Published via p4a.ai and licensed under Apache-2.0. **Not a MuleSoft or Microsoft product, and not supported by either.** It is built on the GA PDK 1.10 and on documented Microsoft Graph and Purview APIs. Check the GA status of each Microsoft API in your tenant and cloud before production use.

## What is new in 1.0.1
- `defaultClassifiedAction` (default `redact`): classified columns without a matching mask rule are masked, so new Purview classification types fail safe. `allow` restores the 1.0.0 pass-through.
- Loud configuration errors: a `config_invalid` log line and an `x-p4a-config-error` header name the field, never the value. `graphApiVersion: beta` is no longer accepted.

## When to use it
- Your data-security team runs **Purview DLP / sensitivity labels** and wants the same rules on agents that call MCP tools, other agents or LLMs through Omni Gateway, including non-Microsoft agents and models.
- You need **masking**, not just blocking, of classified fields in tool results (IBAN, card numbers, e-mail, trade secrets).
- You want agent interactions **visible in Purview** (DSPM for AI, audit) without building a custom integration.

## When not to use it
- Purely Microsoft 365 Copilot traffic. Purview already governs it natively.
- If you only need PII detection, or harmful-content guardrails, use the included MuleSoft policies (**LLM PII Detection**, **A2A PII Detector**, **Azure Content Safety**, **Amazon Bedrock Guardrails**, **Google Model Armor Guardrails**). They need no Purview licence.
- If your data estate is governed in **Informatica CDGC / CDAM** rather than Purview, use the Informatica-based policies listed below.

## How it differs from related catalog policies
The classification and the DLP verdict come from **Purview**. The gateway only enforces them. The closest catalog entries:

| Policy | What it does | What is different here / what is reused |
|---|---|---|
| **MCP Tool Response Field Masking** (P4A) | Masks fields you declare by tool name + JSON path. Deterministic, no detection, no external service. | Same masking actions, but *which* fields are masked comes from Purview column classifications (or a static export), and Purview DLP also decides block/allow on prompts and results for MCP, A2A and LLM. Use Field Masking when the paths are fixed and there is no Purview. |
| **MCP Tool Response Field Entitlement Filter**, **Field-Level Entitlement Filter** (P4A) | Derive per-field sensitivity live from Informatica CDGC and project each field for the caller. | Same pattern with a different system of record: Purview Data Map instead of CDGC, plus Purview DLP verdicts and Purview audit (DSPM for AI). |
| **MCP Cloud Data Access Enforcement** (P4A) | Applies Informatica CDAM data filter / masking policies to MCP tool results. | The Informatica counterpart. Choose by where your data-access rules live. |
| **IDMC Data Classification Gate**, **CDGC Purpose Binding**, **CDGC Semantic Contract** (P4A) | Gate, purpose-check or annotate calls from CDGC classifications. | Complementary. An Informatica CDGC **classification adapter** for this policy is planned, not implemented: today `classificationSource` is `purviewDataMap`, `static` or `none`. |
| **LLM PII Detection**, **A2A PII Detector**, content guardrails (MuleSoft included) | Detect PII or harmful content in the gateway itself. | No Purview licence needed, but no Purview DLP rules, no Purview audit and no masking from catalog classifications. They can run in the same chain. |
| **MCP Support** (MuleSoft included) | Required on every MCP server instance. | Runs first (order 1). This policy relies on it for MCP framing. |

## Placement
1. Authentication first: **JWT Validation** (Entra ID) or **Client ID Enforcement**. The end user's Entra `oid` comes from the authenticated token. A raw header never sets it.
2. For MCP: after **MCP Support**.
3. Then **Purview Data Guard**.
4. Optional: put an included PII detection policy (**LLM PII Detection** or **A2A PII Detector**) before it as a first line that needs no external call.

## Limits
- **Purview Data Map retirement.** Microsoft announced end of support for Purview Data Governance (Unified Catalog / Data Map) on **2027-11-12**. DLP, labels and `processContent` stay. Use `classificationSource: static` (exported classifications) to stay independent of it.
- **Streaming:** the SSE answer to a JSON-RPC POST (MCP Streamable HTTP, A2A streaming) is buffered and inspected event by event. Long-lived SSE streams (server notifications on GET) and compressed responses are not inspected. `uninspectableResponses` decides between allow (logged) and block. For MCP, `forceJsonResponses` (opt-in) asks Streamable HTTP servers for a JSON body. Masking does not need it, and spec-strict servers answer 406 to a JSON-only `Accept`.
- Masking applies to **structured JSON fields**, including JSON inside MCP `content[].text`. With `unmappedFields: redact` (default with the Data Map), fields that aren't known catalog columns are nulled. Free text of masked tools is withheld. Free text of other tools is evaluated by Purview DLP (block or allow) but not redacted.
- **Latency:** one or two Graph round trips per governed call, on top of the cached token and scopes. The policy's own cost is small; real latency is dominated by the Graph round trips, so measure it in your region. The default `timeoutMs` is 1500; against slow test mocks we used 3000.
- **Runtime floor and replicas:** built with PDK 1.10 and `--min-runtime-version 1.12.1`, so it needs Omni/Flex Gateway **1.12.1 or later** (tested on 1.14.4 managed and the current local-mode image). Tokens, protection scopes and classifications are cached **per replica** by default. With several replicas, `cacheStore: remote` shares scopes and classifications through the gateway's Shared Storage (Redis); tokens always stay local. See Configuration.
- **Request bodies:** only JSON-like bodies (JSON, `+json`, `text/*`) up to `maxBufferBytes` are buffered. Binary or oversize bodies on MCP/A2A/LLM routes are rejected (415 / 413) without buffering; on plain REST routes they pass headers-only unless they exceed the size cap.
- **Live-tenant gap:** verified against the Graph v1.0 CSDL and against A2D mocks of Graph and Purview, not yet against a live Purview tenant. See the FAQ.
- Purview evaluates against its **own policies and licensing**. Pay-as-you-go billing for non-Microsoft AI apps may apply. See the FAQ.
