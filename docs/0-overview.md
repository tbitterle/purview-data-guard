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

## When to use it
- Your data-security team runs **Purview DLP / sensitivity labels** and wants the same rules on agents that call MCP tools, other agents or LLMs through Omni Gateway, including non-Microsoft agents and models.
- You need **masking**, not just blocking, of classified fields in tool results (IBAN, card numbers, e-mail, trade secrets).
- You want agent interactions **visible in Purview** (DSPM for AI, audit) without building a custom integration.

## When not to use it
- Purely Microsoft 365 Copilot traffic. Purview already governs it natively.
- If you only need regex PII detection on LLM traffic, use the included **PII Detection** or the vendor guardrail policies (Azure AI Content Safety, Bedrock Guardrails, Model Armor). They need no Purview licence.

## Placement
1. Authentication first: **JWT Validation** (Entra ID) or **Client ID Enforcement**. The end user's Entra `oid` comes from the authenticated token. A raw header never sets it.
2. For MCP: after **MCP Support**.
3. Then **Purview Data Guard**.
4. Optional: put the regex **PII Detection** policy before it as a cheap first line.

## Limits
- **Purview Data Map retirement.** Microsoft announced end of support for Purview Data Governance (Unified Catalog / Data Map) on **2027-11-12**. DLP, labels and `processContent` stay. Use `classificationSource: static` (exported classifications) to stay independent of it.
- **Streaming:** the SSE answer to a JSON-RPC POST (MCP Streamable HTTP, A2A streaming) is buffered and inspected event by event. Long-lived SSE streams (server notifications on GET) and compressed responses are not inspected. `uninspectableResponses` decides between allow (logged) and block. For MCP, `forceJsonResponses` asks Streamable HTTP servers for a JSON body.
- Masking applies to **structured JSON fields**, including JSON inside MCP `content[].text`. With `unmappedFields: redact` (default with the Data Map), fields that aren't known catalog columns are nulled. Free text of masked tools is withheld. Free text of other tools is evaluated by Purview DLP (block or allow) but not redacted.
- **Latency:** one or two Graph round trips per governed call, on top of the cached token and scopes. The policy's own cost is small (about 1 ms p50 on a local gateway including two round trips to a local Purview stand-in). Real latency is dominated by the Graph round trips, so budget about 100–400 ms and measure it in your region.
- Purview evaluates against its **own policies and licensing**. Pay-as-you-go billing for non-Microsoft AI apps may apply. See the FAQ.
