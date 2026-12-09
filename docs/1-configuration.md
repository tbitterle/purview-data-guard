# Configuration

## Microsoft side (one-time)
1. **Register an Entra app for the gateway.** Grant these **application** permissions with admin consent:
   - `ProtectionScopes.Compute.All`
   - `Content.Process.All`
   - `ContentActivity.Write`
   - Only if you use the Data Map: Purview Data Map *Data Reader* on the collection that holds the mapped assets.
2. **Identify the governed AI app or agent.** Its Entra app ID becomes `protectedAppId`, the *policy location* that Purview DLP for AI rules target.
3. **Create the DLP rules.** Microsoft documents DLP rules for Entra-registered AI apps through **PowerShell only** (`New-DlpComplianceRule`), and at the time of writing they block prompts on sensitive information types. Also enable a DSPM for AI collection policy ("capture interactions for enterprise AI apps") so that interactions show up in Audit and DSPM for AI.
4. **Licensing.** Microsoft 365 E5 (or Purview suite) plus **Purview pay-as-you-go** on an Azure subscription for non-Microsoft AI apps, metered per prompt and response. Check current rates with your Microsoft account team.

All Graph calls use v1.0 endpoints that have been GA since 2025-07-01:
- `POST /users/{oid}/dataSecurityAndGovernance/protectionScopes/compute`
- `POST /users/{oid}/dataSecurityAndGovernance/processContent`
- `POST /users/{oid}/dataSecurityAndGovernance/activities/contentActivities`

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `tenantId` | (required) | Entra tenant GUID. Validated at load time. |
| `clientId` / `clientSecret` | (required) | Gateway app registration. The secret is sensitive. |
| `tokenService` / `graphService` | Global cloud | Override for US Gov L4/L5. 21Vianet is not supported by Microsoft. |
| `graphApiVersion` | `v1.0` | `beta` only for testing. |
| `purviewService` | (empty) | Purview account endpoint for Data Map lookups. |
| `protectedAppId` | (required) | Entra app ID of the governed AI app (DLP policy location). |
| `protectedAppName` / `protectedAppVersion` | | Shown in Purview audit / DSPM for AI. |
| `agentBlueprintId` / `agentInstanceId` | (empty) | Optional Entra Agent ID info, sent as `agents[]`. |
| `userIdClaim` | `oid` | Claim that holds the end user's Entra object ID. It must be a GUID; anything else is rejected. |
| `fallbackUserId` | (empty) | Identity for autonomous traffic with no end user. |
| `mode` | `enforce` | `audit` reports and logs `would-block` / `would-mask` only. |
| `inspectRequests` / `inspectResponses` | `true` | `uploadText` / `downloadText` evaluation. |
| `auditWithoutScope` | `true` | When no protection scope applies, `contentActivities` (metadata only, no content) records the interaction. |
| `failureMode` | `closed` | Covers Entra, Graph or Data Map errors, timeouts, 429s, invalid responses and missing identity. |
| `timeoutMs` | `1500` | Per outbound call. |
| `scopeCacheTtlSeconds` | `300` | At most 3600. Microsoft recommends recomputing within 60 minutes, and `protectionScopeState: modified` invalidates the cache immediately. |
| `classificationCacheTtlSeconds` | `900` | Data Map column classifications per asset. |
| `maxInspectBytes` / `oversizeContent` | `65536` / `block` | `block` (default) rejects text longer than the inspected window, so nobody can pad content past it. `truncate` sends only the first window to Purview with `isTruncated`. For LLM routes with long histories, raise `maxInspectBytes` instead of truncating. |
| `maxBufferBytes` | `1048576` | Larger responses are uninspectable. |
| `uninspectableResponses` | `allow` | Covers compressed, oversize and non-JSON bodies, and SSE that doesn't answer a JSON-RPC request. JSON (including `+json` media types) and the SSE answer to a JSON-RPC POST (MCP Streamable HTTP, A2A streaming) are buffered and inspected per event. **Tools with masking configured always fail closed**, also on 4xx/5xx bodies. |
| `forceJsonResponses` | `false` | Rewrites MCP `Accept` to JSON. It is always applied for masked tools. |
| `protocol` | `auto` | `mcp`, `a2a`, `llm` or `http`. Pin it in production. |
| `blockMessage` / `mcpBlockStyle` | | The agent-readable notice; `toolResult` or `jsonRpcError`. |
| `classificationSource` | `purviewDataMap` | `static` or `none`. See the Data Map retirement note in the overview. |
| `assetMappings` | `[]` | Tool (or `/path` prefix) mapped to an Atlas `typeName` + `qualifiedName`. |
| `staticClassifications` | `[]` | Tool, field and classification triples. |
| `unmappedFields` | `auto` | Masked tools only. `redact` nulls every scalar field whose key is not a known catalog column (classified or not), so renamed or aliased columns can't carry classified values out. `auto` means `redact` with the Data Map (full column list known) and `allow` with static classifications. |
| `unstructuredText` | `withhold` | Masked tools only. Non-JSON MCP text blocks and JSON-RPC `error.message` text are replaced with a notice. |
| `maskRules` | `[]` | Classification pattern (exact match, or a prefix ending in `*`) and an action: `null`, `redact`, `last4`, `hash`, `remove` or `block`. The first matching rule wins, and the strictest action wins per field. |
| `hashKey` | (empty) | Secret for the `hash` action, which produces stable tokens that can't be reversed by brute force. |
| `exemptClientIds` | `[]` | Authenticated client IDs that bypass the policy (logged at WARN). |

## Evidence log
Each governed call writes one line in the form `[purview-data-guard] {direction, protocol, operation, outcome, clientId, userRef, identitySource, maskedFields, detail, correlationId}`.
- `userRef` is a SHA-256 pseudonym. The raw `oid` is sent only to Purview.
- No prompt text, tool results, tokens or secrets are logged, and cache keys are hashed for the same reason.
- `outcome` is one of `allowed`, `masked`, `blocked`, `would-block`, `would-mask`, `no-scope`, `exempt`, `uninspected`, `error-open` or `error-closed`.
