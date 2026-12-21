# Configuration

## Microsoft side (one-time)
1. **Register an Entra app for the gateway.** Grant these Microsoft Graph **application** permissions with admin consent. They are the least-privileged ones listed in each API's permissions table on Microsoft Learn:

   | Graph call | Least privileged (application) | Higher, only if you must |
   |---|---|---|
   | `protectionScopes/compute` | `ProtectionScopes.Compute.User` | `ProtectionScopes.Compute.All` |
   | `processContent` | `Content.Process.User` | `Content.Process.All` |
   | `contentActivities` | `ContentActivity.Write` | none |

   Only if you use the Data Map: Purview Data Map *Data Reader* on the collection that holds the mapped assets. Links: see **Sources** in the FAQ tab.
2. **Identify the governed AI app or agent.** Its Entra app ID becomes `protectedAppId`, the *policy location* that Purview DLP for AI rules target.
3. **Create the DLP rules.** Microsoft documents DLP rules for Entra-registered AI apps through **PowerShell only** (`New-DlpComplianceRule`), and at the time of writing they block prompts on sensitive information types. Also enable a DSPM for AI collection policy ("capture interactions for enterprise AI apps") so that interactions show up in Audit and DSPM for AI.
4. **Licensing.** Microsoft 365 E5 (or Purview suite) plus **Purview pay-as-you-go** on an Azure subscription for non-Microsoft AI apps, metered per prompt and response. Check current rates with your Microsoft account team.

All Graph calls use v1.0 endpoints that have been GA since 2025-07-01:
- `POST /users/{oid}/dataSecurityAndGovernance/protectionScopes/compute`
- `POST /users/{oid}/dataSecurityAndGovernance/processContent`
- `POST /users/{oid}/dataSecurityAndGovernance/activities/contentActivities`

## Credentials and tokens
- **Flow:** OAuth 2.0 client credentials. The policy posts to `{tokenService}/{tenantId}/oauth2/v2.0/token` with scope `https://graph.microsoft.com/.default`, and, for Data Map lookups only, a second token with scope `https://purview.azure.net/.default`.
- **Storage:** `clientSecret` and `hashKey` are `security:sensitive` fields. API Manager stores them as secrets and never shows them again; in Local Mode use a secret reference. They are never logged.
- **Caching:** access tokens live only in the replica's in-memory cache (at most 8 entries). They are refreshed 120 s before expiry, a token with `expires_in` of 180 s or less is not cached, and tokens are **never** written to remote Shared Storage.
- **Failure:** a failed token call counts as a Purview error and follows `failureMode` (closed by default).

## Runtime and state
- **Minimum runtime:** Omni/Flex Gateway **1.12.1** (the implementation is built with PDK 1.10 and `--min-runtime-version 1.12.1`). Tested on managed Omni Gateway 1.14.4 and on the local-mode image.
- **Per replica (default `cacheStore: local`):** each replica keeps its own token, protection-scope and classification caches. Effect with N replicas: up to N times the `compute` and Data Map calls after a TTL expires; verdicts stay correct because `processContent` is never cached.
- **Shared (`cacheStore: remote`):** protection scopes and classifications are shared across replicas through the gateway's **Shared Storage** (Redis), configured per [Shared Storage](https://docs.mulesoft.com/gateway/latest/flex-conn-shared-storage-config) (documented for self-managed Docker, Linux and Kubernetes gateways). A remote read or write error counts as a cache miss, so the policy calls Graph again; it never fails open because of the cache. Tokens stay local.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `tenantId` | (required) | Entra tenant GUID. Validated at load time. |
| `clientId` / `clientSecret` | (required) | Gateway app registration. The secret is sensitive. |
| `tokenService` / `graphService` | Global cloud | Override for US Gov L4/L5. 21Vianet is not supported by Microsoft. |
| `graphApiVersion` | `v1.0` | GA only. `beta` is not accepted (from 1.0.1). |
| `purviewService` | (empty) | Purview account endpoint for Data Map lookups. |
| `purviewApiVersion` | `2023-09-01` | `api-version` query parameter for Data Map (Atlas v2) calls. |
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
| `cacheStore` | `local` | `local` (per replica) or `remote` (Shared Storage / Redis, for several replicas). See **Runtime and state**. |
| `maxInspectBytes` / `oversizeContent` | `65536` / `block` | `block` (default) rejects text longer than the inspected window, so nobody can pad content past it. `truncate` sends only the first window to Purview with `isTruncated`. For LLM routes with long histories, raise `maxInspectBytes` instead of truncating. |
| `maxBufferBytes` | `1048576` | Bodies are buffered only when the headers say JSON (or `+json`, `text/*`) and the declared length is below this cap. Larger responses are uninspectable. On requests, a binary body (or a declared length above the cap) on an MCP, A2A or LLM route, or on a masked tool, is rejected (415 `uninspectable` / 413 `content-too-large`) without buffering; plain REST uploads pass headers-only. |
| `uninspectableResponses` | `allow` | Covers compressed, oversize and non-JSON bodies, and SSE that doesn't answer a JSON-RPC request. JSON (including `+json` media types) and the SSE answer to a JSON-RPC POST (MCP Streamable HTTP, A2A streaming) are buffered and inspected per event. **Tools with masking configured always fail closed**, also on 4xx/5xx bodies. |
| `forceJsonResponses` | `false` | Opt-in. Rewrites the MCP `Accept` header to `application/json` only. Not needed for masking: an SSE answer to a JSON-RPC call is parsed and masked per event, and an unparseable stream is blocked. Spec-strict MCP servers answer 406 to a JSON-only `Accept`, so test it first. |
| `protocol` | `auto` | `mcp`, `a2a`, `llm` or `http`. `auto` detects MCP and A2A (v0.3 `message/*`, `tasks/*`; v1.0 `SendMessage`, `GetTask`, … ) from the JSON-RPC method, the `mcp-protocol-version` / `mcp-session-id` / `a2a-version` headers or the path, and LLM from `/chat/completions`, `/responses` or a `model` + `messages` body. A binary body is never peeked, so for binary-capable A2A routes without a header, pin `protocol`. Pin it in production. |
| `blockMessage` / `mcpBlockStyle` | | The agent-readable notice; `toolResult` or `jsonRpcError`. |
| `classificationSource` | `purviewDataMap` | `static` or `none`. See the Data Map retirement note in the overview. |
| `assetMappings` | `[]` | Tool (or `/path` prefix) mapped to an Atlas `typeName` + `qualifiedName`. |
| `staticClassifications` | `[]` | Tool, field and classification triples. |
| `unmappedFields` | `auto` | Masked tools only. `redact` nulls every scalar field whose key is not a known catalog column (classified or not), so renamed or aliased columns can't carry classified values out. `auto` means `redact` with the Data Map (full column list known) and `allow` with static classifications. |
| `unstructuredText` | `withhold` | Masked tools only. Non-JSON MCP text blocks and JSON-RPC `error.message` text are replaced with a notice. |
| `defaultClassifiedAction` | `redact` | (1.0.1) Action for a classified column that **no mask rule matches**, for example a classification type Purview adds later (`MICROSOFT.HEALTH.*`). `redact` masks it, so new types fail safe. `null`, `last4`, `hash`, `remove`, `block` work as in `maskRules`. `allow` keeps the 1.0.0 behaviour (such a column passes through to the DLP check only). The strictest action wins where a column has several classifications. A matching rule always wins over the default. Applies with `classificationSource` `purviewDataMap` or `static`. |
| `maskRules` | `[]` | Classification pattern (exact match, or a prefix ending in `*`) and an action: `null`, `redact`, `last4`, `hash`, `remove` or `block`. The first matching rule wins, and the strictest action wins per field. |
| `hashKey` | (empty) | Secret for the `hash` action, which produces stable tokens that can't be reversed by brute force. |
| `exemptClientIds` | `[]` | Authenticated client IDs that bypass the policy (logged at WARN). |

## Three layers: what is live and what is static

| Layer | What it is | How fresh |
|---|---|---|
| 1. DLP verdict | `protectionScopes/compute` + `processContent` on the prompt and on the (masked) result. Allow or block, decided by your Purview DLP for AI rules. | **Live** on every governed call. Only the scope list is cached (`scopeCacheTtlSeconds`, 300 s default; a `modified` state invalidates it at once). |
| 2. Column classifications | Which column of an asset carries which classification, read from the Data Map. | **Live but cached**: `classificationCacheTtlSeconds` (900 s default). A new classification in Purview reaches the gateway within that window, no redeploy. |
| 3. Mappings and rules | `assetMappings`, `staticClassifications`, `maskRules`, `defaultClassifiedAction`. | **Static**: they live in this policy's configuration and change only when you edit it. |

**DLP vs masking.** Purview's runtime API answers allow or block for the text it is shown; it never returns "mask this field". Masking is the gateway's job and works per column: classification (layer 2) + rule (layer 3). A value Purview would block as a whole is stopped by layer 1. A column whose classification no rule covers used to pass through to layer 1 only; with `defaultClassifiedAction` (default `redact`) it is masked by default.

## Loud configuration errors (1.0.1)
- An invalid configuration still fails **closed** with a generic 503. It is now never silent: one `config_invalid` log line at start-up (`mode: fail-closed`, plus `field` and `reason` per issue, never the configured value) and `x-p4a-config-error: <field>[,<field>]` on the 503.
- A value that is out of range or not in its enum (`timeoutMs`, cache TTLs, byte caps, `mode`, `failureMode`, `protocol`, `defaultClassifiedAction`, ...) does not stop the policy: the documented default or the nearest limit is used, one `config_invalid` line with `mode: normalised` is logged, and the same header is added to every response. A valid configuration never carries the header.
- Rules are named by index, for example `maskRules[1].action`. Empty lists are meaningful (no rules, no bypass) and are not replaced by a default.
- The API Manager form enforces enums, ranges and the GUID patterns of `tenantId` and `fallbackUserId`; the policy repeats the checks, so a bulk apply through the API is covered as well.

## Policy violations and log volume
Policy Violation events are raised **only when the policy blocks** (DLP block, classified-data block, fail-closed error, uninspectable or oversize body, malformed request). Allowed, masked, audit-mode and no-scope calls raise none, so the violation count equals the number of blocks. There is no setting to turn on violations for forwarded calls. The evidence log below writes one line per governed call (INFO; WARN for `error-open`, `uninspected` and `exempt`).

## Evidence log
Each governed call writes one line in the form `[purview-data-guard] {direction, protocol, operation, outcome, clientId, userRef, identitySource, maskedFields, detail, correlationId}`.
- `userRef` is a SHA-256 pseudonym. The raw `oid` is sent only to Purview.
- No prompt text, tool results, tokens or secrets are logged, and cache keys are hashed for the same reason.
- `outcome` is one of `allowed`, `masked`, `blocked`, `would-block`, `would-mask`, `no-scope`, `exempt`, `uninspected`, `error-open` or `error-closed`.
