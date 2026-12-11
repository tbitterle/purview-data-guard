# Config inventory: Purview Data Guard

Source: `purview-data-guard-definition/gcl.yaml` (`spec.properties`). Generated 2026-12-11, read-only inventory. No source file changed.

| Field | Type | Default (as written) | Empty value meaningful? | Schema constraints | Sensitive? | Note |
|---|---|---|---|---|---|---|
| tenantId | string | none | no | required | no | Entra tenant GUID; not format-checked |
| clientId | string | none | no | required | no | Entra app ID for Graph calls |
| clientSecret | string | none | no | required | yes | Client secret (security:sensitive); empty passes schema if not enforced |
| tokenService | string | https://login.microsoftonline.com | no | format service | no | Sovereign clouds need a different host |
| graphService | string | https://graph.microsoft.com | no | format service | no | Sovereign clouds use own host |
| graphApiVersion | string (enum) | v1.0 | no | enum [v1.0, beta] | no | beta is not GA; keep v1.0 |
| purviewService | string | none | yes | format service | no | Empty = field masking disabled (per description) |
| purviewApiVersion | string | "2023-09-01" | no | none | no | api-version for Data Map calls |
| protectedAppId | string | none | no | required | no | Entra app ID of governed app (DLP location) |
| protectedAppName | string | Omni Gateway governed agent | no | none | no | Display name in audit / DSPM |
| protectedAppVersion | string | "1.0" | no | none | no | Reported version |
| agentBlueprintId | string | "" | yes | none | no | Empty = interaction not attributed to an agent |
| agentInstanceId | string | "" | yes | none | no | Sent only with blueprint |
| auditWithoutScope | boolean | true | yes | none | no | false = no audit record when no scope applies |
| userIdClaim | string | oid | no | none | no | Wrong claim falls back to failureMode |
| fallbackUserId | string | "" | yes | none | no | Empty = failureMode applies when no user |
| mode | string (enum) | enforce | no | enum [enforce, audit] | no | audit = report only, no enforcement |
| inspectRequests | boolean | true | yes | none | no | false = prompts and arguments not sent to Purview |
| inspectResponses | boolean | true | yes | none | no | false = responses not sent to Purview |
| failureMode | string (enum) | closed | no | enum [open, closed] | no | open forwards on Purview or Entra failure |
| timeoutMs | integer | 1500 | no | min 100, max 10000 | no | Test report: 1.5 s gave fail-closed misses; use 3000 or more for A2D runs |
| scopeCacheTtlSeconds | integer | 300 | yes | min 0, max 3600 | no | 0 = no scope cache, one compute call per request |
| classificationCacheTtlSeconds | integer | 900 | yes | min 0, max 86400 | no | 0 = no classification cache |
| cacheStore | string (enum) | local | no | enum [local, remote] | no | remote needs Shared Storage; fallback if absent not stated |
| maxInspectBytes | integer | 65536 | no | min 1024, max 1048576 | no | Text sent to Purview per call |
| oversizeContent | string (enum) | block | no | enum [truncate, block] | no | truncate leaves the tail uninspected |
| maxBufferBytes | integer | 1048576 | no | min 1024, max 8388608 | no | Response buffer cap |
| uninspectableResponses | string (enum) | allow | no | enum [allow, block] | no | allow forwards uninspected responses |
| forceJsonResponses | boolean | false | yes | none | no | true may give 406 on spec-strict MCP servers |
| protocol | string (enum) | auto | no | enum [auto, mcp, a2a, llm, http] | no | Payload shape |
| blockMessage | string | "This request was blocked by your organization's data protection policy." | no | none | no | Empty = blank notice |
| mcpBlockStyle | string (enum) | toolResult | no | enum [toolResult, jsonRpcError] | no | toolResult lets the model adapt |
| assetMappings | array of object | [] | yes | none | no | Empty = no masking by asset |
| assetMappings[].tool | string | none | no | required (item); leading / for REST paths | no | Path prefix without / silently never matches |
| assetMappings[].typeName | string | none | no | required (item) | no | Atlas type name |
| assetMappings[].qualifiedName | string | none | no | required (item) | no | Atlas qualifiedName |
| classificationSource | string (enum) | purviewDataMap | no | enum [purviewDataMap, static, none] | no | none = DLP only; description flags 2027-11-12 end of support for Data Map |
| staticClassifications | array of object | [] | yes | none | no | Used only when classificationSource is static |
| staticClassifications[].tool | string | none | no | required (item) | no | MCP tool or REST path prefix |
| staticClassifications[].field | string | none | no | required (item) | no | Field name |
| staticClassifications[].classification | string | none | no | required (item) | no | Classification typeName |
| unstructuredText | string (enum) | withhold | no | enum [allow, withhold] | no | withhold is the safer choice |
| unmappedFields | string (enum) | auto | no | enum [auto, allow, redact] | no | auto = redact with Data Map, allow with static |
| maskRules | array of object | [] | yes | none | no | Empty = no masking actions |
| maskRules[].classification | string | none | no | required (item); exact or prefix ending with * | no | Typo silently leaves data unmasked |
| maskRules[].action | string (enum) | none | no | required (item); enum [redact, null, last4, hash, remove, block] | no | Note enum includes null as quoted string |
| hashKey | string | "" | unclear | none | yes | Secret for hash action; empty behaviour not documented |
| exemptClientIds | array of string | [] | yes | none | no | Empty = no bypass clients |
| exemptClientIds[] | string | none (item) | no | none | no | Authenticated client ID; logged on every call |

## Required fields

From `required:` : `tenantId`, `clientId`, `clientSecret`, `protectedAppId`.

## Silent-failure risks

- `purviewService` empty with `classificationSource: purviewDataMap`: field masking is silently off (documented, but easy to miss).
- `classificationSource: static` with empty `staticClassifications`: masking silently does nothing.
- `maskRules[].classification` typo or prefix without `*`: data is silently not masked.
- `maskRules[].action` misspelt: enum violation; handling not stated in gcl.yaml.
- `assetMappings[].tool` REST path without leading `/`: never matches, so no masking for that asset.
- `timeoutMs` too low (1500 default): fail-closed blocks that look like Purview decisions (observed in B02).
- `failureMode: open` with `fallbackUserId` empty: calls without a user identity forward unscreened.
- `userIdClaim` wrong: every call falls to failureMode with no clear error.
- `graphApiVersion: beta`: schema accepts it, but it is not GA.
- `cacheStore: remote` without Shared Storage configured on the gateway: fallback behaviour not stated.
- `hashKey` empty with `hash` mask action: hash stability and reversibility not documented.
- `uninspectableResponses: allow` (default): compressed, oversize, SSE and non-JSON responses pass uninspected.
- `oversizeContent: truncate`: content past `maxInspectBytes` is not inspected.
- `inspectRequests` or `inspectResponses` set false: DLP silently not applied in that direction.
- `purviewService` and `staticClassifications` both unset: masking silently disabled with no warning.
