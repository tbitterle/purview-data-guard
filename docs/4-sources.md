# Sources and contract basis

The policy is built against **public Microsoft sources only**. No Microsoft code is copied. The reference client was read to cross-check the wire contract, and the policy is an independent Rust implementation. Last verified: **2026-12-10**.

## 1. Wire contract (authoritative)
| Source | What we take from it | How it's enforced here |
|---|---|---|
| **Microsoft Graph v1.0 CSDL** (`https://graph.microsoft.com/v1.0/$metadata`, public, no auth) | Action parameters and types for `protectionScopes/compute` (`userProtectionScopeContainer`), `processContent` (`userDataSecurityAndGovernance`) and the `contentActivity` entity. Required (non-nullable) properties, enums (`userActivityType`, `executionMode`, `dlpAction`, `restrictionAction`, `protectionScopeState`) and derived types (`processConversationMetadata`, `textContent`, `policyLocationApplication`, `restrictAccessAction`, `aiAgentInfo`) | `playground/contract/graph_contract.py` validates the policy's **real outbound bodies** (dumped by `cargo test dump_contract -- --ignored`) and every stand-in response against the CSDL. An 11-case mutation self-test proves the check rejects known-bad bodies. |

## 2. API reference (Microsoft Learn, Graph v1.0, GA since 2025-07-01)
- `protectionScopes/compute`: https://learn.microsoft.com/en-us/graph/api/userprotectionscopecontainer-compute?view=graph-rest-1.0
- `processContent`: https://learn.microsoft.com/en-us/graph/api/userdatasecurityandgovernance-processcontent?view=graph-rest-1.0
- `contentActivities`: https://learn.microsoft.com/en-us/graph/api/activitiescontainer-post-contentactivities?view=graph-rest-1.0
- Overview of the data security and governance APIs: https://learn.microsoft.com/en-us/graph/security-datasecurityandgovernance-overview
- Purview for Entra-registered AI apps (DLP, audit, DSPM for AI): https://learn.microsoft.com/en-us/purview/ai-entra-registered
- Graph throttling: https://learn.microsoft.com/en-us/graph/throttling
- Page sources: the `microsoftgraph/microsoft-graph-docs-contrib` repository, `api-reference/v1.0/api/*.md` (CC BY 4.0)

## 3. Reference client (cross-check)
- **Microsoft Agent Framework, Purview middleware.** `microsoft/agent-framework` (MIT): `python/packages/purview` and `dotnet/src/Microsoft.Agents.AI.Purview`. Docs: https://learn.microsoft.com/en-us/agent-framework/integrations/by-component/middleware/purview
- Used for: request headers, block semantics, execution-mode handling, ETag handling, status codes and the `contentActivities` body shape.

## 4. Prior art (credited)
- **LiteLLM Microsoft Purview guardrail** (LLM traffic, block/audit, no masking): https://docs.litellm.ai/docs/proxy/guardrails/microsoft_purview

## 5. Test tooling and environments (no tenant needed for CI)
- **Dev Proxy** (Microsoft, open source) can simulate Graph throttling and errors in front of the real Graph URLs, using the `microsoft-graph-rate-limiting` preset. It is planned for the v0.2 Retry-After / circuit-breaker work: https://learn.microsoft.com/en-us/microsoft-cloud/dev/dev-proxy/overview
- **Microsoft 365 Developer Program E5 sandbox.** It has the same licensing and capabilities as Microsoft 365 E5, lasts 90 days and needs a billing account; pay-as-you-go Purview for non-Microsoft apps needs an Azure subscription. Eligible: Visual Studio Pro/Enterprise subscribers, ISV Success/MAICPP partners, and Premier/Unified Support customers via their CSAM. It is not covered by the EU Data Boundary. https://learn.microsoft.com/en-us/office/developer-program/microsoft-365-developer-program-faq

- **A2D mocks (integration tests, 2026-12-10).** Every upstream and every Microsoft endpoint the policy calls is an A2D mock in the integration runs: an A2D REST mock for Entra token, Graph (`compute`, `processContent`, `contentActivities`) and the Purview Data Map, with marker scenarios for allow, DLP block, 429, 500, HTML and slow answers; plus A2D MCP, A2A v0.3 / v1.0 and LLM mocks as upstreams. The CSDL check (section 1) stays the authority for the wire contract.
- **Graph permissions** are taken from the permissions table of each API page in section 2 (least privileged: `ProtectionScopes.Compute.User`, `Content.Process.User`, `ContentActivity.Write`; checked 2026-12-10).

## 6. Contract decisions
Where the sources disagree, or the reference client makes a choice, this is what the policy does:

| Topic | Sources | Policy behaviour |
|---|---|---|
| `contentActivities` body | The Learn example wraps the request in `contentToProcess`. The **CSDL** `contentActivity` entity and the **reference client** use `contentMetadata`, plus `userId`, `scopeIdentifier` and `id` | Follows the **CSDL and reference client**: `{id, userId, scopeIdentifier, contentMetadata}`, metadata only (no content). *Fixed 2026-12-09; earlier builds sent `contentToProcess`.* |
| Block verdict | CSDL `dlpAction` includes `blockAccess`. The reference client blocks on `blockAccess` **or** `restrictionAction: block` | Same. Also **stricter**: `restrictAccess` without a `restrictionAction` is treated as block (fail closed on an incomplete verdict). `warn`/`audit`/`notifyUser`/`policyTip` do not block. |
| `executionMode` | Evolvable enum. The reference client upgrades any value other than `evaluateOffline` to inline | Same. Unknown or missing values are evaluated inline (fail closed). |
| Inline evaluation | The reference client sends `Prefer: evaluateInline` on `processContent` for inline scopes | Same |
| ETag | The `compute` response ETag is passed to `processContent` as `If-None-Match` (Learn). The reference client strips surrounding quotes | Same (quotes stripped). Also sent as `scopeIdentifier` on `contentActivities`. `protectionScopeState: modified` invalidates the cached scope |
| HTTP 402 | Reference client: "payment required" (pay-as-you-go billing not enabled) | Explicit evidence detail. Follows `failureMode` (closed by default) |
| `compute` body | All parameters optional (CSDL). The reference client sends `deviceMetadata` + `integratedAppMetadata` | Same, plus `activities: uploadText,downloadText` and the app `policyLocationApplication` |
| `integratedAppMetadata` | Reference client: the app name | `purview-data-guard (Omni Gateway policy)` + version: the component that integrates Purview. `protectedAppMetadata` carries the governed agent/app |
| Offline scopes | Reference client: queued in the background | Called synchronously (verdict not enforced), unless the offline scope already carries a block action, which then blocks right away |

## 7. Still unverified without a live tenant
- Real verdicts, latency and throttling behaviour.
- Whether Graph returns weak ETags (`W/"…"`). These are passed through unchanged.
- How DSPM for AI renders gateway-originated interactions.
