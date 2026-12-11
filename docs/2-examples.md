# Examples

All examples use fictitious IDs. `clientSecret` and `hashKey` are sensitive values. In API Manager they are stored as secrets; in Local Mode use a secret reference.

## 1. MCP server: DLP on prompts and results, masking from the Purview Data Map
```yaml
tenantId: "11111111-2222-3333-4444-555555555555"
clientId: "<gateway app registration client id>"
clientSecret: "<secret>"
protectedAppId: "<app id that represents the agent in Purview DLP policies>"
protectedAppName: "Altura order agent"
purviewService: "https://altura-purview.purview.azure.com"
failureMode: closed
assetMappings:
  - tool: get_customer
    typeName: azure_sql_table
    qualifiedName: "mssql://altura-sql.database.windows.net/crm/dbo/customers"
maskRules:
  - { classification: "MICROSOFT.FINANCIAL.CREDIT_CARD_NUMBER", action: last4 }
  - { classification: "MICROSOFT.FINANCIAL.*",                 action: "null" }
  - { classification: "MICROSOFT.PERSONAL.EMAIL",              action: hash }
  - { classification: "ALTURA.TRADE_SECRET",                   action: block }
hashKey: "<random 32+ chars>"
```
A `tools/call get_customer` returns rows, and the agent receives:
```json
{"name":"Anna Muster","iban":null,"card":"****1234","email":"tok_3f9c0e1a7b2d4c55","region":"CH"}
```
Purview `processContent(downloadText)` evaluates this masked result. Purview audit records the interaction under the user's `oid` and the protected app.

A new Purview classification type (for example `MICROSOFT.HEALTH.DIAGNOSIS`) needs no config change: with the default `defaultClassifiedAction: redact` the column is masked as soon as the classification cache refreshes (up to `classificationCacheTtlSeconds`).

### Catch-all: new classifications are masked, known ones keep their own action
```yaml
defaultClassifiedAction: redact      # default since 1.0.1; every classified column without a rule is redacted
maskRules:
  - { classification: "MICROSOFT.FINANCIAL.*", action: "null" }
  - { classification: "MICROSOFT.HEALTH.*",    action: remove }   # optional: give a family its own action
```
To keep the 1.0.0 behaviour (unmatched classified columns pass through), set `defaultClassifiedAction: allow`. Equivalent explicit form: a last rule `{ classification: "*", action: redact }`.

## 2. Without the Data Map (retirement-proof): static classifications
```yaml
classificationSource: static
staticClassifications:
  - { tool: get_customer, field: iban,  classification: "MICROSOFT.FINANCIAL.EU.IBAN" }
  - { tool: get_customer, field: email, classification: "MICROSOFT.PERSONAL.EMAIL" }
  - { tool: /api/v1/suppliers, field: bank_account, classification: "MICROSOFT.FINANCIAL.EU.IBAN" }
maskRules:
  - { classification: "MICROSOFT.FINANCIAL.*",    action: "null" }
  - { classification: "MICROSOFT.PERSONAL.EMAIL", action: hash }
```
The classifications can be exported from Purview, the OneLake catalog or Informatica CDGC. They are a static list you maintain; a live CDGC adapter is planned, not implemented. Keep them in source control and review them like code.

## 3. Pilot first: audit mode
```yaml
mode: audit
failureMode: open
```
Everything is sent to Purview, so DSPM for AI fills up, but nothing is blocked or masked. Gateway logs show `would-block` and `would-mask`. Use this for a few weeks, then switch to `mode: enforce` and `failureMode: closed`.

## 4. Autonomous agent (no end user)
```yaml
fallbackUserId: "<object id of the agent's Entra identity or a service account>"
```
Purview evaluates the call against the policies that target this identity. Without a fallback, calls with no user are blocked (`identity-required`) when `failureMode: closed`.

## 5. LLM route (OpenAI-compatible)
```yaml
protocol: llm
inspectResponses: true
classificationSource: none
```
A blocked prompt returns HTTP 403 `{"error":{"code":"content_blocked","type":"policy_violation",...}}`, which OpenAI SDKs raise as a normal API error.

## 6. Break-glass client
```yaml
exemptClientIds: ["breakglass-ops-client"]
```
Every exempt call is logged at WARN level. Review these logs.

## 7. Several gateway replicas: shared scope and classification cache
```yaml
cacheStore: remote
scopeCacheTtlSeconds: 300
classificationCacheTtlSeconds: 900
```
Needs Shared Storage (Redis) configured on the gateway. Replicas then share protection scopes and Data Map classifications, so N replicas don't multiply the `compute` and Data Map calls. Tokens stay in each replica's memory. If Redis is unreachable, the policy calls Graph again (cache miss); it never fails open because of the cache.

## 8. A2A agent (v0.3 and v1.0)
```yaml
protocol: a2a
inspectRequests: true
inspectResponses: true
classificationSource: none
```
Covers v0.3 (`message/send`, `tasks/*`) and v1.0 (`SendMessage`, `GetTask`, …) JSON-RPC. A blocked message returns JSON-RPC error `-32010` with a generic notice. The Agent Card (`/.well-known/agent-card.json`) is not inspected.
