# Purview Data Guard: Microsoft Purview DLP and classification-driven masking for agent traffic

An Omni Gateway policy that calls **Microsoft Purview at runtime** for every governed MCP tool call, A2A message and LLM chat:
- Purview DLP for AI decides **allow or block** on prompts and results (Graph `protectionScopes/compute` + `processContent`).
- The gateway **masks classified fields** in tool results, using Purview Data Map column classifications or a static export.
- Every interaction is **recorded in Purview audit / DSPM for AI**.

> **Community policy.** Published via p4a.ai and licensed under Apache-2.0. **Not a MuleSoft or Microsoft product, and not supported by either.** It is built on the GA PDK 1.10 and GA Microsoft Graph v1.0 APIs. Test in a sandbox before production.

## Quick facts
| | |
|---|---|
| Asset types | `http`, `rest`, `mcp`, `a2a`, `a2a_v1`, `llm` |
| Min. gateway | Omni/Flex Gateway 1.12.1 (stop-iteration) |
| PDK | 1.10.0 (pinned), Rust 1.89, `wasm32-wasip1` |
| Placement | After JWT Validation / Client ID Enforcement; for MCP, after MCP Support |
| Microsoft APIs | Graph v1.0 `protectionScopes/compute`, `processContent`, `contentActivities` (GA); optional Purview Data Map Atlas v2 `2023-09-01`, which is retiring (end of support 2027-11-12) |
| Fail mode | `closed` by default. An invalid config returns 503. |
| State | Per-replica cache by default; `cacheStore: remote` shares scopes + classifications via Shared Storage (Redis); tokens stay local |

## Layout
```
purview-data-guard-definition/  gcl.yaml (schema), exchange.json, Makefile
purview-data-guard-flex/        Cargo.toml, src/{lib,proto,mask,purview,tests}.rs, playground/, Makefile
docs/                           overview, configuration, examples, faq, sources (4-sources.md)
```

## Build and test
```sh
cd purview-data-guard-definition && make build && make release-local
cd ../purview-data-guard-flex && cargo test            # 104 unit + pdk-unit lifecycle/red-team/Graph-contract tests
cargo test --release p01 -- --ignored --nocapture      # performance probe
make build                                             # wasm + implementation package
anypoint-cli-v4 pdk install-policy --target ./playground/config/custom-policies --path target/purview_data_guard/implementation/

# Local Omni Gateway in local mode. Create playground/config/registration.yaml once, e.g.:
#   docker run --rm --entrypoint flexctl -u $UID -v "$PWD/playground/config":/registration mulesoft/flex-gateway \
#     registration create --client-id=<connected app> --client-secret=<secret> --organization=<org> \
#     --environment=<env> --connected=false --output-directory=/registration <gateway-name>
docker compose -f playground/docker-compose.yaml up -d # local gateway + Redis (Shared Storage for cacheStore: remote)
python3 -I playground/e2e/run_a2d.py --target local --port 8081   # 29-case MCP / A2A v0.3+v1.0 / LLM suite
# Every upstream and every Microsoft endpoint is an A2D mock (see playground/config/api.yaml):
# MCP server, A2A v0.3 and v1.0 agents, LLM, and a REST mock for Entra token / Graph / Purview Data Map
# with marker scenarios (BLOCKME, FAIL500, RATE429, GARBAGE, SLOWME). Proof = UPSTREAM_SAW_* markers.

# Graph v1.0 contract check (public CSDL, no tenant): outbound bodies + the A2D mock's Graph answers
curl -s -o /tmp/graph-v1.xml 'https://graph.microsoft.com/v1.0/$metadata'
PDG_DUMP=$PWD/playground/contract/policy-payloads.json cargo test dump_contract -- --ignored
python3 -I playground/contract/graph_contract.py --csdl /tmp/graph-v1.xml --payloads playground/contract/policy-payloads.json \
  --a2d-mock playground/contract/a2d-purview-mock.json
```

## Changes
- **1.0.2** (2026-12-21): security hardening, no behaviour change. Configuration parse errors no longer quote configuration values (sensitive values included): the message carries the error category, line and column only (canary unit test). The PDK-generated `init` gets the same redaction at build time (`redact-generated-init.sed`, run by `make build-asset-files`; the build fails if the raw dump survives).
- **1.0.1** (2026-12-11): `defaultClassifiedAction` (default `redact`; `allow` = 1.0.0 behaviour) so a classified column without a mask rule is masked; loud configuration errors (`config_invalid` log line + `x-p4a-config-error` header, values never logged); `graphApiVersion` is GA-only (`beta` removed); GUID patterns on `tenantId` / `fallbackUserId`; docs: the three layers (DLP live / classifications cached / rules static), catch-all example, shared Log Search FAQ note; clippy/fmt clean.
- **1.0.0** (2026-12-10): Tommaso review fixes T1-T9, remote cache.

## Sources
Built only on public Microsoft sources: the Graph v1.0 CSDL (`$metadata`) as the authoritative contract, the Microsoft Learn API reference, and the Microsoft Agent Framework Purview middleware as the reference client. The LiteLLM Purview guardrail is credited as prior art. See [docs/4-sources.md](docs/4-sources.md), including how source conflicts were resolved.
