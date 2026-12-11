# Purview Data Guard v1.0.1: test report (2026-12-11)

Repo github.com/tbitterle/purview-data-guard, tag **v1.0.1**. Exchange (org 2704fdb0): `purview-data-guard` 1.0.1 + `purview-data-guard-flex` 1.0.1. Not submitted to P4A (gate: Thomas; `p4a-submission/link-policy.sh` and `build-submission.py` now point at v1.0.1).
Note: the git repo is `github-repo/purview-data-guard`. The sibling folder `purview-data-guard-policy` is an older, non-git working copy (v0.x sources, not lint-clean); it was not used.

## What changed (plan P1-P4, X3-X6)
| Task | Result |
|---|---|
| P1 F8 | New `defaultClassifiedAction` (enum redact/null/last4/hash/remove/block/allow, default `redact`). A classified column that no mask rule matches gets this action; a matching rule wins; strictest action wins per column; `allow` = 1.0.0 behaviour. Works with `purviewDataMap` and `static`. |
| P2 docs | Configuration "Three layers" (DLP live / classifications cached 900 s / mappings+rules static) and "DLP vs masking"; Examples "Catch-all"; Overview "What is new"; FAQ (new classification types, live vs static, DLP vs masking, bad config). |
| X3 | No list is meaningless when empty (`maskRules`, `assetMappings`, `staticClassifications`, `exemptClientIds` stay empty; t62). |
| X4 | Invalid config still fails closed (503) but now: one `config_invalid` line (field + reason, never values; rules named by index e.g. `maskRules[1].action`) and `x-p4a-config-error: <fields>`. Out-of-range / out-of-enum values are normalised to the documented default, logged (`normalised`) and reported in the same header on every response. `graphApiVersion: beta` removed (GA only). GCL: GUID `pattern` on `tenantId` / `fallbackUserId`. |
| X5 / T10 | `cargo fmt --check` clean, `cargo clippy --all-targets` 0 warnings (1.89.0). Already clean at 1.0.0 in the git repo (the 245/24 counts in the plan came from the stale folder). |
| X6 | Shared F7 FAQ entry. |

## Unit
`cargo test` **104 pass / 0 fail / 2 ignored** (91 before; new t50-t62). Mutations, each caught: default dropped (t50, t52, t54, t55), weaker action wins (t53 + mask test), forwarded-response header dropped (t55, t59), 503 header dropped (t56-t58), configured value leaked into the reason (t56), enum check dropped (t55, t59).

## Integration (Rule 1: all upstreams A2D: MCP e3d798ee, agents 2101c746 / dad345d6, LLM 9f538510, REST/Purview mock 285da8e7)
| Layer | Result |
|---|---|
| Managed Omni GW altura-omnigw-a2a 1.14.4, policy 1.0.1 (`run_a2d.py`) | Every one of the 29 cases passed at least once over 5 runs; best single run **27/29** (MCP 16/16-class, A2A, LLM). Misses vary per run and are all A2D throttling of the shared gateway egress (`purview-unavailable` fail-closed, status 429 from the REST mock; the known pitfall 2026-12-10), not policy behaviour. The other runs: 26, 25, 24, 21/29 (rate limit worsened with repeated runs). |
| Local Mode Flex (Docker `pdg-a2d` :18083 + Redis, `cacheStore: remote`), 1.0.1 | **29/29** |
| F8 live, managed (`managed-test/f8_live.py`) | **4/4**: A2D Atlas mock returns the new type `MICROSOFT.HEALTH.DIAGNOSIS` (table `patients`, new A2D scenarios + tool `get_patient`); default -> diagnosis redacted, IBAN null, region kept, no config-error header; `allow` -> diagnosis passes (1.0.0), IBAN still masked; out-of-range `timeoutMs` refused by the platform schema (400). Baseline = ungoverned A2D call shows raw values. |
| F8 + config errors live, Local Mode (`managed-test/f8_local.py`) | **5/5**: redact / allow as above; `assetMappings` without `purviewService` -> 503 + `x-p4a-config-error: assetMappings` + one `config_invalid` (fail-closed) line, no secret in the line. |

Platform finding (same as Sunset): enums, ranges and patterns are enforced by the platform schema before the policy sees them (API Manager 400; Flex refuses the binding), so the code-side normalisation is a backstop for API-only changes. Cross-field errors (assetMappings needs purviewService) are the live-testable `config_invalid` case.

## T1-T10
| # | Result | Evidence |
|---|---|---|
| T1 | PASS | violations only on blocks (unchanged, t1_*) |
| T2 | PASS | header-first body gate (unchanged) |
| T3 | PASS | A2A v0.3 + v1.0 by method, live A2A cases pass (managed + local) |
| T4 | PASS | See Also unchanged since 1.0.0; catalogue status not re-queried today |
| T5 | PASS | v1.0.1 = Cargo.toml = exchange.json = tag; `link-policy.sh` TAG=v1.0.1 |
| T6 | PASS | positioning table unchanged |
| T7 | PASS | external calls documented (Entra/Graph/Data Map), unchanged |
| T8 | PASS | min 1.12.1; local vs remote cache documented, local run uses remote (Redis) |
| T9 | PASS | four tabs updated; live-tenant gap (D7) still stated in FAQ |
| T10 | PASS | fmt clean, clippy 0 warnings |

## A2D limitations -> how proven
- A2D mocks answer chunked; masking of chunked bodies proven by MCP-P03 live. A2D LLM mock duplicates Content-Type: the LLM JSON leg uses the A2D REST chat endpoint (as in 1.0.0).
- A2D does not log direct calls: "upstream not reached" = no `UPSTREAM_SAW_*` marker + policy-shaped body.
- No live Purview tenant (D7): open.

## Kept / torn down
- Kept: UX instance 21355549 (still policy **1.0.0**, not upgraded), asset `altura-purview-data-guard-test-server`, `altura-purview-data-guard-test-llm-json` asset, Exchange 1.0.1 (definition + flex), A2D mocks incl. my additions to the Purview REST mock 285da8e7 (Atlas scenario `patients-table-new-health-classification`, `/rpc` scenario `patient`) and the MCP mock e3d798ee (tool `get_patient`; `MCP-P02` now compares governed vs baseline tool list, `>= 5`).
- Removed: 5 managed test instances, test assets (v03, v10, llm), Docker project pdg-a2d.
- Note for the generated `config.rs` (PDK): on a parse failure it logs the raw configuration (could include `clientSecret`); not changed here (generated code).
