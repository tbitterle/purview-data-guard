# Purview Data Guard 1.0.2: release test gate X8 (2026-12-21)

Code: branch `hardening-2026-12-14` (fac3247 + d8ef69a), Exchange 1.0.2 definition + implementation (already published, not republished). Build: OK via `_p4a-shared/build-local.sh` (the earlier packaging ENOENT is fixed: cargo-anypoint sources had been garbage-collected).

## Summary

| Layer | Result |
|---|---|
| Unit (cargo test) | 105 passed, 2 ignored |
| fmt / clippy (T10) | clean / 0 warnings |
| Mutation 1: redaction broken (`{e}` appended) | canary test FAILS as intended; restored, 105 green |
| Mutation 2: `sed` step removed from Makefile | build-asset-files exits 2 ("generated init still dumps the raw configuration"); raw `from_utf8_lossy(abi.get_configuration())` present. Restored: guard passes, 0 raw dumps, redacted init in `src/generated/config.rs` |
| Managed A2D matrix (altura-omnigw-a2a, 29 cases) | best sequential run 28/29; every failing case passed when re-run in isolation (see below) = 29/29 effective |
| Local Docker (Local Mode, Flex + Redis, A2D upstreams) | 19/29 first pass, 29/29 effective after isolated re-runs (see below) |
| Live negative (invalid config + clientSecret canary) | canary never appears (see below) |

## A2D throttling (cause of every non-pass)

All non-passing cases were A2D 429s (shared A2D account, other policy forks running in parallel): gateway logs show `processContent: HTTP 429 throttled` -> fail-closed `purview-unavailable`, or an empty tools/call row, or a raw 429 from the mock. None is a policy defect. The same cases pass alone with 15-20 s spacing.
- Managed run 1 (3 workers): 20/29. Run 2 (1 worker): 28/29 (LLM-P02 flake). Run 3 (1 worker): 25/29 (MCP-N03 raw 429, MCP-N04, A2A03-P01, LLM-P02). Isolated re-runs of those four: all PASS.
- Local run 1: 19/29. Isolated re-runs: all PASS (MCP-P03 needed a 4th attempt after three throttled ones; MCP-P02 and MCP-N02 needed 2).
- Security reading: 0 leaks in any run (leak list empty on every case, including throttled ones: fail-closed held).
- Run JSON: `research/ai-agents/purview-data-guard/test-output/managed-2026-12-21*.json`, `local-2026-12-21.json` (outside the repo).

## Rig changes

- LLM JSON cases (LLM-P02/N02/N03) go through instance `test-llm-json` (A2D REST mock, single Content-Type). LLM-P01/N01 use the A2D LLM mock with `stream:true` (single `text/event-stream`, no duplicate header). The duplicated-Content-Type 500 is therefore avoided, not fixed.
- Test assets republished at version 2.0.0 (http-api allows major versions only; earlier 1.0.0 test assets were hard-deleted and the number cannot be reused).
- MCP Support: not hardcoded; the rig takes the version the platform resolves (see `mcp_support_gav`).
- Policy 1.0.2 applied at order 2 with timeoutMs 3000; implementation resolved by the platform.

## Live negative: config error never leaks the secret

- Managed: applying 1.0.2 with a string (`CANARY-SECRET-7f3a-x8`) in an integer field, then out-of-range integers, plus `clientSecret` = canary: API Manager rejects at apply time (400 PolicyValidationError, schema type/maximum); the canary is not echoed in the response. The policy's own `configure()` parse-error path therefore cannot be reached through managed API Manager with a schema-valid config (all integer fields are bounded and typed like the Rust `i64`). Log Search has no API and cannot be queried from here, so a Log Search check was not done; nothing was applied, so nothing reached the gateway logs. Not proven in Log Search.
- Local Mode (fresh project, `clientSecret: SECRETCANARY-9d41`, `timeoutMs: "BADVALUE-not-a-number"`): Flex agent rejects the binding before the wasm starts ("property 'timeoutMs': strconv.Atoi: parsing ..."). Container logs: SECRETCANARY hits 0, BADVALUE hits 2 (Flex echoes only the offending value, a platform behaviour outside the policy). With a matching distinct canary the secret never appears.
- The policy-side guarantee (error text built from category/line/column only, generated init redacted) is proven by the unit canary test plus both mutation checks above, not by a runtime log.

## A2D limitations -> how proven

- Duplicate Content-Type on A2D LLM mock JSON answers: avoided via `test-llm-json` and stream cases (see Rig changes). Bug draft for A2D (not sent): "LLM mock answers non-streaming JSON with `content-type: application/json, application/json`; Envoy-based gateways return 500. default_headers override has no effect."
- A2D does not log direct calls: "upstream not reached" is shown by marker absence plus a policy-shaped block body.
- Policy Violation visibility in Monitoring: not provable by API (analytics events endpoint 404); not proven.

## docs (p4a-document-policy)

Four standard tabs present (`0-overview`, `1-configuration`, `2-examples`, `3-faq`) plus `4-sources.md` (repo-only). Added the missing `purviewApiVersion` row (field exists in gcl.yaml, default `2023-09-01`) to `docs/1-configuration.md`. FAQ states "Has it been tested against a live Purview tenant? Not yet" (T9). See Also lists portal-page anchors and MuleSoft docs only; publication status of each related P4A policy was not re-queried today (p4a MCP tools not loaded in this session).

## p4a-verify-requirements and Rule 3 (T1-T10)

| # | Result | Evidence |
|---|---|---|
| T1 | PASS | Violations only on blocks; unit `t1_violation_only_on_block`; documented in Configuration + FAQ |
| T2 | PASS | `t2a`/`t2b` unit tests; live MCP-T2 (415, no buffering) |
| T3 | PASS | A2A0.3 and 1.0 live (A2A03-*/A2A10-*), detection by method without `a2a-version` header |
| T4 | PASS (not re-queried) | See Also content unchanged since last review |
| T5 | OPEN | Tag `v1.0.2` not created (no tags in this task); Cargo.toml and exchange.json say 1.0.2; `source_ref` must be the tag |
| T6 | PASS | Overview positioning table (Field Masking, CDGC filters, CDAM, MuleSoft PII/Content Safety) |
| T7 | PASS | Configuration tab: token flow, storage, cache, least-privilege Graph permissions |
| T8 | PASS | Min runtime 1.12.1, PDK =1.10.0, `cacheStore` local/remote documented |
| T9 | PASS | Four tabs; no-live-tenant gap in FAQ |
| T10 | PASS | `cargo fmt --check` clean; `cargo clippy --all-targets` 0 warnings |

Submission-metadata checks (name, description, public repo, pdk >= 1.8 (pinned =1.10.0), split layout with `implementationGithubUrl`, category, `deliversIdeaId` approved idea) unchanged from 1.0.1; description not re-read today. Nothing submitted.

## Teardown

Removed: 5 test instances (test-server, agent-v03, agent-v10, llm, llm-json) and Exchange assets test-agent-v03/-v10/-llm at 2.0.0 plus test-server 2.0.0 (hard-deleted); Docker projects pdg-a2d and pdg-neg (with volumes).
Kept: UX instance `altura-purview-data-guard-ux` (1.0.1, untouched) and its Exchange asset `altura-purview-data-guard-test-server` 1.0.0; policy assets 1.0.0-1.0.2. `managed-test/state.json` reset to the UX entry only. `local-a2d/config/custom-policies` now holds 1.0.2 (1.0.1 removed).
Nothing pushed, tagged, submitted, posted or filed.
