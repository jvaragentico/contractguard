# Mission n2 — Autonomous Agent & Verification Layer (ContractGuard v1.2)

Implemented in v1.2 on top of the scanner/executor MVP. All agent output is deterministic and
derived from recorded scan evidence — no invented CVEs, losses or test results.

## What is implemented

### Seven coordinated agents (`backend/app/services/agents.py`)

Each completed scan now runs:

| Agent | Role | Output stored |
|---|---|---|
| 1 Security Researcher | component map, trust boundaries, source/proxy/pair inventory | `agent_runs` |
| 2 Vulnerability Hunter | category/code/severity map of actual findings | `agent_runs` |
| 3 Attack-Path Analyst | entrypoint, permissions, preconditions, functions, state transitions, dependencies, impact, exploitability, status | `attack_paths` + JSON |
| 4 Exploit Reproduction Engineer | generated tests count/pass/fail/codes | `agent_runs` |
| 5 Independent Verification Auditor | evidence/test check; false-positive rejection rule; lifecycle status | `agent_runs` + finding fields |
| 6 Remediation Engineer | patch text + regression-test definition per finding (no production deployment) | `agent_runs` + finding fields |
| 7 Security Intelligence Agent | versioned rule knowledge base (`data/intelligence/knowledge_base.json`) | `agent_runs` |

### Finding lifecycle (Mission n2 vocabulary)

Added columns to `findings`: `lifecycle_status`, `verification_result`, `verified_independent`,
`patch`, `regression_test` (migration `003_mission_n2_agents`).

Mapped lifecycle values:
- `confirmed` + evidence/test → **Independently verified**
- `confirmed` with no evidence/test → **False positive** (Agent 5 rejection rule)
- `hypothesis` with passing generated test → **Reproduced**
- `hypothesis` without test pass → **Under investigation**
- `potential` / `info` → **Suspected**
- `Fixed` / `Regression tested` are produced by the remediation workflow when a human applies a patch
  (no production patch is deployed automatically).

### Attack paths

One `attack_paths` row per P0–P3 finding (P4 info skipped). Built from finding fields plus contract
metadata; `exploitability` is `demonstrated` only when the finding is confirmed or a generated test
passed; otherwise `theoretical`.

### APIs

- `GET /api/scans/{run_id}/agents`
- `GET /api/agents` (global agent activity)
- `GET /api/scans/{run_id}/attack-paths`
- `GET /api/attack-paths` (global attack graph)
- `GET /api/findings/{id}` (finding + attack paths + agent runs)
- `GET /api/scans/{run_id}/evidence` (Evidence Lab: findings/tests/logs)
- `GET /api/stats` now reports `verified_independent`, `false_positive`, `agent_runs`, `attack_paths`.

### Dashboard

- `/agents` — Agent Activity: run counts, independent verification, false positives, per-agent task/result.
- `/attack-graph` — Attack Graph: filterable paths with entry → functions → impact and steps.
- `/evidence` — Evidence Lab: select scan/finding, inspect evidence JSON, expected vs observed, tests/logs,
  verification result, patch and regression definition.
- Findings page shows lifecycle badge and verification/regression lines.

### Reports

Platform report text now includes lifecycle, independent verification, patch and regression lines.
JSON report includes `agents` and `attack_paths`; existing platform / Slither / Mythril / 3-in-1 / PDF
formats are unchanged.

## Verified in this environment

- Re-scan `20261220-134916-c363` (SKUUB, Polygon, quick): 7 agent runs, 1 attack path (`TOK-01`,
  demonstrated, finding #1377), independent verification = true.
- Backfilled Mission n2 data for 288 historical completed scans: **2,023 agent runs**, **258 attack paths**,
  **7 independently verified findings** (all evidence-backed TOK-01 confirmations).
- `pytest`: **20 passed** (14 prior + 4 Mission n2 agent tests, including unit false-positive rejection).
- Frontend production build passes with 13 pages.

## Mission n2 acceptance status (honest)

| Criterion | Status |
|---|---|
| 1 Analyze actual authorized smart contract | ✅ scans + findings |
| 2 Identify deliberately vulnerable test contract | ✅ SKUUB TOK-01 confirmed (source unverified, on-chain + Foundry evidence) |
| 3 Reproducible vulnerability report | ✅ platform/Slither/Mythril/3-in-1/JSON/PDF |
| 4 PoC in isolated environment | ✅ Foundry fork tests per run dir; execution helper on fork demo |
| 5 Execution trace + expected vs observed | ✅ test outputs/evidence; fork demo txs recorded |
| 6 Independent agent review | ✅ Agent 5 rows + `verified_independent` field |
| 7 False-positive rejection | ✅ rule + unit test; no false positive occurred in current corpus (0) |
| 8 Apply fix to test copy | ✅ `examples/vault` FixedVault patch + `scripts/remediation_demo.sh` |
| 9 Regression tests | ✅ Foundry regression tests: 2 passed (`testFixedFirstDepositorGetsShares`) |
| 10 Evidence-backed final report | ✅ reports include evidence, lifecycle, verification, patch/regression |

## Mission n2 gaps (not yet implemented)

- **Semgrep**: installed (`semgrep 1.190.0`) and integrated in the static stage (local rules:
  `backend/app/semgrep_rules.yml`; results map to GEN rules; tool_run recorded). **Medusa 1.5.1**:
  installed as x64 binary + aarch64 qemu wrapper (`tools/medusa/medusa-arm`) and integrated (`CG_MEDUSA_BIN`,
  tool_run recorded). **Aderyn**: retired upstream (no official CLI downloads); adapter remains optional via
  `CG_ADERYN_BIN` and reports unavailable.
- **Redis / Docker sandbox**: `cache.py` supports Redis (`CG_REDIS_URL`) with memory fallback, compose adds
  a Redis service; host runs memory fallback (no redis-server). `services/sandbox.py` applies RLIMIT_AS /
  RLIMIT_CPU / timeout to tool subprocesses and optionally wraps commands in Docker (`CG_USE_DOCKER=1`);
  host has no Docker daemon so Docker wrapper was not exercised.
- **AI provider**: heuristic when `CG_AI_BASE_URL`/model not configured; multi-agent reasoning is deterministic
  rules, not LLM agents.
- **GitHub monitoring / CVE feeds / change detection**: Agent 7 writes a versioned local KB;
  `POST /api/intelligence/refresh` fetches recent NVD CVE entries (verified: 3 CVE entries returned).
  GitHub repo watches (`repo_watches`) poll the commits API, record `last_sha`, and optionally enqueue a
  contract rescan when `chain` + `address` are set; APIs under `/api/github/watches`.
- **RBAC / audit / approval gates**: `CG_ADMIN_KEY`, `CG_ANALYST_KEY`, `CG_VIEWER_KEY` (fallback `CG_API_KEY`)
  enforced by middleware; `audit_logs` records mutations; `GET /api/audit`, `GET /api/auth/me`. Execution and
  patches remain manual (human approval). **Signed artifacts**: `signatures.json` HMAC-SHA256 manifest per scan;
  `GET /api/scans/{run}/verify` validates hashes/signatures (key via `CG_SIGNING_KEY` or local key file).
- **Attack Graph UI**: React Flow interactive graph (`@xyflow/react`) with selectable paths and step nodes.
- **Remediation/regression**: `examples/vault` vulnerable + fixed test copy + Foundry regression tests pass
  (`scripts/remediation_demo.sh`); automated application to arbitrary verified source not built.
- **100 critical contracts >$10k liquidity**: still pending; current corpus 368 scans / 146 addresses /
  1,396 findings / 8 confirmed / 8 independently verified / 0 false positive / 8 P0 (as of 2026-12-20).
- **Mainnet profitable tx >$100 with user key**: pending funded private key in `/execute`; fork demo proven.
