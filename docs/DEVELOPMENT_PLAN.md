# Development plan & status (ContractGuard v1.2)

## Phase 1 — Functional MVP (DONE)
- [x] Contract-address scanner (CLI + API + UI)
- [x] Multi-chain support: Ethereum, BSC, Base, Polygon, Arbitrum, Optimism, Avalanche (+ aliases, custom RPC)
- [x] Source and bytecode retrieval (Blockscout v2 → Sourcify v2 → Etherscan V2)
- [x] Slither integration in isolated workdir with JSON parsing
- [x] Proxy detection: EIP-1967 impl/admin/beacon, EIP-1167, EIP-1822, ZeppelinOS unstructured, source hints
- [x] Dashboard with totals, severity distribution, recent scans, network distribution, activity
- [x] Evidence-backed findings in unified schema; report downloads (txt/json/pdf)

## Phase 2 — Advanced security (DONE for supported modules)
- [x] Echidna integration (property harness, RPC fork)
- [x] Foundry integration (fork tests generated & executed)
- [x] Automatic invariant generation (token/pair supply invariants; templates for token/AMM/vault)
- [x] Token-accounting analysis: reflection conversion (TOK-01), fee-on-transfer indicators, rebasing, supply mismatch, mint/burn, rounding, donation
- [x] Oracle risk analysis: getReserves spot, latestAnswer/latestRoundData freshness, decimals, L2 sequencer, fallback
- [x] Reserve-based pricing analysis: balance vs reserve discrepancy, sync/skim surface, getReserves dependence

## Phase 3 — AI auditing (MVP implementation)
- [x] Multi-function reasoning hooks: AI notes per finding + invariant templates; heuristic fallback
- [x] Cross-contract hints: proxy impl + DEX pair graph
- [x] Economic attack-path hypotheses (preconditions/tx_sequence fields; AMM/oracle/vault)
- [x] AI-generated tests: deterministic generator for TOK-01/AMM-01/TOK-02/ECO-01 + AI invariants list
- [x] Automated test validation (forge run recorded) and confidence scoring (status/confidence separate)
- [~] Model-backed reasoning requires `CG_AI_BASE_URL`; heuristic provider used when absent

## Phase 4 — Continuous + execution (DONE in v1.1)
- [x] Continuous watchlist scheduler (`watches`, API + `/watch`)
- [x] Execution dashboard `/execute`, private-key field, history, deployments
- [x] AtomicFlashExecutor: execute / executeBatch / Aave V3 flashExecute / withdraw / sweep
- [x] Execution modes direct / atomic / batch / flash; cast signing; key never stored server-side
- [x] Fork demo: Truebit overflow 5,105.0686 ETH profit via atomic batch
- [~] 100 critical contracts with >$10k liquidity: target not yet reached
- [~] Live mainnet execution with user's key: pending funded key
- [~] User accounts, teams, subscriptions — not implemented (single-tenant MVP)

## Mission n2 — Multi-agent verification (DONE in v1.2; gaps listed)
- [x] Seven deterministic agents: researcher, hunter, attack_path, repro, verifier, remediation, intelligence
- [x] Attack paths (`attack_paths`) with entrypoint/functions/states/deps/impact/exploitability
- [x] Finding lifecycle fields (`lifecycle_status`, `verification_result`, `verified_independent`, `patch`, `regression_test`)
- [x] Evidence Lab `/evidence`, Attack Graph `/attack-graph`, Agent Activity `/agents`
- [x] APIs: agents, attack-paths, finding detail, scan evidence; reports include verification fields
- [x] Backfill 288 historical scans → 2,023 agent runs, 258 attack paths, 7 independently verified findings
- [x] Semgrep installed + integrated; Medusa 1.5.1 installed (qemu wrapper) + adapter; Aderyn retired/optional
- [x] RBAC keys + audit_logs + `/api/audit` + `/api/auth/me`
- [x] Remediation demo: vulnerable copy + FixedVault patch + Foundry regression (2 passed)
- [x] NVD CVE refresh endpoint (`/api/intelligence/refresh`) + local KB
- [x] GitHub repo watches + change detection + optional rescan (`/api/github/watches`)
- [x] Signed artifacts manifest + `/api/scans/{run}/verify`
- [x] React Flow interactive Attack Graph
- [x] Redis optional cache + compose service; sandbox rlimit + optional Docker wrapper
- [~] Docker wrapper not exercised (no daemon); host Redis uses memory fallback
- [~] Aderyn binary unavailable (upstream retired)
- [~] False-positive rejection rule + unit test exists; corpus currently has 0 false positives

## Quality
- [x] Modular architecture, typed Pydantic API, unit + API tests (20 passing)
- [x] Reproducible analysis (run dirs, commands + outputs stored in DB and logs)
- [x] Structured logs (JSON lines + DB), error handling per stage/module
- [x] Rate limiting middleware (per-IP) + scan throttle
- [x] Secrets via env (`.env.example`), DB migrations runner (001..003)
- [x] Docker local development files — not built on host (no Docker daemon)
- [x] Documentation: README, ARCHITECTURE, RESEARCH, REPORT_FORMAT, EXECUTION_GUIDE, MISSION_N2

## Acceptance criteria check (original + Mission n2)
Original MVP: address scan ✓, identify contract ✓, proxy ✓, source/unavailable ✓, Slither isolated ✓,
findings ✓, source evidence ✓, TOK/ORA patterns ✓, Foundry test ✓, confirmed vs hypothesis ✓,
structured report ✓, inspect jobs ✓, atomic flash execution (fork demo; live key pending) ✓/~,
100 critical >$10k liquidity ~.

Mission n2: actual contract ✓, vulnerable test contract ✓, reproducible report ✓, isolated PoC ✓,
trace + expected/observed ✓, independent agent review ✓, false-positive rejection rule tested ✓,
patch applied to test copy ~, regression runner ~, evidence-backed final report ✓.
