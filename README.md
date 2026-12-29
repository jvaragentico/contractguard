# ContractGuard

**Autonomous Web3 security scanner — multi-chain, evidence-backed, fork-verified.**

ContractGuard scans deployed EVM contracts across **7 chains** and turns them into evidence-backed
security findings: token accounting (reflection / fee-on-transfer / rebasing), oracle and price-source
risk, AMM reserve ↔ balance mismatches, DeFi economics — combined with Slither, Mythril, Semgrep,
Aderyn and Medusa output in one unified schema.

Every finding carries a stable rule code, severity, confidence, source lines, preconditions,
transaction sequence, remediation and an `evidence` object. **AI never promotes a finding to
“confirmed”** — only direct on-chain proof or a passing fork test can.

![ContractGuard security dashboard](docs/screenshots/dashboard.png)

---

## Contents

- [Screenshots](#screenshots)
- [What it does](#what-it-does)
- [Scan corpus at a glance](#scan-corpus-at-a-glance)
- [Case study: a confirmed P0](#case-study-a-confirmed-p0)
- [Architecture](#architecture)
- [Rule catalogue](#rule-catalogue)
- [Tech stack](#tech-stack)
- [Quick start](#quick-start)
- [CLI](#cli)
- [API](#api)
- [On-chain execution](#on-chain-execution)
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Design principles & honesty notes](#design-principles--honesty-notes)
- [License](#license)

---

## Screenshots

| Security dashboard | Findings (token + chain + evidence) |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Findings](docs/screenshots/findings.png) |

| Scan detail (tools, liquidity, dependency graph) | Reports (PDF / JSON / 3-in-1) |
|---|---|
| ![Scan detail](docs/screenshots/scan_detail.png) | ![Reports](docs/screenshots/reports.png) |

| Attack graph (agent-generated paths) | Execute lab (Foundry `cast` signing) |
|---|---|
| ![Attack graph](docs/screenshots/attack_graph.png) | ![Execute](docs/screenshots/execute.png) |

---

## What it does

- **Multi-chain by design** — Ethereum, BSC, Base, Arbitrum, Polygon, Optimism, Avalanche.
  Discovery resolves proxies (EIP-1967 / beacon / EIP-1167 / EIP-1822 / ZeppelinOS), DEX pairs
  (Uniswap V2 `getPair`, V3 `getPool` + factories), reserves, `balanceOf` and USD liquidity
  (Chainlink feeds + stable-pair fallback).
- **Pipeline per contract**
  1. **Discovery** — bytecode, verified source (Blockscout → Sourcify → Etherscan, keyless first),
     proxy hints, token metadata, ABI, function inventory, dependency graph.
  2. **Static** — Slither + own analysis modules (Token accounting, Oracle, AMM, Economics, General),
     plus Semgrep / Aderyn / Medusa adapters.
  3. **Symbolic** — Mythril on runtime bytecode (no source required).
  4. **AI reasoning** — optional OpenAI-compatible provider, with a deterministic heuristic fallback.
  5. **Verification** — generated Foundry fork tests and Echidna property harness; a finding becomes
     **confirmed** only from real on-chain evidence or a failing/passing test result.
  6. **Agents** — seven deterministic agents (Researcher, Hunter, Attack-Path Analyst, Reproduction
     Engineer, Independent Verifier, Remediation Engineer, Intelligence) produce attack paths,
     independent verification, patch + regression-test suggestions.
  7. **Reports** — 3-in-1, platform, Slither, Mythril, JSON, PDF and an HMAC-SHA256 signed manifest.
- **Continuous mode** — CoinGecko top-market-cap discovery loop, watchlist scheduler, inline worker
  (or standalone worker process / Docker Compose with Postgres + Redis).
- **Liquidity floor** — only contracts whose liquidity (or a single DEX pool) is ≥ `$10,000` are
  analysed (`CG_MIN_LIQUIDITY_USD`, default `10000`).
- **Execution lab (opt-in)** — direct / atomic / batch / Aave V3 flash-loan execution via the
  `AtomicFlashExecutor` helper, signed locally by Foundry `cast`; the private key is never persisted.
- **Dashboard** — Next.js 15 + React 19 UI: dashboard, findings, scan detail, test lab, reports,
  attack graph (React Flow), agents, evidence, watchlist, execute.

---

## Scan corpus at a glance

Real runs from the development host (snapshot, Dec 2026):

| Metric | Value |
|---|---|
| Contracts in scan corpus | **1,777** scans across **7 chains** |
| Completed scans | **1,003** |
| Chains | Ethereum 879 · BSC 338 · Base 199 · Arbitrum 137 · Polygon 104 · Avalanche 73 · Optimism 47 |
| Findings | **1,977** total |
| Confirmed findings | **79** (76 P0, 3 P2) — independently verified 73 |
| P0 by rule | EVM-07 Unprotected initializer 47 · TOK-11 Privileged function without access check 17 · TOK-01 Pair balance > total supply 8 · EVM-21 Unchecked ecrecover 4 |
| Severity mix | P0 76 · P1 123 · P2 550 · P3 111 · P4 1,117 |
| Agent runs / attack paths | 7,021 / 813 |
| Tool runs | Slither, Mythril, Foundry, Echidna 1,002 each; Semgrep/Aderyn/Medusa 713 each |
| Tests | 25 fork/invariant tests (17 passed, 6 failed, 2 error) |
| Rule codes | 46 (`TOK-*`, `ORA-*`, `AMM-*`, `ECO-*`, `GEN-*`, `EVM-*`) |
| API routes | 48 |

> Numbers move while a scan queue is draining — values above are from the local corpus at the
> time of writing.

### Case study: a confirmed P0

**SKUUB** (`0xf4d55360aa80ee4982e91c7b015fbd37dcceff35`, Polygon, unverified source):

- **P0 `TOK-01` — Pair balance exceeds total supply.**
  `balanceOf(quickswap pair) = 2,882,553,512,260.7427` vs `totalSupply = 10,000,000,000.0000`
  (8 decimals) — a reflection-rate invariant that is broken on-chain.
- Evidence: Foundry fork test **passed**, Echidna invariant falsified, Mythril SWC-101 / SWC-115
  on bytecode.
- The full report set (3-in-1, platform, Slither, Mythril, JSON, PDF) is in
  [`docs/sample_reports/skuub_polygon`](docs/sample_reports/skuub_polygon/).

A second sample run (verified Ethereum `Token`, solc 0.8.20) shows the clean-path behaviour:
Slither ran with 9 informational detectors and 0 P0–P3, Mythril ran on bytecode — see
[`docs/sample_reports/eth_token`](docs/sample_reports/eth_token/).

---

## Architecture

```
┌────────────────────────────┐        REST (/api/*)        ┌──────────────────────────────┐
│  Next.js 15 + React 19     │ ──────────────────────────▶ │  FastAPI (uvicorn)           │
│  dashboard (port 3000)     │ ◀────────────────────────── │  API + inline worker (:8000) │
│  React Flow attack graph   │                             └───────────────┬──────────────┘
└────────────────────────────┘                                             │ SQLAlchemy
                                                                            ▼
                                                          SQLite (default) / Postgres
                                                          scans · findings · contracts
                                                          tests · tools · agents · reports
                                                                            │  DB job queue
                                                                            ▼
                                    ┌──────────────────────────────────────────────────────┐
                                    │ Worker (thread or `python -m app.worker`)             │
                                    │ per-run dir: data/runs/<run_id>/{slither,mythril,     │
                                    │   foundry,echidna,reports}                            │
                                    └──────────────────────────────────────────────────────┘
```

**Pipeline stages**

```
Stage 1 discovery → Stage 2 static (Slither + modules A–E + Semgrep/Aderyn/Medusa)
→ Stage 3 symbolic (Mythril, bytecode) → Stage 4 economic models → Stage 5 AI reasoning
→ Stage 6 verification (Foundry fork tests, Echidna invariants) → Stage 7 agents
→ reports (3-in-1 / platform / slither / mythril / JSON / PDF / signed manifest)
```

**Key modules**

| Path | Role |
|---|---|
| `backend/app/config.py` | 7 networks, DEX factories, Chainlink price feeds, depth timeouts, liquidity floor |
| `backend/app/discovery.py` | Source & metadata: Blockscout → Sourcify → Etherscan, proxy hints |
| `backend/app/onchain.py` | Bytecode selectors, proxy resolution, pair discovery, reserves, USD liquidity |
| `backend/app/analysis/` | `token_accounting` (A), `oracle` (B), `amm` (C), `econ` (D), `general` (E), `advanced` |
| `backend/app/rules.py` | Rule catalogue: 46 codes with default severity, rationale, remediation |
| `backend/app/services/` | `pipeline`, `slither_runner`, `mythril_runner`, `foundry_gen`, `echidna_runner`, `agents`, `ai`, `reports`, `signing`, `extra_static`, `continuous`, `intelligence`, `sandbox` |
| `backend/app/executor.py` | Deploy/call the flash executor with Foundry `cast`; key never stored |
| `backend/app/main.py` | 48 REST endpoints, rate limiting, RBAC keys, CORS |
| `frontend/app/*` | Dashboard, scan, findings, reports, attack-graph, agents, evidence, lab, watch, execute |

### Confidence model

| Status | Meaning |
|---|---|
| `confirmed` | Direct on-chain evidence (e.g. `balanceOf(pair) > totalSupply()`) or an executed fork test |
| `hypothesis` | Static / symbolic / AI reasoning; not claimed as proven |
| `potential` | Pattern present, needs manual review |
| `info` | Informational (P4) |

AI reasoning never changes confidence; only the verification stage does.

---

## Rule catalogue

46 rule codes across six families:

| Family | Examples |
|---|---|
| `TOK` — token accounting | TOK-01 pair balance > total supply · TOK-05 reflection/fee-on-transfer · TOK-11 privileged function without access check · TOK-12 mint/burn asymmetry |
| `ORA` / `ORC` — oracle & price source | ORA-01 hard-coded / stale price · ORA-08 circuit-breaker pinning · ORC-02 lending solvency priced from spot · ORC-03 price function from reserves |
| `AMM` — AMM & DEX | AMM-01 reserve/balance mismatch |
| `ECO` — DeFi economics | ECO-01 vault share inflation (first depositor) |
| `EVM` — EVM / Solidity | EVM-07 unprotected initializer · EVM-21 unchecked `ecrecover` · EVM-02 `delegatecall` to user input |
| `GEN` — general static | GEN-04 unsafe `delegatecall` · GEN-11 arithmetic (Mythril SWC-101) · GEN-14 … |

Full definitions: `backend/app/rules.py`.

---

## Tech stack

**Backend:** Python 3.12, FastAPI, SQLAlchemy 2, Pydantic 2, httpx, eth-abi, eth-utils, reportlab,
SQLite (default) / PostgreSQL, optional Redis cache.  
**Analysis tooling:** Slither, Mythril, Foundry (`forge`/`cast`), Echidna, Semgrep, Aderyn, Medusa,
native `solc`.  
**Frontend:** Next.js 15, React 19, TypeScript 5, `@xyflow/react` (attack graph).  
**Ops:** Docker Compose (Postgres + Redis + API + worker + frontend), Makefile, setup scripts.

---

## Quick start

### Docker Compose (all-in-one)

```bash
docker compose up --build
# API + docs  → http://localhost:8000/docs
# dashboard   → http://localhost:3000
```

### Local development

Requirements: Python 3.12+, Node 20+, and (optionally) Slither, Mythril, Foundry, Echidna.

```bash
# 1) backend
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
cd backend && ../.venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000

# 2) frontend (new terminal)
cd frontend
npm install
npm run dev -- -p 3000
```

Open <http://localhost:3000>. The API worker drains queued scans automatically
(`CG_INLINE_WORKER=1`).

### Windows + WSL (the host this was built on)

```powershell
# backend (WSL)
wsl -d Ubuntu -- bash /mnt/c/path/to/contractguard/start_backend.sh

# dashboard (Windows)
C:\path\to\contractguard\start_frontend.cmd
```

Both start scripts are path-independent (`%~dp0` / `BASH_SOURCE`).
The WSL helper uses a native-FS venv at `$HOME/cg-venv` (`CG_VENV` to override) and installs the
minimum Python deps if missing.

### Optional toolchain

`scripts/setup.sh` installs Slither, Mythril (separate py3.11 venv), Echidna, native solc and
Foundry. It is tuned for an aarch64 Linux host — adapt the download URLs for x86_64.
Without them the pipeline still runs: missing tools are recorded honestly as `skipped` / `failed`
in the scan's tool runs.

### Configuration

Copy `.env.example` to `.env` and uncomment what you need. Sensible defaults exist for every
setting. Notable knobs:

| Variable | Default | Meaning |
|---|---|---|
| `CG_MIN_LIQUIDITY_USD` | `10000` | Skip contracts whose liquidity (or a single pool) is below this |
| `CG_MAX_SCANS_PER_MINUTE` | `20` | Scan queue throttle |
| `CG_INLINE_WORKER` | `1` | Inline worker thread in the API |
| `CG_ANALYST_KEY` / `CG_ADMIN_KEY` / `CG_VIEWER_KEY` | unset | Optional `X-API-Key` RBAC |
| `CG_PRIVATE_KEY` | unset | Optional server-side signing key (prefer the UI per request) |

See `.env.example` for the full list (RPC overrides, Etherscan key, AI provider, tool binaries, etc.).

---

## CLI

```bash
cd backend
../.venv/bin/python -m app.cli scan --chain polygon \
  --address 0xf4d55360aa80ee4982e91c7b015fbd37dcceff35 --depth standard
../.venv/bin/python -m app.cli list

../.venv/bin/python -m app.discover --max-new 200 --depth quick   # CoinGecko discovery
../.venv/bin/python -m app.batch --help                           # bulk enqueue
```

---

## API

48 REST endpoints (Swagger at `/docs`). Highlights:

| Method & path | Description |
|---|---|
| `POST /api/scans` | Enqueue a scan `{chain, address, depth}` |
| `GET /api/scans/{run_id}` | Scan detail (contract, stage, summary) |
| `GET /api/scans/{run_id}/findings` · `/tests` · `/tools` · `/logs` · `/report?format=…` | Artifacts |
| `GET /api/findings` · `GET /api/findings/{id}` | Findings with token name, chain, evidence |
| `GET /api/stats` | Dashboard aggregates |
| `GET/POST/PATCH/DELETE /api/watches` | Continuous watchlist |
| `GET /api/attack-paths` · `/api/agents` | Agent outputs |
| `POST /api/executions` · `POST /api/executions/deploy` · `GET /api/executions` | Execution lab |

---

## On-chain execution

Opt-in, from the **Execute** page (`/execute`) or API:

- Modes: `direct` (EOA), `atomic` (single call via helper), `batch` (call sequence),
  `flash` (Aave V3 `flashLoanSimple` callback).
- `contracts/AtomicFlashExecutor.sol` — owner-only `execute` / `executeBatch` / `flashExecute` /
  `withdraw` / `sweep`.
- Signing is done locally with Foundry `cast`. The private key is supplied per request and is
  never persisted server-side; only the derived sender address is stored.
- The key input has a “Remember key in this browser localStorage” checkbox — **unchecking deletes
  the stored key**.

---

## Tests

```bash
cd backend && ../.venv/bin/python -m pytest tests -q     # 20 tests: units, API smoke, agents
cd frontend && npm run build                             # production build
```

- Unit tests: selectors, rule catalogue, report formats, Mythril parser.
- API smoke tests run against an isolated temporary DB.
- `data/logs/<run>.log` keeps structured JSON lines for every run; each tool invocation is
  recorded in `tool_runs`.

---

## Repository layout

```
backend/
  app/                    FastAPI app, analysis modules, services, rules, config
  tests/                  pytest suite
  requirements.txt
frontend/
  app/                    Next.js App Router pages (dashboard, findings, scans, reports, …)
  lib/api.ts              API client, labels, chain display helpers
contracts/
  AtomicFlashExecutor.sol
docs/
  ARCHITECTURE.md, EXECUTION_GUIDE.md, MISSION_N2.md, REPORT_FORMAT.md, RESEARCH.md, …
  screenshots/            UI screenshots used in this README
  sample_reports/         Full report sets for SKUUB (Polygon) and an Ethereum token
scripts/                  setup.sh, run_local.sh, demo.sh
start_backend.sh          WSL/Linux one-command backend start
start_frontend.cmd        Windows dashboard start
docker-compose.yml        Postgres + Redis + API + worker + frontend
```

---

## Design principles & honesty notes

- **Evidence over claims.** A finding is `confirmed` only when the pipeline has direct on-chain
  proof or an executed test result. Everything else stays a hypothesis with its evidence attached.
- **Honest failures.** Missing tools or unverified sources are recorded as `skipped`/`failed` with
  the error message, not hidden.
- **Oracle findings remain hypotheses.** 38 oracle-related findings (ORA/ORC) were produced, all
  P1 hypotheses — no P0 oracle exploit has been proven yet. The P0s confirmed so far are
  source-decisive invariants (unprotected initializer, missing access control, broken
  pair-balance invariant, unchecked `ecrecover`).
- **Liquidity floor.** Scans below `$10k` liquidity are marked `skipped` rather than analysed.
- **No fabricated results.** Nothing in this repo is a demo mock-up; every number above comes from
  the local SQLite corpus (`data/contractguard.db`, excluded from git).
- **Not audited / not production-ready.** This is a research-grade tool. It has no user accounts,
  and the API is keyless unless `CG_*_KEY` variables are set — bind it to localhost or put it
  behind a proxy for anything public. See [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md) for the
  known issues.
- **Legacy contracts.** Solidity < 0.8 verified sources need a matching solc to compile under
  Slither; otherwise the failure is reported honestly.
- **Mythril scope.** Runs on runtime bytecode only; SWC findings stay low-confidence hypotheses
  until tested.

---

## License

MIT — see [LICENSE](LICENSE).
