# Architecture

## Components

| Component | Path | Responsibility |
|---|---|---|
| Frontend dashboard | `frontend/` (Next.js App Router + TS) | Dashboard, New Scan, Contract Analysis (per-run tabs), Findings, Test Lab, Reports |
| Backend API | `backend/app/main.py` (FastAPI) | Typed REST, CORS, rate limiting, optional API key, report downloads |
| Contract discovery | `backend/app/discovery.py`, `onchain.py` | Bytecode, verified source (Blockscout → Sourcify → Etherscan), proxy resolution, pairs, prices |
| Static workers | `services/slither_runner.py`, `analysis/*` | Slither subprocess + Modules A–E with unified findings |
| Symbolic worker | `services/mythril_runner.py` | Mythril on deployed runtime bytecode |
| Fuzzing worker | `services/echidna_runner.py` | Generated property harness on fork (`echidna_*`) |
| Foundry worker | `services/foundry_gen.py` | Generates Solidity tests + runs `forge test --fork-url` |
| Economic engine | `analysis/amm.py`, `oracle.py`, `econ.py` | Reserve/balance checks, oracle sourcing, vault/lending/reward patterns |
| AI reasoning | `services/ai.py` | OpenAI-compatible provider abstraction + heuristic fallback; annotates only |
| Job queue | `scans` table (`queued→running→done/failed`) | Inline thread (dev) or `app.worker` process (prod) |
| Database | `models.py`, `migrations.py` | SQLite or PostgreSQL via `CG_DATABASE_URL` |
| Audit history | `scans`, `findings`, `tool_runs`, `test_runs`, `logs`, `reports` | Inspectable per run |
| Mission n2 agents | `services/agents.py`, `agent_runs`, `attack_paths` | 7 deterministic agents: researcher, hunter, attack path, repro, independent verifier, remediation, intelligence |
| Continuous scheduler | `services/continuous.py`, `watches` | Watchlist intervals enqueue scans in worker loop |
| Execution | `executor.py`, `contracts/AtomicFlashExecutor.sol`, `executions`, `deployments` | cast-signed direct/atomic/batch/Aave flash execution |

## Pipeline stages

1. **Discovery** — validate address/network, `eth_getCode`, block number, proxy slots (EIP-1967 impl/admin/beacon, EIP-1167, EIP-1822, ZeppelinOS unstructured), implementation bytecode check, source retrieval, dependency graph nodes/edges, token metadata, DEX pair discovery (V2 `getPair(token, quote)` for configured quotes, V3 `getPool` fee tiers 100/500/3000/10000), reserves + `balanceOf(pair)`, USD price (Chainlink `latestAnswer` with stable V2-pair fallback).
2. **Static** — Slither in `data/runs/<run>/slither` with sources written to disk; own modules A–E; Slither detections converted to GEN-* rules with lines/functions.
3. **Symbolic** — Mythril `analyze -f runtime.bin --bin-runtime -o text`, parsed by SWC ID; skipped at `quick` depth.
4. **Economic** — covered by modules B/C/D (spot-price dependence, reserve discrepancies, vault inflation, liquidation/reward patterns, rounding).
5. **AI reasoning** — provider abstraction (`CG_AI_BASE_URL`, `CG_AI_API_KEY`, `CG_AI_MODEL`); heuristic fallback otherwise. Never changes status/confidence.
6. **Verification** — Foundry tests for confirmed/supported findings (TOK-01, AMM-01, TOK-02 with holder, ECO-01) run with `--fork-url`; Echidna property harness at standard/deep; results stored in `test_runs`.
7. **Reports** — platform/slither/mythril/3-in-1 text, JSON, PDF; persisted in `reports`.

## Database schema (main tables)

- `scans(id, run_id, chain, address, depth, rpc_url, status, stage, error, created_at, started_at, finished_at, duration_ms, summary JSON)`
- `contracts(scan_id, address, chain, name, symbol, decimals, total_supply, is_verified, is_proxy, proxy_type, implementation, source_available, source_files JSON, abi JSON, bytecode, functions JSON, dependencies JSON, metadata_json JSON)`
- `findings(scan_id, code, severity, confidence, status, category, title, module, contract_address, function_name, lines JSON, description, why_matters, preconditions, tx_sequence, economic_impact, expected, observed, remediation, evidence JSON, references JSON, ai_notes)`
- `test_runs(scan_id, finding_code, kind, file_path, source, status, passed, output, duration_ms)`
- `tool_runs(scan_id, tool, command, status, duration_ms, output_path, summary JSON)`
- `logs(scan_id, ts, level, stage, message, data JSON)`
- `reports(scan_id, format, path)`
- `agent_runs(scan_id, agent, role, status, task, summary, result_json, started_at, finished_at)`
- `attack_paths(scan_id, finding_id, code, entrypoint, permissions, preconditions, functions JSON, state_transitions JSON, dependencies JSON, impact, exploitability, steps JSON, status)`
- `watches(...)`, `executions(...)`, `deployments(...)`
- `schema_migrations(id, applied_at)`

Migration runner executes `MIGRATIONS` in order and records applied ids; `001_initial` creates tables (works on SQLite and PostgreSQL).

## Rule codes

- **TOK-01..08** token accounting (`token_accounting.py`)
- **ORA-01..06** oracle (`oracle.py`)
- **AMM-01..04** reserves/AMM (`amm.py`)
- **ECO-01..06** DeFi economics (`econ.py`)
- **GEN-01..14** general (Slither/Mythril + own heuristics) (`general.py`)

Severities: P0 critical, P1 high, P2 medium, P3 low, P4 info. Statuses: confirmed, hypothesis, potential, info.

## Isolation

Each scan gets `data/runs/<run_id>/` with subdirs per tool. Subprocess timeouts: quick (slither 60s, mythril skipped, forge 90s),
standard (120s, 90s, 120s, echidna 60s), deep (180s, 150s, 180s, echidna 120s). The public web server can run with
`CG_INLINE_WORKER=0` and a separate worker container/process so fuzzing never blocks API threads.
