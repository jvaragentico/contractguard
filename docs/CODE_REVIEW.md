# Code Review — ContractGuard v1.4

Reviewer: Hermes (AI pair engineer) · Date: 2026-12-29
Scope: `backend/`, `frontend/`, scripts, repo hygiene; static review plus a live run of the app
and the test suite (20/20 pass).

Overall: the codebase is well-structured for a research project and unusually disciplined about
evidence and honesty. It is **not hardened for a public deployment** — treat the items below as
pre-conditions before exposing the API beyond localhost.

---

## 1. What is done well

- **Clean separation of concerns** — `app/services/*` per stage (slither, mythril, foundry,
  echidna, agents, ai, reports, signing, pipeline), analysis modules under `app/analysis/`,
  rules centralised in `app/rules.py`, typed SQLAlchemy models + a versioned migration runner
  (`schema_migrations`).
- **Evidence-first confidence model** — only pipeline verification can promote a finding to
  `confirmed`; the AI layer explicitly never does (`services/ai.py`). Failed/skipped tools are
  recorded truthfully in `tool_runs`.
- **Every scan is isolated** — its own `data/runs/<run_id>/` directory, subprocess timeouts per
  depth, no shell interpolation in `executor.py` (`subprocess.run([...])` arg lists, key format
  validated with a strict regex).
- **Real test coverage for the core** — 20 tests covering units, API smoke on an isolated DB and
  agents.
- **Reports are verifiable** — HMAC-SHA256 signed artifact manifest per scan (`services/signing.py`).
- **Rate limiting & optional RBAC** exist out of the box (`main.py`, `CG_*_KEY` env vars).
- **No secrets persisted server-side** — the execution key is only derived into a sender address.
- **Sensible defaults everywhere** — keyless Blockscout/Sourcify discovery, public RPC defaults,
  deterministic AI fallback, SQLite default DB → the app runs with zero configuration.

---

## 2. Issues

### High — before any public deployment

| # | Issue | Where | Recommendation |
|---|---|---|---|
| H1 | **API is fully open by default.** With no `CG_*_KEY` set, every endpoint — including `/api/executions` (which signs and sends transactions with a caller-supplied key) — is reachable from any network that can reach the port. The server also binds `0.0.0.0`. | `main.py` (auth check `if config.API_KEY …`), start scripts use `--host 0.0.0.0` | For any non-local deployment set `CG_ADMIN_KEY`/`CG_ANALYST_KEY`/`CG_VIEWER_KEY`, bind `127.0.0.1` by default, and put the API behind a reverse proxy + TLS. Consider refusing to start on a non-loopback host when no key is configured. |
| H2 | **Wildcard CORS with credentials.** `allow_origins=["*"]` together with `allow_credentials=True` is an invalid/unsafe combination: any origin can call the API from a browser, and credentialed requests are rejected by browsers anyway. | `main.py:28` | Read allowed origins from an env var (default the dashboard origin `http://127.0.0.1:3000`), drop `allow_credentials=True` unless cookies are used. |
| H3 | **SSRF surface via `rpc_url`.** `POST /api/scans` (and execution endpoints) accept an arbitrary `rpc_url` that is used for outbound RPC calls. | `main.py` request models; `config.rpc_url()` / `RpcClient` | Validate the URL: reject private/link-local/metadata IPs unless `CG_ALLOW_PRIVATE_RPC=1`, or use an allowlist of hosts. |
| H4 | **`.gitignore` missed runtime secrets.** `data/.signing_key` (report HMAC secret) and other `data/*` files were not ignored in the source tree. | `.gitignore` (old) | Fixed in this GitHub copy: the whole `data/` directory is ignored and the signing key is generated on first run. Never commit `data/`. |

### Medium

| # | Issue | Where | Recommendation |
|---|---|---|---|
| M1 | **Private key as a CLI argument.** `cast` is invoked with `--private-key <key>`; it is visible in the local process table (`ps`) and in error messages if `cast` echoes the command. | `executor.py` (`_cast`, send/deploy paths) | Low-risk on a single-user host; for shared hosts pass the key via env (`--private-key` is the only `cast` option today, so consider `cast wallet sign`/stdin or a keystore file, or run in a dedicated container). Document the trade-off. |
| M2 | **SQLite on a Windows-mounted drive (WSL).** WAL failures ("unable to open database file") were observed when a second writer touched the DB while the API was running. | data path `/mnt/c/...`, SQLite WAL | Use the native Linux FS for `CG_DATA_DIR`, or Postgres (compose file already provides it). Add a startup check/warning. |
| M3 | **Fixed `NATIVE_SOLC` selection logic was a real bug** on x86_64 WSL (ARM solc → "Exec format error" in the deploy flow). Fixed during the session by `_pick_solc()` + a linux-amd64 solc. | `config.py:_pick_solc` | Keep the arch check; add a unit test that `NATIVE_SOLC` exists and is executable. |
| M4 | **Deprecated FastAPI `@app.on_event("startup"/"shutdown")`** — 5 DeprecationWarnings in the test run. | `main.py:93,102` | Migrate to a `lifespan` async context manager. |
| M5 | **No `/api/health` liveness that doesn't touch the DB** — the dashboard polls `/api/stats` (heavy aggregate, ~every 5 s per tab) and this dominated server time under load. | `frontend/app/*` polling, `main.py:/api/stats` | Add a cheap `/health` or cache `/api/stats` for a few seconds; reduce client poll interval when the tab is hidden. |

### Low / polish

| # | Issue | Where | Recommendation |
|---|---|---|---|
| L1 | Stale hard-coded paths from a previous host (`/home/max/contractguard`, `C:\Users\jojd1\Desktop\contractguard-v1.4`) in `.env.example`, `start_backend.sh`, `start_frontend.cmd`, README. | repo-wide | Fixed in this GitHub copy: scripts are path-independent (`BASH_SOURCE` / `%~dp0`), `.env.example` uses placeholders. |
| L2 | Large tool binaries in the working tree (`tools/echidna` 37 MB, `tools/medusa` 23 MB, `tools/solc/*-arm` 15 MB) and a 120 MB SQLite DB. | `tools/`, `data/` | Excluded from the GitHub copy and added to `.gitignore`; `scripts/setup.sh` downloads them. |
| L3 | Scratch scripts committed alongside the app (`backend/scratch_test_new.py`, `reanalyze*.py`, `commands.txt`, `README.txt`). | `backend/` root | Scratch files left out of the GitHub copy. |
| L4 | No `LICENSE` in the v1.4 directory (the earlier copy had MIT). | root | MIT `LICENSE` added to the GitHub copy. |
| L5 | `start_backend.sh` starts a discovery loop at the end; stopping the backend does not stop it. | `start_backend.sh` | Document how to stop both, or use a process supervisor. |
| L6 | Frontend hard-codes the API base URL default to `http://127.0.0.1:8000`; a remote deployment must set `NEXT_PUBLIC_API_URL`. | `frontend/lib/api.ts` | Documented in README; good enough. |

---

## 3. Code-level observations (positive and negative)

- `_token_map()` batch lookup avoids N+1 queries when serialising findings/scans — good pattern.
- Scan statuses are explicit: `queued → running → done | failed | skipped`; the liquidity-floor
  gate sets `skipped` with a summary explaining the reason. The worker only picks up `queued`
  rows, so skipped scans are not retried forever.
- `findings` dedupe/merge logic is centralised in `pipeline._save_finding`; re-analysis keeps
  existing rows and adds new ones.
- Potential improvement: `main.py` is a large single module (48 routes). Splitting into
  `routers/scans.py`, `routers/findings.py`, etc. would improve readability.
- Potential improvement: some request handlers mix validation, DB and business logic; moving
  execution paths behind a service layer would make them easier to test.
- `services/agents.py` is deterministic (string heuristics) — honest naming would be helpful in
  docs (they are "rule-driven agents", not LLM agents). README already calls them deterministic.

---

## 4. Repo hygiene for GitHub (applied in the `contractguard` copy)

- [x] Excluded `data/` (120 MB DB, runs, logs, signing key), `.venv`, `node_modules`, `.next`,
      tool binaries, `__pycache__`, scratch files.
- [x] New `.gitignore` covering the above + `.env*` (except `.env.example`).
- [x] Path-independent start scripts; generic `.env.example`.
- [x] MIT `LICENSE` restored.
- [x] New `README.md` with screenshots (`docs/screenshots/*.png`, 1440×900, captured from the
      live app), real corpus numbers, architecture, quick start, honest limitations.
- [x] Size: **~3.2 MB**, 107 files — well under GitHub limits (no file > 1 MB except screenshots).

## 5. Suggested next steps (engineering, not required for the portfolio)

1. Add `CG_HOST` default `127.0.0.1` and a startup warning when bound to `0.0.0.0` without keys (H1).
2. Restrict CORS origins + fix the credentials combination (H2).
3. Validate `rpc_url` against private IP ranges (H3).
4. Cache `/api/stats` or add a cheap `/health` (M5).
5. Move `on_event` handlers to `lifespan` (M4).
6. Split `main.py` into routers (readability).
