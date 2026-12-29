# Batch scan — Ethereum smart contracts with native balance > 1000 ETH

Source list: Etherscan Top Accounts (/accounts/1..233, contract rows only), fetched 2026-12-18.
File: `data/batches/eth_balance_gt1000.json` (140 contracts, min 1002.29 ETH, max 94,819,439.6 ETH — Beacon Deposit Contract).

Command:
```
cd backend && python -m app.batch --chain ethereum --file ../data/batches/eth_balance_gt1000.json --depth quick --workers 4
```
Depth `quick` (discovery + static modules + Slither if verified; Mythril/Echidna skipped by design).

Results:
- 140 addresses in list; 138 scanned successfully (latest done scan per address), 2 reported `no contract code` at latest block:
  `0x56099a588ad9515dd78f0f7dc831aa7d6897e9b7`, `0x55423da56319ddd796dcd6deb9eb8e885c9241f6`
  (likely self-destructed/destroyed contracts still listed by Etherscan).
- First pass: 101 done, 39 failed due to RPC 429 (eth.drpc.org). Retry 1 (1rpc.io): +12 done (27 hit free-plan limit). Retry 2 (publicnode): +25 done, 2 no-code.
- 97 of 138 verified source; 52 proxies detected.
- Findings (latest scan per address): 798 total.
  - Severity: P1=7, P2=85, P3=25, P4=681.
  - Status: hypothesis=76, potential=40, info=682, confirmed=0 (quick depth; tests only for tokens/vaults, none promoted).
  - Top codes: GEN-14=676 (Slither informational), GEN-04=36, GEN-11=19, GEN-12=17, GEN-03=13, GEN-05=12, GEN-01=10.
  - P1 examples: TOK-02 fee-on-transfer (0xd569d3…, 0xa205d7…), ORA-01 spot price (0xb3775f…, 0x54896f…),
    GEN-01 reentrancy-balance (0xa205d7… Launchpad.release), ECO-01 vault inflation (0xe6d8d8…, 0xac0f90…).
- ECO-01 recheck: initial two ECO-01 confirmed promotions were caused by a test revert; test updated to use try/catch and promotion
  only when output contains "mints 0 shares". Rechecked both contracts (runs 20261218-164024-c189/c190): hypothesis, not confirmed.
