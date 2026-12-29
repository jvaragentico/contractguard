# Report format reference

## 1. Platform report (`platform_report.txt`)

```
P0 — CRITICAL
================================================================================================
run      : <YYYYMMDD-HHMMSS-cN>
written  : <UTC datetime>
token    : <SYMBOL>  <address>
chain    : <network>
link     : <explorer>/address/<address>

1) [P0] CRITICAL — <title>

   chain        : <network>
   token        : <SYMBOL>  <address>
   liquidity    : $<n>   |   tier: <2> (0 = lending reserve, 1 = oracle-priced, 2 = dex token)
   rule         : TOK-01 — <catalog title> (catalog default P0)
   confidence   : confirmed
   function     : balanceOf
   <wrapped description>
   why it matters: <catalog why>
   fix: <catalog fix>
   preconditions: ...
   sequence: ...
   expected: ... | observed: ...
   ai note: ...
   evidence:
     pool = ...
     dex = ...
     reserve_in_usd = ...
     recorded_reserve_raw = ...
     token_balance_raw = ...
     total_supply_raw = ...
     recorded_reserve = ...
     token_balance = ...
     pair_functions.sync = True
     ...
```

Findings are grouped by severity (P0, P1, P2, P3, P4) and numbered across groups.

## 2. Slither report (`slither_report.txt`)

```
SLITHER — STATIC ANALYSIS REPORT
================================================================================================
contract : <name>  <address>
chain    : <network>
ran      : <YYYY-MM-DD HH:MM:SS>   (<secs>s)
SEVERITY SUMMARY
------------------------------------------------------------------------------------------------
   P0  CRITICAL     0
   P1  HIGH         0
   P2  MEDIUM       0
   P3  LOW          0
   P4  INFO         9
   ----------------------------------------
   total              9

<detections, or "No detector fired on this contract (within slither's static scope).">

================================================================================================
End of slither report
```

If source is unavailable (unverified), the text states that Slither was skipped and why.

## 3. Mythril report (`mythril_report.txt`)

Raw Mythril text style (tool output):

```
==== Exception State ====
SWC ID: 110
Severity: Medium
Contract: BeaconProxy
Function name: fallback
PC address: 0
An assertion violation was triggered.
...
--------------------
Initial State:
...
Transaction Sequence:
...
```

## 4. 3-in-1 combined (`3in1_report.txt`)

Header with run/contract/chain/depth/summary; then:
`SECTION 1/3 — PLATFORM REPORT (ContractGuard)`, `SECTION 2/3 — SLITHER — STATIC ANALYSIS REPORT`,
`SECTION 3/3 — MYTHRIL — SYMBOLIC EXECUTION REPORT`, footer `END OF 3-IN-1 REPORT`.

## 5. JSON (`findings.json`)

`schema: contractguard.report/v1`, `run_id`, `written`, `chain`, `address`, `contract`, `summary`,
`findings[]` (code, severity, confidence, status, title, module, contract_address, function_name, lines,
description, why_matters, preconditions, tx_sequence, economic_impact, expected, observed, remediation,
evidence, references, ai_notes), `tests[]`, `tools[]`, `ai{}`.

## 6. PDF (`audit_report.pdf`)

Title, run metadata, severity/status table, executive summary sentence, findings (with root cause, why it
matters, preconditions, sequence, impact, remediation, expected/observed, evidence), Test Laboratory results,
appendix with combined tool output.
