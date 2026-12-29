# Mission n2 remediation + regression demonstration

Acceptance #8 "apply a proposed fix to a test copy" and #9 "run regression tests" are
demonstrated with a self-contained Foundry project:

- `examples/vault/src/Vaults.sol`
  - `VulnerableVault` — first-depositor share-inflation bug:
    first depositor owns 1 wei share, donates assets, victim deposit mints `0` shares.
  - `FixedVault` — patched copy using virtual shares/assets offset:
    `amount * (totalShares + 1) / (assetsBefore + 1)`.
- `examples/vault/test/Vault.t.sol`
  - `testVulnerableFirstDepositorZeroShares` — reproduces the bug (`minted == 0`).
  - `testFixedFirstDepositorGetsShares` — regression test after the fix (`minted > 0`).

Run:

```bash
bash /home/max/contractguard/scripts/remediation_demo.sh
```

Verified output in this environment:

```
Ran 2 tests for test/Vault.t.sol:VaultRegression
[PASS] testFixedFirstDepositorGetsShares() (gas: 910768)
[PASS] testVulnerableFirstDepositorZeroShares() (gas: 881946)
Suite result: ok. 2 passed; 0 failed; 0 skipped
```

The patch is applied only to the test-copy contract (`FixedVault`); no production system or
deployment is modified. For scan findings, Agent 6 writes `patch` and `regression_test` fields
as proposals; a human/CI applies them.
