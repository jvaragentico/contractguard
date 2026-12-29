# Research: open-source solutions and integration APIs

## Existing tools compared

| Tool | Role | Integration |
|---|---|---|
| Slither (crytic) | Solidity static analysis, 100+ detectors | CLI `slither <file> --solc <path> --json out.json`; JSON `results.detectors` mapped to GEN-* rules |
| Mythril (ConsenSys) | Symbolic execution (SWC checks) | CLI `myth analyze -f runtime.bin --bin-runtime -o text --execution-timeout N`; parsed by SWC ID |
| Echidna (crytic) | Property-based stateful fuzzing | Generated harness with `echidna_*` properties, `--rpc-url` fork, `--format text` |
| Foundry (forge) | Fork tests / invariants | Generated `CGTestBase` tests (no forge-std dependency), `forge test --fork-url ... --use solc -vv` |
| Blockscout API v2 | Verified source, ABI, proxy hints | `GET /api/v2/smart-contracts/{address}`; `additional_sources`, `implementations`, `proxy_type` |
| Sourcify v2 | Decentralized verification fallback | `GET https://sourcify.dev/server/v2/contract/{chainId}/{address}?fields=sources,compilation,abi` |
| Etherscan V2 | Optional explorer API | `GET https://api.etherscan.io/v2/api?chainid=&module=contract&action=getsourcecode&apikey=` |
| 4byte-style selector table | Bytecode function inventory | Built-in selector map (ERC20, V2 pair, V3 pool, ERC4626, oracle, proxy, admin) |

Overlaps: Slither/Mythril both cover generic detectors; ContractGuard keeps Slither/Mythril sections raw and maps
their output into the same finding schema, adding module A–D economic checks that neither performs. Tenderly/Forta/
OpenZeppelin Defender were reviewed as hosted alternatives; the MVP stays self-hosted with read-only RPC.

## API notes discovered during implementation

- Blockscout v2 for Polygon is behind Cloudflare for curl → fallback chain required (Sourcify, then Etherscan V2 with key).
- Sourcify v1 endpoints were removed; v2 uses `/server/v2/contract/{chainId}/{address}` (fields query).
- Etherscan V1 is deprecated; V2 requires a key (`chainid` parameter).
- Slither needs a solc binary compatible with pragma; `solc-select` artifacts are x86_64, so on aarch64 a native
  `solc 0.8.33` (first release with `solc-static-linux-arm`) is used for 0.8.x sources.
- Mythril 0.24.8 pins `z3-solver<=4.12.5.0`, which has no aarch64 wheel → separate Python 3.11 venv with
  `z3-solver==4.13.4.0` installed via `--no-deps` + explicit dependency list.
- Echidna 2.4.0 aarch64 release tarball works on the host; compile uses `solc` from PATH (native wrapper).
- Unverified contracts: Slither skipped; Mythril still analyses runtime bytecode; accounting modules use eth_call proofs.
