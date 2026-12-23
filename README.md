# Sunset RPC, Subgraph & Defender Auditor

> Zero-dependency static scanner that flags **retired EVM chains/RPCs**, **dead The Graph endpoints**, and **legacy OpenZeppelin Defender references** across JSON, JS/TS, YAML, and TOML configs — ready to run locally or in CI.

## Core Rules (Node.js >= 22, Zero Dependencies)

1. **`RETIRED_CHAIN_OR_RPC` (`CRITICAL`)** — catches retired `chainId` values (Polygon zkEVM `1101`, `1442`, `2442`, Goerli `5`, Mumbai `80001`) and dead RPC hosts (`zkevm-rpc.com`, `rpc.ankr.com/polygon_zkevm`, `goerli.infura.io`, `polygon-mumbai`).
2. **`DEAD_SUBGRAPH_ENDPOINT` (`HIGH`)** — catches retired The Graph Hosted Service URLs (`api.thegraph.com/subgraphs/name/`) and dead/placeholder Studio endpoints.
3. **`LEGACY_AUTOMATION_REF` (`HIGH`)** — catches `@openzeppelin/defender-sdk`, `defender-relay-client`, `defender-autotask-client`, and `api.defender.openzeppelin.com`.

## Quickstart

```bash
# Run fixture & hygiene suite
npm test

# Audit a single file or entire repository (exit 0 = PASS, exit 1 = FAIL)
node src/audit.mjs fixtures/clean-config.json
node src/audit.mjs fixtures/
```

## Included Fixtures

| Fixture | Expected | Coverage |
| --- | --- | --- |
| `fixtures/clean-config.json` | `PASS` (0 findings) | Active Base/Arbitrum RPCs, Gateway subgraph, non-Defender automation |
| `fixtures/legacy-config.json` | `FAIL` | Triggers all 3 rules (`RETIRED_CHAIN_OR_RPC`, `DEAD_SUBGRAPH_ENDPOINT`, `LEGACY_AUTOMATION_REF`) |

## Fixed-Scope Sunset Cleanup Service

Remove broken networks, dead indexers, and legacy keeper dependencies cleanly with CI guardrails preventing regressions:

- **Pricing:** **`$1,500–$4,000 USDC`** fixed-scope dead-chain removal + dead-subgraph cleanup + Defender migration PR + automated CI guardrails
- **Delivery:** **48 hours – 5 days** via reviewable incremental PRs
- **Settlement:** **USDC multisig** (milestone-based; zero custodial key handling)
- **Contact:** [https://klintworthbowthorpe.xyz](https://klintworthbowthorpe.xyz) · `hello@klintworthbowthorpe.cv`

## Limitations

Curated static registry & string-match scan — update `data/retired-registry.json` as additional networks sunset and confirm runtime overrides (env vars/secrets) during PR scoping.
