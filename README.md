# Slashline

**A programmable payment card for autonomous agents on Stellar.**

Slashline stops a rogue agent from draining your treasury. It also punishes any paid service that takes money and returns bad data.

Built for **Stellar Hacks: Full Orbit**, Slashline runs natively on Stellar Protocol 30 with zero mocks.

---

## Why Slashline exists

Autonomous software agents now pay for data and compute using the `x402` web payment standard. That creates a two-sided trust gap.

1. **Buyer risk**: Giving an agent a raw private key lets prompt injection or a runaway loop empty the whole wallet.
2. **Seller risk**: An agent pays upfront with no automatic recourse if the provider returns garbage or times out.

Slashline closes both gaps directly inside one Soroban smart contract.

---

## How it works

```mermaid
flowchart LR
  Owner["Human Owner\nPost-Quantum Root Key"] -->|sets caps & kill-switch| Vault["Slashline Vault\nSoroban Protocol 30"]
  Agent["AI Agent\nScoped Session Key"] -->|signs intent| Vault
  Vault -->|pays x402 & writes receipt| Provider["Paid x402 Service\n100 XLM Bond Staked"]
  Provider -->|bad payload / timeout| Jury["Watchtower Jury\n2-of-3 BLS12-381 Quorum"]
  Jury -->|1 pairing check| Vault
  Vault -->|slashes bond: refund + bounties| Jury
```

### 1. Buyer protection on-chain

The human owner funds the vault and registers scoped session keys for agents. Every payment must obey strict on-chain rules inside `__check_auth` and `pay_x402`:

- **Per-call limit**: `max_per_tx` caps any single transfer.
- **Rolling budget**: `window_limit` and `window_secs` cap total spending over time.
- **Merchant allowlist**: `allowed_recipients` blocks transfers to unknown addresses.
- **Expiry and replay guard**: `expires_at` and unique nonces stop stale or replayed intents.

### 2. Post-quantum emergency governance

The owner binds a 1,312-byte `ML-DSA-44` post-quantum root key via `set_pq_root` using Protocol 30 `CAP-0087` and `ml_dsa_44_verify`.

If a classic key is compromised, any relayer can submit a signed post-quantum message to `pq_emergency_pause` or `pq_revoke_agent`. Once locked via `PqLocked`, classic keys cannot unpause the vault or withdraw funds.

### 3. Seller accountability via Watchtower Jury

Paid services stake a collateral bond in the vault through `stake_provider_bond`. Bond funds stay strictly segregated from vault funds via `TotalBondsStaked`.

Up to 16 independent watchtower verifiers register `G1` public keys with an on-chain Proof of Possession check via `CAP-0059` `bls12_381`. Duplicate keys and points at infinity are rejected on-chain.

If a provider breaks its promise, a quorum of watchtowers aggregates one compact `G2` signature and calls `slash_with_quorum`. One constant-cost `pairing_check` slashes the provider bond, refunds the vault, and pays pro-rata watchtower bounties.

---

## Repository map

| Path | Role |
|---|---|
| `contracts/agent-guard/src/lib.rs` | Soroban Protocol 30 vault, post-quantum kill-switch, and Watchtower Jury |
| `contracts/agent-guard/src/types.rs` | On-chain policies, receipts, bonds, watchtowers, and error codes |
| `contracts/agent-guard/src/test.rs` | 8 Rust unit and regression tests covering `__check_auth` and quorum slashing |
| `src/vault-client.ts` | Intent hashing, post-quantum signing, and watchtower signature aggregation |
| `src/x402-server.ts` | Paid web endpoint verifying on-chain receipts with concurrent replay locking |
| `src/mcp-server.ts` | Agent tool server exposing `vault_status`, `fetch_paid_resource`, and `get_receipt` |
| `src/demo-testnet.ts` | End-to-end Stellar Testnet deployer, live flow, and 8 hostile attack checks |

---

## Live Stellar Testnet proof

- **Contract**: [`CDRMXYD2UXV7VWHSGEDFLO4YCI4BEOOIE3HFSI7NHCWNQIBGQON3UA5A`](https://stellar.expert/explorer/testnet/contract/CDRMXYD2UXV7VWHSGEDFLO4YCI4BEOOIE3HFSI7NHCWNQIBGQON3UA5A) built with `soroban-sdk v30.1.0` and 21 exported functions
- **Wasm digest**: `8e8baac34604f1db5ddb9b5b3799297e7a779ed67ba993f87e7def0d24f1048f` with 0 compiler warnings
- **Rust test suite**: 8/8 passing, including `PaymentReceipt` tracking, bond segregation, batch limits, and infinity-point rejection

### Live Protocol 30 transactions

| Step | Stellar.Expert transaction |
|---|---|
| Stake 100 XLM provider bond | [`9e6b7ccb...04c899d`](https://stellar.expert/explorer/testnet/tx/9e6b7ccb14cd9176b0c66bc92301f7b50454bec3f8bfa375e3779322b04c899d) |
| Post-quantum emergency pause | [`40f94943...c9d58a1`](https://stellar.expert/explorer/testnet/tx/40f94943ad106d0412639b26a1cc32f57efd64ff40392073afaf96bc1c9d58a1) |
| Post-quantum unpause | [`745ba13f...d23e4d9`](https://stellar.expert/explorer/testnet/tx/745ba13fe3a04f48299e66e033b37d4afd86a86a65001a74f00266a8dd23e4d9) |
| Live `x402` payment unlocking `200 OK` | [`c1e58d8a...1254bbf`](https://stellar.expert/explorer/testnet/tx/c1e58d8a2f510f1a3fe29d5180854a9729cbacd38809694851b9dcefe1254bbf) |
| 2-of-3 Watchtower atomic slash | [`b4b7cf4d...b6c2e5f`](https://stellar.expert/explorer/testnet/tx/b4b7cf4da46610a8001fc16f191926b09e7fd37279942e97cd69d3521b6c2e5f) |
| Post-quantum agent revocation | [`d07597e3...f19b7cc`](https://stellar.expert/explorer/testnet/tx/d07597e36e0c6daf8d99f83a0f15c43c78b9bb1a44611bc7bcee8ca06f19b7cc) |

### Hostile attacks rejected on-chain

All 8 attacks were verified against live Testnet state using `simulateTransaction`.

| # | Attack tested | On-chain rejection |
|---|---|---|
| 1 | Replayed post-quantum nonce | `Error(Contract, #16)` |
| 2 | Rogue-key invalid Proof of Possession | `Error(Contract, #19)` |
| 3 | 1-of-3 watchtower quorum when 2 required | `Error(Contract, #21)` |
| 4 | Double-slash replay on same receipt | `Error(Contract, #24)` |
| 5 | Single payment above limit: 12 XLM > 10 XLM | `Error(Contract, #6)` |
| 6 | Rolling window exceeded: 16 XLM > 15 XLM | `Error(Contract, #7)` |
| 7 | Prompt-injected unallowlisted recipient | `Error(Contract, #8)` |
| 8 | Payment after post-quantum revocation | `Error(Contract, #3)` |

---

## Quick start

```bash
# 1. Run all 8 Rust contract unit and regression tests
npm run test:contract

# 2. Build the optimized Protocol 30 WebAssembly binary
npm run build:contract

# 3. Install dependencies and typecheck TypeScript
npm install && npm run typecheck

# 4. Deploy a fresh instance to Stellar Testnet and run the full live suite
npm run demo:testnet
```

## License

MIT — see [LICENSE](./LICENSE).
