# Soroban Agent Guard — Full Orbit (Protocol 30)

**Two-Sided Post-Quantum Policy Vault (`CAP-0087` ML-DSA-44) & BLS12-381 Watchtower Slashing Jury (`CAP-0059`) for HTTP 402 (x402) / MCP AI Agent Commerce on Stellar.**

Built for **Stellar Hacks: Full Orbit (2026)**.

## Problem

Autonomous AI agent commerce over HTTP `402 Payment Required` (x402) has a **two-sided trust gap**:
1. **Buy-side risk**: Giving an LLM a raw private key lets prompt injection or runaway loops drain the entire treasury.
2. **Sell-side risk**: Agents prepay APIs via x402 with zero cryptographic recourse if a rogue provider returns corrupted data or times out.

## Architecture (Stellar Protocol 30 — Zero Groth16 Circuits, Zero Mocks)

1. **Soroban Smart Contract (`contracts/agent-guard`) — Rust / `soroban-sdk v30.1.0` (0 warnings, 21 exported functions)**
   - **Buy-Side Policy Vault & Smart Account (`CustomAccountInterface::__check_auth` + `pay_x402`)**:
     - Enforces `max_per_tx`, rolling `window_limit`/`window_secs`, `allowed_recipients` allowlist, session `expires_at`, replay-protected nonces, and on-chain `PaymentReceipt` storage.
   - **Post-Quantum Root Governance (`CAP-0087` NIST FIPS 204 `ml_dsa_44_verify`)**:
     - Human owner binds a 1,312-byte ML-DSA-44 root key (`set_pq_root`) for gas-relayed, post-quantum emergency pause (`pq_emergency_pause`) and compromised-agent revocation (`pq_revoke_agent`).
   - **Sell-Side x402 SLA Bonds & BLS12-381 Watchtower Slashing Jury (`CAP-0059` `bls12_381`)**:
     - API providers stake a SAC XLM collateral bond (`stake_provider_bond`).
     - Up to 16 autonomous Watchtower verifier agents register BLS12-381 `G1` keys with on-chain **Proof of Possession (PoP)** `pairing_check` (anti-rogue-key).
     - On SLA breach, $k$-of-$n$ watchtowers aggregate their `G2` signatures and call `slash_with_quorum`: **ONE constant-cost `bls12_381().pairing_check(...)`** atomically slashes the provider's SAC bond (refunding 1× to the vault and splitting the remaining penalty pro-rata as watchtower bounties).
2. **HTTP 402 Resource Server (`src/x402-server.ts`)** — Returns `402 Payment Required` challenges and unlocks `200 OK` only after verifying `get_receipt(request_hash)` on Soroban RPC.
3. **MCP Agent Wallet Server (`src/mcp-server.ts`)** — Lightweight JSON-RPC 2.0 MCP stdio server (zero `@modelcontextprotocol/sdk` dependency; uses `@stellar/stellar-sdk`) exposing `vault_status`, `fetch_paid_resource`, and `get_receipt`.
4. **Live Testnet Suite (`src/demo-testnet.ts`)** — Deploys M2 Wasm on Stellar Testnet Protocol 30, executes real ML-DSA-44 + BLS12-381 + HTTP 402 transactions, and verifies **8/8 hostile attacks** are rejected on-chain via Soroban RPC `simulateTransaction` against live Testnet state.

## Live Stellar Testnet Verification (Protocol 30)

- **Contract ID:** `CDRMXYD2UXV7VWHSGEDFLO4YCI4BEOOIE3HFSI7NHCWNQIBGQON3UA5A`
- **Explorer:** https://stellar.expert/explorer/testnet/contract/CDRMXYD2UXV7VWHSGEDFLO4YCI4BEOOIE3HFSI7NHCWNQIBGQON3UA5A
- **Wasm SHA-256:** `8e8baac34604f1db5ddb9b5b3799297e7a779ed67ba993f87e7def0d24f1048f` (optimized Protocol 30 Wasm, 0 compiler warnings)
- **Live On-Chain Transactions:**
  - Stake Merchant 100 XLM SLA Bond: `9e6b7ccb14cd9176b0c66bc92301f7b50454bec3f8bfa375e3779322b04c899d`
  - **Post-Quantum ML-DSA-44 Emergency Pause (`CAP-0087`)**: `40f94943ad106d0412639b26a1cc32f57efd64ff40392073afaf96bc1c9d58a1`
  - **Post-Quantum ML-DSA-44 Unpause (`CAP-0087`)**: `745ba13fe3a04f48299e66e033b37d4afd86a86a65001a74f00266a8dd23e4d9`
  - **Live x402 Payment (`HTTP 402 -> 200`)**: `c1e58d8a2f510f1a3fe29d5180854a9729cbacd38809694851b9dcefe1254bbf`
  - **BLS12-381 2-of-3 Watchtower Jury Atomic Slash (`CAP-0059`, 1 `pairing_check`)**: `b4b7cf4da46610a8001fc16f191926b09e7fd37279942e97cd69d3521b6c2e5f`
  - **Post-Quantum ML-DSA-44 Agent Revocation (`CAP-0087`)**: `d07597e36e0c6daf8d99f83a0f15c43c78b9bb1a44611bc7bcee8ca06f19b7cc`
- **8/8 Hostile Attacks Rejected On-Chain (via live Testnet RPC `simulateTransaction`):**
  1. ML-DSA-44 PQ nonce replay -> `Error(Contract, #16)`
  2. BLS12-381 rogue-key invalid PoP -> `Error(Contract, #19)`
  3. 1-of-3 insufficient watchtower quorum (`k=2`) -> `Error(Contract, #21)`
  4. Double-slash replay on same receipt -> `Error(Contract, #24)`
  5. `max_per_tx` exceeded (12 XLM > 10 XLM) -> `Error(Contract, #6)`
  6. Rolling `window_limit` exceeded (16 XLM > 15 XLM) -> `Error(Contract, #7)`
  7. Prompt-injected unallowlisted recipient -> `Error(Contract, #8)`
  8. Payment after ML-DSA-44 revocation -> `Error(Contract, #3)`

## Quick Start

```bash
npm run test:contract   # 8/8 Rust unit tests (including __check_auth, PQ lock, BLS12-381 PoP, quorum & bond segregation)
npm run build:contract  # Protocol 30 optimized wasm32v1-none (0 warnings)
npm install && npm run typecheck
npm run demo:testnet    # Fresh Testnet deploy + live ML-DSA-44 + BLS12-381 + x402 + 8 hostile tests
```

## License

MIT — see [LICENSE](./LICENSE).
