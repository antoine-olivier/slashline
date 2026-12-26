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

- **Contract ID:** `CD6J4ASRYK7KE3LEZEBPRLMZ2NULVRGYZCZG3RXXRKJFZI63FCD45SV2`
- **Explorer:** https://stellar.expert/explorer/testnet/contract/CD6J4ASRYK7KE3LEZEBPRLMZ2NULVRGYZCZG3RXXRKJFZI63FCD45SV2
- **Wasm SHA-256:** `c6aef57e48277dacc8f25a170f7601da42f58d02606a75288c36e7e3d3d550a0` (31,174 bytes optimized, 0 compiler warnings)
- **Live On-Chain Transactions:**
  - Stake Merchant 100 XLM SLA Bond: `48c405873c46b578c832c9db0d0fc0e776c1343bcae29243dfc14b9a8e2de34c`
  - **Post-Quantum ML-DSA-44 Emergency Pause (`CAP-0087`)**: `3b8136d534e53ae6d38b1e93c87fe887750fd29d83cf75f67f48773fdb307e78`
  - **Post-Quantum ML-DSA-44 Unpause (`CAP-0087`)**: `5af06fc6db446a99ad32fea6b7911ba8714696a46aacad6680bf35f6247d3e45`
  - **Live x402 Payment (`HTTP 402 -> 200`)**: `5610ee18ddb89f30667d62a82e6b5dc9a7761c799be939c06b9be5183b3a1198`
  - **BLS12-381 2-of-3 Watchtower Jury Atomic Slash (`CAP-0059`, 1 `pairing_check`)**: `fe86a4f58b3a1e11cf291a2fb8530999389ed9764440caa3f33b84c35c5986ff`
  - **Post-Quantum ML-DSA-44 Agent Revocation (`CAP-0087`)**: `f7fec3e0cdd7f2863f78d264bf737c226257a59fa2106e8241633206d3d7161d`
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
npm run test:contract   # 7/7 Rust unit tests (including BLS12-381 PoP, quorum, bond segregation & infinity guards)
npm run build:contract  # Protocol 30 optimized wasm32v1-none (0 warnings)
npm install && npm run typecheck
npm run demo:testnet    # Fresh Testnet deploy + live ML-DSA-44 + BLS12-381 + x402 + 8 hostile tests
```

## License

MIT — see [LICENSE](./LICENSE).
