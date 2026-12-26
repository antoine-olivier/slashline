import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  blsAggregateG2,
  blsSignMessageG2,
  computeIntentDigest,
  computePqPauseMessage,
  computePqRevokeMessage,
  computeSlashMessage,
  generateBlsWatchtowerKeys,
  generateMlDsa44Keypair,
  scAddress,
  serializeG2Uncompressed,
  signMlDsa44,
  signX402Intent,
} from "./vault-client.js";
import { createX402Server } from "./x402-server.js";

const RPC_URL = "https://soroban-testnet.stellar.org";
const PASSPHRASE = Networks.TESTNET;
const WASM_CANDIDATES = [
  process.env.WASM_PATH,
  path.resolve("artifacts/soroban_agent_guard.wasm"),
  path.resolve("contracts/agent-guard/target/wasm32v1-none/release/soroban_agent_guard.wasm"),
  process.env.CARGO_TARGET_DIR
    ? path.join(process.env.CARGO_TARGET_DIR, "wasm32v1-none/release/soroban_agent_guard.wasm")
    : undefined,
].filter((p): p is string => Boolean(p));
const WASM_PATH = WASM_CANDIDATES.find((p) => fs.existsSync(p)) ?? WASM_CANDIDATES[0];
const PROOF_OUT = path.resolve("../runs/testnet-proof.json");

const server = new rpc.Server(RPC_URL);

async function fundTestnet(publicKey: string): Promise<void> {
  const res = await fetch(`https://friendbot.stellar.org?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok) {
    throw new Error(`Friendbot failed for ${publicKey}: ${res.status} ${await res.text()}`);
  }
}

async function sendAndWait(
  txBuilder: TransactionBuilder,
  signers: Keypair[],
): Promise<{ hash: string; result: rpc.Api.GetSuccessfulTransactionResponse }> {
  const built = txBuilder.setTimeout(120).build();
  const prepared = await server.prepareTransaction(built);
  prepared.sign(...signers);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction ERROR: ${JSON.stringify(sent.errorResult)}`);
  }
  for (let i = 0; i < 40; i++) {
    const res = await server.getTransaction(sent.hash);
    if (res.status === "SUCCESS") {
      return { hash: sent.hash, result: res };
    }
    if (res.status === "FAILED") {
      throw new Error(`Transaction FAILED on-chain: ${sent.hash}`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timeout waiting for tx ${sent.hash}`);
}

function i128Val(v: bigint): xdr.ScVal {
  return nativeToScVal(v, { type: "i128" });
}

async function expectSimulationReject(
  sourceKp: Keypair,
  op: xdr.Operation,
  expectedErrorCode: number,
  label: string,
): Promise<{ label: string; rejected: boolean; error: string }> {
  const acc = await server.getAccount(sourceKp.publicKey());
  const tx = new TransactionBuilder(acc, { fee: "100000", networkPassphrase: PASSPHRASE })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationSuccess(sim)) {
    throw new Error(`HOSTILE TEST FAILED (${label}): expected on-chain rejection, got SUCCESS`);
  }
  const errText = sim.error ?? "unknown error";
  const matched = errText.includes(`Error(Contract, #${expectedErrorCode})`);
  if (!matched) {
    throw new Error(
      `HOSTILE TEST MISMATCH (${label}): expected Error(Contract, #${expectedErrorCode}), got: ${errText}`,
    );
  }
  return { label, rejected: true, error: `Error(Contract, #${expectedErrorCode})` };
}

async function main() {
  if (!fs.existsSync(WASM_PATH)) {
    throw new Error(`Compiled Wasm not found at ${WASM_PATH}. Run npm run build:contract first.`);
  }
  const wasmBytes = fs.readFileSync(WASM_PATH);
  const wasmSha256 = crypto.createHash("sha256").update(wasmBytes).digest("hex");

  const owner = Keypair.random();
  const facilitator = Keypair.random();
  const merchant = Keypair.random();
  const attacker = Keypair.random();
  const agent = Keypair.random();
  const wtAddr0 = Keypair.random();
  const wtAddr1 = Keypair.random();
  const wtAddr2 = Keypair.random();

  console.log("1) Funding Testnet accounts (owner, facilitator, merchant, 3 watchtowers)...");
  await Promise.all([
    fundTestnet(owner.publicKey()),
    fundTestnet(facilitator.publicKey()),
    fundTestnet(merchant.publicKey()),
    fundTestnet(wtAddr0.publicKey()),
    fundTestnet(wtAddr1.publicKey()),
    fundTestnet(wtAddr2.publicKey()),
  ]);

  const nativeSacId = Asset.native().contractId(PASSPHRASE);

  console.log("2) Uploading M2 Protocol 30 Wasm to Stellar Testnet...");
  const ownerAcc1 = await server.getAccount(owner.publicKey());
  const uploadTx = await sendAndWait(
    new TransactionBuilder(ownerAcc1, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      Operation.uploadContractWasm({ wasm: wasmBytes }),
    ),
    [owner],
  );
  const wasmHashBuf = uploadTx.result.returnValue
    ? (scValToNative(uploadTx.result.returnValue) as Buffer)
    : Buffer.from(wasmSha256, "hex");

  console.log("3) Deploying Soroban Agent Guard M2 (Full Orbit)...");
  const ownerAcc2 = await server.getAccount(owner.publicKey());
  const deployTx = await sendAndWait(
    new TransactionBuilder(ownerAcc2, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      Operation.createCustomContract({
        address: Address.fromString(owner.publicKey()),
        wasmHash: wasmHashBuf,
        constructorArgs: [
          scAddress(owner.publicKey()),
          xdr.ScVal.scvBytes(owner.rawPublicKey()),
          scAddress(nativeSacId),
        ],
      }),
    ),
    [owner],
  );
  const contractId = String(scValToNative(deployTx.result.returnValue!));
  console.log("   Contract deployed:", contractId);
  console.log("   Explorer:", `https://stellar.expert/explorer/testnet/contract/${contractId}`);

  const vault = new Contract(contractId);
  const xlmToken = new Contract(nativeSacId);

  console.log("4) Funding vault (50 XLM) & staking merchant SLA bond (100 XLM)...");
  const ownerAcc3 = await server.getAccount(owner.publicKey());
  const fundTx = await sendAndWait(
    new TransactionBuilder(ownerAcc3, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      xlmToken.call("transfer", scAddress(owner.publicKey()), scAddress(contractId), i128Val(500_000_000n)),
    ),
    [owner],
  );
  const merchAcc = await server.getAccount(merchant.publicKey());
  const stakeTx = await sendAndWait(
    new TransactionBuilder(merchAcc, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      vault.call("stake_provider_bond", scAddress(merchant.publicKey()), i128Val(1_000_000_000n)),
    ),
    [merchant],
  );
  console.log("   Merchant SLA bond staked tx:", stakeTx.hash);

  console.log("5) Binding Post-Quantum ML-DSA-44 root key (CAP-0087) & testing live PQ pause/unpause...");
  const pqKeys = generateMlDsa44Keypair();
  const ownerAccPq = await server.getAccount(owner.publicKey());
  const pqRootTx = await sendAndWait(
    new TransactionBuilder(ownerAccPq, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      vault.call("set_pq_root", xdr.ScVal.scvBytes(Buffer.from(pqKeys.publicKey))),
    ),
    [owner],
  );

  const pauseMsg1 = computePqPauseMessage(contractId, true, 1n);
  const pauseSig1 = signMlDsa44(pauseMsg1, pqKeys.secretKey);
  const facAccPq1 = await server.getAccount(facilitator.publicKey());
  const pqPauseTx = await sendAndWait(
    new TransactionBuilder(facAccPq1, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      vault.call(
        "pq_emergency_pause",
        xdr.ScVal.scvBool(true),
        xdr.ScVal.scvU64(xdr.Uint64.fromString("1")),
        xdr.ScVal.scvBytes(pauseSig1),
      ),
    ),
    [facilitator],
  );
  console.log("   ML-DSA-44 emergency pause verified LIVE on-chain tx:", pqPauseTx.hash);

  const unpauseMsg2 = computePqPauseMessage(contractId, false, 2n);
  const unpauseSig2 = signMlDsa44(unpauseMsg2, pqKeys.secretKey);
  const facAccPq2 = await server.getAccount(facilitator.publicKey());
  const pqUnpauseTx = await sendAndWait(
    new TransactionBuilder(facAccPq2, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      vault.call(
        "pq_emergency_pause",
        xdr.ScVal.scvBool(false),
        xdr.ScVal.scvU64(xdr.Uint64.fromString("2")),
        xdr.ScVal.scvBytes(unpauseSig2),
      ),
    ),
    [facilitator],
  );
  console.log("   ML-DSA-44 unpause verified LIVE on-chain tx:", pqUnpauseTx.hash);

  console.log("6) Registering 3 BLS12-381 Watchtower AI agents with on-chain PoP (CAP-0059)...");
  const wt0 = generateBlsWatchtowerKeys(11);
  const wt1 = generateBlsWatchtowerKeys(22);
  const wt2 = generateBlsWatchtowerKeys(33);

  const hostileResults: Array<{ label: string; rejected: boolean; error: string }> = [];

  // Hostile #1: PQ nonce replay blocked
  hostileResults.push(
    await expectSimulationReject(
      facilitator,
      vault.call(
        "pq_emergency_pause",
        xdr.ScVal.scvBool(true),
        xdr.ScVal.scvU64(xdr.Uint64.fromString("1")),
        xdr.ScVal.scvBytes(pauseSig1),
      ),
      16, // PqNonceUsed
      "Hostile #1: ML-DSA-44 PQ nonce replay blocked",
    ),
  );

  // Hostile #2: Bad BLS12-381 PoP (rogue-key attack) blocked
  hostileResults.push(
    await expectSimulationReject(
      owner,
      vault.call(
        "register_watchtower",
        scAddress(wtAddr0.publicKey()),
        xdr.ScVal.scvBytes(wt0.pkG1),
        xdr.ScVal.scvBytes(wt1.popG2),
      ),
      19, // InvalidBlsPop
      "Hostile #2: BLS12-381 rogue-key invalid PoP rejected on-chain",
    ),
  );

  for (const [idx, pair] of [
    [wtAddr0.publicKey(), wt0],
    [wtAddr1.publicKey(), wt1],
    [wtAddr2.publicKey(), wt2],
  ].entries()) {
    const [addr, keys] = pair as [string, typeof wt0];
    const acc = await server.getAccount(owner.publicKey());
    await sendAndWait(
      new TransactionBuilder(acc, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
        vault.call(
          "register_watchtower",
          scAddress(addr),
          xdr.ScVal.scvBytes(keys.pkG1),
          xdr.ScVal.scvBytes(keys.popG2),
        ),
      ),
      [owner],
    );
    console.log(`   Watchtower #${idx} registered with verified BLS12-381 PoP`);
  }

  const ownerAccQ = await server.getAccount(owner.publicKey());
  await sendAndWait(
    new TransactionBuilder(ownerAccQ, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      vault.call("set_jury_quorum", xdr.ScVal.scvU32(2)),
    ),
    [owner],
  );

  console.log("7) Registering scoped AI agent & running live HTTP 402 (x402) flow...");
  const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 86400);
  const ownerAcc4 = await server.getAccount(owner.publicKey());
  const regTx = await sendAndWait(
    new TransactionBuilder(ownerAcc4, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
      vault.call(
        "register_agent",
        xdr.ScVal.scvBytes(agent.rawPublicKey()),
        i128Val(100_000_000n), // 10 XLM max/tx
        i128Val(150_000_000n), // 15 XLM window limit
        xdr.ScVal.scvU64(xdr.Uint64.fromString("3600")),
        xdr.ScVal.scvU64(xdr.Uint64.fromString(expiresAt.toString())),
        xdr.ScVal.scvVec([scAddress(merchant.publicKey())]),
      ),
    ),
    [owner],
  );

  const x402Port = 4028;
  const httpServer = createX402Server({
    port: x402Port,
    rpcUrl: RPC_URL,
    networkPassphrase: PASSPHRASE,
    vaultContractId: contractId,
    merchantAddress: merchant.publicKey(),
    priceStroops: 80_000_000n, // 8 XLM
  });

  await new Promise<void>((resolve) => httpServer.listen(x402Port, "127.0.0.1", resolve));

  let happyTxHash = "";
  let slashTxHash = "";
  let pqRevokeTxHash = "";
  let x402UnlockedPayload: unknown = null;

  try {
    const targetUrl = `http://127.0.0.1:${x402Port}/api/intel/stellar-alpha`;
    const r1 = await fetch(targetUrl);
    if (r1.status !== 402) throw new Error(`Expected 402, got ${r1.status}`);
    const body1 = (await r1.json()) as {
      challenge: { recipient: string; amountStroops: string; requestHashHex: string; expiresAt: number };
    };
    const reqHashBuf = Buffer.from(body1.challenge.requestHashHex, "hex");
    const payAmount = BigInt(body1.challenge.amountStroops);
    const deadline = BigInt(body1.challenge.expiresAt);

    const digest = computeIntentDigest({
      vaultContractId: contractId,
      recipient: body1.challenge.recipient,
      amount: payAmount,
      requestHash: reqHashBuf,
      nonce: 1n,
      deadline,
    });
    const sig = signX402Intent(agent, digest);

    const facAcc = await server.getAccount(facilitator.publicKey());
    const payTx = await sendAndWait(
      new TransactionBuilder(facAcc, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
        vault.call(
          "pay_x402",
          xdr.ScVal.scvBytes(agent.rawPublicKey()),
          scAddress(body1.challenge.recipient),
          i128Val(payAmount),
          xdr.ScVal.scvBytes(reqHashBuf),
          xdr.ScVal.scvU64(xdr.Uint64.fromString("1")),
          xdr.ScVal.scvU64(xdr.Uint64.fromString(deadline.toString())),
          xdr.ScVal.scvBytes(sig),
        ),
      ),
      [facilitator],
    );
    happyTxHash = payTx.hash;
    console.log("   x402 paid on-chain tx:", happyTxHash);

    const r2 = await fetch(targetUrl, {
      headers: { "x-payment-request-hash": body1.challenge.requestHashHex },
    });
    if (r2.status !== 200) throw new Error(`Expected 200 after payment, got ${r2.status}`);
    x402UnlockedPayload = await r2.json();
    console.log("   HTTP 402 -> 200 unlocked via on-chain receipt!");

    console.log("8) Simulating x402 SLA breach -> 2-of-3 BLS12-381 Watchtower Jury slashing LIVE...");
    const reasonHash = crypto.createHash("sha256").update("SLA_BREACH:CORRUPTED_PAYLOAD_HASH").digest();
    const breachMsg = computeSlashMessage(contractId, reqHashBuf, reasonHash);
    const sigWt0 = blsSignMessageG2(wt0.secretScalar, breachMsg);
    const sigWt1 = blsSignMessageG2(wt1.secretScalar, breachMsg);
    const aggSig = blsAggregateG2([sigWt0, sigWt1]);

    // Hostile #3: 1-of-3 quorum rejected
    hostileResults.push(
      await expectSimulationReject(
        facilitator,
        vault.call(
          "slash_with_quorum",
          xdr.ScVal.scvBytes(reqHashBuf),
          xdr.ScVal.scvBytes(reasonHash),
          xdr.ScVal.scvU32(0b001),
          xdr.ScVal.scvBytes(serializeG2Uncompressed(sigWt0)),
        ),
        21, // InsufficientQuorum
        "Hostile #3: 1-of-3 BLS watchtower quorum rejected (k=2 required)",
      ),
    );

    // Valid 2-of-3 BLS12-381 aggregate signature -> 1 pairing_check slashes 16 XLM!
    const facAccSlash = await server.getAccount(facilitator.publicKey());
    const slashTx = await sendAndWait(
      new TransactionBuilder(facAccSlash, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
        vault.call(
          "slash_with_quorum",
          xdr.ScVal.scvBytes(reqHashBuf),
          xdr.ScVal.scvBytes(reasonHash),
          xdr.ScVal.scvU32(0b011),
          xdr.ScVal.scvBytes(aggSig),
        ),
      ),
      [facilitator],
    );
    slashTxHash = slashTx.hash;
    console.log("   BLS12-381 2-of-3 Watchtower slash LIVE tx:", slashTxHash);

    // Hostile #4: Double-slash replay rejected
    hostileResults.push(
      await expectSimulationReject(
        facilitator,
        vault.call(
          "slash_with_quorum",
          xdr.ScVal.scvBytes(reqHashBuf),
          xdr.ScVal.scvBytes(reasonHash),
          xdr.ScVal.scvU32(0b011),
          xdr.ScVal.scvBytes(aggSig),
        ),
        24, // AlreadySlashed
        "Hostile #4: double-slash replay on same receipt rejected",
      ),
    );

    console.log("9) Running buy-side hostile tests + Post-Quantum ML-DSA-44 agent revocation...");
    const makePayOp = (recipient: string, amount: bigint, nonce: bigint) => {
      const rh = crypto.randomBytes(32);
      const dl = BigInt(Math.floor(Date.now() / 1000) + 300);
      const d = computeIntentDigest({
        vaultContractId: contractId,
        recipient,
        amount,
        requestHash: rh,
        nonce,
        deadline: dl,
      });
      const s = signX402Intent(agent, d);
      return vault.call(
        "pay_x402",
        xdr.ScVal.scvBytes(agent.rawPublicKey()),
        scAddress(recipient),
        i128Val(amount),
        xdr.ScVal.scvBytes(rh),
        xdr.ScVal.scvU64(xdr.Uint64.fromString(nonce.toString())),
        xdr.ScVal.scvU64(xdr.Uint64.fromString(dl.toString())),
        xdr.ScVal.scvBytes(s),
      );
    };

    hostileResults.push(
      await expectSimulationReject(
        facilitator,
        makePayOp(merchant.publicKey(), 120_000_000n, 2n),
        6,
        "Hostile #5: max_per_tx exceeded (12 XLM > 10 XLM)",
      ),
    );
    hostileResults.push(
      await expectSimulationReject(
        facilitator,
        makePayOp(merchant.publicKey(), 80_000_000n, 3n),
        7,
        "Hostile #6: rolling window budget exceeded (16 XLM > 15 XLM)",
      ),
    );
    hostileResults.push(
      await expectSimulationReject(
        facilitator,
        makePayOp(attacker.publicKey(), 10_000_000n, 4n),
        8,
        "Hostile #7: prompt-injected unallowlisted attacker recipient",
      ),
    );

    const revMsg = computePqRevokeMessage(contractId, agent.rawPublicKey(), 3n);
    const revSig = signMlDsa44(revMsg, pqKeys.secretKey);
    const facAccRev = await server.getAccount(facilitator.publicKey());
    const pqRevTx = await sendAndWait(
      new TransactionBuilder(facAccRev, { fee: "100000", networkPassphrase: PASSPHRASE }).addOperation(
        vault.call(
          "pq_revoke_agent",
          xdr.ScVal.scvBytes(agent.rawPublicKey()),
          xdr.ScVal.scvU64(xdr.Uint64.fromString("3")),
          xdr.ScVal.scvBytes(revSig),
        ),
      ),
      [facilitator],
    );
    pqRevokeTxHash = pqRevTx.hash;
    console.log("   ML-DSA-44 agent revocation LIVE tx:", pqRevokeTxHash);

    hostileResults.push(
      await expectSimulationReject(
        facilitator,
        makePayOp(merchant.publicKey(), 10_000_000n, 5n),
        3,
        "Hostile #8: payment attempted after Post-Quantum ML-DSA-44 agent revocation",
      ),
    );
  } finally {
    httpServer.close();
  }

  const proof = {
    generatedAt: new Date().toISOString(),
    edition: "M2 — Full Orbit (CAP-0087 ML-DSA-44 + CAP-0059 BLS12-381 Watchtower Jury + x402 + MCP)",
    network: "Stellar Testnet (Protocol 30)",
    rpcUrl: RPC_URL,
    wasmSha256,
    contractId,
    stellarExpertContract: `https://stellar.expert/explorer/testnet/contract/${contractId}`,
    accounts: {
      owner: owner.publicKey(),
      facilitator: facilitator.publicKey(),
      merchant: merchant.publicKey(),
      watchtowers: [wtAddr0.publicKey(), wtAddr1.publicKey(), wtAddr2.publicKey()],
      agentPublicKeyHex: agent.rawPublicKey().toString("hex"),
    },
    transactions: {
      uploadWasm: `https://stellar.expert/explorer/testnet/tx/${uploadTx.hash}`,
      deployContract: `https://stellar.expert/explorer/testnet/tx/${deployTx.hash}`,
      fundVault: `https://stellar.expert/explorer/testnet/tx/${fundTx.hash}`,
      stakeProviderBond: `https://stellar.expert/explorer/testnet/tx/${stakeTx.hash}`,
      setPqRoot: `https://stellar.expert/explorer/testnet/tx/${pqRootTx.hash}`,
      pqEmergencyPause: `https://stellar.expert/explorer/testnet/tx/${pqPauseTx.hash}`,
      pqEmergencyUnpause: `https://stellar.expert/explorer/testnet/tx/${pqUnpauseTx.hash}`,
      registerAgent: `https://stellar.expert/explorer/testnet/tx/${regTx.hash}`,
      happyPathPayX402: `https://stellar.expert/explorer/testnet/tx/${happyTxHash}`,
      blsWatchtowerSlash2of3: `https://stellar.expert/explorer/testnet/tx/${slashTxHash}`,
      pqRevokeAgent: `https://stellar.expert/explorer/testnet/tx/${pqRevokeTxHash}`,
    },
    x402UnlockedPayload,
    hostileTests: hostileResults,
  };

  fs.mkdirSync(path.dirname(PROOF_OUT), { recursive: true });
  fs.writeFileSync(PROOF_OUT, JSON.stringify(proof, null, 2), "utf8");
  console.log("\nALL 8 HOSTILE TESTS + LIVE ML-DSA-44 + LIVE BLS12-381 QUORUM SLASH PASSED!");
  console.log("Verifiable Testnet proof written to:", PROOF_OUT);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
