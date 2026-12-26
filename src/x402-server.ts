import http from "node:http";
import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import {
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { hashRequest } from "./vault-client.js";

export interface X402ServerConfig {
  port: number;
  rpcUrl: string;
  networkPassphrase: string;
  vaultContractId: string;
  merchantAddress: string;
  priceStroops: bigint;
}

export interface X402Challenge {
  protocol: "stellar-x402-v1";
  network: string;
  vaultContractId: string;
  recipient: string;
  amountStroops: string;
  requestHashHex: string;
  nonce: string;
  expiresAt: number;
  method: string;
  path: string;
}

const HEX64_RE = /^[0-9a-f]{64}$/i;
const MAX_PENDING_CHALLENGES = 1000;

async function verifyReceiptOnChain(
  server: rpc.Server,
  cfg: X402ServerConfig,
  requestHashHex: string,
): Promise<{
  verified: boolean;
  amount?: bigint;
  recipient?: string;
  paidAt?: bigint;
  reason?: string;
}> {
  try {
    const hashBuf = Buffer.from(requestHashHex, "hex");
    if (hashBuf.length !== 32) {
      return { verified: false, reason: "Invalid request_hash length" };
    }

    const contract = new Contract(cfg.vaultContractId);
    const account = await server.getAccount(cfg.merchantAddress).catch(() => null);
    if (!account) {
      return { verified: false, reason: `Merchant account ${cfg.merchantAddress} not funded on RPC` };
    }

    const tx = new TransactionBuilder(account, {
      fee: "100",
      networkPassphrase: cfg.networkPassphrase,
    })
      .addOperation(contract.call("get_receipt", xdr.ScVal.scvBytes(hashBuf)))
      .setTimeout(30)
      .build();

    const sim = await server.simulateTransaction(tx);
    if (!rpc.Api.isSimulationSuccess(sim) || !sim.result) {
      return { verified: false, reason: "Simulation failed or no result" };
    }

    const native = scValToNative(sim.result.retval);
    if (!native) {
      return { verified: false, reason: "No on-chain receipt found for request_hash" };
    }

    const amount = BigInt(native.amount);
    const recipient = String(native.recipient);
    const paidAt = BigInt(native.paid_at);

    if (recipient !== cfg.merchantAddress) {
      return { verified: false, reason: `Recipient mismatch: ${recipient}` };
    }
    if (amount < cfg.priceStroops) {
      return { verified: false, reason: `Underpaid: ${amount} < ${cfg.priceStroops}` };
    }
    return { verified: true, amount, recipient, paidAt };
  } catch (err) {
    return {
      verified: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

export function createX402Server(cfg: X402ServerConfig): http.Server {
  const sorobanRpc = new rpc.Server(cfg.rpcUrl);
  const pendingChallenges = new Map<string, X402Challenge>();
  const redeemedHashes = new Set<string>();
  const inFlightHashes = new Set<string>();

  const pruneExpiredChallenges = (nowSec: number) => {
    for (const [k, ch] of pendingChallenges.entries()) {
      if (ch.expiresAt < nowSec) pendingChallenges.delete(k);
    }
  };

  return http.createServer(async (req, res) => {
    try {
      const method = req.method ?? "GET";
      const path = req.url ?? "/";

      if (path === "/health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            vaultContractId: cfg.vaultContractId,
            merchantAddress: cfg.merchantAddress,
            priceStroops: cfg.priceStroops.toString(),
          }),
        );
        return;
      }

      if (path.startsWith("/api/intel/")) {
        const nowSec = Math.floor(Date.now() / 1000);
        pruneExpiredChallenges(nowSec);
        const requestHashHex = String(req.headers["x-payment-request-hash"] ?? "")
          .trim()
          .toLowerCase();

        if (!requestHashHex) {
          if (pendingChallenges.size >= MAX_PENDING_CHALLENGES) {
            const oldestKey = pendingChallenges.keys().next().value;
            if (oldestKey) pendingChallenges.delete(oldestKey);
          }
          const nonce = crypto.randomBytes(8).toString("hex");
          const reqHash = hashRequest(method, path, nonce).toString("hex");
          const challenge: X402Challenge = {
            protocol: "stellar-x402-v1",
            network: cfg.networkPassphrase,
            vaultContractId: cfg.vaultContractId,
            recipient: cfg.merchantAddress,
            amountStroops: cfg.priceStroops.toString(),
            requestHashHex: reqHash,
            nonce,
            expiresAt: nowSec + 300,
            method,
            path,
          };
          pendingChallenges.set(reqHash, challenge);
          res.writeHead(402, {
            "content-type": "application/json",
            "x-payment-required": JSON.stringify(challenge),
          });
          res.end(JSON.stringify({ error: "Payment Required", challenge }));
          return;
        }

        if (!HEX64_RE.test(requestHashHex)) {
          res.writeHead(400, { "content-type": "application/json" });
          res.end(
            JSON.stringify({ error: "Invalid x-payment-request-hash format (expected 64-char hex)" }),
          );
          return;
        }

        if (redeemedHashes.has(requestHashHex) || inFlightHashes.has(requestHashHex)) {
          res.writeHead(409, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Payment receipt already redeemed or in-flight" }));
          return;
        }

        const issued = pendingChallenges.get(requestHashHex);
        if (
          !issued ||
          issued.method !== method ||
          issued.path !== path ||
          issued.expiresAt < nowSec
        ) {
          res.writeHead(402, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Unknown, mismatched, or expired x402 challenge" }));
          return;
        }

        // Acquire in-flight lock before async RPC verification to prevent TOCTOU double-redemption.
        inFlightHashes.add(requestHashHex);
        let check: Awaited<ReturnType<typeof verifyReceiptOnChain>>;
        try {
          check = await verifyReceiptOnChain(sorobanRpc, cfg, requestHashHex);
        } finally {
          inFlightHashes.delete(requestHashHex);
        }

        if (!check.verified) {
          res.writeHead(402, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              error: "On-chain payment receipt not verified",
              reason: check.reason,
            }),
          );
          return;
        }

        pendingChallenges.delete(requestHashHex);
        redeemedHashes.add(requestHashHex);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            resource: path,
            verifiedOnChain: true,
            paidAmountStroops: check.amount?.toString(),
            paidAtLedgerTime: check.paidAt?.toString(),
            stellarExpertContract: `https://stellar.expert/explorer/testnet/contract/${cfg.vaultContractId}`,
            payload: {
              signal: "STELLAR_SOROBAN_X402_VERIFIED",
              generatedAt: new Date().toISOString(),
              insight: "Paid resource unlocked via cryptographic Soroban Agent Guard receipt.",
            },
          }),
        );
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Not Found" }));
    } catch (err) {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "Internal Server Error",
          reason: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.X402_PORT ?? 4020);
  const vaultContractId = process.env.VAULT_CONTRACT_ID ?? "";
  const merchantAddress = process.env.MERCHANT_ADDRESS ?? "";
  if (!vaultContractId || !merchantAddress) {
    console.error("Set VAULT_CONTRACT_ID and MERCHANT_ADDRESS to run standalone x402 server.");
    process.exit(1);
  }
  const srv = createX402Server({
    port,
    rpcUrl: process.env.SOROBAN_RPC_URL ?? "https://soroban-testnet.stellar.org",
    networkPassphrase: process.env.STELLAR_NETWORK_PASSPHRASE ?? Networks.TESTNET,
    vaultContractId,
    merchantAddress,
    priceStroops: BigInt(process.env.PRICE_STROOPS ?? "5000000"),
  });
  srv.listen(port, "127.0.0.1", () => {
    console.log(`x402 server listening on http://127.0.0.1:${port}`);
    console.log(`Merchant: ${Address.fromString(merchantAddress).toString()}`);
  });
}
