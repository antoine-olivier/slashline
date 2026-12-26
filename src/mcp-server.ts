import readline from "node:readline";
import crypto from "node:crypto";
import {
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { computeIntentDigest, scAddress, signX402Intent } from "./vault-client.js";

/**
 * Lightweight JSON-RPC 2.0 MCP Server (stdio, uses @stellar/stellar-sdk;
 * zero @modelcontextprotocol/sdk dependency) exposing Soroban Agent Guard tools.
 */

const HEX64_RE = /^[0-9a-f]{64}$/i;

const RPC_URL = process.env.SOROBAN_RPC_URL ?? "https://soroban-testnet.stellar.org";
const PASSPHRASE = process.env.STELLAR_NETWORK_PASSPHRASE ?? Networks.TESTNET;
const VAULT_CONTRACT_ID = process.env.VAULT_CONTRACT_ID ?? "";
const AGENT_SECRET = process.env.AGENT_SECRET_KEY ?? "";
const FACILITATOR_SECRET = process.env.FACILITATOR_SECRET_KEY ?? "";

const soroban = new rpc.Server(RPC_URL);

const TOOLS = [
  {
    name: "vault_status",
    description:
      "Read on-chain Soroban Agent Guard vault balance, pause status, and active AI agent spending policy.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "fetch_paid_resource",
    description:
      "Fetch an HTTP 402 (x402) paid API resource. Automatically discovers the 402 payment challenge, signs an Ed25519 Soroban intent with the scoped agent key, settles via pay_x402 on Stellar Testnet, and retries with the on-chain receipt.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target HTTP 402 endpoint URL" },
        maxAmountStroops: {
          type: "string",
          description: "Optional local safety cap in stroops before signing",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "get_receipt",
    description: "Verify an on-chain x402 payment receipt by 64-char hex request_hash.",
    inputSchema: {
      type: "object",
      properties: {
        requestHashHex: { type: "string" },
      },
      required: ["requestHashHex"],
      additionalProperties: false,
    },
  },
];

async function simulateView(method: string, args: xdr.ScVal[]): Promise<unknown> {
  if (!VAULT_CONTRACT_ID || !FACILITATOR_SECRET) {
    throw new Error("VAULT_CONTRACT_ID and FACILITATOR_SECRET_KEY must be set");
  }
  const facilitator = Keypair.fromSecret(FACILITATOR_SECRET);
  const account = await soroban.getAccount(facilitator.publicKey());
  const contract = new Contract(VAULT_CONTRACT_ID);
  const tx = new TransactionBuilder(account, {
    fee: "100",
    networkPassphrase: PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await soroban.simulateTransaction(tx);
  if (!rpc.Api.isSimulationSuccess(sim) || !sim.result) {
    throw new Error(`Simulation failed for ${method}`);
  }
  return scValToNative(sim.result.retval);
}

async function submitPayX402(params: {
  recipient: string;
  amount: bigint;
  requestHashHex: string;
  nonce: bigint;
  deadline: bigint;
}): Promise<string> {
  const agent = Keypair.fromSecret(AGENT_SECRET);
  const facilitator = Keypair.fromSecret(FACILITATOR_SECRET);
  const requestHash = Buffer.from(params.requestHashHex, "hex");
  const digest = computeIntentDigest({
    vaultContractId: VAULT_CONTRACT_ID,
    recipient: params.recipient,
    amount: params.amount,
    requestHash,
    nonce: params.nonce,
    deadline: params.deadline,
  });
  const sig = signX402Intent(agent, digest);

  const account = await soroban.getAccount(facilitator.publicKey());
  const contract = new Contract(VAULT_CONTRACT_ID);
  const tx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: PASSPHRASE,
  })
    .addOperation(
      contract.call(
        "pay_x402",
        xdr.ScVal.scvBytes(agent.rawPublicKey()),
        scAddress(params.recipient),
        xdr.ScVal.scvI128(
          new xdr.Int128Parts({
            hi: xdr.Int64.fromString((params.amount >> 64n).toString()),
            lo: xdr.Uint64.fromString((params.amount & ((1n << 64n) - 1n)).toString()),
          }),
        ),
        xdr.ScVal.scvBytes(requestHash),
        xdr.ScVal.scvU64(xdr.Uint64.fromString(params.nonce.toString())),
        xdr.ScVal.scvU64(xdr.Uint64.fromString(params.deadline.toString())),
        xdr.ScVal.scvBytes(sig),
      ),
    )
    .setTimeout(60)
    .build();

  const prepared = await soroban.prepareTransaction(tx);
  prepared.sign(facilitator);
  const sent = await soroban.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`Transaction rejected: ${JSON.stringify(sent.errorResult)}`);
  }

  for (let i = 0; i < 30; i++) {
    const status = await soroban.getTransaction(sent.hash);
    if (status.status === "SUCCESS") return sent.hash;
    if (status.status === "FAILED") {
      throw new Error(`Transaction failed on-chain: ${sent.hash}`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timeout waiting for tx ${sent.hash}`);
}

async function handleToolCall(name: string, args: Record<string, unknown>) {
  if (name === "vault_status") {
    const info = await simulateView("get_info", []);
    const balance = await simulateView("balance", []);
    let policy: unknown = null;
    if (AGENT_SECRET) {
      const agent = Keypair.fromSecret(AGENT_SECRET);
      policy = await simulateView("get_agent", [xdr.ScVal.scvBytes(agent.rawPublicKey())]);
    }
    return {
      vaultContractId: VAULT_CONTRACT_ID,
      balanceStroops: String(balance),
      info,
      agentPolicy: policy,
    };
  }

  if (name === "get_receipt") {
    const hex = String(args.requestHashHex ?? "").trim();
    if (!HEX64_RE.test(hex)) {
      throw new Error("Invalid requestHashHex: expected 64-char hex string");
    }
    return await simulateView("get_receipt", [xdr.ScVal.scvBytes(Buffer.from(hex, "hex"))]);
  }

  if (name === "fetch_paid_resource") {
    const urlStr = String(args.url ?? "");
    const parsedUrl = new URL(urlStr);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      throw new Error(`Disallowed URL scheme: ${parsedUrl.protocol}`);
    }
    const first = await fetch(parsedUrl);
    if (first.status !== 402) {
      return { status: first.status, body: await first.text() };
    }
    const body = (await first.json()) as {
      challenge?: {
        vaultContractId?: string;
        network?: string;
        recipient?: string;
        amountStroops?: string;
        requestHashHex?: string;
        expiresAt?: number;
      };
    };
    const ch = body.challenge;
    if (!ch) throw new Error("Missing challenge payload in 402 response");
    if (ch.vaultContractId !== VAULT_CONTRACT_ID) {
      throw new Error(`Vault mismatch in 402 challenge: ${ch.vaultContractId}`);
    }
    if (ch.network !== PASSPHRASE) {
      throw new Error(`Network mismatch in 402 challenge: ${ch.network}`);
    }
    if (!ch.requestHashHex || !HEX64_RE.test(ch.requestHashHex)) {
      throw new Error("Invalid requestHashHex in 402 challenge");
    }
    const amount = BigInt(ch.amountStroops ?? "0");
    if (amount <= 0n) {
      throw new Error(`Invalid positive amount required: ${amount}`);
    }
    if (!ch.recipient || !ch.expiresAt || ch.expiresAt <= Math.floor(Date.now() / 1000)) {
      throw new Error("Missing recipient or expired 402 challenge");
    }
    if (args.maxAmountStroops && amount > BigInt(String(args.maxAmountStroops))) {
      throw new Error(`Local cap exceeded: ${amount} > ${args.maxAmountStroops}`);
    }
    const nonce = crypto.randomBytes(8).readBigUInt64BE(0);
    const txHash = await submitPayX402({
      recipient: ch.recipient,
      amount,
      requestHashHex: ch.requestHashHex,
      nonce,
      deadline: BigInt(ch.expiresAt),
    });

    const second = await fetch(parsedUrl, {
      headers: { "x-payment-request-hash": ch.requestHashHex },
    });
    const rawText = await second.text();
    let parsedResp: unknown = rawText;
    try {
      parsedResp = JSON.parse(rawText);
    } catch {
      // keep raw text for non-JSON responses
    }
    return {
      status: second.status,
      txHash,
      stellarExpertTx: `https://stellar.expert/explorer/testnet/tx/${txHash}`,
      response: parsedResp,
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", async (line) => {
  if (!line.trim()) return;
  let req: { id?: unknown; method?: string; params?: Record<string, unknown> };
  try {
    req = JSON.parse(line);
  } catch {
    return;
  }

  const reply = (result?: unknown, error?: { code: number; message: string }) => {
    const msg = error
      ? { jsonrpc: "2.0", id: req.id ?? null, error }
      : { jsonrpc: "2.0", id: req.id ?? null, result };
    process.stdout.write(`${JSON.stringify(msg)}\n`);
  };

  try {
    if (req.method === "initialize") {
      reply({
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "soroban-agent-guard-mcp", version: "0.1.0" },
      });
    } else if (req.method === "tools/list") {
      reply({ tools: TOOLS });
    } else if (req.method === "tools/call") {
      const params = req.params ?? {};
      const out = await handleToolCall(
        String(params.name ?? ""),
        (params.arguments as Record<string, unknown>) ?? {},
      );
      reply({
        content: [
          {
            type: "text",
            text: JSON.stringify(out, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2),
          },
        ],
      });
    } else if (req.id !== undefined) {
      reply(undefined, { code: -32601, message: `Method not found: ${req.method}` });
    }
  } catch (err) {
    reply(undefined, {
      code: -32000,
      message: err instanceof Error ? err.message : String(err),
    });
  }
});
