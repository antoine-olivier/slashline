import crypto from "node:crypto";
import { Address, Keypair, xdr } from "@stellar/stellar-sdk";
import { bls12_381 } from "@noble/curves/bls12-381.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

export const DST_POP = new TextEncoder().encode("BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_");
export const DST_SIG = new TextEncoder().encode("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_");
export const PQ_CTX = new TextEncoder().encode("SAG_PQ_V1");

/**
 * Encode a signed 128-bit integer as 16-byte big-endian two's complement,
 * matching Rust `i128::to_be_bytes()`.
 */
export function i128ToBeBytes(value: bigint): Buffer {
  const mask = (1n << 128n) - 1n;
  const twos = value < 0n ? value & mask : value;
  const hex = twos.toString(16).padStart(32, "0");
  return Buffer.from(hex, "hex");
}

export function u64ToBeBytes(value: bigint): Buffer {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(value, 0);
  return buf;
}

function fpToBe48(v: bigint): Buffer {
  return Buffer.from(v.toString(16).padStart(96, "0"), "hex");
}

/**
 * Soroban CAP-0059 uncompressed G1 point serialization: be48(X) || be48(Y) (96 bytes).
 */
export function serializeG1Uncompressed(point: typeof bls12_381.G1.Point.BASE): Buffer {
  if (point.is0()) {
    const out = Buffer.alloc(96, 0);
    out[0] = 0x40;
    return out;
  }
  const { x, y } = point.toAffine();
  return Buffer.concat([fpToBe48(x), fpToBe48(y)]);
}

/**
 * Soroban CAP-0059 uncompressed G2 point serialization:
 * be48(X.c1) || be48(X.c0) || be48(Y.c1) || be48(Y.c0) (192 bytes).
 */
export function serializeG2Uncompressed(point: typeof bls12_381.G2.Point.BASE): Buffer {
  if (point.is0()) {
    const out = Buffer.alloc(192, 0);
    out[0] = 0x40;
    return out;
  }
  const { x, y } = point.toAffine();
  return Buffer.concat([fpToBe48(x.c1), fpToBe48(x.c0), fpToBe48(y.c1), fpToBe48(y.c0)]);
}

export interface BlsWatchtowerKeys {
  secretScalar: bigint;
  pkG1: Buffer; // 96 bytes uncompressed
  popG2: Buffer; // 192 bytes uncompressed
}

const BLS12_381_FR_ORDER =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

export function generateBlsWatchtowerKeys(): BlsWatchtowerKeys {
  let sk = 0n;
  while (sk === 0n) {
    const randBig = BigInt(`0x${crypto.randomBytes(32).toString("hex")}`);
    sk = randBig % BLS12_381_FR_ORDER;
  }
  const pkPoint = bls12_381.G1.Point.BASE.multiply(sk);
  const pkG1 = serializeG1Uncompressed(pkPoint);
  const hPop = bls12_381.G2.hashToCurve(pkG1, { DST: DST_POP });
  const popPoint = hPop.multiply(sk);
  const popG2 = serializeG2Uncompressed(popPoint);
  return { secretScalar: sk, pkG1, popG2 };
}

export function blsSignMessageG2(secretScalar: bigint, message: Buffer) {
  const hMsg = bls12_381.G2.hashToCurve(message, { DST: DST_SIG });
  return hMsg.multiply(secretScalar);
}

export function blsAggregateG2(points: Array<typeof bls12_381.G2.Point.BASE>): Buffer {
  if (points.length === 0) throw new Error("Cannot aggregate 0 BLS signatures");
  let acc = points[0];
  for (let i = 1; i < points.length; i++) {
    acc = acc.add(points[i]);
  }
  return serializeG2Uncompressed(acc);
}

/**
 * Deterministic SHA-256 intent digest matching `AgentGuardContract::compute_intent_digest`.
 */
export function computeIntentDigest(params: {
  vaultContractId: string;
  recipient: string;
  amount: bigint;
  requestHash: Buffer;
  nonce: bigint;
  deadline: bigint;
}): Buffer {
  if (params.requestHash.length !== 32) {
    throw new Error("requestHash must be exactly 32 bytes");
  }
  const vaultXdr = Address.fromString(params.vaultContractId).toScVal().toXDR();
  const recipientXdr = Address.fromString(params.recipient).toScVal().toXDR();

  const payload = Buffer.concat([
    Buffer.from("SAG_X402_V1:", "utf8"),
    vaultXdr,
    recipientXdr,
    i128ToBeBytes(params.amount),
    params.requestHash,
    u64ToBeBytes(params.nonce),
    u64ToBeBytes(params.deadline),
  ]);

  return crypto.createHash("sha256").update(payload).digest();
}

export function computeSlashMessage(
  vaultContractId: string,
  requestHash: Buffer,
  reasonHash: Buffer,
): Buffer {
  const vaultXdr = Address.fromString(vaultContractId).toScVal().toXDR();
  return Buffer.concat([
    Buffer.from("SAG_SLASH_V1:", "utf8"),
    vaultXdr,
    requestHash,
    reasonHash,
  ]);
}

export function computePqPauseMessage(
  vaultContractId: string,
  paused: boolean,
  nonce: bigint,
): Buffer {
  const vaultXdr = Address.fromString(vaultContractId).toScVal().toXDR();
  return Buffer.concat([
    Buffer.from("SAG_PQ_PAUSE:", "utf8"),
    vaultXdr,
    Buffer.from([paused ? 1 : 0]),
    u64ToBeBytes(nonce),
  ]);
}

export function computePqRevokeMessage(
  vaultContractId: string,
  agentRawPk: Buffer,
  nonce: bigint,
): Buffer {
  const vaultXdr = Address.fromString(vaultContractId).toScVal().toXDR();
  return Buffer.concat([
    Buffer.from("SAG_PQ_REVOKE:", "utf8"),
    vaultXdr,
    agentRawPk,
    u64ToBeBytes(nonce),
  ]);
}

export function generateMlDsa44Keypair() {
  return ml_dsa44.keygen();
}

export function signMlDsa44(message: Buffer, secretKey: Uint8Array): Buffer {
  return Buffer.from(ml_dsa44.sign(message, secretKey, { context: PQ_CTX }));
}

export function signX402Intent(agentKeypair: Keypair, digest: Buffer): Buffer {
  return Buffer.from(agentKeypair.sign(digest));
}

export function hashRequest(method: string, path: string, nonce: string): Buffer {
  return crypto
    .createHash("sha256")
    .update(`${method.toUpperCase()}:${path}:${nonce}`)
    .digest();
}

export function scAddress(addr: string): xdr.ScVal {
  return Address.fromString(addr).toScVal();
}
