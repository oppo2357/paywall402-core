/**
 * paywall402-core (MIT) — Zero-Dependency TypeScript x402 V2 HTTP 402 Paywall Core.
 * Implements CAIP-2 PAYMENT-REQUIRED / PAYMENT-SIGNATURE / PAYMENT-RESPONSE Base64-JSON codecs,
 * atomic single-use EIP-3009 nonce lock (prevents replay & concurrent race double-spending),
 * and an AI Agent BudgetGuard (per-request & rolling-window spend caps).
 */
import * as crypto from "node:crypto";

export interface X402PaymentRequirements {
  scheme: "exact";
  network: string; // CAIP-2, e.g. "eip155:8453" (Base Mainnet)
  asset: string; // e.g. Base USDC "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  amount: string; // Atomic integer units (e.g. "10000" = $0.01 USDC)
  payTo: string;
  resource: string; // Canonical URL bound to this requirement
  maxTimeoutSeconds: number;
}

export interface X402PaymentPayload {
  x402Version: 2;
  accepted: X402PaymentRequirements;
  payload: {
    from: string;
    to: string;
    value: string;
    validBefore: number;
    nonce: string; // 32-byte hex EIP-3009 nonce
    signature: string;
  };
}

export function encodeX402Header(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

export function decodeX402Header<T>(b64: string): T | null {
  if (!b64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64.trim())) return null;
  try {
    return JSON.parse(Buffer.from(b64.trim(), "base64").toString("utf8")) as T;
  } catch {
    return null;
  }
}

/** Atomic single-use nonce lock preventing replay and parallel race-condition free-shopping attacks. */
export class AtomicNonceLock {
  private readonly settled = new Set<string>();
  private readonly inFlight = new Set<string>();

  acquire(network: string, payer: string, nonce: string): { ok: true; key: string } | { ok: false; reason: string } {
    const key = JSON.stringify([network.toLowerCase(), payer.toLowerCase(), nonce.toLowerCase()]);
    if (this.settled.has(key)) return { ok: false, reason: "nonce_already_settled" };
    if (this.inFlight.has(key)) return { ok: false, reason: "nonce_in_flight_race" };
    this.inFlight.add(key);
    return { ok: true, key };
  }

  commit(key: string): void {
    this.inFlight.delete(key);
    this.settled.add(key);
  }

  release(key: string): void {
    this.inFlight.delete(key);
  }
}

/** Protects autonomous AI agents from runaway x402 payment drains. */
export class AgentBudgetGuard {
  private readonly history: Array<{ tsMs: number; amount: bigint }> = [];
  constructor(
    private readonly maxPerRequestAtomic: bigint,
    private readonly maxRollingWindowAtomic: bigint,
    private readonly windowMs = 3_600_000,
    private readonly allowedAssets: ReadonlySet<string> = new Set(["0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"])
  ) {}

  authorize(req: X402PaymentRequirements, nowMs = Date.now()): { ok: true } | { ok: false; reason: string } {
    if (!this.allowedAssets.has(req.asset.toLowerCase())) {
      return { ok: false, reason: `untrusted_asset:${req.asset}` };
    }
    const amt = BigInt(req.amount);
    if (amt <= 0n || amt > this.maxPerRequestAtomic) {
      return { ok: false, reason: `exceeds_per_request_cap:${amt.toString()}` };
    }
    const cutoff = nowMs - this.windowMs;
    while (this.history.length > 0 && this.history[0]!.tsMs <= cutoff) this.history.shift();
    const spent = this.history.reduce((acc, h) => acc + h.amount, 0n);
    if (spent + amt > this.maxRollingWindowAtomic) {
      return { ok: false, reason: `exceeds_window_budget:${(spent + amt).toString()}` };
    }
    this.history.push({ tsMs: nowMs, amount: amt });
    return { ok: true };
  }
}

export function verifyX402RequirementsMatch(
  expected: X402PaymentRequirements,
  received: X402PaymentPayload,
  nowSec = Math.floor(Date.now() / 1000)
): { ok: true } | { ok: false; reason: string } {
  if (received.x402Version !== 2) return { ok: false, reason: "unsupported_x402_version" };
  if (received.accepted.network !== expected.network) return { ok: false, reason: "network_mismatch" };
  if (received.accepted.asset.toLowerCase() !== expected.asset.toLowerCase()) return { ok: false, reason: "asset_mismatch" };
  if (received.accepted.resource !== expected.resource) return { ok: false, reason: "resource_hijack_mismatch" };
  if (received.payload.to.toLowerCase() !== expected.payTo.toLowerCase()) return { ok: false, reason: "recipient_mismatch" };
  if (BigInt(received.payload.value) < BigInt(expected.amount)) return { ok: false, reason: "underpayment_rejected" };
  if (received.payload.validBefore <= nowSec) return { ok: false, reason: "authorization_expired" };
  if (!/^0x[0-9a-fA-F]{64}$/.test(received.payload.nonce)) return { ok: false, reason: "invalid_nonce_format" };
  return { ok: true };
}

export function generateEip3009Nonce(): string {
  return "0x" + crypto.randomBytes(32).toString("hex");
}
