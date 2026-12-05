import * as assert from "node:assert/strict";
import { test } from "node:test";
import {
  AgentBudgetGuard,
  AtomicNonceLock,
  decodeX402Header,
  encodeX402Header,
  generateEip3009Nonce,
  verifyX402RequirementsMatch,
  type X402PaymentPayload,
  type X402PaymentRequirements,
} from "../index.js";

test("paywall402-core validates x402 V2 headers, blocks resource hijack, underpayment, replay & AI drain", () => {
  const req: X402PaymentRequirements = {
    scheme: "exact",
    network: "eip155:8453",
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    amount: "10000",
    payTo: "0x672f00bab14defc00bef12a2fb93533ede40a32d",
    resource: "https://api.example.com/v1/quote",
    maxTimeoutSeconds: 60,
  };
  const now = 1_765_000_000;
  const payload: X402PaymentPayload = {
    x402Version: 2,
    accepted: req,
    payload: {
      from: "0x1111111111111111111111111111111111111111",
      to: req.payTo,
      value: "10000",
      validBefore: now + 60,
      nonce: generateEip3009Nonce(),
      signature: "0x" + "11".repeat(65),
    },
  };
  const roundtrip = decodeX402Header<X402PaymentPayload>(encodeX402Header(payload));
  assert.ok(roundtrip);
  assert.equal(verifyX402RequirementsMatch(req, roundtrip, now).ok, true);
  assert.equal(verifyX402RequirementsMatch({ ...req, resource: "https://api.example.com/v1/expensive" }, roundtrip, now).ok, false);
  assert.equal(verifyX402RequirementsMatch({ ...req, amount: "20000" }, roundtrip, now).ok, false);

  const lock = new AtomicNonceLock();
  const a1 = lock.acquire(req.network, payload.payload.from, payload.payload.nonce);
  assert.equal(a1.ok, true);
  assert.equal(lock.acquire(req.network, payload.payload.from, payload.payload.nonce).ok, false);
  if (a1.ok) lock.commit(a1.key);
  assert.equal(lock.acquire(req.network, payload.payload.from, payload.payload.nonce).ok, false);

  const guard = new AgentBudgetGuard(100_000n, 200_000n);
  assert.equal(guard.authorize(req, now * 1000).ok, true);
  assert.equal(guard.authorize({ ...req, amount: "500000" }, now * 1000).ok, false);
});
