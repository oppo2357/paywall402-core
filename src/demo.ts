import {
  AgentBudgetGuard,
  AtomicNonceLock,
  decodeX402Header,
  encodeX402Header,
  generateEip3009Nonce,
  verifyX402RequirementsMatch,
  type X402PaymentPayload,
  type X402PaymentRequirements,
} from "./index.js";

const requirement: X402PaymentRequirements = {
  scheme: "exact",
  network: "eip155:8453",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  amount: "10000", // $0.01 USDC
  payTo: "0x672f00bab14defc00bef12a2fb93533ede40a32d",
  resource: "https://api.example.com/v1/quote",
  maxTimeoutSeconds: 60,
};

// 1. Server responds HTTP 402 with Base64 PAYMENT-REQUIRED header
const challengeHeader = encodeX402Header({ x402Version: 2, accepts: [requirement] });
console.log("1. Server HTTP 402 PAYMENT-REQUIRED:", challengeHeader.slice(0, 48) + "...");

// 2. AI Agent BudgetGuard approves $0.01 (and blocks $500 drain attacks)
const guard = new AgentBudgetGuard(1_000_000n, 5_000_000n);
console.log("2. BudgetGuard ($0.01):", guard.authorize(requirement));
console.log("3. BudgetGuard ($500 drain):", guard.authorize({ ...requirement, amount: "500000000" }));

// 3. Agent sends PAYMENT-SIGNATURE -> Server verifies & locks EIP-3009 nonce atomically
const nonce = generateEip3009Nonce();
const payment: X402PaymentPayload = {
  x402Version: 2,
  accepted: requirement,
  payload: {
    from: "0x1111111111111111111111111111111111111111",
    to: requirement.payTo,
    value: requirement.amount,
    validBefore: Math.floor(Date.now() / 1000) + 120,
    nonce,
    signature: "0x" + "aa".repeat(65),
  },
};
const decoded = decodeX402Header<X402PaymentPayload>(encodeX402Header(payment))!;
const lock = new AtomicNonceLock();
const check = verifyX402RequirementsMatch(requirement, decoded);
const firstAcquire = lock.acquire(decoded.accepted.network, decoded.payload.from, decoded.payload.nonce);
if (check.ok && firstAcquire.ok) lock.commit(firstAcquire.key);
const replayAcquire = lock.acquire(decoded.accepted.network, decoded.payload.from, decoded.payload.nonce);

console.log("4. First Settlement:", { valid: check.ok, lockOk: firstAcquire.ok });
console.log("5. Replay Attack Blocked:", replayAcquire);
