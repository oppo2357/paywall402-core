# paywall402-core

[![CI](https://github.com/oppo2357/paywall402-core/actions/workflows/ci.yml/badge.svg)](https://github.com/oppo2357/paywall402-core/actions/workflows/ci.yml)

Zero-dependency TypeScript core library for **x402 V2 (CAIP-2) HTTP 402 Payment Required** APIs and autonomous AI agent spending safety.

- **Interactive Browser Studio (Try Live):** [PayWall402 Interactive Studio](https://oppo2357.github.io/neon-forge-arcade/paywall402/?ref=github-paywall402-core)
- **Zero Runtime Dependencies:** Pure Node.js 20+ TypeScript (`node:crypto` only)
- **License:** MIT

## Quick Start (1 Command)
```bash
npm install
npm test
npm run demo
```

## What's Included in `paywall402-core` (Free MIT)
- `encodeX402Header` / `decodeX402Header` — Strict Base64-JSON x402 V2 header codecs
- `verifyX402RequirementsMatch` — Binds `network` (CAIP-2), `asset`, `payTo`, `amount`, `validBefore`, and canonical `resource` URL (blocks resource hijacking & underpayment)
- `AtomicNonceLock` — Single-use EIP-3009 nonce lock with in-flight race protection
- `AgentBudgetGuard` — Per-request & rolling-window spend limits for autonomous AI agents

## Need the Full Production Server Kit? (`PayWall402 Pro` — $49 Indie / $129 Team)
If you want a drop-in production deployment kit with zero runtime dependencies:
- Full Node.js 20+ HTTP server + **Cloudflare Workers / Deno / Bun Web Fetch Edge Adapter**
- Remote x402 Facilitator verification client + retry/timeout hardening
- **Anchored SHA-256 settlement receipt chain** & tamper verification
- **16-vector adversarial security eval harness** (replay, parallel race, resource hijack, underpay, header smuggling, agent drain)
- Production `Dockerfile`, `docker-compose.yml`, and white-label interactive Playground source

👉 **[Try the Live Studio & Buy PayWall402 Pro Instantly with Base USDC ($49)](https://oppo2357.github.io/neon-forge-arcade/paywall402/?ref=github-paywall402-core#pricing)**
