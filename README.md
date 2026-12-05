# ls-migrate-check

<!-- SPLEY-HERO-START -->
[![MoRSwitch — Lemon Squeezy Shutdown (March 31, 2027) Switchboard & Emergency Migration Kit](./docs/preview.png)](https://morswitch.netlify.app)

> **Live Switchboard & 100% Local CSV Auditor:** [morswitch.netlify.app](https://morswitch.netlify.app) · **Hard Shutdown:** March 31, 2027 · **Also Facing Jan 1 Cliffs?** See [SB122Ready](https://sb122ready.netlify.app) & [ShopCliff](https://shopcliff.netlify.app)

> **Technical Deep Dive:** [Lemon Squeezy Shutdown March 31, 2027: 37-Country Stripe Blocks & PayPal Churn Audit (DEV.to)](https://dev.to/spleyapp/lemon-squeezy-shuts-down-march-31-2027-auditing-stripe-managed-payments-country-blocks-paypal-37d4) · **All 9 Live Spley Tools & Kit Previews:** [spleyapp.github.io](https://spleyapp.github.io/)
<!-- SPLEY-HERO-END -->

**Zero-dependency CLI to audit your Lemon Squeezy export before the March 31, 2027 hard shutdown.**

On November 16, 2026, Lemon Squeezy announced its permanent shutdown (**March 31, 2027** cutoff; recommended migration kickoff **Mid-January 2027**). Stripe Managed Payments only supports **37 merchant countries**, drops **all PayPal recurring subscriptions**, and removes Lemon Squeezy's built-in **License Key API**, **digital file hosting**, and **native affiliates**.

Run `ls-migrate-check` locally (your CSV never leaves your machine) to see your exact revenue exposure in 2 seconds:

## Quick Start

```bash
# Try immediately on the bundled 50-subscriber demo export (~$14k MRR)
npx -y github:spleyapp/ls-migrate-check --demo

# Audit your own Lemon Squeezy subscriptions.csv (100% offline)
npx -y github:spleyapp/ls-migrate-check ./subscriptions.csv --merchant-country=UA

# Export a Markdown audit report for your team
npx -y github:spleyapp/ls-migrate-check ./subscriptions.csv --merchant-country=IN --markdown --out=migration-audit.md

# Machine-readable JSON output
npx -y github:spleyapp/ls-migrate-check ./subscriptions.csv --json
```

## What It Calculates (100% Local & Private)
- **Active MRR & ARR** normalized across monthly, annual, quarterly, and weekly plans (automatically excludes cancelled/paused rows).
- **Exact At-Risk PayPal Recurring MRR** ($/mo, $/yr, and % share) that will die unless proactively re-authorized.
- **Cards Expiring Within 90 Days** so you can prevent involuntary cutover failures.
- **Stripe Managed Payments 37-Country Eligibility** for both your merchant registration country and your buyer base.
- **True Annual Net-Margin Fee Comparison** across **Creem.io**, **Dodo Payments**, **Polar.sh**, **Paddle Billing**, **Stripe Managed Payments** (highlighting Year-2 rate jumps), and **Gumroad**.
- **License-Key Migration Hardening (New in `v1.1.0`):** Use `--scan-code=./your-app` to detect hardcoded `api.lemonsqueezy.com/v1/licenses/*` calls in desktop/CLI/WordPress code, catch the `disabled`/`expired` key export revocation trap, plan a shipped-binary update window with explicit fail-open/grace policy, and preserve existing customer key strings verbatim. *(Informed by DEV.to community discussion — credit: **Arthur / Keyharbor**.)*

## Need the Complete Zero-Downtime Cutover Code?

Use our live interactive switchboard and grab the **$49 Emergency Billing Migration Kit** (tested TypeScript dual-cutover webhook adapters for Lemon Squeezy, Polar, Creem, Dodo, Paddle & Stripe; drop-in Lemon Squeezy-compatible License Key API for Netlify/Cloudflare; PayPal rescue CSV segmenter; 4 win-back emails; and Claude Code / Cursor refactor prompts):

- Live Interactive Switchboard & Kit: **https://morswitch.netlify.app**

## License
MIT

<!-- SPLEY-UPGRADE-START -->
---

## Peek Inside the Paid $49 Solo / $99 Agency Emergency Billing Migration Kit

The free CLI audits your exposure locally. When you're ready to execute a **zero-downtime cutover in one afternoon**, unlock `morswitch-migration-kit-v1.zip` (**21 unit-tested production files · 101.9 KB uncompressed**) at **[morswitch.netlify.app/#migration-kit](https://morswitch.netlify.app/#migration-kit)** (instant Base/Polygon USDC & SOL unlock, or request a card/invoice link or **$499 24-Hour Done-For-You Migration Sprint** at [morswitch.netlify.app/#dfy-sprint](https://morswitch.netlify.app/#dfy-sprint) / [or@spley.app](mailto:or@spley.app)):

```text
kit/ (21 tested files — 12/12 automated tests passing)
├── README.md
├── adapters/
│   ├── types.ts                 # Unified NormalizedBillingEvent contract across all 6 MoRs
│   ├── crypto-utils.ts          # Timing-safe HMAC-SHA256 & Standard Webhooks verifier primitives
│   ├── lemon-squeezy.ts         # X-Signature verifier + LS event normalizer
│   ├── polar.ts                 # Polar.sh Standard Webhooks (whsec_ + key rotation) adapter
│   ├── creem.ts                 # Creem.io HMAC verifier + normalizer
│   ├── dodo.ts                  # Dodo Payments Standard Webhooks adapter
│   ├── paddle.ts                # Paddle Billing (ts;h1) verifier + normalizer
│   ├── stripe.ts                # Stripe-Signature (t,v1) verifier + normalizer
│   ├── dual-router.ts           # Zero-downtime parallel cutover router w/ idempotency + stale-cancel guard
│   ├── index.ts & tsconfig.json
├── license-api/
│   ├── license-server.mjs       # 17.7 KB 1-file drop-in LS-compatible /v1/licenses/* microservice
│   ├── netlify.toml.example & wrangler.toml.example & README.md
├── scripts/
│   └── paypal-rescue-segmenter.mjs  # Splits high-LTV PayPal, standard PayPal, expiring cards & affiliates
└── playbooks/
    ├── 01-zero-downtime-cutover-runbook.md
    ├── 02-paypal-subscriber-rescue-emails.md    # 4 high-converting PayPal win-back templates
    ├── 03-claude-cursor-migration-prompts.md    # 20-minute coding-agent SDK refactor prompts
    └── COMMERCIAL-LICENSE.txt
```

<details>
<summary><strong>Preview: Unified Dual-Cutover Event Contract (<code>kit/adapters/types.ts</code> excerpt)</strong></summary>

```ts
export type BillingProvider = 'lemon_squeezy' | 'polar' | 'creem' | 'dodo' | 'paddle' | 'stripe';
export type CanonicalEventType =
  | 'subscription.created' | 'subscription.updated' | 'subscription.renewed'
  | 'subscription.cancelled' | 'order.paid' | 'license.issued';

export interface NormalizedBillingEvent {
  idempotencyKey: string;       // Prevents double-granting during parallel LS + new MoR cutover
  provider: BillingProvider;
  type: CanonicalEventType;
  customerEmail: string;
  amountCents: number;
  currency: string;
}
```
</details>

**Also affected by Jan 1, 2027 compliance cliffs?** Check California's 8.5%–10.75% SaaS/AI tax on **[SB122Ready](https://sb122ready.netlify.app)** or Shopify's Dec 8 / Jan 1 App Store delisting rules on **[ShopCliff](https://shopcliff.netlify.app)**.

---

## More Live Spley Ventures Tools (Dec 2026)

Browse the unified storefront & paid-kit previews at **[spleyapp.github.io](https://spleyapp.github.io)** — all scanners are **100% read-only / client-side**, with instant non-custodial USDC/SOL unlocks, PayAI `x402` Base Mainnet APIs, and card/invoice or 24h DFY sprint requests via [or@spley.app](mailto:or@spley.app).

| Category | Live Tool | Free OSS CLI / MCP |
| :--- | :--- | :--- |
| **DeFi Vault Risk** | [VaultSentinel](https://vaultsentinel.netlify.app) — Morpho & Kamino real exit-liquidity radar | `npx -y github:spleyapp/vault-sentinel-mcp` |
| **Prediction Markets** | [OracleGuard](https://oracleguard.netlify.app) — Polymarket/Limitless UMA dispute & fake-arb auditor | `npx -y github:spleyapp/oracle-guard-mcp` |
| **Polymarket Tax** | [PolyTax8949](https://polytax8949.netlify.app) — Dec 31 tax-loss harvest & IRS Form 8949 / Koinly CSV | [spleyapp/polytax-8949-mcp](https://github.com/spleyapp/polytax-8949-mcp) |
| **MoR Migration** | [MoRSwitch](https://morswitch.netlify.app) — Lemon Squeezy Mar 31, 2027 shutdown switchboard & Kit | `npx -y github:spleyapp/ls-migrate-check` |
| **Shopify Compliance** | [ShopCliff](https://shopcliff.netlify.app) — Dec 8 `allowed_sources` & Jan 1 delisting auditor + 401 simulator | `npx -y github:spleyapp/shopcliff-check` |
| **CA SaaS & AI Tax** | [SB122Ready](https://sb122ready.netlify.app) — Jan 1, 2027 California SB 122 nexus & IaaS split calculator | [spleyapp/sb122-check](https://github.com/spleyapp/sb122-check) |
| **AI & n8n Hardening** | [StackBay Fortress](https://stackbay.netlify.app) — Post-Black-October hardened n8n & OpenClaw stacks | [n8n-hardened-railway](https://github.com/spleyapp/n8n-hardened-railway) · [agent-costguard-railway](https://github.com/spleyapp/agent-costguard-railway) |
| **3D / WebGL Shaders** | [ShaderDrop](https://shaderdrop-studio.netlify.app) — 60fps interactive Three.js/R3F/Godot/Unity shader studio | [spleyapp/shaderdrop-free](https://github.com/spleyapp/shaderdrop-free) |
| **Game SFX & Console** | [SynthJuice + GodotConsoleKit](https://synthjuice.netlify.app) — Pure WebAudio DSP SFX (0 AI tag) + Godot 4 console kit | [spleyapp/godot-console-glyphs-free](https://github.com/spleyapp/godot-console-glyphs-free) |

<!-- SPLEY-UPGRADE-END -->
