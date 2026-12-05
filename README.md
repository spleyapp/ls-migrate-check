# ls-migrate-check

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

## Need the Complete Zero-Downtime Cutover Code?

Use our live interactive switchboard and grab the **$49 Emergency Billing Migration Kit** (tested TypeScript dual-cutover webhook adapters for Lemon Squeezy, Polar, Creem, Dodo, Paddle & Stripe; drop-in Lemon Squeezy-compatible License Key API for Netlify/Cloudflare; PayPal rescue CSV segmenter; 4 win-back emails; and Claude Code / Cursor refactor prompts):

- Live Interactive Switchboard & Kit: **https://morswitch.netlify.app**

## License
MIT
