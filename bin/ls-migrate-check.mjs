#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeLemonSqueezyCsv, formatMarkdownReport } from "../cli/analyzer.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SITE_URL = process.env.MORSWITCH_URL || "https://morswitch.netlify.app";

const C = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  magenta: "\x1b[35m"
};

function printHelp() {
  console.log(`
${C.bold}${C.cyan}ls-migrate-check${C.reset} — Lemon Squeezy Shutdown (Mar 31, 2027) Migration Risk & MoR Fee CLI

${C.bold}USAGE:${C.reset}
  npx -y github:spleyapp/ls-migrate-check <subscriptions.csv> [options]
  npx -y github:spleyapp/ls-migrate-check --demo [options]

${C.bold}OPTIONS:${C.reset}
  --demo                        Run on bundled realistic 50-row SaaS export (~$14k MRR)
  --merchant-country=<ISO2>     Your business registration country (default: US, e.g. UA, IN, BR, DE, PL)
  --features=<list>             Comma-separated needed features: licenses,affiliates,files
  --scan-code=<dir>             Scan local desktop/CLI/WP codebase for hardcoded api.lemonsqueezy.com/v1/licenses/* calls
  --shipped-binaries            Flag that customers run installed binaries/plugins needing an update window + grace policy
  --json                        Output machine-readable JSON
  --markdown                    Output clean Markdown audit report
  --out=<file>                  Write JSON/Markdown output to a file
  --help, -h                    Show this help message

${C.bold}EXAMPLES:${C.reset}
  ls-migrate-check ./subscriptions.csv --merchant-country=UA
  ls-migrate-check --demo --merchant-country=IN --markdown --out=audit.md
`);
}

function parseArgs(argv) {
  const opts = {
    file: null,
    demo: false,
    merchantCountry: "US",
    features: new Set(),
    scanCodeDir: "",
    hasShippedBinaries: false,
    json: false,
    markdown: false,
    out: null,
    help: false
  };

  for (const arg of argv) {
    if (arg === "--help" || arg === "-h") opts.help = true;
    else if (arg === "--demo") opts.demo = true;
    else if (arg === "--json") opts.json = true;
    else if (arg === "--markdown" || arg === "--md") opts.markdown = true;
    else if (arg.startsWith("--merchant-country=")) opts.merchantCountry = arg.split("=")[1] || "US";
    else if (arg.startsWith("--country=")) opts.merchantCountry = arg.split("=")[1] || "US";
    else if (arg.startsWith("--features=")) {
      for (const f of (arg.split("=")[1] || "").split(",")) {
        if (f.trim()) opts.features.add(f.trim().toLowerCase());
      }
    } else if (arg.startsWith("--scan-code=")) opts.scanCodeDir = arg.split("=")[1] || "";
    else if (arg.startsWith("--scan-dir=")) opts.scanCodeDir = arg.split("=")[1] || "";
    else if (arg === "--shipped-binaries") opts.hasShippedBinaries = true;
    else if (arg.startsWith("--out=")) opts.out = arg.split("=")[1];
    else if (!arg.startsWith("-") && !opts.file) opts.file = arg;
  }
  return opts;
}

function fmtUsd(n) {
  if (n === null || n === undefined) return "BLOCKED";
  return "$" + Number(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function printPrettyTerminal(report) {
  const m = report.meta;
  const s = report.summary;
  const rec = report.morComparison.recommendedProvider;

  console.log("");
  console.log(`${C.bold}${C.cyan}╔══════════════════════════════════════════════════════════════════════╗${C.reset}`);
  console.log(`${C.bold}${C.cyan}║  MoRSwitch :: Lemon Squeezy Shutdown Migration Risk Audit (v1.1)    ║${C.reset}`);
  console.log(`${C.bold}${C.cyan}╚══════════════════════════════════════════════════════════════════════╝${C.reset}`);
  console.log(
    `  ${C.yellow}Hard Shutdown:${C.reset} ${C.bold}${m.hardShutdownDate}${C.reset} (${m.daysUntilShutdown}d left)  |  ${C.yellow}Recommended Kickoff:${C.reset} ${m.recommendedStartDate} (${m.daysUntilRecommendedStart}d)`
  );

  const eligibilityBadge = m.stripeManagedPaymentsMerchantEligible
    ? `${C.yellow}ELIGIBLE (Warning: drops PayPal subs, licenses, files & affiliates)${C.reset}`
    : `${C.bold}${C.red}BLOCKED — ${m.merchantCountry} is NOT in Stripe Managed Payments' 37-country list!${C.reset}`;
  console.log(`  ${C.bold}Merchant Country (${m.merchantCountry}):${C.reset} ${eligibilityBadge}`);
  console.log("");

  console.log(`${C.bold}1. REVENUE & INVOLUNTARY CHURN EXPOSURE${C.reset}`);
  console.log(`   Active Subscriptions:     ${C.bold}${s.activeSubscribers}${C.reset}  (ignored ${s.inactiveOrCancelledRows} cancelled/paused)`);
  console.log(`   Active MRR / ARR:         ${C.bold}${C.green}${fmtUsd(s.activeMrrUsd)}/mo${C.reset}  (${fmtUsd(s.activeArrUsd)}/yr)`);
  console.log(
    `   ${C.bold}${C.red}At-Risk PayPal MRR:${C.reset}       ${C.bold}${C.red}${fmtUsd(s.paypalAtRiskMrrUsd)}/mo${C.reset}  (${fmtUsd(s.paypalAtRiskArrUsd)}/yr · ${s.paypalSubscribers} subs · ${s.paypalMrrSharePct}% of MRR)`
  );
  console.log(
    `   ${C.yellow}Expiring Cards (90d):${C.reset}     ${C.bold}${s.expiringCards90dCount} cards${C.reset}  (${fmtUsd(s.expiringCards90dMrrUsd)}/mo at risk during cutover)`
  );
  console.log(
    `   Non-Stripe-MP Buyers:     ${C.bold}${s.blockedCountryCustomersCount}${C.reset}  (${s.blockedCountryList.join(", ") || "None"})`
  );
  console.log(
    `   Dropped LS Features Used: Licenses=${C.bold}${s.licenseKeySubscribersCount}${C.reset}  |  Affiliates=${C.bold}${s.affiliateAttributedCount}${C.reset}`
  );
  console.log("");

  console.log(`${C.bold}2. TRUE ANNUAL MoR FEE COMPARISON (vs Lemon Squeezy ~${fmtUsd(report.morComparison.lemonSqueezyBaselineAnnualFeeUsd)}/yr)${C.reset}`);
  console.log(`   ${"Provider".padEnd(25)} ${"Status".padEnd(10)} ${"Est. Annual Fee".padStart(16)} ${"Savings/yr".padStart(14)}`);
  console.log(`   ${"─".repeat(69)}`);
  for (const p of report.morComparison.providers) {
    const isRec = rec && p.id === rec.id;
    const status = p.eligible ? `${C.green}OK${C.reset}` : `${C.red}BLOCKED${C.reset}`;
    const fee = fmtUsd(p.annualFeeUsd).padStart(16);
    const save =
      p.annualSavingsVsLsUsd === null
        ? "—".padStart(14)
        : `${p.annualSavingsVsLsUsd >= 0 ? "+" : ""}${fmtUsd(p.annualSavingsVsLsUsd)}`.padStart(14);
    const nameStr = (isRec ? `★ ${p.name}` : `  ${p.name}`).padEnd(25);
    const color = isRec ? C.bold + C.green : p.eligible ? "" : C.dim;
    console.log(`   ${color}${nameStr}${C.reset} ${status.padEnd(19)} ${fee} ${save}`);
  }
  console.log("");

  if (rec) {
    console.log(`${C.bold}${C.green}★ RECOMMENDED TARGET MoR: ${rec.name}${C.reset}`);
    console.log(`  Est. Net Savings vs Lemon Squeezy: ${C.bold}${fmtUsd(rec.annualSavingsVsLsUsd)}/year${C.reset}`);
    console.log(`  ${C.dim}${rec.notes}${C.reset}`);
    console.log("");
  }

  if (report.license_key_migration_risks?.applicable) {
    const lr = report.license_key_migration_risks;
    console.log(`${C.bold}3. LICENSE-KEY MIGRATION HARDENING (${C.red}${lr.severity}${C.reset}${C.bold})${C.reset}`);
    for (const chk of lr.checks) {
      const col = chk.severity === "CRITICAL" ? C.red : chk.severity === "HIGH" ? C.yellow : C.cyan;
      console.log(`   ${col}[${chk.severity}]${C.reset} ${C.bold}${chk.title}${C.reset}`);
      console.log(`          ${C.dim}${chk.remediation}${C.reset}`);
    }
    if (lr.hardcodedEndpointHits.length > 0) {
      for (const hit of lr.hardcodedEndpointHits.slice(0, 5)) {
        console.log(`   ${C.red}  -> ${hit.file}:${hit.line}${C.reset} (${hit.matches.join(", ")})`);
      }
    }
    console.log("");
  }

  console.log(`${C.bold}${C.magenta}▶ WANT TO MIGRATE IN ONE AFTERNOON WITHOUT BREAKING ACTIVE SUBSCRIPTIONS?${C.reset}`);
  console.log(`  • Live Interactive Switchboard (195 countries + full fee math): ${C.cyan}${DEFAULT_SITE_URL}${C.reset}`);
  console.log(`  • ${C.bold}$49 Emergency Billing Migration Kit${C.reset} (dual-cutover TS webhook adapters for LS/Polar/Creem/Dodo/Paddle/Stripe,`);
  console.log(`    drop-in LS-compatible License Key API, PayPal rescue segmenter, 4 rescue emails & Claude/Cursor prompts):`);
  console.log(`    ${C.cyan}${DEFAULT_SITE_URL}/#kit${C.reset}`);
  console.log("");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.demo && !opts.file)) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  const csvPath = opts.demo
    ? path.resolve(__dirname, "..", "sample-ls-export.csv")
    : path.resolve(process.cwd(), opts.file);

  if (!fs.existsSync(csvPath)) {
    console.error(`Error: CSV file not found at ${csvPath}`);
    process.exit(1);
  }

  const csvText = fs.readFileSync(csvPath, "utf8");
  const report = analyzeLemonSqueezyCsv(csvText, {
    merchantCountry: opts.merchantCountry,
    needsLicenses: opts.features.has("licenses") ? true : undefined,
    needsAffiliates: opts.features.has("affiliates") ? true : undefined,
    needsDigitalFiles: opts.features.has("files") ? true : undefined,
    scanCodeDir: opts.scanCodeDir,
    hasShippedBinaries: opts.hasShippedBinaries
  });

  if (opts.json) {
    const outStr = JSON.stringify(report, null, 2);
    if (opts.out) fs.writeFileSync(opts.out, outStr, "utf8");
    else console.log(outStr);
    return;
  }

  if (opts.markdown) {
    const md = formatMarkdownReport(report, { siteUrl: DEFAULT_SITE_URL });
    if (opts.out) fs.writeFileSync(opts.out, md, "utf8");
    else console.log(md);
    return;
  }

  printPrettyTerminal(report);
  if (opts.out) {
    fs.writeFileSync(opts.out, JSON.stringify(report, null, 2), "utf8");
    console.log(`Saved JSON report to ${opts.out}`);
  }
}

main();
