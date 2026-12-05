import fs from "node:fs";
import path from "node:path";

/**
 * Zero-dependency Lemon Squeezy CSV Export & License-Key Migration Risk Analyzer (v1.1.0)
 * Computes active MRR/ARR, at-risk PayPal MRR (dropped by Stripe Managed Payments),
 * cards expiring within 90 days, Stripe Managed Payments 37-country eligibility,
 * license-key migration hardening risks (hardcoded endpoints, disabled/expired export trap,
 * shipped-binary grace/fail-open policy, key-string preservation),
 * and net-margin fee comparisons across Polar, Creem, Dodo, Paddle, Stripe MP & Gumroad.
 */

export const LS_LICENSE_ENDPOINT_RE =
  /(?:https?:\/\/)?api\.lemonsqueezy\.com\/v1\/licenses(?:\/(?:activate|validate|deactivate))?/gi;

const CODE_SCAN_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|php|py|go|rs|rb|swift|cs|java|kt|json|env|toml|ya?ml)$/i;
const CODE_IGNORE_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "vendor", "target"]);

export function scanCodeForLicenseEndpoints(dirPath, { maxFiles = 400 } = {}) {
  const hits = [];
  if (!dirPath || !fs.existsSync(dirPath)) return { scannedFiles: 0, hits };

  let scannedFiles = 0;
  function walk(cur) {
    if (scannedFiles >= maxFiles) return;
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (scannedFiles >= maxFiles) break;
      if (CODE_IGNORE_DIRS.has(entry.name)) continue;
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (CODE_SCAN_EXT.test(entry.name)) {
        scannedFiles++;
        try {
          if (fs.statSync(full).size > 300_000) continue;
          const lines = fs.readFileSync(full, "utf8").split("\n");
          for (let i = 0; i < lines.length; i++) {
            const matches = lines[i].match(LS_LICENSE_ENDPOINT_RE);
            if (matches) {
              hits.push({
                file: path.relative(dirPath, full),
                line: i + 1,
                matches: [...new Set(matches)],
                snippet: lines[i].trim().slice(0, 140)
              });
            }
          }
        } catch {
          // ignore unreadable files
        }
      }
    }
  }
  walk(dirPath);
  return { scannedFiles, hits };
}

export function buildLicenseKeyMigrationRisks({
  needsLicenses = false,
  activeLicenseRowCount = 0,
  disabledOrExpiredLicenseRowsCount = 0,
  scanCodeDir = "",
  hasShippedBinaries = false
} = {}) {
  const codeScan = scanCodeDir ? scanCodeForLicenseEndpoints(scanCodeDir) : { scannedFiles: 0, hits: [] };
  const applicable = Boolean(needsLicenses || activeLicenseRowCount > 0 || codeScan.hits.length > 0 || hasShippedBinaries);
  if (!applicable) {
    return {
      applicable: false,
      severity: "NONE",
      hardcodedEndpointHits: [],
      scannedFiles: codeScan.scannedFiles,
      disabledOrExpiredLicenseRowsCount,
      checks: []
    };
  }

  const checks = [];

  if (codeScan.hits.length > 0) {
    checks.push({
      id: "hardcoded_ls_license_endpoint",
      severity: "CRITICAL",
      title: `Hardcoded api.lemonsqueezy.com/v1/licenses/* endpoint found (${codeScan.hits.length} hit${codeScan.hits.length === 1 ? "" : "s"})`,
      remediation:
        "Ship a client/plugin update routing through a domain YOU control (e.g. https://licenses.yourdomain.com/v1/licenses/*) well before March 31, 2027."
    });
  } else {
    checks.push({
      id: "shipped_binary_endpoint_window",
      severity: hasShippedBinaries ? "CRITICAL" : "HIGH",
      title: "Audit desktop apps, CLIs & WordPress plugins for hardcoded api.lemonsqueezy.com/v1/licenses/* calls",
      remediation:
        "Run `ls-migrate-check --scan-code=./path/to/app` and ship an update pointing at your own proxy domain before March 31, 2027."
    });
  }

  if (disabledOrExpiredLicenseRowsCount === 0) {
    checks.push({
      id: "disabled_expired_key_export_trap",
      severity: "HIGH",
      title: "No disabled/expired license key rows detected in export (Revocation Leak Trap)",
      remediation:
        "Export disabled & expired keys alongside active keys from Lemon Squeezy and import them as explicitly revoked so refunded/chargeback keys cannot regain access."
    });
  }

  checks.push({
    id: "shipped_binary_fail_open_policy",
    severity: "HIGH",
    title: "Define explicit offline grace-window / fail-open policy for un-updated binaries",
    remediation:
      "Add a 14–30 day cached validation grace window or non-blocking fail-open fallback on 410/DNS errors for already-activated seats instead of hard-locking paying customers."
  });

  checks.push({
    id: "preserve_existing_key_strings",
    severity: "MEDIUM",
    title: "Preserve existing customer license key strings verbatim",
    remediation:
      "Import existing Lemon Squeezy key strings verbatim into your new license backend (self-hosted drop-in /v1/licenses/*, Keyharbor, Keygen, Keyfern, Polar, Creem, or Dodo) so customers never re-paste new keys."
  });

  const severity = checks.some((c) => c.severity === "CRITICAL")
    ? "CRITICAL"
    : checks.some((c) => c.severity === "HIGH")
      ? "HIGH"
      : "MEDIUM";

  return {
    applicable: true,
    severity,
    scannedFiles: codeScan.scannedFiles,
    hardcodedEndpointHits: codeScan.hits.slice(0, 25),
    activeLicenseRowCount,
    disabledOrExpiredLicenseRowsCount,
    checks,
    communityCredit: "Hardening checks informed by DEV.to community discussion (Arthur / Keyharbor)."
  };
}

export const STRIPE_MANAGED_PAYMENTS_COUNTRIES = new Set([
  // North America (2)
  "US", "CA",
  // United Kingdom (1)
  "GB",
  // EU-27 (27)
  "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
  "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
  "PL", "PT", "RO", "SK", "SI", "ES", "SE",
  // Non-EU Europe (3)
  "CH", "NO", "LI",
  // Asia-Pacific & Oceania (4)
  "AU", "HK", "JP", "SG"
]);

const COUNTRY_NAME_TO_ISO = {
  "UNITED STATES": "US", "USA": "US", "UNITED STATES OF AMERICA": "US",
  "CANADA": "CA",
  "UNITED KINGDOM": "GB", "UK": "GB", "GREAT BRITAIN": "GB",
  "GERMANY": "DE", "FRANCE": "FR", "SPAIN": "ES", "ITALY": "IT",
  "NETHERLANDS": "NL", "POLAND": "PL", "SWEDEN": "SE", "NORWAY": "NO",
  "SWITZERLAND": "CH", "IRELAND": "IE", "AUSTRIA": "AT", "BELGIUM": "BE",
  "PORTUGAL": "PT", "DENMARK": "DK", "FINLAND": "FI", "CZECHIA": "CZ",
  "CZECH REPUBLIC": "CZ", "ROMANIA": "RO", "BULGARIA": "BG", "CROATIA": "HR",
  "GREECE": "GR", "HUNGARY": "HU", "ESTONIA": "EE", "LATVIA": "LV",
  "LITHUANIA": "LT", "LUXEMBOURG": "LU", "MALTA": "MT", "CYPRUS": "CY",
  "SLOVAKIA": "SK", "SLOVENIA": "SI", "LIECHTENSTEIN": "LI",
  "AUSTRALIA": "AU", "HONG KONG": "HK", "JAPAN": "JP", "SINGAPORE": "SG",
  "UKRAINE": "UA", "INDIA": "IN", "BRAZIL": "BR", "TURKEY": "TR",
  "NIGERIA": "NG", "PAKISTAN": "PK", "ARGENTINA": "AR", "INDONESIA": "ID",
  "MEXICO": "MX", "COLOMBIA": "CO", "VIETNAM": "VN", "PHILIPPINES": "PH",
  "UAE": "AE", "UNITED ARAB EMIRATES": "AE", "SAUDI ARABIA": "SA",
  "SOUTH KOREA": "KR", "KOREA": "KR", "TAIWAN": "TW", "EGYPT": "EG",
  "MOROCCO": "MA", "SOUTH AFRICA": "ZA", "KENYA": "KE", "NEW ZEALAND": "NZ",
  "ISRAEL": "IL", "SERBIA": "RS", "GEORGIA": "GE", "THAILAND": "TH", "MALAYSIA": "MY"
};

export const HARD_SHUTDOWN_DATE = "2027-03-31";
export const RECOMMENDED_START_DATE = "2027-01-15";

/**
 * RFC 4180 compliant zero-dependency CSV parser supporting quoted fields & embedded commas/newlines.
 */
export function parseCSV(text) {
  const clean = text.replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    const next = clean[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        row.push(field.trim());
        field = "";
      } else if (ch === "\r" && next === "\n") {
        row.push(field.trim());
        rows.push(row);
        row = [];
        field = "";
        i++;
      } else if (ch === "\n" || ch === "\r") {
        row.push(field.trim());
        rows.push(row);
        row = [];
        field = "";
      } else {
        field += ch;
      }
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    rows.push(row);
  }

  if (rows.length < 2) return [];

  const headers = rows[0].map((h) =>
    h.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "")
  );

  const records = [];
  for (let r = 1; r < rows.length; r++) {
    const values = rows[r];
    if (values.length === 1 && values[0] === "") continue;
    const obj = {};
    for (let c = 0; c < headers.length; c++) {
      obj[headers[c]] = values[c] ?? "";
    }
    records.push(obj);
  }
  return records;
}

export function normalizeCountry(raw) {
  if (!raw) return "UNKNOWN";
  const upper = String(raw).trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(upper)) return upper === "UK" ? "GB" : upper;
  return COUNTRY_NAME_TO_ISO[upper] || upper.slice(0, 2);
}

export function isStripeManagedPaymentsEligible(countryCode) {
  const iso = normalizeCountry(countryCode);
  return STRIPE_MANAGED_PAYMENTS_COUNTRIES.has(iso);
}

function parseMoney(raw) {
  if (raw === undefined || raw === null || raw === "") return 0;
  const str = String(raw).replace(/[^0-9.-]/g, "");
  const num = Number.parseFloat(str);
  if (!Number.isFinite(num)) return 0;
  // Detect Lemon Squeezy integer-cent exports (e.g. subtotal_cents or raw >= 10000 with no decimal if column named _cents)
  return num;
}

function extractAmountUsd(row) {
  // Prefer pre-tax subtotal for accurate MRR; fallback to total / price
  const candidates = [
    ["subtotal_usd", 1],
    ["subtotal", 1],
    ["subtotal_cents", 0.01],
    ["price", 1],
    ["total_usd", 1],
    ["total", 1],
    ["total_cents", 0.01],
    ["amount", 1]
  ];
  for (const [key, mult] of candidates) {
    if (row[key] !== undefined && row[key] !== "") {
      const val = parseMoney(row[key]);
      if (val > 0) return Number((val * mult).toFixed(2));
    }
  }
  return 0;
}

function normalizeToMonthly(amount, intervalRaw, intervalCountRaw) {
  const interval = String(intervalRaw || "month").toLowerCase().trim();
  const count = Math.max(1, Number.parseInt(intervalCountRaw || "1", 10) || 1);
  if (interval.startsWith("year") || interval === "annual" || interval === "annually") {
    return amount / (12 * count);
  }
  if (interval.startsWith("quarter")) {
    return amount / (3 * count);
  }
  if (interval.startsWith("week")) {
    return (amount * 52) / (12 * count);
  }
  if (interval.startsWith("day")) {
    return (amount * 30.4375) / count;
  }
  return amount / count;
}

function isPayPalRow(row) {
  const fields = [
    row.payment_method,
    row.payment_processor,
    row.card_brand,
    row.gateway,
    row.source
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return fields.includes("paypal");
}

function isActiveSubscription(row) {
  const status = String(row.status || "active").toLowerCase().trim();
  return status === "active" || status === "on_trial" || status === "past_due" || status === "paid";
}

function isCardExpiringWithinDays(row, referenceDate, days = 90) {
  if (isPayPalRow(row)) return false;
  const m = Number.parseInt(row.card_exp_month || row.exp_month || "0", 10);
  const y = Number.parseInt(row.card_exp_year || row.exp_year || "0", 10);
  if (!m || !y || m < 1 || m > 12) return false;
  const fullYear = y < 100 ? 2000 + y : y;
  // Card expires at the end of its expiration month
  const expDate = new Date(Date.UTC(fullYear, m, 0, 23, 59, 59));
  const horizon = new Date(referenceDate.getTime() + days * 86400 * 1000);
  return expDate <= horizon;
}

/**
 * Computes annual MoR fee projections across all major Dec-2026 Lemon Squeezy alternatives.
 */
export function compareMoRProviders({
  monthlyGmvUsd,
  monthlyTxCount,
  intlPct = 0.45,
  merchantCountry = "US",
  needsLicenses = false,
  needsAffiliates = false,
  needsDigitalFiles = false
}) {
  const annualGmv = monthlyGmvUsd * 12;
  const annualTx = Math.max(12, monthlyTxCount * 12);
  const stripeEligible = isStripeManagedPaymentsEligible(merchantCountry);

  // Lemon Squeezy baseline: 5% + $0.50 (+ 1.5% intl/PayPal avg ~0.675% blended)
  const lsAnnualFee = annualGmv * (0.05 + 0.015 * intlPct) + annualTx * 0.50;

  const providers = [
    {
      id: "creem",
      name: "Creem.io",
      eligible: true,
      feeFormula: "3.9% + $0.40/tx (+0% intl markup)",
      annualFeeUsd: round2(annualGmv * 0.039 + annualTx * 0.40),
      supportsPayPalMigration: false,
      nativeLicenses: true,
      nativeAffiliates: true,
      nativeFiles: true,
      notes: "Lowest base MoR fee, 100+ merchant countries, built-in license keys & affiliate hub."
    },
    {
      id: "dodo",
      name: "Dodo Payments",
      eligible: true,
      feeFormula: "4.0% + $0.40/tx",
      annualFeeUsd: round2(annualGmv * 0.04 + annualTx * 0.40),
      supportsPayPalMigration: false,
      nativeLicenses: true,
      nativeAffiliates: false,
      nativeFiles: true,
      notes: "Strong emerging-market merchant onboarding (India/LatAm/MENA/Eastern Europe) + license API."
    },
    {
      id: "polar",
      name: "Polar.sh",
      eligible: true,
      feeFormula: monthlyGmvUsd >= 20000 ? "4.0% + $0.40/tx (Scale)" : "5.0% + $0.50/tx (4% + $0.40 on Scale) + 1.5% intl",
      annualFeeUsd: round2(
        annualGmv * ((monthlyGmvUsd >= 20000 ? 0.04 : 0.05) + 0.015 * intlPct * 0.5) +
          annualTx * (monthlyGmvUsd >= 20000 ? 0.40 : 0.50)
      ),
      supportsPayPalMigration: false,
      nativeLicenses: true,
      nativeAffiliates: false,
      nativeFiles: true,
      notes: "Developer-first MoR with native License Keys, GitHub benefits & Standard Webhooks. Pair w/ Dub Partners for affiliates."
    },
    {
      id: "paddle",
      name: "Paddle Billing",
      eligible: true,
      feeFormula: "5.0% + $0.50/tx (all-in)",
      annualFeeUsd: round2(annualGmv * 0.05 + annualTx * 0.50),
      supportsPayPalMigration: true,
      nativeLicenses: false,
      nativeAffiliates: false,
      nativeFiles: false,
      notes: "Mature B2B SaaS MoR with PayPal support & 200+ payout countries; needs drop-in license API & Tolt/Rewardful for affiliates."
    },
    {
      id: "stripe_mp",
      name: "Stripe Managed Payments",
      eligible: stripeEligible,
      feeFormula: stripeEligible
        ? "Year 1 promo ~3.5%+$0.30 -> Year 2: 3.5% + 2.9%+$0.30 (~6.4%+$0.30)"
        : "BLOCKED (Merchant country outside 37-country allowlist)",
      annualFeeUsd: stripeEligible ? round2(annualGmv * 0.064 + annualTx * 0.30) : null,
      year1PromoFeeUsd: stripeEligible ? round2(annualGmv * 0.035 + annualTx * 0.30) : null,
      supportsPayPalMigration: false,
      nativeLicenses: false,
      nativeAffiliates: false,
      nativeFiles: false,
      notes: stripeEligible
        ? "Drops PayPal recurring subs, license keys, file hosting & native affiliates. Watch Year-2 rate jump."
        : `RED ALERT: ${normalizeCountry(merchantCountry)} is NOT in Stripe Managed Payments' 37-country list.`
    },
    {
      id: "gumroad",
      name: "Gumroad (Reference)",
      eligible: true,
      feeFormula: "10.0% + 2.9% + $0.30/tx",
      annualFeeUsd: round2(annualGmv * 0.129 + annualTx * 0.30),
      supportsPayPalMigration: false,
      nativeLicenses: true,
      nativeAffiliates: true,
      nativeFiles: true,
      notes: "Massive fee bleed (12.9%+). Only use as secondary Discover channel."
    }
  ];

  // Score and recommend best MoR
  const eligible = providers.filter((p) => p.eligible && p.id !== "gumroad" && p.annualFeeUsd !== null);
  const scored = eligible.map((p) => {
    let penalty = 0;
    if (needsLicenses && !p.nativeLicenses) penalty += 300; // cost/effort of license replacement
    if (needsAffiliates && !p.nativeAffiliates) penalty += 450; // Dub/Tolt monthly fee
    if (needsDigitalFiles && !p.nativeFiles) penalty += 150;
    if (p.id === "stripe_mp") penalty += 1200; // feature loss + PayPal drop + Year-2 jump
    return {
      ...p,
      annualSavingsVsLsUsd: round2(lsAnnualFee - p.annualFeeUsd),
      _rankScore: p.annualFeeUsd + penalty
    };
  });

  scored.sort((a, b) => a._rankScore - b._rankScore);
  const recommended = scored[0];

  return {
    lemonSqueezyBaselineAnnualFeeUsd: round2(lsAnnualFee),
    stripeManagedPaymentsEligible: stripeEligible,
    recommendedProvider: recommended
      ? {
          id: recommended.id,
          name: recommended.name,
          annualFeeUsd: recommended.annualFeeUsd,
          annualSavingsVsLsUsd: recommended.annualSavingsVsLsUsd,
          notes: recommended.notes
        }
      : null,
    providers: providers.map((p) => ({
      ...p,
      annualSavingsVsLsUsd:
        p.annualFeeUsd !== null ? round2(lsAnnualFee - p.annualFeeUsd) : null
    }))
  };
}

function round2(n) {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

/**
 * Main analysis entry point for a CSV string.
 */
export function analyzeLemonSqueezyCsv(csvText, options = {}) {
  const referenceDate = options.referenceDate
    ? new Date(options.referenceDate)
    : new Date("2026-12-05T00:00:00Z");
  const merchantCountry = normalizeCountry(options.merchantCountry || "US");
  const rows = parseCSV(csvText);

  const activeRows = [];
  const inactiveRows = [];
  const paypalRows = [];
  const expiringCardRows = [];
  const blockedCountryCustomerRows = [];
  const affiliateRows = [];
  const licenseKeyRows = [];
  let disabledOrExpiredLicenseRowsCount = 0;

  let totalActiveMrr = 0;
  let paypalAtRiskMrr = 0;
  let expiringCardMrr = 0;
  let internationalCount = 0;
  let annualPlanCount = 0;

  for (const row of rows) {
    const active = isActiveSubscription(row);
    const amount = extractAmountUsd(row);
    const interval = row.billing_interval || row.interval || "month";
    const intervalCount = row.billing_interval_count || row.interval_count || "1";
    const mrr = normalizeToMonthly(amount, interval, intervalCount);
    const country = normalizeCountry(row.country || row.billing_country || row.customer_country);
    const isPayPal = isPayPalRow(row);
    const expiringSoon = isCardExpiringWithinDays(row, referenceDate, 90);
    const stripeBlockedCountry = country !== "UNKNOWN" && !isStripeManagedPaymentsEligible(country);
    const hasLicense =
      String(row.has_license_key || "").toLowerCase() === "true" ||
      Boolean(row.license_key);
    const hasAffiliate = Boolean(row.affiliate_code || row.affiliate_id || row.referrer);

    const enriched = {
      id: row.id || row.subscription_id || row.order_id || "",
      customerName: row.customer_name || row.user_name || "",
      customerEmail: row.customer_email || row.user_email || "",
      productName: row.product_name || "",
      variantName: row.variant_name || "",
      status: row.status || "active",
      paymentMethod: isPayPal ? "paypal" : "card",
      cardBrand: row.card_brand || "",
      cardExpMonth: row.card_exp_month || "",
      cardExpYear: row.card_exp_year || "",
      country,
      rawAmountUsd: round2(amount),
      mrrUsd: round2(mrr),
      interval: String(interval).toLowerCase(),
      renewsAt: row.renews_at || "",
      hasLicense,
      affiliateCode: row.affiliate_code || row.affiliate_id || "",
      stripeBlockedCountry,
      expiringSoon
    };

    if (!active) {
      if (hasLicense) {
        const st = String(row.status || "").toLowerCase().trim();
        if (["disabled", "expired", "cancelled", "canceled", "revoked", "refunded"].includes(st)) {
          disabledOrExpiredLicenseRowsCount++;
        }
      }
      inactiveRows.push(enriched);
      continue;
    }

    activeRows.push(enriched);
    totalActiveMrr += mrr;
    if (enriched.interval.startsWith("year") || enriched.interval === "annual") {
      annualPlanCount++;
    }
    if (country !== merchantCountry && country !== "UNKNOWN") {
      internationalCount++;
    }
    if (isPayPal) {
      paypalRows.push(enriched);
      paypalAtRiskMrr += mrr;
    }
    if (expiringSoon) {
      expiringCardRows.push(enriched);
      expiringCardMrr += mrr;
    }
    if (stripeBlockedCountry) {
      blockedCountryCustomerRows.push(enriched);
    }
    if (hasAffiliate) {
      affiliateRows.push(enriched);
    }
    if (hasLicense) {
      licenseKeyRows.push(enriched);
    }
  }

  const activeCount = activeRows.length;
  const intlPct = activeCount > 0 ? internationalCount / activeCount : 0.45;
  const needsLicenses = options.needsLicenses ?? licenseKeyRows.length > 0;
  const needsAffiliates = options.needsAffiliates ?? affiliateRows.length > 0;
  const needsDigitalFiles = options.needsDigitalFiles ?? false;

  const daysUntilShutdown = Math.max(
    0,
    Math.ceil((new Date(HARD_SHUTDOWN_DATE + "T00:00:00Z") - referenceDate) / 86400000)
  );
  const daysUntilRecommendedStart = Math.max(
    0,
    Math.ceil((new Date(RECOMMENDED_START_DATE + "T00:00:00Z") - referenceDate) / 86400000)
  );

  const morComparison = compareMoRProviders({
    monthlyGmvUsd: totalActiveMrr,
    monthlyTxCount: Math.max(1, activeCount - annualPlanCount + Math.ceil(annualPlanCount / 12)),
    intlPct,
    merchantCountry,
    needsLicenses,
    needsAffiliates,
    needsDigitalFiles
  });

  const license_key_migration_risks = buildLicenseKeyMigrationRisks({
    needsLicenses,
    activeLicenseRowCount: licenseKeyRows.length,
    disabledOrExpiredLicenseRowsCount,
    scanCodeDir: options.scanCodeDir || "",
    hasShippedBinaries: Boolean(options.hasShippedBinaries)
  });

  // Sort high-LTV PayPal accounts first
  paypalRows.sort((a, b) => b.mrrUsd - a.mrrUsd);

  return {
    meta: {
      analyzedAt: referenceDate.toISOString(),
      merchantCountry,
      stripeManagedPaymentsMerchantEligible: isStripeManagedPaymentsEligible(merchantCountry),
      hardShutdownDate: HARD_SHUTDOWN_DATE,
      daysUntilShutdown,
      recommendedStartDate: RECOMMENDED_START_DATE,
      daysUntilRecommendedStart
    },
    summary: {
      totalRows: rows.length,
      activeSubscribers: activeCount,
      inactiveOrCancelledRows: inactiveRows.length,
      activeMrrUsd: round2(totalActiveMrr),
      activeArrUsd: round2(totalActiveMrr * 12),
      paypalSubscribers: paypalRows.length,
      paypalAtRiskMrrUsd: round2(paypalAtRiskMrr),
      paypalAtRiskArrUsd: round2(paypalAtRiskMrr * 12),
      paypalMrrSharePct: totalActiveMrr > 0 ? round2((paypalAtRiskMrr / totalActiveMrr) * 100) : 0,
      expiringCards90dCount: expiringCardRows.length,
      expiringCards90dMrrUsd: round2(expiringCardMrr),
      blockedCountryCustomersCount: blockedCountryCustomerRows.length,
      blockedCountryList: [...new Set(blockedCountryCustomerRows.map((r) => r.country))].sort(),
      licenseKeySubscribersCount: licenseKeyRows.length,
      affiliateAttributedCount: affiliateRows.length,
      internationalBuyerSharePct: round2(intlPct * 100)
    },
    morComparison,
    license_key_migration_risks,
    topAtRiskPayPalAccounts: paypalRows.slice(0, 10),
    expiringCardAccounts: expiringCardRows,
    blockedCountryAccounts: blockedCountryCustomerRows
  };
}

export function formatMarkdownReport(report, options = {}) {
  const s = report.summary;
  const m = report.meta;
  const rec = report.morComparison.recommendedProvider;
  const siteUrl = options.siteUrl || "https://morswitch.netlify.app";

  const lines = [
    `# Lemon Squeezy Migration Risk Audit`,
    ``,
    `- **Hard Shutdown Deadline:** ${m.hardShutdownDate} (**${m.daysUntilShutdown} days remaining**) | Recommended start: ${m.recommendedStartDate} (${m.daysUntilRecommendedStart} days)`,
    `- **Merchant Country:** \`${m.merchantCountry}\` — Stripe Managed Payments: ${m.stripeManagedPaymentsMerchantEligible ? "ELIGIBLE (note: drops PayPal, licenses, files & affiliates)" : "**BLOCKED — outside Stripe's 37-country allowlist**"}`,
    ``,
    `## Revenue & Churn Exposure`,
    `| Metric | Count | Monthly (MRR) | Annual (ARR) |`,
    `|---|---:|---:|---:|`,
    `| Active Subscriptions | ${s.activeSubscribers} | $${s.activeMrrUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })} | $${s.activeArrUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })} |`,
    `| **At-Risk PayPal Recurring (Dropped by Stripe MP)** | **${s.paypalSubscribers}** | **$${s.paypalAtRiskMrrUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })} (${s.paypalMrrSharePct}%)** | **$${s.paypalAtRiskArrUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })}** |`,
    `| Cards Expiring in 90 Days | ${s.expiringCards90dCount} | $${s.expiringCards90dMrrUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })} | $${(s.expiringCards90dMrrUsd * 12).toLocaleString("en-US", { minimumFractionDigits: 2 })} |`,
    `| Customers in Non-Stripe-MP Countries | ${s.blockedCountryCustomersCount} (${s.blockedCountryList.join(", ") || "None"}) | — | — |`,
    `| Active License Key Users (Dropped by Stripe MP) | ${s.licenseKeySubscribersCount} | — | — |`,
    `| Affiliate-Attributed Subscriptions (Dropped by Stripe MP) | ${s.affiliateAttributedCount} | — | — |`,
    ``,
    `## Recommended Replacement MoR & Annual Fee Comparison`,
    `> **Top Match:** **${rec ? rec.name : "N/A"}** — Est. annual fee **$${rec ? rec.annualFeeUsd.toLocaleString("en-US", { minimumFractionDigits: 2 }) : "0"}** (saves **$${rec ? rec.annualSavingsVsLsUsd.toLocaleString("en-US", { minimumFractionDigits: 2 }) : "0"}/yr** vs Lemon Squeezy baseline of $${report.morComparison.lemonSqueezyBaselineAnnualFeeUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })}/yr).`,
    ``,
    `| Provider | Eligible | Est. Annual Fees | Savings vs LS/yr | Licenses | Affiliates |`,
    `|---|:---:|---:|---:|:---:|:---:|`
  ];

  for (const p of report.morComparison.providers) {
    const feeStr = p.annualFeeUsd !== null ? `$${p.annualFeeUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })}` : "BLOCKED";
    const saveStr =
      p.annualSavingsVsLsUsd !== null
        ? `${p.annualSavingsVsLsUsd >= 0 ? "+" : ""}$${p.annualSavingsVsLsUsd.toLocaleString("en-US", { minimumFractionDigits: 2 })}`
        : "—";
    lines.push(
      `| ${p.name} | ${p.eligible ? "Yes" : "NO"} | ${feeStr} | ${saveStr} | ${p.nativeLicenses ? "Yes" : "No"} | ${p.nativeAffiliates ? "Yes" : "No"} |`
    );
  }

  if (report.license_key_migration_risks?.applicable) {
    const lr = report.license_key_migration_risks;
    lines.push(
      ``,
      `## License-Key Migration Hardening (Severity: ${lr.severity})`,
      ...lr.checks.map((c) => `- **[${c.severity}] ${c.title}:** ${c.remediation}`)
    );
    if (lr.hardcodedEndpointHits.length > 0) {
      lines.push(
        ``,
        `### Hardcoded \`api.lemonsqueezy.com/v1/licenses/*\` Hits (${lr.hardcodedEndpointHits.length})`,
        ...lr.hardcodedEndpointHits.map((h) => `- \`${h.file}:${h.line}\` — \`${h.matches.join(", ")}\``)
      );
    }
  }

  lines.push(
    ``,
    `## Next Step: Switch in One Afternoon Without Dropping Subscriptions`,
    `- Interactive Country & Net-Margin Switchboard: ${siteUrl}`,
    `- **$49 Emergency Billing Migration Kit** (Production TS dual-cutover webhook adapters for LS/Polar/Creem/Dodo/Paddle/Stripe, drop-in LS-compatible License Key API, PayPal rescue CSV segmenter, 4 rescue emails & Claude/Cursor refactor prompts): ${siteUrl}/#kit`,
    ``
  );

  return lines.join("\n");
}
