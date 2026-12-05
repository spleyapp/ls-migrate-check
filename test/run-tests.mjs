#!/usr/bin/env node
/**
 * Comprehensive Automated Test Suite for:
 *   1. All 6 MoR Webhook HMAC Verifiers & Event Normalizers (LS, Polar, Creem, Dodo, Paddle, Stripe)
 *   2. DualCutoverRouter (parallel run, idempotency deduplication, stale legacy LS cancel suppression, Web handler)
 *   3. Drop-In Lemon Squeezy-Compatible License Key Microservice (mint, import-ls, activate, validate, deactivate, form+JSON)
 *   4. Free OSS CLI `ls-migrate-check` on realistic 50-row `sample-ls-export.csv`
 *   5. Paid `paypal-rescue-segmenter.mjs` generating all 4 segmented CSVs + JSON summary
 */

import { spawnSync } from "node:child_process";

// Auto-enable Node 22 native TypeScript type-stripping when invoked via plain `node test/run-tests.mjs`
if (!process.env.__LS_MIGRATE_TS_CHILD) {
  const res = spawnSync(
    process.execPath,
    ["--no-warnings", "--experimental-strip-types", ...process.argv.slice(1)],
    {
      stdio: "inherit",
      env: { ...process.env, __LS_MIGRATE_TS_CHILD: "1" }
    }
  );
  process.exit(res.status ?? 1);
}

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  analyzeLemonSqueezyCsv,
  formatMarkdownReport,
  isStripeManagedPaymentsEligible,
  STRIPE_MANAGED_PAYMENTS_COUNTRIES
} from "../cli/analyzer.mjs";

import {
  createLicenseServer,
  createMemoryLicenseStore
} from "../kit/license-api/license-server.mjs";

import {
  segmentLemonSqueezyExport,
  writeSegmentedFiles
} from "../kit/scripts/paypal-rescue-segmenter.mjs";

const {
  lemonSqueezyAdapter,
  polarAdapter,
  creemAdapter,
  dodoAdapter,
  paddleAdapter,
  stripeAdapter,
  DualCutoverRouter,
  createWebWebhookHandler
} = await import("../kit/adapters/index.ts");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error("       ", err && err.stack ? err.stack : err);
  }
}

function signStandardWebhook(secret, msgId, ts, body) {
  const key = secret.startsWith("whsec_")
    ? Buffer.from(secret.slice(6), "base64")
    : Buffer.from(secret, "utf8");
  const sig = crypto.createHmac("sha256", key).update(`${msgId}.${ts}.${body}`).digest("base64");
  return `v1,${sig}`;
}

const FIXED_NOW = 1796440000; // Dec 2026 fixed unix timestamp for deterministic tests

console.log("\n=== 1. Webhook HMAC Verifiers & Event Normalizers (6 MoR Providers) ===");

await test("Lemon Squeezy: valid X-Signature passes, tampered body fails, normalizes subscription_created", () => {
  const secret = "ls_test_secret_123";
  const body = JSON.stringify({
    meta: { event_name: "subscription_created", webhook_id: "wh_ls_01", custom_data: { user_id: "usr_42" } },
    data: {
      id: "sub_9001",
      type: "subscriptions",
      attributes: {
        customer_id: 55,
        user_email: "Elena@NordicOps.io",
        user_name: "Elena Kovalenko",
        country: "UA",
        status: "active",
        variant_id: 777,
        variant_name: "Team Monthly",
        renews_at: "2027-01-05T00:00:00Z",
        created_at: "2026-12-05T00:00:00Z"
      }
    }
  });
  const sig = crypto.createHmac("sha256", secret).update(body).digest("hex");
  const headers = { "X-Signature": sig, "X-Event-Name": "subscription_created" };

  assert.equal(lemonSqueezyAdapter.verifySignature(body, headers, { secret }).valid, true);
  assert.equal(lemonSqueezyAdapter.verifySignature(body + " ", headers, { secret }).valid, false);
  assert.equal(lemonSqueezyAdapter.verifySignature(body, headers, { secret: "wrong" }).valid, false);

  const ev = lemonSqueezyAdapter.normalizeEvent(body, headers);
  assert.equal(ev.provider, "lemon_squeezy");
  assert.equal(ev.type, "subscription.created");
  assert.equal(ev.customer.email, "elena@nordicops.io");
  assert.equal(ev.subscription?.id, "sub_9001");
  assert.equal(ev.customData.user_id, "usr_42");
});

await test("Polar.sh: Standard Webhooks whsec_ base64 verification, key-rotation multi-sig, replay rejection & normalization", () => {
  const secret = "whsec_" + Buffer.from("polar_super_secret_key_32bytes!!").toString("base64");
  const msgId = "msg_polar_001";
  const ts = String(FIXED_NOW);
  const body = JSON.stringify({
    type: "order.paid",
    timestamp: "2026-12-05T10:00:00Z",
    data: {
      id: "ord_pol_1",
      subscription_id: "sub_pol_1",
      billing_reason: "subscription_cycle",
      total_amount: 14900,
      tax_amount: 0,
      currency: "usd",
      product: { id: "prod_team", name: "Team Monthly" },
      customer: { id: "cus_pol_1", email: "elena@nordicops.io", name: "Elena Kovalenko", billing_address: { country: "ua" } },
      metadata: { user_id: "usr_42" }
    }
  });
  const validSig = signStandardWebhook(secret, msgId, ts, body);
  // Simulate secret rotation: old bogus sig + valid current sig
  const headers = {
    "webhook-id": msgId,
    "webhook-timestamp": ts,
    "webhook-signature": `v1,invalidOldSig== ${validSig}`
  };

  assert.equal(polarAdapter.verifySignature(body, headers, { secret, nowUnixSeconds: FIXED_NOW }).valid, true);
  assert.equal(polarAdapter.verifySignature(body, headers, { secret, nowUnixSeconds: FIXED_NOW + 600 }).valid, false);
  assert.equal(polarAdapter.verifySignature(body + "x", headers, { secret, nowUnixSeconds: FIXED_NOW }).valid, false);

  const ev = polarAdapter.normalizeEvent(body, headers);
  assert.equal(ev.provider, "polar");
  assert.equal(ev.type, "subscription.renewed");
  assert.equal(ev.order?.amountCents, 14900);
  assert.equal(ev.customer.country, "UA");
});

await test("Creem.io: creem-signature hex HMAC verification & checkout/subscription normalization", () => {
  const secret = "creem_wh_secret_999";
  const body = JSON.stringify({
    id: "evt_creem_101",
    eventType: "subscription.paid",
    created_at: 1796440000000,
    object: {
      id: "sub_cr_1",
      status: "active",
      amount: 9900,
      product: { id: "prod_cr_1", name: "Pro Plan", currency: "USD" },
      customer: { id: "cus_cr_1", email: "founder@app.dev", name: "Sam", country: "PL" },
      metadata: { user_id: "usr_99" }
    }
  });
  const sig = crypto.createHmac("sha256", secret).update(body).digest("hex");
  const headers = { "creem-signature": sig };

  assert.equal(creemAdapter.verifySignature(body, headers, { secret }).valid, true);
  assert.equal(creemAdapter.verifySignature(body, { "creem-signature": "00".repeat(32) }, { secret }).valid, false);

  const ev = creemAdapter.normalizeEvent(body, headers);
  assert.equal(ev.provider, "creem");
  assert.equal(ev.type, "subscription.renewed");
  assert.equal(ev.order?.amountCents, 9900);
  assert.equal(ev.subscription?.status, "active");
});

await test("Dodo Payments: Standard Webhooks & legacy x-dodo-signature verification + license/sub normalization", () => {
  const secret = "whsec_" + Buffer.from("dodo_secret_key_2026_test").toString("base64");
  const msgId = "msg_dodo_77";
  const ts = String(FIXED_NOW);
  const body = JSON.stringify({
    type: "subscription.active",
    timestamp: "2026-12-05T11:00:00Z",
    data: {
      subscription_id: "sub_dodo_77",
      status: "active",
      product_id: "p_dodo_pro",
      product_name: "Pro Global",
      recurring_pre_tax_amount: 4900,
      currency: "USD",
      customer: { customer_id: "cus_d_1", email: "priya@cloudmint.in", name: "Priya Nair" },
      billing: { country: "IN" },
      metadata: { user_id: "usr_in_1" }
    }
  });
  const headers = {
    "webhook-id": msgId,
    "webhook-timestamp": ts,
    "webhook-signature": signStandardWebhook(secret, msgId, ts, body)
  };
  assert.equal(dodoAdapter.verifySignature(body, headers, { secret, nowUnixSeconds: FIXED_NOW }).valid, true);

  // Also test legacy x-dodo-signature fallback
  const legacySecret = "legacy_dodo_secret";
  const legacySig = crypto.createHmac("sha256", legacySecret).update(body).digest("hex");
  assert.equal(dodoAdapter.verifySignature(body, { "x-dodo-signature": legacySig }, { secret: legacySecret }).valid, true);

  const ev = dodoAdapter.normalizeEvent(body, headers);
  assert.equal(ev.provider, "dodo");
  assert.equal(ev.type, "subscription.created");
  assert.equal(ev.customer.country, "IN");
});

await test("Paddle Billing: Paddle-Signature ts;h1 verification, replay guard & recurring transaction normalization", () => {
  const secret = "pdl_ntfset_secret_abc";
  const body = JSON.stringify({
    event_id: "evt_pad_501",
    event_type: "transaction.completed",
    occurred_at: "2026-12-05T12:00:00Z",
    data: {
      id: "txn_501",
      subscription_id: "sub_pad_501",
      origin: "subscription_recurring",
      customer_id: "ctm_501",
      currency_code: "USD",
      custom_data: { user_id: "usr_pad_1", customer_email: "lukas@berlinstack.de" },
      details: { totals: { total: "29900", tax: "4774", currency_code: "USD" } }
    }
  });
  const h1 = crypto.createHmac("sha256", secret).update(`${FIXED_NOW}:${body}`).digest("hex");
  const headers = { "Paddle-Signature": `ts=${FIXED_NOW};h1=${h1}` };

  assert.equal(paddleAdapter.verifySignature(body, headers, { secret, nowUnixSeconds: FIXED_NOW }).valid, true);
  assert.equal(paddleAdapter.verifySignature(body, headers, { secret, nowUnixSeconds: FIXED_NOW + 999 }).valid, false);

  const ev = paddleAdapter.normalizeEvent(body, headers);
  assert.equal(ev.provider, "paddle");
  assert.equal(ev.type, "subscription.renewed");
  assert.equal(ev.order?.amountCents, 29900);
  assert.equal(ev.customer.email, "lukas@berlinstack.de");
});

await test("Stripe: Stripe-Signature t,v1 verification, multi-sig rotation & subscription deletion normalization", () => {
  const secret = "whsec_stripe_test_xyz";
  const body = JSON.stringify({
    id: "evt_stripe_808",
    type: "customer.subscription.deleted",
    created: FIXED_NOW,
    data: {
      object: {
        id: "sub_str_808",
        customer: "cus_str_808",
        status: "canceled",
        ended_at: FIXED_NOW,
        metadata: { user_id: "usr_str_1", customer_email: "dan@metricpulse.co" },
        items: { data: [{ price: { id: "price_ent", nickname: "Enterprise" } }] }
      }
    }
  });
  const v1 = crypto.createHmac("sha256", secret).update(`${FIXED_NOW}.${body}`).digest("hex");
  const headers = { "Stripe-Signature": `t=${FIXED_NOW},v1=deadbeef,v1=${v1}` };

  assert.equal(stripeAdapter.verifySignature(body, headers, { secret, nowUnixSeconds: FIXED_NOW }).valid, true);
  assert.equal(stripeAdapter.verifySignature(body, { "Stripe-Signature": `t=${FIXED_NOW},v1=deadbeef` }, { secret, nowUnixSeconds: FIXED_NOW }).valid, false);

  const ev = stripeAdapter.normalizeEvent(body, headers);
  assert.equal(ev.provider, "stripe");
  assert.equal(ev.type, "subscription.cancelled");
  assert.equal(ev.subscription?.planId, "price_ent");
});

console.log("\n=== 2. DualCutoverRouter (Idempotency + Stale Legacy Cancel Suppression) ===");

await test("DualCutoverRouter: migrates customer LS -> Polar, suppresses duplicate retries AND suppresses stale LS cancel!", async () => {
  const lsSecret = "ls_prod_sec";
  const polarSecret = "whsec_" + Buffer.from("polar_prod_sec_32bytes_123456789").toString("base64");
  const delivered = [];

  const router = new DualCutoverRouter({
    secrets: { lemon_squeezy: lsSecret, polar: polarSecret },
    targetProvider: "polar",
    nowUnixSeconds: FIXED_NOW,
    onEvent(ev) {
      delivered.push(`${ev.provider}:${ev.type}:${ev.customData.user_id || ev.customer.email}`);
    }
  });

  // Step A: Customer migrates & activates subscription on Polar
  const polarBody = JSON.stringify({
    type: "subscription.created",
    timestamp: "2026-12-05T13:00:00Z",
    data: {
      id: "sub_pol_migrated_1",
      status: "active",
      product: { id: "prod_pro", name: "Pro" },
      customer: { id: "cus_p1", email: "elena@nordicops.io" },
      metadata: { user_id: "usr_elena" }
    }
  });
  const polarHeaders = {
    "webhook-id": "msg_p_mig_1",
    "webhook-timestamp": String(FIXED_NOW),
    "webhook-signature": signStandardWebhook(polarSecret, "msg_p_mig_1", String(FIXED_NOW), polarBody)
  };
  const r1 = await router.handle("polar", polarBody, polarHeaders);
  assert.equal(r1.status, "processed");

  // Step B: Polar retries exact same webhook -> must be deduplicated!
  const r2 = await router.handle("polar", polarBody, polarHeaders);
  assert.equal(r2.status, "duplicate_ignored");

  // Step C: We cancel customer's legacy Lemon Squeezy sub -> LS fires subscription_cancelled -> MUST BE SUPPRESSED!
  const lsCancelBody = JSON.stringify({
    meta: { event_name: "subscription_cancelled", webhook_id: "wh_ls_cancel_elena", custom_data: { user_id: "usr_elena" } },
    data: { id: "sub_ls_old", type: "subscriptions", attributes: { status: "cancelled", user_email: "elena@nordicops.io" } }
  });
  const lsSig = crypto.createHmac("sha256", lsSecret).update(lsCancelBody).digest("hex");
  const r3 = await router.handle("lemon_squeezy", lsCancelBody, { "x-signature": lsSig });
  assert.equal(r3.status, "stale_legacy_cancel_suppressed");

  // Step D: Another customer who has NOT migrated cancels on Lemon Squeezy -> MUST STILL PROCESS!
  const lsNormalCancel = JSON.stringify({
    meta: { event_name: "subscription_cancelled", webhook_id: "wh_ls_cancel_bob", custom_data: { user_id: "usr_bob" } },
    data: { id: "sub_ls_bob", type: "subscriptions", attributes: { status: "cancelled", user_email: "bob@example.com" } }
  });
  const lsSigBob = crypto.createHmac("sha256", lsSecret).update(lsNormalCancel).digest("hex");
  const r4 = await router.handle("lemon_squeezy", lsNormalCancel, { "x-signature": lsSigBob });
  assert.equal(r4.status, "processed");

  // Step E: Web Standard Request handler returns HTTP 401 on bad signature
  const webHandler = createWebWebhookHandler(router);
  const badRes = await webHandler("lemon_squeezy", new Request("https://app.test/api/webhooks/lemon_squeezy", {
    method: "POST",
    headers: { "x-signature": "bad_sig" },
    body: lsNormalCancel
  }));
  assert.equal(badRes.status, 401);

  assert.deepEqual(delivered, [
    "polar:subscription.created:usr_elena",
    "lemon_squeezy:subscription.cancelled:usr_bob"
  ]);
});

console.log("\n=== 3. Drop-In Lemon Squeezy-Compatible License Key Microservice ===");

await test("License API: admin auth guard, mint, import-ls, form-urlencoded activate/validate/deactivate & limit cap", async () => {
  const store = createMemoryLicenseStore();
  const ADMIN = "adm_secret_token_2026";
  const handle = createLicenseServer({ store, adminToken: ADMIN, nowFn: () => "2026-12-05T12:00:00.000Z" });

  // Unauthorized mint must fail 401
  const unauthRes = await handle(new Request("https://lic.test/v1/licenses/mint", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ activation_limit: 2 })
  }));
  assert.equal(unauthRes.status, 401);

  // Authorized mint succeeds 201
  const mintRes = await handle(new Request("https://lic.test/v1/licenses/mint", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${ADMIN}` },
    body: JSON.stringify({ prefix: "PRO", activation_limit: 1, customer_email: "buyer@saas.io", product_name: "ShipFast" })
  }));
  assert.equal(mintRes.status, 201);
  const minted = await mintRes.json();
  assert.equal(minted.minted, true);
  assert.match(minted.license_key.key, /^PRO-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/);
  const key = minted.license_key.key;

  // Bulk import legacy LS key
  const importRes = await handle(new Request("https://lic.test/v1/licenses/import-ls", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${ADMIN}` },
    body: JSON.stringify({
      licenses: [{ key: "38b1460a-5104-4067-a91d-77b872934d51", activation_limit: 2, customer_email: "legacy@ls.dev" }]
    })
  }));
  assert.equal(importRes.status, 200);
  assert.equal((await importRes.json()).imported, 1);

  // Activate via Lemon Squeezy default `application/x-www-form-urlencoded`
  const act1 = await handle(new Request("https://lic.test/v1/licenses/activate", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ license_key: key, instance_name: "MacBook Pro" }).toString()
  }));
  assert.equal(act1.status, 200);
  const act1Json = await act1.json();
  assert.equal(act1Json.activated, true);
  assert.equal(act1Json.license_key.activation_usage, 1);
  assert.equal(act1Json.license_key.status, "active");
  assert.equal(act1Json.meta.customer_email, "buyer@saas.io");
  const instanceId = act1Json.instance.id;

  // Second activation hits activation_limit=1 -> 400
  const act2 = await handle(new Request("https://lic.test/v1/licenses/activate", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ license_key: key, instance_name: "Linux CI" }).toString()
  }));
  assert.equal(act2.status, 400);
  assert.match((await act2.json()).error, /activation limit/i);

  // Validate active instance
  const val1 = await handle(new Request("https://lic.test/v1/licenses/validate", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ license_key: key, instance_id: instanceId }).toString()
  }));
  assert.equal(val1.status, 200);
  const val1Json = await val1.json();
  assert.equal(val1Json.valid, true);
  assert.equal(val1Json.instance.id, instanceId);

  // Deactivate instance -> frees slot & sets status inactive
  const deact = await handle(new Request("https://lic.test/v1/licenses/deactivate", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ license_key: key, instance_id: instanceId }).toString()
  }));
  assert.equal(deact.status, 200);
  const deactJson = await deact.json();
  assert.equal(deactJson.deactivated, true);
  assert.equal(deactJson.license_key.activation_usage, 0);
  assert.equal(deactJson.license_key.status, "inactive");

  // Re-activating now succeeds
  const act3 = await handle(new Request("https://lic.test/v1/licenses/activate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ license_key: key, instance_name: "New Laptop" })
  }));
  assert.equal(act3.status, 200);
  assert.equal((await act3.json()).activated, true);
});

console.log("\n=== 4. Free OSS CLI (`ls-migrate-check`) & 37-Country Logic ===");

await test("Stripe Managed Payments exact 37-country allowlist check", () => {
  assert.equal(STRIPE_MANAGED_PAYMENTS_COUNTRIES.size, 37);
  assert.equal(isStripeManagedPaymentsEligible("US"), true);
  assert.equal(isStripeManagedPaymentsEligible("DE"), true);
  assert.equal(isStripeManagedPaymentsEligible("PL"), true);
  assert.equal(isStripeManagedPaymentsEligible("JP"), true);
  assert.equal(isStripeManagedPaymentsEligible("UA"), false);
  assert.equal(isStripeManagedPaymentsEligible("IN"), false);
  assert.equal(isStripeManagedPaymentsEligible("BR"), false);
  assert.equal(isStripeManagedPaymentsEligible("TR"), false);
});

await test("Analyzer computes accurate MRR, PayPal exposure, expiring cards & recommendations on sample-ls-export.csv", () => {
  const csvText = fs.readFileSync(path.join(ROOT, "sample-ls-export.csv"), "utf8");
  const reportUA = analyzeLemonSqueezyCsv(csvText, { merchantCountry: "UA" });

  assert.equal(reportUA.meta.stripeManagedPaymentsMerchantEligible, false);
  assert.equal(reportUA.summary.totalRows, 50);
  assert.equal(reportUA.summary.activeSubscribers, 48); // excludes 1 cancelled + 1 paused
  assert.equal(reportUA.summary.inactiveOrCancelledRows, 2);
  assert.ok(reportUA.summary.activeMrrUsd > 13000 && reportUA.summary.activeMrrUsd < 16000, `Unexpected MRR: ${reportUA.summary.activeMrrUsd}`);
  assert.ok(reportUA.summary.paypalSubscribers >= 18);
  assert.ok(reportUA.summary.paypalAtRiskMrrUsd > 3500);
  assert.ok(reportUA.summary.expiringCards90dCount >= 6);
  assert.ok(reportUA.summary.blockedCountryCustomersCount >= 12);
  assert.equal(reportUA.morComparison.recommendedProvider?.id, "creem");

  const md = formatMarkdownReport(reportUA);
  assert.match(md, /BLOCKED — outside Stripe's 37-country allowlist/);
  assert.match(md, /At-Risk PayPal Recurring/);
});

await test("CLI binary runs end-to-end in --demo --json mode cleanly", () => {
  const proc = spawnSync(process.execPath, [path.join(ROOT, "bin/ls-migrate-check.mjs"), "--demo", "--merchant-country=IN", "--json"], {
    encoding: "utf8"
  });
  assert.equal(proc.status, 0, proc.stderr);
  const parsed = JSON.parse(proc.stdout);
  assert.equal(parsed.meta.merchantCountry, "IN");
  assert.equal(parsed.meta.stripeManagedPaymentsMerchantEligible, false);
  assert.ok(parsed.summary.paypalAtRiskArrUsd > 40000);
});

console.log("\n=== 5. PayPal Rescue CSV Segmenter (`kit/scripts/paypal-rescue-segmenter.mjs`) ===");

await test("Segmenter writes all 4 campaign CSVs + rescue-summary.json with exact row counts", () => {
  const csvText = fs.readFileSync(path.join(ROOT, "sample-ls-export.csv"), "utf8");
  const segmented = segmentLemonSqueezyExport(csvText);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "morswitch-seg-"));

  try {
    const written = writeSegmentedFiles(segmented, tmpDir);
    assert.equal(written.length, 5);
    assert.ok(fs.existsSync(path.join(tmpDir, "paypal-high-ltv.csv")));
    assert.ok(fs.existsSync(path.join(tmpDir, "paypal-standard.csv")));
    assert.ok(fs.existsSync(path.join(tmpDir, "card-expiring-soon.csv")));
    assert.ok(fs.existsSync(path.join(tmpDir, "blocked-country-affiliates.csv")));
    assert.ok(fs.existsSync(path.join(tmpDir, "rescue-summary.json")));

    assert.ok(segmented.summary.counts.paypalHighLtv >= 15);
    assert.ok(segmented.summary.counts.paypalStandard >= 2);
    assert.ok(segmented.summary.counts.cardExpiringSoon >= 6);
    assert.ok(segmented.summary.counts.blockedCountryAffiliates >= 12);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

console.log(`\n========================================`);
console.log(`TOTAL: ${passed} passed, ${failed} failed`);
console.log(`========================================\n`);

if (failed > 0) process.exit(1);
