#!/usr/bin/env node
/**
 * Zero-kit standalone CLI verification suite for ls-migrate-check v1.1.0
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "bin/ls-migrate-check.mjs");

// 1. Create a temporary fixture app containing a hardcoded api.lemonsqueezy.com/v1/licenses/validate call
const tmpApp = fs.mkdtempSync(path.join(os.tmpdir(), "ls-code-scan-"));
fs.writeFileSync(
  path.join(tmpApp, "license.ts"),
  `export async function checkKey(k: string) {\n  return fetch("https://api.lemonsqueezy.com/v1/licenses/validate", { method: "POST", body: k });\n}\n`
);

try {
  const jsonOut = execFileSync(
    process.execPath,
    [BIN, "--demo", "--merchant-country=UA", `--scan-code=${tmpApp}`, "--shipped-binaries", "--json"],
    { encoding: "utf8" }
  );
  const report = JSON.parse(jsonOut);
  assert.equal(report.meta.merchantCountry, "UA");
  assert.equal(report.license_key_migration_risks.applicable, true);
  assert.equal(report.license_key_migration_risks.severity, "CRITICAL");
  assert.equal(report.license_key_migration_risks.hardcodedEndpointHits.length, 1);
  assert.equal(report.license_key_migration_risks.hardcodedEndpointHits[0].file, "license.ts");
  assert.ok(report.license_key_migration_risks.checks.some((c) => c.id === "hardcoded_ls_license_endpoint"));
  assert.ok(report.license_key_migration_risks.checks.some((c) => c.id === "disabled_expired_key_export_trap"));
  assert.ok(report.license_key_migration_risks.checks.some((c) => c.id === "shipped_binary_fail_open_policy"));
  assert.ok(report.license_key_migration_risks.checks.some((c) => c.id === "preserve_existing_key_strings"));

  const mdOut = execFileSync(
    process.execPath,
    [BIN, "--demo", `--scan-code=${tmpApp}`, "--markdown"],
    { encoding: "utf8" }
  );
  assert.ok(mdOut.includes("License-Key Migration Hardening"));
  assert.ok(mdOut.includes("license.ts:2"));

  console.log("PASS ls-migrate-check v1.1.0 standalone CLI & license-key hardening tests!");
} finally {
  fs.rmSync(tmpApp, { recursive: true, force: true });
}
