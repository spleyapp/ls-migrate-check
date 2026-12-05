# Changelog

## v1.1.0 (2026-12-05)

### Added — License-Key Migration Hardening (`license_key_migration_risks`)
Informed by real-world Lemon Squeezy migration discussion on DEV.to (credit: **Arthur / Keyharbor**):

- **Hardcoded Endpoint Code Scanner (`--scan-code=<dir>`):** Scans local desktop app, CLI, Electron, or WordPress plugin codebases for hardcoded `api.lemonsqueezy.com/v1/licenses/*` (`activate`, `validate`, `deactivate`) endpoints so shipped binaries can be updated to your own proxy domain before March 31, 2027.
- **Disabled / Expired Key Export Trap Detection:** Audits whether exported rows include `disabled`/`expired`/`revoked` license key records alongside `active` keys so refunded or chargeback-disabled keys never regain access on the new license backend.
- **Shipped-Binary Fail-Open / Grace-Window Policy Guidance:** Flags the need for an explicit 14–30 day offline grace window or non-blocking fail-open fallback for legacy binaries that miss the pre-cutoff update window.
- **Verbatim Customer Key String Preservation:** Recommends importing existing customer license key strings verbatim so paying users never have to re-paste new keys during cutover.

## v1.0.0 (2026-12-05)
- Initial release with offline Lemon Squeezy CSV export analyzer, 37-country Stripe Managed Payments allowlist check, PayPal recurring MRR risk math, expiring cards detection, and 6-MoR annual fee comparison.
