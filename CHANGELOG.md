# Changelog

All notable changes to **CodeCherry** are documented in this file using [Semantic Versioning](https://semver.org/).

## [2.0.0] — 2026-12-31

### Added
- **Expanded SaaS SAST Rules** (`server/stage1/sastScanner.ts`): Added 7 high-signal rules with negative-control guards (`jwt-none-or-decode-only`, `idor-unscoped-lookup`, `client-trusted-price`, `mass-assignment-spread`, `open-redirect`, `prototype-pollution`, `missing-webhook-idempotency`).
- **Fresh-Context Domain Specialists & Negative-Control Verifier** (`server/stage4/specialistPipeline.ts`): Refutes mitigated false positives at `$0` AI cost and isolates paid Layer 2 adversarial checks per domain (`auth_idor`, `billing_webhook`, `database_rls`, `injection_ssrf_xss`).
- **Multi-Hop Attack-Chain Builder** (`server/stage2/attackChainBuilder.ts`): Traces AST edges from public entrypoints to high-impact sinks (`Entry → Pivot → Sink → Impact`) with deterministic exploitability scores and Mermaid `flowchart LR` graphs.
- **Closed-Loop CodeCherry Vaccine** (`server/vaccine/vaccineEngine.ts`): Generates surgical unified diffs, re-scans patched code in memory, and tags patches `VACCINE_VERIFIED` only when the finding is eliminated with zero new CRITICAL/HIGH regressions. Added `createVaccineFixPullRequest()` in `server/github/githubApp.ts` and `POST /api/audits/:id/vaccine/verify`.
- **Rules of Engagement (`codecherry.roe.json` / `.codecherry.yml`)** (`server/security/roePolicy.ts`): Enforces `safe_readonly` / `authorized_deep` modes, `allowedDomains`, `excludedPaths`, `maxDastPages`, and `maxTokenBudget`.
- **Safe SaaS DAST Probes** (`server/stage3/webProber.ts`): Added read-only probes for `/.env`, `/.git/HEAD`, `/openapi.json`, `/swagger.json`, ownership-gated GraphQL introspection, and unsigned `alg: none` JWT cookies.
- **Signed Trust Certificate & SVG Badge** (`server/security/trustCertificate.ts`): HMAC-SHA256 signed Grade `A+`–`F` certificate served via `GET /api/certificates/:auditId/badge.svg`.
- **Open Reproducible Benchmark (`benchmarks/codecherry-bench/`)**: 32-case deterministic SaaS suite (22 vulnerable + 10 safe negative controls) achieving **100% Recall / 100% Precision / 100% F1 / 12/12 Vaccine Verified** in `106 ms` at `$0` AI spend.
- **Zero-Install CLI & GitHub Action**: `bin/codecherry.ts` (`scan [dir] --json --sarif --fail-on critical|high|medium`) and `.github/workflows/codecherry-ci.yml`.
- **Report UI Upgrades**: Trust Certificate strip, Attack-Chain cards & diagram toggle (`RankedReportView.tsx`), and verifier / `VACCINE VERIFIED` diff drawers (`FindingCard.tsx`).
- **Open-Source Governance**: Apache-2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue/PR templates, and `docs/adr/0001-two-layer-hybrid-and-vaccine-loop.md`.

### Fixed
- Tightened `unverified-webhook` guard so normal Stripe checkout endpoints (`stripe.paymentIntents.create`) are not misclassified as webhooks.
