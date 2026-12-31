# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities responsibly by opening a private security advisory on GitHub or emailing the maintainer directly — **never** open a public issue containing exploit payloads, credentials, or active target URLs.

We aim to acknowledge reports within **48 hours** and provide a fix or remediation plan within **7 days**.

## Scope, Rules of Engagement & Zero-Retention Guarantees

CodeCherry is designed for **defensive SaaS security auditing** of codebases and live apps you own or are explicitly authorized to test:

1. **Strict SSRF Defense (`server/security/ssrfGuard.ts`)** — DNS-pinned resolution blocking loopback, RFC1918 private CIDRs, link-local, multicast, and cloud metadata endpoints (`169.254.169.254`), max 3 manual redirects, 8s timeout, and 5 MB response cap.
2. **Rules of Engagement (`codecherry.roe.json` / `.codecherry.yml`)** — Enforces `safe_readonly` mode by default, explicit `allowedDomains`, `excludedPaths`, `maxDastPages`, and `maxTokenBudget`.
3. **Ownership-Gated Active Checks** — Passive checks inspect headers, CSP, CORS, cookies, and public JS bundles. Deeper metadata probes (like GraphQL introspection) require verified domain ownership via `/.well-known/codecherry-verify.txt` or `x-codecherry-verify`.
4. **Archive Sandbox (`server/security/archiveSandbox.ts`)** — Blocks zip-slip traversal, symlinks, FIFOs, and zip bombs with streaming byte/ratio/file caps and non-executable permissions (`0o600`/`0o700`), cleaned up inside `try/finally`.
5. **Log Scrubbing & Billing Isolation** — Source code and prompt payloads are **never** stored in billing/ledger tables, and structured logs redact API keys, JWTs, cookies, and code slices automatically.
6. **Single Metered AI Gateway (`src/lib/ai/metered-gateway.ts`)** — All `@google/genai` SDK calls route through one server-side gateway with atomic two-phase hold-and-settle reservations (`posted >= held >= 0`), IST daily spend circuit breakers, and zero-credit-loss failure release.
