# ADR 0001: Two-Layer Hybrid Engine, Fresh-Context Specialists & Closed-Loop Vaccine

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

Pure-LLM security scanners suffer from three structural weaknesses:
1. High token cost and latency from dumping entire repositories into a single prompt.
2. High false-positive rates and hallucinated file/line citations when one model audits and judges its own output.
3. Disconnect between finding a bug and verifying that a fix actually blocks the exploit.

Autonomous red-team tools like `BitterSecurity/Decepticon` solve (2) effectively using fresh-context specialists, independent verification with negative controls, attack-chain graphs, and explicit Rules of Engagement (`roe.json`), though their Docker + Kali + Neo4j stack targets pentesting engagements rather than instant SaaS developer/PR workflows.

## Decision

CodeCherry v2 combines deterministic SaaS speed with Decepticon-inspired adversarial rigor and ships a **closed-loop Vaccine**:

1. **Layer 1 (`$0` AI Cost First):** Secret scanning, taint-aware SaaS SAST, dependency CVE checks, AI-slop detection, AST blast-radius graph, and RoE-gated safe DAST run before any LLM call.
2. **Negative-Control Verifier & Fresh-Context Specialists (`server/stage4/specialistPipeline.ts`):** Every candidate is checked against deterministic negative controls (parameterized SQL, DOMPurify, SSRF guard, timing-safe HMAC, ownership scoping, Zod validation). Paid Layer 2 isolates each domain (`auth_idor`, `billing_webhook`, `database_rls`, `injection_ssrf_xss`) in fresh `<= 3,500`-token packets.
3. **Multi-Hop Attack-Chain Builder (`server/stage2/attackChainBuilder.ts`):** Walks forward AST edges from public entrypoints to high-impact sinks to show real exploit paths (`Entry → Pivot → Sink → Impact`) with deterministic exploitability scores and Mermaid visualization.
4. **Closed-Loop Vaccine (`server/vaccine/vaccineEngine.ts`):** Generates surgical unified diffs, applies them in memory, and **re-scans the patched file** to prove the finding is eliminated with zero new CRITICAL/HIGH regressions (`VACCINE_VERIFIED`) before exposing a 1-click GitHub Fix PR helper.
5. **Signed Trust Certificate (`server/security/trustCertificate.ts`):** Issues an HMAC-SHA256 signed certificate and SVG badge summarizing grade, score, attack chains, and vaccine-verified fixes.

## Consequences

- Free-tier users, CLI scans (`npx codecherry scan`), and CI gates run in milliseconds at `$0` AI cost with **100% precision on CodeCherry-Bench v2**.
- Paid Layer 2 spends tokens strictly on high-signal, verified packets through the single metered Gemini gateway (`src/lib/ai/metered-gateway.ts`).
