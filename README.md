<p align="center">
  <img src="public/codecherry-logo.png" alt="CodeCherry logo" width="96" height="96" />
</p>

<h1 align="center">CodeCherry</h1>

<p align="center">
  <strong>AI Code &amp; Security Auditor with Blast Radius Graphs, Semantic Stacks, Fix Prompts for AI Agents, and Automated GitHub PR Reviews.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/TypeScript-7.1-3178C6?logo=typescript&logoColor=white" alt="TypeScript" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black" alt="React 19" />
  <img src="https://img.shields.io/badge/Node.js-24-339933?logo=node.js&logoColor=white" alt="Node 24" />
  <img src="https://img.shields.io/badge/Queues-BullMQ%20%2B%20Redis-DC382D?logo=redis&logoColor=white" alt="BullMQ and Redis" />
  <img src="https://img.shields.io/badge/Vector%20Index-pgvector%20%2F%20SQLite-336791?logo=postgresql&logoColor=white" alt="pgvector and SQLite" />
  <img src="https://img.shields.io/badge/GitHub%20App-HMAC%20Webhooks-181717?logo=github&logoColor=white" alt="GitHub App" />
  <img src="https://img.shields.io/badge/Tests-18%2F18%20Passing-0E6B47" alt="18/18 Tests Passing" />
</p>

<p align="center">
  <a href="#why-codecherry-comparison-with-coderabbit--codeant-ai">Comparison</a> &middot;
  <a href="#system-architecture">Architecture</a> &middot;
  <a href="#queue-topology--llm-gateway">Queue Topology</a> &middot;
  <a href="#github-pr-automation-flow">GitHub PR Flow</a> &middot;
  <a href="#flagship-features">Features</a> &middot;
  <a href="#api-reference">API Reference</a> &middot;
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="GITHUB_APP_SETUP.md">GitHub App Setup</a>
</p>

---

CodeCherry scans **1,000+ file repositories**, **uploaded `.zip`/folder archives**, **live web URLs**, and **GitHub Pull Requests** without dumping entire repos into an LLM. Every scan runs deterministic static, secret, dependency, AST, and AI-slop analyzers **first**, computes transitive **Blast Radius** and a **0–100 Merge Risk Score**, filters unreachable dead code before spending tokens, and returns ranked plain-English findings paired with **copy-pasteable fix prompts** tailored for **Antigravity, Cursor, Claude Code, Lovable, Bolt, Replit, and Codex**.

<p align="center">
  <img src="docs/screenshots/report-architecture.png" alt="CodeCherry live report view showing Mermaid SVG architecture walkthrough, semantic stacks, and red/green diff finding cards" width="100%" />
  <br />
  <sub>Live CodeCherry report view from a self-audit of this workspace — SVG architecture walkthrough, Semantic Stack grouping, red/green diff hunk, reachability badges, Merge Risk score, and Blast Radius telemetry.</sub>
</p>

---

## Why CodeCherry? (Comparison with CodeRabbit & CodeAnt AI)

**CodeRabbit** and **CodeAnt AI** are built primarily for engineering teams managing pull requests and CI pipelines inside enterprise DevSecOps workflows. **CodeCherry** is built from the ground up for **AI-assisted founders** (Lovable, Bolt, Replit, Cursor) and lean product teams who need an instant, zero-jargon security scorecard, live-app verification, and **copy-pasteable prompts to fix issues safely** without paying per-seat engineering team pricing or dumping entire repos into LLMs.

| Capability | **CodeCherry** | **CodeRabbit** | **CodeAnt AI** |
| --- | --- | --- | --- |
| **Primary Audience** | Non-technical / AI-first founders & solo builders (plus dev teams) | Software engineering teams reviewing daily PRs | Engineering & DevSecOps orgs standardizing AppSec + quality |
| **How You Start a Scan** | **Upload folder / `.zip`, paste a Live URL, paste a public repo, or connect GitHub PRs** (chat-first UI, no mandatory IDE setup) | Connect Git provider PRs (GitHub, GitLab, Bitbucket, Azure DevOps) + CLI / IDE | Connect Git provider PRs & CI/CD pipelines + IDE / CLI |
| **Live App DAST Probing** | **Built-in Stage 3 Live URL Prober** — crawls rendered routes, headers, CSP, CORS, cookies, JS bundle secrets, source maps, & read-only RLS exposure, correlated back to code | SAST / SCA / AST in-pipeline only (no external live-URL DAST crawler) | Code/config pipeline focus (SAST, Secrets, IaC, SCA) rather than live-URL DAST |
| **Output & Actionability** | **0–100 Safety Score + Merge Risk Score**, plain-English business impact, fair fix estimate, & **1-click surgical Fix Prompts** for Antigravity, Cursor, Claude Code, Lovable, Bolt, Replit, and Codex | Engineer-focused line-by-line PR comments, summaries, and inline code diff suggestions | Engineer/AppSec dashboards, PR comments, quality gates, and automated fix PRs |
| **LLM Cost & Token Control** | **Strict 2-Layer Hybrid Architecture**: Layer 1 runs deterministic SAST, secrets, CVEs, AI Slop, AST & DAST at **`$0` AI spend** first; Free plan stops cleanly at `$0`. Layer 2 sends only `<= 3,500`-token context slices | Managed AI PR review + integrated static linters; Deep Scan / cloud runs consume plan usage | Multi-scanner static pipeline + AI review & autofix credits/quotas |
| **Hallucination Guardrails** | **3-Pass Pipeline (Pass A Triage → Pass B Reasoning → Pass C Cross-Family Judge)** + confidence `>= 0.75` gate, real file/line existence checks, truncation packet splitting, & strict Zod retry | AST context + static analyzer grounding + repository learnings | Reachability / exploitability filtering (`SAST` & `SCA`) + custom org rules |
| **Blast Radius & Architecture Map** | **Transitive AST caller Blast Radius** + **5 Semantic Stacks** (`Data Layer` → `Auth & Billing` → `API` → `UI` → `Config`) + **SVG Mermaid architecture walkthrough** | AST call-graph, PR sequence diagrams, Attack Surface & Blast Radius (Advanced tier) | Call-graph SCA reachability, dead-code & complexity tracking |
| **Vibe-Code & "AI Slop" Checks** | **Built-in `$0` AI Slop detector** (empty `catch {}`, leftover mock arrays in prod paths, unused exports, duplicate helpers) + Supabase RLS & Stripe webhook signature/idempotency rules | General linters & code smell rules configurable via `.coderabbit.yaml` | Dedicated Code Quality metrics (dead code, duplicates, complexity, coverage gates) |
| **Team Memory & Repo Rules** | **`Dismiss & Learn`** SHA-256 `(file + rule + symbol)` persistent team memory + reads **`AGENTS.md`, `CLAUDE.md`, `.auditrules.yaml`** | Learns from PR review feedback + reads `.coderabbit.yaml`, `CLAUDE.md`, rules files | Natural-language custom review rules + Jira / Linear / Slack SLA tracking |
| **Model Failover & Control** | **Multi-provider BYO & automatic failover** (e.g. Google Gemini primary → automatic **NVIDIA NIM** failover on quota/429; supports OpenAI & Anthropic) | Managed closed SaaS model routing | Managed SaaS model routing (Enterprise VPC / on-prem options) |
| **Self-Hosting & Infrastructure** | **Open, self-hostable TypeScript + Node 24 stack** — zero-config embedded SQLite or Docker Redis (BullMQ) + `pgvector` + `--network=none` sandbox | Cloud SaaS (Enterprise self-hosted tier) | Cloud SaaS (Enterprise on-prem / VPC tier) |
| **Pricing Model** | **Founder-friendly usage tiers** (`$0` deterministic Layer 1 scorecard; pay-per-audit / solo scaling instead of per-developer seat bloat) | Per-developer monthly seats (`~$24–$30/dev/mo` Essentials; `~$72–$90/dev/mo` Advanced for CodeRabbit Secure) | Per-developer monthly seats (Free up to 10 devs / 250k LOC; `~$24/dev/mo` per module; `~$40/dev/mo` bundled) |

### Key Differentiators at a Glance

- **Built for owners who direct AI builders, not just senior PR reviewers:** Instead of leaving terse developer diff comments or raw Semgrep SARIF logs, CodeCherry gives every bug a business-risk sentence, downstream Blast Radius count, and a tool-specific **Prompt for AI Agents** ready to paste straight into Lovable, Cursor, Bolt, Replit, Antigravity, or Claude Code.
- **Static + Live URL correlation in one scan:** Neither CodeRabbit nor CodeAnt probes your live deployed app URL out of the box; CodeCherry crawls your running site for missing CSP/CORS, leaked frontend secrets, source maps, and open Supabase/PostgREST tables and links runtime exposures directly to source files.
- **Verifiable `$0` Layer 1 before spending a single AI token:** Free-tier users still get real deterministic security findings, AST Blast Radius, AI Slop detection, and a 0–100 Safety Score without burning LLM API credits. When AI review runs, a **cross-family Pass C Judge** (e.g., NVIDIA NIM verifying Google Gemini) drops ungrounded findings and hallucinations programmatically.

### When to Choose Which

- **Choose CodeCherry** when you built an app with Lovable, Bolt, Replit, or Cursor (or run a lean product team), want both **repo/zip audits and live-URL security probing** from one chat/report workspace, need **copy-paste AI fix prompts** and cross-family anti-hallucination guarantees, or want a **self-hostable engine** with Gemini-to-NVIDIA failover.
- **Choose CodeRabbit** when you run an active engineering team primarily inside GitHub/GitLab/Bitbucket PRs and want deep conversational PR walkthroughs, IDE CLI reviews, and enterprise CodeRabbit Secure PR gating.
- **Choose CodeAnt AI** when a multi-team organization needs unified PR reviews alongside strict org-wide **Infrastructure-as-Code (Terraform/K8s) scanning, SBOM generation, Jira/Linear SLA dashboards, and SOC 2 / HIPAA compliance reporting**.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Clients["Inputs & Clients"]
        UI["React 19 Web UI (Chat + Report + Grounded Q&A)"]
        Archive["Folder / ZIP Upload (<= 40 MB)"]
        WebURL["Live Web App URL (DAST Target)"]
        GH["GitHub App Webhooks (PR opened / sync / reopened)"]
    end

    subgraph Security["API & Security Boundary (server/index.ts)"]
        HMAC["Raw-Body HMAC SHA-256 (timingSafeEqual)"]
        Guard["SSRF Guard, Zip-Slip Blocker, Rate Limiter, Log Scrubber"]
        Idem["Idempotency-Key + scan_cache ($0 hits) + Credit Ledger"]
    end

    subgraph Engine["2-Layer Hybrid Architecture (No-API Layer 1 -> Targeted AI Passes A/B/C)"]
        S1["Layer 1 ($0 AI): Deterministic Scanners<br/>Secrets, SAST, CVEs, AI Slop & DAST Prober"]
        S2["Layer 1 AST Graph: Symbols & Callers<br/>1-Hop ast_blast_radius & Mermaid"]
        FreeGate{"Free Plan?"}
        PassA["Layer 2 Pass A (Fast, temp 0.0)<br/>Deduplicate into <=3,500-token packets"]
        PassB["Layer 2 Pass B (Reasoning, temp 0.1)<br/>Logic Review + Tool Fix Prompts"]
        PassC["Layer 2 Pass C (Cross-Family Judge, temp 0.0)<br/>5 Checks, Confidence >=0.75, Hard Grounding"]
    end

    subgraph Storage["Persistence & Memory"]
        DB["SQLite (Embedded) / Postgres + pgvector"]
        Mem["Team Memory (dismissed_rules) & Repo Rules (AGENTS.md)"]
        GHDB["github_installations, pr_audit_runs, pr_inline_comments"]
    end

    subgraph Outputs["Deliverables"]
        SSE["SSE Event Stream (/api/audits/:id/events)"]
        Report["Ranked Findings + Semantic Stacks + Diff UI"]
        Chat["Grounded Chatbot (file/line citations only)"]
        PRComment["Idempotent PR Summary Comment + Check Run"]
    end

    UI --> Guard
    Archive --> Guard
    WebURL --> Guard
    GH --> HMAC
    HMAC --> GHDB
    HMAC --> Idem
    Guard --> Idem

    Idem --> S1
    S1 --> S2 --> FreeGate
    FreeGate -- "Yes ($0 AI)" --> Report
    FreeGate -- "Paid / Unlocked" --> PassA --> PassB --> PassC
    Mem -. "suppress & guide" .-> PassB

    S1 --> DB
    S2 --> DB
    PassC --> DB

    PassC --> SSE
    PassC --> Report
    DB --> Chat
    PassC --> PRComment
    GHDB --> PRComment
```

---

## Queue Topology & LLM Gateway

Heavy scans never block HTTP requests. `MultiLaneAuditQueue` runs on **BullMQ + Redis** when `REDIS_URL` is configured and seamlessly falls back to an **embedded 4-lane async priority queue** for zero-infra local execution.

```mermaid
flowchart LR
    subgraph Priority["Priority Lanes"]
        P1["paid_rescan (weight: 1)"]
        P2["paid_audit (weight: 2)"]
        P3["free_preview (weight: 5)"]
    end

    subgraph Queues["4-Lane Queue Topology"]
        Q1["audit-ingest<br/>concurrency: 8"]
        Q2["audit-static-dast<br/>concurrency: 6"]
        Q3["audit-llm-triage<br/>concurrency: 4..16"]
        DLQ["audit-dlq<br/>Dead-Letter + Replay"]
    end

    subgraph Gateway["Central LLM Gateway (server/stage4/llmGateway.ts)"]
        Lua["Redis Lua Token-Bucket<br/>RPM + TPM + Daily Cap"]
        Route["Model Router<br/>Fast (triage) / Reasoning (synthesis)"]
        Retry["Exp Backoff + Jitter<br/>429/5xx Failover"]
    end

    subgraph Credits["Credit Lifecycle (productionLedger.ts)"]
        Res["RESERVED"]
        Con["CONSUMED"]
        Ref["REFUNDED (on crash/fail)"]
    end

    P1 --> Q1
    P2 --> Q1
    P3 --> Q1
    Q1 --> Q2 --> Q3
    Q3 -- "exhausted retries" --> DLQ
    Q3 --> Lua --> Route --> Retry
    Res --> Con
    Res --> Ref
```

---

## GitHub PR Automation Flow

Every incoming webhook delivery is verified against the exact raw request bytes (`X-Hub-Signature-256`) using `crypto.timingSafeEqual` **before** JSON parsing. Duplicate `(repo_full_name, pr_number, head_sha)` deliveries are blocked at the database layer, and pushes update **one** summary comment in place instead of spamming PR threads.

```mermaid
sequenceDiagram
    autonumber
    participant GH as GitHub
    participant WH as POST /api/webhooks/github
    participant DB as SQLite / Postgres
    participant Q as MultiLaneAuditQueue
    participant W as PR Worker (prWorker.ts)

    GH->>WH: Webhook (raw body + X-Hub-Signature-256)
    WH->>WH: HMAC SHA-256 timingSafeEqual (401 on mismatch)
    alt Draft PR (default skip)
        WH-->>GH: 200 OK { skipped: "draft" }
    else Duplicate (repo, pr_number, head_sha)
        WH->>DB: Lookup unique constraint
        WH-->>GH: 200 OK { duplicate: true }
    else New scannable PR event
        WH->>DB: Insert pr_audit_runs (status: queued)
        WH->>Q: Enqueue PR audit job
        WH-->>GH: 202 Accepted (< 3s)
        Q->>W: Dispatch job
        W->>GH: POST check-runs (in_progress)
        W->>GH: GET PR files + contents + repo rules
        W->>W: Filter ignored/lockfiles/500KB + Stage 1/Slop
        W->>W: Merge prior AST graph -> Blast Radius & Risk Score
        W->>DB: Persist report, findings, scope graph
        W->>GH: POST or PATCH single summary comment
        W->>GH: POST inline review (deduped added lines)
        W->>GH: PATCH check-runs (action_required / neutral / success)
        W->>DB: Mark pr_audit_runs completed
    end
```

---

## Semantic Stacks & Blast Radius

Findings are never dumped in alphabetical filename order. Every file and finding is classified into one of five architectural layers so reviewers trace risk from data down to UI:

```mermaid
flowchart LR
    Data["1. Data Layer & Schema<br/>SQL, migrations, RLS, models"]
    Auth["2. Auth, Billing & Security<br/>JWT, webhooks, CORS, crypto"]
    API["3. API Routes & Backend<br/>Controllers, workers, services"]
    UI["4. Frontend UI & Components<br/>React pages, forms, hooks"]
    Cfg["5. Supply Chain & Runtime Config<br/>package.json, Docker, env"]

    Data --> Auth --> API --> UI
    Cfg --> API
```

---

## Flagship Features

| Feature | Implementation | How It Works |
| --- | --- | --- |
| **Whole-Codebase Blast Radius & Merge Risk (0–100)** | `server/stage2/blastRadius.ts` | Language-aware AST & import-graph indexer computes transitive reverse-dependency callers per file, highlighting critical paths (`auth`, `billing`, `payments`, `db`) and public route exposure. |
| **1-Click "Prompt for AI Agents"** | `server/stage4/pass3Synthesis.ts` | Self-contained, surgical fix prompts tailored for **Antigravity, Cursor, Claude Code, Lovable, Bolt, Replit, and Codex** with exact file/line/symbol, downstream Blast Radius files to verify, invariants, and concrete verification steps. |
| **Visual Architecture Walkthrough & Semantic Stacks** | `src/components/MermaidArchitectureView.tsx` | Auto-generates a valid Mermaid `flowchart LR` from the live AST graph and renders an interactive SVG diagram inside the report alongside 5 Semantic Stack groups. |
| **"Dismiss & Learn" Team Memory & Repo Rules** | `server/ingestion/repoRulesLoader.ts`, `server/storage/database.ts` | Hashes `sha256(file::ruleId::symbolSignature)` into `dismissed_rules` so dismissed issues stay suppressed across future scans. Reads `AGENTS.md`, `CLAUDE.md`, and `.auditrules.yaml`/`.yml` automatically. |
| **Zero-AI-Cost "AI Slop" & Reachability Filter** | `server/stage1/aiSlopAndReachability.ts` | Catches empty `catch {}` blocks, unused exports, duplicate helpers, and leftover mock arrays deterministically at `$0` AI cost, then prunes unreachable dead code before LLM reachability triage. |
| **GitHub App PR Automation** | `server/github/*` | RS256 App JWT → cached installation tokens, idempotent PR summary comment (`PATCH` in place on push), deduplicated inline comments on exact added lines, and GitHub Check Runs. |
| **Multi-Scale Diff & SHA-256 Caching** | `server/ingestion/fileCollector.ts`, `server/storage/diffEngine.ts` | Respects `.gitignore`, skips lockfiles/vendored/binaries/minified assets/>500 KB files, reuses cached AST/findings by content SHA-256 (verified `>99%` cache hit rate on incremental rescans), and diffs findings (`NEW`, `PERSISTENT`, `VERIFIED_FIXED`, `REGRESSION`). |
| **Live Web Prober (DAST)** | `server/stage3/webProber.ts`, `server/stage3/correlator.ts` | Same-origin crawler checking security headers, CSP, cookies, CORS, exposed client secrets, source maps, and defensive RLS probes — correlated back to static repo symbols. |
| **Grounded Security Chatbot** | `server/chat/groundedChat.ts` | Hybrid BM25 + vector retrieval over AST chunks and active findings; cites exact files/lines and refuses ungrounded claims about unseen files. |
| **Live Red/Green Diff UI** | `src/components/FindingCard.tsx`, `src/styles/layout.css` | Dark obsidian interface with live SSE progress, CodeRabbit-style green/red code hunks, interactive Blast Radius drawers, and zero hardcoded/mock demo data. |

---

## Security & Cost-Protection Controls

- **Webhook Integrity**: `POST /api/webhooks/github` and `POST /api/webhooks/billing` verify HMAC SHA-256 signatures with `crypto.timingSafeEqual` on raw request bytes (`503` fail-closed when secret is unset, `401` on mismatch).
- **SSRF & Archive Hardening**: `server/security/ssrfGuard.ts` blocks loopback, private CIDRs, and cloud metadata IPs. `server/security/archiveSandbox.ts` inspects raw ZIP central-directory bytes to reject zip-slip (`../`, `..\`) traversal before extraction.
- **Secret Scrubbing**: `server/security/logScrubber.ts` redacts API keys, tokens, PATs, and URL credentials from logs and API error responses.
- **Isolated Sandbox**: Optional Docker sandbox (`Dockerfile.sandbox`) runs with `--network=none --read-only --cpus=1 --memory=512m --pids-limit=64 --cap-drop=ALL`.
- **LLM Spend Protection**: Deterministic Stage 1 + AI Slop + dead-code reachability pruning run locally first; `scan_cache` returns `$0` hits for unchanged targets; Redis Lua token-bucket enforces RPM/TPM/daily limits; reserved credits automatically refund on permanent failure.

---

## API Reference

| Method & Path | Purpose |
| --- | --- |
| `GET /api/health` | Engine status, queue/index backend, LLM provider, `githubAppConfigured` |
| `GET /api/health/queues` | 4-lane queue depths, oldest job age, cache hit rate, DLQ count, rate limiter snapshot |
| `POST /api/audits` | Start an audit (`repoUrl`, `url`, `zipUpload`, `files[]`); supports `Idempotency-Key`, `scan_cache`, and credit reservation (`202` or `402 WAITING_FOR_CREDITS`). Alias: `POST /api/audit/start` |
| `POST /api/audits/workspace` | Run a real self-audit against the local workspace inside an ephemeral sandbox |
| `GET /api/audits` / `GET /api/audits/:id` | List persisted audits / fetch report + ledger metadata. Alias: `GET /api/audit/:id` |
| `GET /api/audits/:id/events` | SSE stream of stages, file counters, cache hit ratio, partial findings, completion. Alias: `GET /api/audit/:id/events` |
| `POST /api/audits/:id/rescan` | Incremental SHA-delta rescan (`paid_rescan` priority weight `1`). Alias: `POST /api/audit/:id/rescan` |
| `POST /api/audits/:id/chat` | Grounded chatbot Q&A against indexed AST chunks + findings. Alias: `POST /api/audit/:id/chat` |
| `POST /api/audits/:id/findings/:findingId/dismiss` | **Dismiss & Learn** — persists suppression hash in `dismissed_rules` and recalculates score |
| `GET /api/dismissed-rules` / `DELETE /api/dismissed-rules/:id` | List or remove Team Memory suppression rules |
| `POST /api/webhooks/github` | Raw-body HMAC-verified GitHub App webhook (`ping`, `installation`, `installation_repositories`, `pull_request`) |
| `GET /api/github/runs` / `GET /api/github/installations` | Inspect persisted PR audit runs and GitHub App installations |
| `POST /api/webhooks/billing` | HMAC-verified idempotent billing webhook (`external_payment_id` unique) that grants credits and resumes `WAITING_FOR_CREDITS` jobs |
| `GET /api/credits` / `GET /api/dlq` | Inspect user credit account/transactions and dead-letter queue entries |

---

## Database Schema & Migrations

Embedded SQLite initializes automatically under `.codecherry-data/`. For PostgreSQL / Supabase deployments, apply the migrations in order:

| Migration | Contents |
| --- | --- |
| [0001_create_leads.sql](supabase/migrations/0001_create_leads.sql) | Waitlist `leads` table with RLS |
| [0002_audit_engine_pgvector.sql](supabase/migrations/0002_audit_engine_pgvector.sql) | `audit_runs`, `audit_findings`, `code_symbols`, `code_edges`, `code_chunks` (pgvector) |
| [0003_production_billing_and_queues.sql](supabase/migrations/0003_production_billing_and_queues.sql) | `credit_accounts`, `credit_transactions`, `scan_cache`, `idempotency_keys`, DLQ metadata |
| [0004_flagship_audit_features.sql](supabase/migrations/0004_flagship_audit_features.sql) | Blast Radius, Merge Risk, Mermaid diagram, `dismissed_rules`, AI Slop & reachability columns |
| [0005_github_app_pr_automation.sql](supabase/migrations/0005_github_app_pr_automation.sql) | `github_installations`, `pr_audit_runs` (`UNIQUE(repo_full_name, pr_number, head_sha)`), `pr_inline_comments` |
| [0006_hybrid_2layer_architecture.sql](supabase/migrations/0006_hybrid_2layer_architecture.sql) | `plan_tier`, `stage_1_findings_json`, `stage_3_issues_json`, and `prompt_versions_json` telemetry |

---

## Quick Start

### Prerequisites

- **Node.js 24+** (uses built-in `node:sqlite`)
- **npm**
- Optional: **Docker** (for Redis + pgvector or isolated `--network=none` sandbox)

### 1. Install & Configure

```bash
git clone https://github.com/Dharunroshan10/codewhale.git
cd codewhale
npm install
cp .env.example .env
```

Without Redis, Postgres, or LLM keys, CodeCherry still runs end-to-end using embedded SQLite storage, the 4-lane async queue, hybrid BM25+vector search, deterministic static/AST/AI-Slop scanning, and surgical prompt synthesis.

### 2. Run Engine + Frontend

```bash
# Runs backend engine (http://127.0.0.1:4174) and Vite UI (http://localhost:5173) together
npm run dev:all
```

Or separately:

```bash
npm run server:start   # Engine API on 127.0.0.1:4174
npm run dev            # Vite dev server (proxies /api -> 127.0.0.1:4174)
```

### 3. Optional: Redis + PostgreSQL (pgvector)

```bash
docker compose up -d redis postgres
```

Set `REDIS_URL=redis://127.0.0.1:6379` and `DATABASE_URL=postgres://codecherry:codecherry_dev_change_me@127.0.0.1:5432/codecherry` in `.env` to enable distributed BullMQ queues and pgvector indexing.

### 4. GitHub App PR Automation

Follow the step-by-step checklist in **[GITHUB_APP_SETUP.md](GITHUB_APP_SETUP.md)** for minimal permissions, webhook subscriptions, `.pem` key formatting, and local testing with `smee.io` or `ngrok`.

---

## Testing & Verification

```bash
npm run typecheck:server   # Strict TypeScript check for server/
npm run build              # Frontend tsc --noEmit + Vite production build
npm run test:engine        # All 4 integration test suites (15/15 passing)
```

| Test Suite | Coverage |
| --- | --- |
| [auditEngine.test.ts](server/__tests__/auditEngine.test.ts) | Secret scrubbing, SSRF blocks, 1,050+ file repo audit + SSE, `>99%` SHA-cache incremental rescan, zip-slip rejection, Stage 3 DAST prober, grounded chatbot (7/7) |
| [flagshipFeatures.test.ts](server/__tests__/flagshipFeatures.test.ts) | Blast Radius, Merge Risk, AI Slop, dead-code reachability pruning, Semantic Stacks, Mermaid flowchart, `Dismiss & Learn` Team Memory persistence (2/2) |
| [githubPrAutomation.test.ts](server/__tests__/githubPrAutomation.test.ts) | Invalid HMAC `401`, draft skip, RS256 App JWT & token caching, live PR scan + cross-file Blast Radius, duplicate `head_sha` dedup, in-place `PATCH` summary comment, Check Run `action_required`, installation upsert/delete (3/3) |
| [productionApi.test.ts](server/__tests__/productionApi.test.ts) | HMAC billing webhook idempotency, `Idempotency-Key`, `$0` `scan_cache` hits, `WAITING_FOR_CREDITS`, `/api/health/queues` metrics (3/3) |
| [hybridArchitecture.test.ts](server/__tests__/hybridArchitecture.test.ts) | Layer 1 Free `$0` gate, Pass A/B/C JSON contracts (`<=3500` tokens), cross-family Judge routing, 429 NVIDIA NIM failover, all 4 runtime guardrails (3/3) |

---

## Repository Layout

```text
codewhale/
├── server/
│   ├── index.ts                  # Express API, raw-body webhooks, SSE, graceful shutdown
│   ├── types.ts                  # Shared report, finding, AST, PR job contracts
│   ├── github/                   # GitHub App JWT client, store, PR comment formatter, webhook, worker
│   ├── ingestion/                # .gitignore-aware collector, git diff/clone, AGENTS.md/.auditrules loader
│   ├── pipeline/                 # End-to-end 4-stage audit orchestrator
│   ├── queue/                    # 4-lane BullMQ/embedded queue + Redis Lua RPM/TPM limiter
│   ├── security/                 # SSRF guard, zip-slip sandbox, Docker runner, log scrubber, HMAC auth
│   ├── stage1/                   # Secret, SAST, dependency/CVE, AI Slop & reachability analyzers
│   ├── stage2/                   # Language-aware AST parser, Blast Radius graph, Mermaid, chunker, pgvector
│   ├── stage3/                   # Live web crawler / DAST prober & static-to-runtime correlator
│   ├── stage4/                   # LLM gateway, model router, multi-pass synthesis, tool fix prompts
│   ├── storage/                  # SQLite DB, verification diff engine, credit/idempotency ledger
│   ├── chat/                     # Grounded BM25 + vector Q&A assistant
│   └── __tests__/                # 4 live integration test suites (15/15 passing)
├── src/
│   ├── App.tsx                   # Chat + Report workspace state & SSE hydration
│   ├── components/               # FindingCard, MermaidArchitectureView, RankedReportView, ScorecardSummary, Composer, Sidebar
│   ├── lib/                      # API client, SSE stream client, client helpers
│   ├── styles/                   # Obsidian Apple design tokens & layout CSS (green/red diffs)
│   └── types/                    # Frontend audit contracts
├── supabase/migrations/          # Postgres/pgvector migrations (0001–0005)
├── docs/screenshots/             # Live UI preview screenshot
├── docker-compose.yml            # Redis + pgvector stack
├── Dockerfile.sandbox            # Hardened non-root sandbox image
├── GITHUB_APP_SETUP.md           # GitHub App permissions, webhook & smee.io guide
└── package.json
```

---

<p align="center">
  Built by <a href="https://github.com/Dharunroshan10">Dharunroshan S</a>
</p>
