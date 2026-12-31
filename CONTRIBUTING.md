# Contributing to CodeCherry

Thanks for helping make SaaS security auditing fast, verifiable, and zero-jargon!

## Local Setup

```bash
npm install
cp .env.example .env
npm run dev:all
```

## Required Quality Gates Before Opening a PR

Run all checks — every PR must pass with zero regressions and **zero mock data in production code**:

```bash
npm run typecheck:server
npm run build
npm run test:engine
npm run benchmark
```

## Zero-AI-Slop & Security Rules

- Every new SAST rule in `server/stage1/sastScanner.ts` **must** include:
  1. A **negative-control guard** preventing false positives on safe code.
  2. At least one **vulnerable fixture** AND one **safe negative-control fixture** in `benchmarks/codecherry-bench/cases.ts`.
- Never import `@google/genai` outside `src/lib/ai/metered-gateway.ts`.
- Never commit `.env`, API keys, or real customer source snippets.
- Keep `api/*.ts` Vercel serverless handlers free of `node:sqlite` and `bullmq` imports.
