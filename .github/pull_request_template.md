## Summary

<!-- One short paragraph explaining what changes and why. -->

## Blast Radius

- [ ] **Tier-auto** — tests, docs, benchmark fixtures, non-runtime polish.
- [ ] **Tier-delegate** — SAST/DAST rules, specialist prompts, UI, CLI features.
- [ ] **Tier-supply-chain** — CI workflows, `package.json`/lockfiles, auth, billing, or RLS migrations.

## Verification Checklist

- [ ] `npm run typecheck:server` passes
- [ ] `npm run build` passes
- [ ] `npm run test:engine` passes
- [ ] `npm run benchmark` passes (no new false positives on negative controls)
- [ ] No secrets, `.env`, or real customer source snippets in the diff
- [ ] Any new `@google/genai` call routes strictly through `src/lib/ai/metered-gateway.ts`
