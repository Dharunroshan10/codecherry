import crypto from 'node:crypto';
import { invalidateUserGitHubToken } from '../github/githubOAuth.ts';
import { classifyManifestKind, detectLanguage } from '../ingestion/fileMetadata.ts';
import { fetchPublicGitHubRepoViaApi } from '../ingestion/githubApiFetcher.ts';
import { scrubSecrets } from '../security/logScrubber.ts';
import {
  isPathAllowedByRoe,
  loadRoePolicyFromFiles,
  summarizeRoePolicy,
} from '../security/roePolicy.ts';
import { assertSafeExternalUrl } from '../security/ssrfGuard.ts';
import { issueTrustCertificate } from '../security/trustCertificate.ts';
import { computeEntrypointReachability, scanForAiSlop } from '../stage1/aiSlopAndReachability.ts';
import { scanDependencies } from '../stage1/dependencyScanner.ts';
import { scanFileForSast } from '../stage1/sastScanner.ts';
import { scanFileForSecrets } from '../stage1/secretScanner.ts';
import { parseFileAst } from '../stage2/astParser.ts';
import { buildAttackChains } from '../stage2/attackChainBuilder.ts';
import {
  buildWholeCodebaseGraph,
  classifySemanticStack,
  computeFindingRiskScore,
} from '../stage2/blastRadius.ts';
import { chunkFileByAst } from '../stage2/chunker.ts';
import { correlateRuntimeToStatic } from '../stage3/correlator.ts';
import { runStage3WebProber } from '../stage3/webProber.ts';
import { analyzeCodebaseWithAi } from '../stage4/codebaseAnalyzer.ts';
import { detectLlmConfig, resolveAllLlmProviders } from '../stage4/llmRouter.ts';
import { runPass3Synthesis } from '../stage4/pass3Synthesis.ts';
import { runDeterministicNegativeControlVerifier } from '../stage4/specialistPipeline.ts';
import { attachVerifiedVaccinePatches } from '../vaccine/vaccineEngine.ts';
import { defaultWalletStore } from '../billing/walletStore.ts';
import {
  DailyBudgetCircuitOpenError,
  isMasterGeminiConfigured,
  PrepayExhaustedError,
  runMeteredAuditSession,
} from '../../src/lib/ai/metered-gateway.ts';
import { saveServerlessAudit } from '../storage/pgAuditStore.ts';
import type {
  AuditEventPayload,
  AuditMode,
  AuditReport,
  CodeChunk,
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  LlmTelemetry,
  ManifestFile,
  NormalizedFinding,
  ScanDepth,
  SkippedBreakdown,
} from '../types.ts';

export interface LiveAnalyzeInput {
  kind: 'github' | 'url' | 'files' | 'folder' | 'snippet';
  repoUrl?: string;
  gitRef?: string;
  githubToken?: string | null;
  selectedPaths?: string[];
  url?: string;
  ownershipToken?: string;
  sourceLabel?: string;
  depth?: ScanDepth;
  targetTool?: 'cursor' | 'lovable' | 'bolt' | 'replit';
  fileTree?: string[];
  files?: Array<{ path: string; content: string }>;
  allowLoopbackForTest?: boolean;
  /** When true, enforces paid Layer 2 AI credits and throws InsufficientCreditsError (402) if unavailable. */
  requirePaidAi?: boolean;
  idempotencyKey?: string;
}

function emptySkipped(): SkippedBreakdown {
  return {
    gitignore: 0,
    lockfile: 0,
    vendored: 0,
    binary: 0,
    minified: 0,
    oversized: 0,
    capExceeded: 0,
  };
}

function normalizeUploadedFiles(
  rawFiles: Array<{ path: string; content: string }>,
): { files: CollectedFile[]; manifests: ManifestFile[] } {
  const files: CollectedFile[] = [];
  const manifests: ManifestFile[] = [];
  const maxFiles = 120;
  const maxFileBytes = 260_000;

  for (const raw of rawFiles.slice(0, maxFiles)) {
    const cleanPath = raw.path.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!cleanPath || typeof raw.content !== 'string') continue;
    const size = Buffer.byteLength(raw.content, 'utf8');
    if (size > maxFileBytes) continue;
    const lines = raw.content.split(/\r?\n/).length;
    const sha256 = crypto.createHash('sha256').update(raw.content).digest('hex');
    files.push({
      path: cleanPath,
      content: raw.content,
      sha256,
      bytes: size,
      lines,
      language: detectLanguage(cleanPath),
    });
    const manifestKind = classifyManifestKind(cleanPath);
    if (manifestKind) {
      manifests.push({ path: cleanPath, content: raw.content, kind: manifestKind });
    }
  }

  return { files, manifests };
}

/**
 * Serverless-safe unified live auditing pipeline (zero node:sqlite, zero git CLI, zero BullMQ).
 * Executes identically on Vercel Serverless Functions AND local Express.
 */
export async function runLiveAnalysisStream(params: {
  auditId?: string;
  userId: string;
  input: LiveAnalyzeInput;
  emit: (event: Omit<AuditEventPayload, 'seq' | 'auditId' | 'timestamp'>) => void;
}): Promise<{ report: AuditReport; chunks: CodeChunk[] }> {
  const auditId = params.auditId ?? crypto.randomUUID();
  const depth: ScanDepth = params.input.depth ?? 'deep';
  const targetTool = params.input.targetTool ?? 'cursor';
  const createdAt = new Date().toISOString();

  const llmConfig = detectLlmConfig();
  const telemetry: LlmTelemetry = {
    provider: llmConfig.provider,
    fastModel: llmConfig.fastModel,
    reasoningModel: llmConfig.reasoningModel,
    judgeModel: llmConfig.judgeModel ?? null,
    llmStatus: llmConfig.provider === 'none' ? 'fallback_no_key' : 'live',
    pass1Calls: 0,
    pass2Calls: 0,
    pass3Calls: 0,
    promptTokens: 0,
    completionTokens: 0,
    notes: [],
  };

  let repoId = 'upload';
  let commitSha = `scan-${Date.now()}`;
  let sourceLabel = params.input.sourceLabel || 'Uploaded code';
  let mode: AuditMode = params.input.kind === 'url' ? 'url' : 'full';
  let repoUrl: string | null = params.input.repoUrl ?? null;
  let targetUrl: string | null = params.input.url ?? null;
  let files: CollectedFile[] = [];
  let manifests: ManifestFile[] = [];
  let fileTree: string[] = (params.input.fileTree ?? []).slice(0, 400);
  let skipped = emptySkipped();
  let isPartial = false;
  const notes: string[] = [];

  params.emit({
    type: 'stage',
    stage: 'ingestion',
    label:
      params.input.kind === 'github'
        ? `Fetching repository tree & source files from GitHub...`
        : params.input.kind === 'url'
          ? `Validating target URL (${scrubSecrets(params.input.url || '')})...`
          : `Preparing ${params.input.files?.length ?? 0} uploaded file(s)...`,
    percent: 10,
  });

  if (params.input.kind === 'github') {
    if (!params.input.repoUrl) {
      throw new Error('GitHub repository URL is required.');
    }
    const fetched = await fetchPublicGitHubRepoViaApi({
      repoUrl: params.input.repoUrl,
      gitRef: params.input.gitRef,
      githubToken: params.input.githubToken,
      selectedPaths: params.input.selectedPaths,
      maxFiles:
        params.input.selectedPaths && params.input.selectedPaths.length > 0
          ? Math.min(120, params.input.selectedPaths.length)
          : depth === 'fast'
            ? 40
            : 90,
    });
    if (fetched.tokenRejected && params.input.githubToken) {
      await invalidateUserGitHubToken(params.userId);
      notes.push(
        'Saved GitHub authorization token had expired; cleared stale token and scanned public repository directly.',
      );
    }
    repoId = fetched.repoId;
    commitSha = fetched.commitSha;
    sourceLabel = params.input.sourceLabel || fetched.sourceLabel;
    files = fetched.files;
    manifests = fetched.manifests;
    fileTree = fetched.fileTree;
    skipped = fetched.skipped;
    isPartial = fetched.isPartial;
    notes.push(
      `Fetched ${files.length} prioritized source file(s) from ${fetched.sourceLabel} (branch: ${fetched.branch}, tree: ${fileTree.length} path(s)).`,
    );
  } else if (params.input.kind === 'url') {
    if (!params.input.url) {
      throw new Error('Target URL is required.');
    }
    const normalizedUrl = /^https?:\/\//i.test(params.input.url.trim())
      ? params.input.url.trim()
      : `https://${params.input.url.trim()}`;
    await assertSafeExternalUrl(normalizedUrl, {
      allowLoopbackForTest: params.input.allowLoopbackForTest,
    });
    targetUrl = normalizedUrl;
    repoId = new URL(normalizedUrl).host;
    sourceLabel = params.input.sourceLabel || normalizedUrl;
  } else {
    const rawFiles = params.input.files ?? [];
    if (rawFiles.length === 0) {
      throw new Error('No scannable files were provided.');
    }
    const norm = normalizeUploadedFiles(rawFiles);
    files = norm.files;
    manifests = norm.manifests;
    if (fileTree.length === 0) {
      fileTree = files.map((f) => f.path);
    }
    repoId = sourceLabel.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').slice(0, 64) || 'upload';
    notes.push(`Loaded ${files.length} uploaded source file(s) for full static, AST, and AI review.`);
  }

  // Load Rules of Engagement policy (`codecherry.roe.json` / `.codecherry.yml`) & enforce excludedPaths
  const roePolicy = loadRoePolicyFromFiles(files);
  let roeBlockedActionsCount = 0;
  if (roePolicy.excludedPaths.length > 0 && files.length > 0) {
    const allowed = files.filter((f) => isPathAllowedByRoe(f.path, roePolicy));
    roeBlockedActionsCount += files.length - allowed.length;
    files = allowed;
  }

  const linesScanned = files.reduce((sum, f) => sum + f.lines, 0);

  // Stage 1 — Deterministic Secret, SAST, Dependency CVE & AI Slop Checks
  const stage1Findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  if (files.length > 0) {
    params.emit({
      type: 'progress',
      stage: 'stage1',
      label: `Stage 1: Scanning ${files.length} file(s) for secrets, SAST flaws & CVEs...`,
      percent: 28,
      filesScanned: 0,
      totalFiles: files.length,
    });

    for (let i = 0; i < files.length; i++) {
      const file = files[i];
      const secretHits = scanFileForSecrets(file.path, file.content);
      const sastHits = scanFileForSast(file.path, file.content, depth);
      stage1Findings.push(...secretHits, ...sastHits);

      if (i === files.length - 1 || i % 15 === 14) {
        params.emit({
          type: 'progress',
          stage: 'stage1',
          label: `Stage 1: Static scan (${i + 1}/${files.length} files)`,
          percent: 28 + Math.round(((i + 1) / Math.max(1, files.length)) * 18),
          filesScanned: i + 1,
          totalFiles: files.length,
          currentFile: file.path,
        });
      }
    }

    if (manifests.length > 0) {
      const depScan = await scanDependencies(manifests, null);
      stage1Findings.push(...depScan.findings);
      notes.push(...depScan.notes);
    }
  }

  // Stage 2 — AST Parsing, Chunking, Dependency Graph & Mermaid Diagram
  const allSymbols: CodeSymbol[] = [];
  const allEdges: CodeEdge[] = [];
  const allChunks: CodeChunk[] = [];
  if (files.length > 0) {
    params.emit({
      type: 'stage',
      stage: 'stage2',
      label: `Stage 2: Building AST symbol graph & architecture map (${files.length} files)...`,
      percent: 52,
      filesScanned: files.length,
      totalFiles: files.length,
    });

    const knownPaths = new Set(files.map((f) => f.path));
    for (const file of files) {
      const ast = parseFileAst(file, knownPaths);
      const chunks = chunkFileByAst(file, ast.symbols);
      for (const s of ast.symbols) allSymbols.push({ ...s, repoId, commitSha });
      for (const e of ast.edges) allEdges.push({ ...e, repoId, commitSha });
      for (const c of chunks) allChunks.push({ ...c, repoId, commitSha });
    }
  }

  // Stage 3 — Live URL DAST Probe (when a URL is provided)
  let stage3Findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
  if (targetUrl) {
    params.emit({
      type: 'stage',
      stage: 'stage3',
      label: `Stage 3: Probing live site headers, cookies, CORS & JS bundles...`,
      percent: 66,
    });
    const dast = await runStage3WebProber({
      targetUrl,
      ownershipToken: params.input.ownershipToken,
      ssrfOptions: { allowLoopbackForTest: params.input.allowLoopbackForTest },
      roePolicy,
    });
    stage3Findings = correlateRuntimeToStatic(dast.findings, allSymbols);
    notes.push(...dast.notes);
    notes.push(`DAST crawled ${dast.pagesCrawled} page(s) and inspected ${dast.bundlesScanned} JS bundle(s).`);
  }

  // Deterministic AI Slop + Reachability + Blast Radius Graph
  const slopFindings =
    depth === 'fast' || files.length === 0
      ? []
      : scanForAiSlop({ files, symbols: allSymbols });

  const reachMap = computeEntrypointReachability({
    files,
    symbols: allSymbols,
    edges: allEdges,
  });

  const combinedDeterministic = [
    ...stage1Findings,
    ...slopFindings,
    ...stage3Findings,
  ].map((cand) => {
    const reach = reachMap.get(cand.file);
    return {
      ...cand,
      reachability:
        cand.sourceStage === 'stage3_dast'
          ? ('PUBLIC_ENTRYPOINT' as const)
          : reach?.status ?? ('INTERNAL_REACHABLE' as const),
      entryPoints:
        cand.sourceStage === 'stage3_dast' ? [cand.file] : (reach?.entryPoints ?? []),
    };
  });

  const verifiedStage1 = runDeterministicNegativeControlVerifier({
    files,
    symbols: allSymbols,
    findings: combinedDeterministic,
  });
  if (verifiedStage1.refutedFindings.length > 0) {
    notes.push(
      `Negative-Control Verifier refuted ${verifiedStage1.refutedFindings.length} mitigated false-positive hit(s).`,
    );
  }

  const graphResult = buildWholeCodebaseGraph({
    files,
    symbols: allSymbols,
    edges: allEdges,
    findings: verifiedStage1.verifiedFindings,
  });

  // Stage 4 — Layer 2 Metered AI Review (Zero AI spend on Free tier; atomic hold-and-settle when paid)
  let aiResult: Awaited<ReturnType<typeof analyzeCodebaseWithAi>>;
  const useMeteredGateway =
    defaultWalletStore.isReady() &&
    isMasterGeminiConfigured() &&
    !params.input.allowLoopbackForTest;

  if (useMeteredGateway) {
    const wallet = await defaultWalletStore.getWalletSummary(params.userId);
    const hasPaidScanBudget = wallet.scansAvailable >= 1 && wallet.aiBudgetPaiseAvailable >= 3_500;

    if (params.input.requirePaidAi || hasPaidScanBudget) {
      params.emit({
        type: 'stage',
        stage: 'stage4',
        label: `Stage 4: Running metered Layer 2 AI review (${llmConfig.reasoningModel || 'gemini-2.5-flash'})...`,
        percent: 78,
        filesScanned: files.length,
        totalFiles: files.length,
      });

      try {
        const session = await runMeteredAuditSession({
          userId: params.userId,
          auditId,
          idempotencyKey: params.input.idempotencyKey || `audit:${auditId}`,
          runPasses: ({ meteredCall }) =>
            analyzeCodebaseWithAi({
              sourceLabel,
              files,
              manifests,
              fileTree,
              symbols: allSymbols,
              edges: allEdges,
              blastByFile: graphResult.blastByFile,
              existingFindings: combinedDeterministic,
              targetUrl,
              targetTool,
              telemetry,
              meteredCall,
            }),
        });
        aiResult = session.result;
        notes.push(
          `Metered Layer 2 AI completed (${session.callsMade} call(s), ₹${(session.totalCostPaise / 100).toFixed(2)} settled).`,
        );
      } catch (err) {
        const isProviderDepleted =
          err instanceof PrepayExhaustedError || err instanceof DailyBudgetCircuitOpenError;
        const backupProviders = resolveAllLlmProviders().filter(
          (p) => p.provider !== 'gemini' && p.provider !== 'vertex_express',
        );
        if (isProviderDepleted && backupProviders.length > 0) {
          notes.push(
            `Primary Google Gemini key unavailable (${err.message}); failed over automatically to ${backupProviders[0].provider}.`,
          );
          aiResult = await analyzeCodebaseWithAi({
            sourceLabel,
            files,
            manifests,
            fileTree,
            symbols: allSymbols,
            edges: allEdges,
            blastByFile: graphResult.blastByFile,
            existingFindings: combinedDeterministic,
            targetUrl,
            targetTool,
            telemetry,
            providersOverride: backupProviders,
          });
        } else {
          throw err;
        }
      }
    } else {
      // Free plan: stop after Layer 1 deterministic checks at ₹0 AI spend!
      telemetry.llmStatus = 'fallback_no_key';
      telemetry.notes.push(
        'Free tier: completed Layer 1 deterministic scan & AST blast radius at ₹0 AI cost. Upgrade at /billing to unlock Layer 2 AI review & fix prompts.',
      );
      params.emit({
        type: 'stage',
        stage: 'stage4',
        label: 'Stage 4: Ranking Layer 1 deterministic findings (₹0 AI spend on Free plan)...',
        percent: 82,
        filesScanned: files.length,
        totalFiles: files.length,
      });
      aiResult = {
        overview: {
          projectSummary:
            files.length > 0
              ? `Completed Layer 1 deterministic scan across ${files.length} file(s) in ${sourceLabel} (${allSymbols.length} symbols, ${allEdges.length} dependency edges) at ₹0 AI cost.`
              : `Completed Layer 1 live endpoint probe of ${targetUrl || sourceLabel} at ₹0 AI cost.`,
          techStack: [],
          structureNotes: [
            `Mapped ${fileTree.length || files.length} file path(s) in project tree.`,
            `Upgrade to Launch Pass or Pro Monthly (/billing) to unlock Layer 2 multi-pass AI logic review.`,
          ],
          fileTree: fileTree.slice(0, 200),
          entrypoints: [],
        },
        aiFindings: [],
      };
    }
  } else {
    params.emit({
      type: 'stage',
      stage: 'stage4',
      label:
        llmConfig.provider === 'none'
          ? 'Stage 4: Ranking findings & generating tool-specific fix prompts...'
          : `Stage 4: Running live AI architecture & logic review (${llmConfig.reasoningModel || llmConfig.provider})...`,
      percent: 78,
      filesScanned: files.length,
      totalFiles: files.length,
    });

    aiResult = await analyzeCodebaseWithAi({
      sourceLabel,
      files,
      manifests,
      fileTree,
      symbols: allSymbols,
      edges: allEdges,
      blastByFile: graphResult.blastByFile,
      existingFindings: combinedDeterministic,
      targetUrl,
      targetTool,
      telemetry,
    });
  }

  // Enrich all findings with blast radius + risk score + semantic stack + negative-control verification
  const allCandidates = [...verifiedStage1.verifiedFindings, ...aiResult.aiFindings].map((f) => {
    const blast = graphResult.blastByFile.get(f.file);
    return {
      ...f,
      blastRadiusCount: f.blastRadiusCount ?? blast?.downstreamFiles.length ?? 0,
      blastRadiusFiles: f.blastRadiusFiles ?? blast?.downstreamFiles.slice(0, 15) ?? [],
      findingRiskScore: computeFindingRiskScore({ finding: f, blast }),
      semanticStack: f.semanticStack ?? blast?.stack ?? classifySemanticStack(f.file, f.category),
    };
  });

  // Closed-Loop Vaccine: generate & live re-scan surgical patches
  const vaccined = attachVerifiedVaccinePatches({
    files,
    symbols: allSymbols,
    findings: allCandidates,
  });
  if (vaccined.verifiedCount > 0) {
    notes.push(
      `CodeCherry Vaccine verified ${vaccined.verifiedCount} surgical patch diff(s) via in-memory re-scan.`,
    );
  }

  const synthesized = runPass3Synthesis({
    candidates: vaccined.findings,
    falsePositiveKeys: new Set(),
    confidenceOverrides: new Map(),
  });

  // Multi-Hop Attack-Chain Builder (Kill-Chain Graph)
  const attackChainResult = buildAttackChains({
    files,
    symbols: allSymbols,
    edges: allEdges,
    blastByFile: graphResult.blastByFile,
    findings: synthesized.findings,
  });

  const completedAt = new Date().toISOString();
  const trustCertificate = issueTrustCertificate({
    auditId,
    targetLabel: sourceLabel,
    commitSha,
    score: synthesized.score,
    counts: synthesized.counts,
    attackChainCount: attackChainResult.chains.length,
    verifiedFixesCount: vaccined.verifiedCount,
    issuedAt: completedAt,
  });

  const report: AuditReport = {
    id: auditId,
    userId: params.userId,
    repoId,
    commitSha,
    baseSha: null,
    mode,
    depth,
    status: isPartial ? 'partial' : 'completed',
    sourceLabel,
    repoUrl,
    targetUrl,
    filesScanned: files.length,
    linesScanned,
    cacheHits: 0,
    cacheMisses: files.length,
    cacheHitRatio: 0,
    isPartial,
    skippedBreakdown: skipped,
    score: synthesized.score,
    mergeRiskScore: graphResult.summary.mergeRiskScore,
    blastRadiusSummary: graphResult.summary,
    architectureMermaid: graphResult.mermaidFlowchart,
    attackChains: attackChainResult.chains,
    attackChainMermaid: attackChainResult.mermaid,
    roePolicy: summarizeRoePolicy(roePolicy, roeBlockedActionsCount),
    trustCertificate,
    architectureOverview: aiResult.overview,
    repoRulesLoaded: [],
    suppressedCount: 0,
    unreachableFilteredCount: 0,
    verdict: synthesized.verdict,
    totalFixUsd: synthesized.totalFixUsd,
    counts: synthesized.counts,
    findings: synthesized.findings,
    notes: [...notes, ...telemetry.notes],
    verificationSummary: null,
    llmTelemetry: telemetry,
    planTier: telemetry.llmStatus === 'live' ? 'paid' : 'free',
    promptVersions: null,
    symbolsCount: allSymbols.length,
    edgesCount: allEdges.length,
    chunksCount: allChunks.length,
    parentAuditId: null,
    errorMessage: null,
    createdAt,
    updatedAt: completedAt,
    completedAt,
  };

  await saveServerlessAudit({
    id: auditId,
    userId: params.userId,
    sourceKind: params.input.kind,
    sourceLabel,
    score: report.score,
    report,
    chunks: allChunks,
  });

  params.emit({
    type: 'complete',
    stage: 'done',
    label: 'Analysis complete',
    percent: 100,
    filesScanned: files.length,
    totalFiles: files.length,
    report,
  });

  return { report, chunks: allChunks };
}
