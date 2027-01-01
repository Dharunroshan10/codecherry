export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type ScanSourceKind =
  | 'folder'
  | 'files'
  | 'github'
  | 'url'
  | 'snippet'
  | 'workspace'
  | 'archive';
export type ScanDepth = 'fast' | 'quick' | 'deep';
export type WorkspaceMode = 'chat' | 'report';
export type VerificationStatus = 'NEW' | 'PERSISTENT' | 'VERIFIED_FIXED' | 'REGRESSION';
export type ToolTarget =
  | 'antigravity'
  | 'cursor'
  | 'claude-code'
  | 'lovable'
  | 'bolt'
  | 'replit'
  | 'codex';

export type SemanticStackName =
  | '1. Data Layer & Schema'
  | '2. Auth, Billing & Security'
  | '3. API Routes & Backend'
  | '4. Frontend UI & Components'
  | '5. Supply Chain & Runtime Config';

export type ReachabilityStatus =
  | 'PUBLIC_ENTRYPOINT'
  | 'INTERNAL_REACHABLE'
  | 'UNREACHABLE_DEAD_CODE';

export type SpecialistDomain =
  | 'auth_idor'
  | 'billing_webhook'
  | 'database_rls'
  | 'injection_ssrf_xss'
  | 'dast_runtime'
  | 'supply_chain';

export interface VerifierVerdict {
  verified: boolean;
  method:
    | 'dual_deterministic_and_code'
    | 'negative_control_passed'
    | 'adversarial_llm_verified'
    | 'deterministic_only';
  negativeControlNotes: string;
  corroboratingSignals: number;
  refutedReason?: string | null;
}

export interface VaccinePatch {
  unifiedDiff: string;
  targetFile: string;
  startLine: number;
  endLine: number;
  verificationCheck: string;
  vaccineStatus: 'READY' | 'PR_OPENED' | 'VACCINE_VERIFIED' | 'PATCH_REJECTED';
  prUrl?: string | null;
  verifiedAt?: string | null;
}

export interface AttackChainHop {
  step: number;
  file: string;
  line?: number;
  role: 'entry' | 'pivot' | 'sink' | 'impact';
  label: string;
  findingId?: string;
}

export interface AttackChain {
  id: string;
  title: string;
  severity: SeverityLevel;
  exploitabilityScore: number;
  entryPoint: string;
  impactTarget: string;
  hops: AttackChainHop[];
  summary: string;
  mitigationPriority: number;
}

export interface RoeAuditSummary {
  source: string | null;
  mode: 'safe_readonly' | 'authorized_deep';
  allowedDomains: string[];
  excludedPaths: string[];
  maxDastPages: number;
  maxTokenBudget: number;
  blockedActionsCount: number;
}

export interface TrustCertificate {
  certificateId: string;
  targetLabel: string;
  commitSha: string;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  status: 'PASS' | 'ACTION_REQUIRED';
  criticalCount: number;
  highCount: number;
  attackChainCount: number;
  verifiedFixesCount: number;
  issuedAt: string;
  signatureHmac: string;
  badgeMarkdown: string;
}

export interface CodeContextLine {
  line: number;
  text: string;
  highlight: boolean;
}

export interface FixPromptPayload {
  tool: ToolTarget;
  label: string;
  prompt: string;
  invariants: string[];
  verificationCommand: string;
}

export interface BlastRadiusSummary {
  mergeRiskScore: number;
  mergeRiskLabel: 'Critical' | 'High' | 'Moderate' | 'Low';
  totalGraphNodes: number;
  totalGraphEdges: number;
  publicRoutesCount: number;
  reactComponentsCount: number;
  dbModelsCount: number;
  highImpactFiles: Array<{
    file: string;
    downstreamCount: number;
    riskScore: number;
    stack: SemanticStackName;
  }>;
}

export interface DismissedRuleRecord {
  id: string;
  repoId: string;
  suppressionHash: string;
  filePath: string;
  ruleId: string;
  symbolSignature: string;
  reason: string;
  dismissedBy: string;
  createdAt: string;
}

export interface SkippedBreakdown {
  gitignore: number;
  lockfile: number;
  vendored: number;
  binary: number;
  minified: number;
  oversized: number;
  capExceeded: number;
}

export interface VerificationSummary {
  previousAuditId: string;
  newCount: number;
  persistentCount: number;
  verifiedFixedCount: number;
  regressionCount: number;
  verifiedFixedFingerprints: string[];
  verifiedFixedTitles: Array<{ ruleId: string; file: string; title: string; fingerprint: string }>;
}

export interface PromptVersionTelemetry {
  pass_a_version: string;
  pass_b_version: string;
  pass_c_version: string;
  pass_a_model: string | null;
  pass_b_model: string | null;
  pass_c_model: string | null;
  judge_drift_alerts: string[];
  failover_events: string[];
}

export interface LlmTelemetry {
  provider: 'anthropic' | 'gemini' | 'vertex_express' | 'nvidia' | 'openai' | 'none';
  fastModel: string | null;
  reasoningModel: string | null;
  judgeModel?: string | null;
  llmStatus: 'live' | 'free_layer1_only' | 'fallback_no_key' | 'fallback_error';
  pass1Calls: number;
  pass2Calls: number;
  pass3Calls: number;
  promptTokens: number;
  completionTokens: number;
  notes: string[];
}

export interface ChatCitation {
  file: string;
  startLine: number;
  endLine: number;
  symbolName?: string;
  score: number;
}

export interface SecurityFinding {
  id: string;
  rank: number;
  ruleId: string;
  severity: SeverityLevel;
  title: string;
  summary: string;
  file: string;
  line: number;
  symbol?: string;
  symbolSignature?: string;
  suppressionHash?: string;
  snippet: string;
  evidence?: string;
  confidence?: number;
  sourceStage?: string;
  verificationStatus?: VerificationStatus;
  correlatedStaticFile?: string;
  correlatedSymbol?: string;
  codeContext?: CodeContextLine[];
  fixEstimateUsd: number;
  category: string;
  fixPrompt: string;
  toolPrompts?: Partial<Record<ToolTarget, FixPromptPayload>>;
  blastRadiusCount?: number;
  blastRadiusFiles?: string[];
  findingRiskScore?: number;
  semanticStack?: SemanticStackName;
  reachability?: ReachabilityStatus;
  entryPoints?: string[];
  isAiSlop?: boolean;
  specialistDomain?: SpecialistDomain;
  verifierVerdict?: VerifierVerdict;
  vaccinePatch?: VaccinePatch;
}

export interface ArchitectureOverview {
  projectSummary: string;
  techStack: string[];
  structureNotes: string[];
  fileTree: string[];
  entrypoints: string[];
}

export interface ScanSummary {
  id: string;
  auditId?: string;
  repoId?: string;
  commitSha?: string;
  mode?: 'diff' | 'full' | 'url' | 'archive';
  title: string;
  sourceKind: ScanSourceKind;
  sourceLabel: string;
  createdAt: string;
  filesScanned: number;
  linesScanned: number;
  cacheHitRatio?: number;
  cacheHits?: number;
  cacheMisses?: number;
  isPartial?: boolean;
  skippedBreakdown?: SkippedBreakdown;
  symbolsCount?: number;
  edgesCount?: number;
  chunksCount?: number;
  verificationSummary?: VerificationSummary | null;
  llmTelemetry?: LlmTelemetry | null;
  planTier?: 'free' | 'paid' | 'pro';
  promptVersions?: PromptVersionTelemetry | null;
  score: number;
  mergeRiskScore?: number;
  blastRadiusSummary?: BlastRadiusSummary | null;
  architectureMermaid?: string;
  attackChains?: AttackChain[];
  attackChainMermaid?: string;
  roePolicy?: RoeAuditSummary | null;
  trustCertificate?: TrustCertificate | null;
  architectureOverview?: ArchitectureOverview | null;
  repoRulesLoaded?: string[];
  suppressedCount?: number;
  unreachableFilteredCount?: number;
  verdict: string;
  totalFixUsd: number;
  counts: Record<SeverityLevel, number>;
  findings: SecurityFinding[];
  notes: string[];
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  createdAt: string;
  content: string;
  attachment?: {
    kind: ScanSourceKind;
    label: string;
    detail?: string;
  };
  scan?: ScanSummary;
  citations?: ChatCitation[];
  focusedFindingId?: string;
}

export interface ScanSession {
  id: string;
  auditId?: string;
  title: string;
  sourceKind: ScanSourceKind;
  sourceLabel: string;
  updatedAt: string;
  scan: ScanSummary | null;
  messages: ChatMessage[];
}

export interface ScannableFile {
  path: string;
  content: string;
}

export interface VerificationLoopIterationLog {
  iteration: number;
  phase: 'initial_audit' | 'patch_and_rescan' | 'stability_check';
  summary: string;
  remainingFindings: number;
  patchedCount: number;
  regressions: number;
  score: number;
}

export interface VerificationFindingProof {
  id: string;
  fingerprint: string;
  ruleId: string;
  severity: SeverityLevel;
  file: string;
  line: number;
  title: string;
  status: 'VERIFIED_FIX_PASSES_RESCAN' | 'CONFIRMED_NEEDS_MANUAL_FIX' | 'REFUTED_FALSE_POSITIVE';
  iterationVerified: number | null;
  proofNote: string;
  unifiedDiff: string | null;
}

export interface VerificationLoopReport {
  converged: boolean;
  executedAt: string;
  sourceLabel: string;
  filesTested: number;
  iterationsExecuted: number;
  maxIterations: number;
  initialScore: number;
  projectedScoreAfterFixes: number;
  initialCounts: Record<SeverityLevel, number>;
  projectedCounts: Record<SeverityLevel, number>;
  confirmedRealCount: number;
  refutedFalsePositiveCount: number;
  autoFixedAndVerifiedCount: number;
  manualFixRequiredCount: number;
  regressionsIntroduced: number;
  stabilityCheck: {
    deterministic: boolean;
    pass1Hash: string;
    pass2Hash: string;
  };
  iterationLogs: VerificationLoopIterationLog[];
  findingProofs: VerificationFindingProof[];
}
