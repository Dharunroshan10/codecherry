export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type ScanDepth = 'fast' | 'quick' | 'deep';
export type AuditMode = 'diff' | 'full' | 'url' | 'archive';
export type AuditStatus = 'queued' | 'running' | 'completed' | 'partial' | 'failed';
export type FindingSourceStage =
  | 'stage1_secret'
  | 'stage1_sast'
  | 'stage1_deps'
  | 'stage1_slop'
  | 'stage3_dast'
  | 'stage4_ai_triage'
  | 'stage4_cross_file';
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

export interface NormalizedFinding {
  id: string;
  fingerprint: string;
  suppressionHash?: string;
  rank: number;
  ruleId: string;
  severity: SeverityLevel;
  confidence: number;
  category: string;
  title: string;
  summary: string;
  file: string;
  line: number;
  symbol?: string;
  symbolSignature?: string;
  snippet: string;
  evidence: string;
  codeContext: CodeContextLine[];
  sourceStage: FindingSourceStage;
  verificationStatus: VerificationStatus;
  fixEstimateUsd: number;
  fixPrompt: string;
  toolPrompts: Record<ToolTarget, FixPromptPayload>;
  correlatedStaticFile?: string;
  correlatedSymbol?: string;
  falsePositive?: boolean;
  disputed?: boolean;
  // Flagship Feature 1: Blast Radius & Risk Score
  blastRadiusCount?: number;
  blastRadiusFiles?: string[];
  findingRiskScore?: number;
  // Flagship Feature 3: Semantic Grouping
  semanticStack?: SemanticStackName;
  // Flagship Feature 5: AI Slop & Entrypoint Reachability
  reachability?: ReachabilityStatus;
  entryPoints?: string[];
  isAiSlop?: boolean;
  // Sovereign v2: Specialist Domain, Negative-Control Verifier & Closed-Loop Vaccine
  specialistDomain?: SpecialistDomain;
  verifierVerdict?: VerifierVerdict;
  vaccinePatch?: VaccinePatch;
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

export interface LoadedRepoRules {
  sources: string[];
  ignoredRuleIds: Set<string>;
  ignoredPathPrefixes: string[];
  customGuidance: string[];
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

export interface ChangedHunk {
  file: string;
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  addedContent: string;
}

export interface CollectedFile {
  path: string;
  content: string;
  sha256: string;
  bytes: number;
  lines: number;
  language: string;
}

export interface ManifestFile {
  path: string;
  content: string;
  kind:
    | 'package.json'
    | 'package-lock.json'
    | 'pnpm-lock.yaml'
    | 'yarn.lock'
    | 'requirements.txt'
    | 'pyproject.toml';
}

export interface CodeSymbol {
  id: string;
  repoId: string;
  commitSha: string;
  file: string;
  name: string;
  kind:
    | 'function'
    | 'class'
    | 'method'
    | 'route'
    | 'middleware'
    | 'table'
    | 'policy'
    | 'component'
    | 'const';
  startLine: number;
  endLine: number;
  signature: string;
  isRoute: boolean;
  isAuthMiddleware: boolean;
  isExported?: boolean;
}

export interface CodeEdge {
  repoId: string;
  commitSha: string;
  fromFile: string;
  toFile: string;
  fromSymbol?: string;
  toSymbol?: string;
  kind: 'import' | 'export' | 'call' | 'route_handler' | 'middleware';
}

export interface CodeChunk {
  id: string;
  repoId: string;
  commitSha: string;
  file: string;
  symbolName?: string;
  startLine: number;
  endLine: number;
  content: string;
  embedding: number[];
}

export interface ContextPacket {
  id: string;
  targetFile: string;
  symbolName?: string;
  startLine: number;
  endLine: number;
  targetCode: string;
  hunks: ChangedHunk[];
  callers: Array<{ file: string; symbol?: string; signature?: string }>;
  callees: Array<{ file: string; symbol?: string; signature?: string }>;
  authDefinitions: Array<{ file: string; symbol: string; excerpt: string }>;
  deterministicFindings: Array<{
    ruleId: string;
    severity: SeverityLevel;
    line: number;
    title: string;
    evidence: string;
  }>;
  estimatedTokens: number;
  priorityScore: number;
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

export interface Stage1NoApiFinding {
  fingerprint: string;
  rule_id: string;
  severity: SeverityLevel;
  category: string;
  title: string;
  file_path: string;
  line: number;
  end_line: number;
  symbol?: string;
  evidence: string;
  verified_by: 'deterministic_probe' | 'static_rule';
  ast_blast_radius: {
    callers: string[];
    imports: string[];
  };
  code_slice: string;
}

export interface Stage2CodeSlice {
  file_path: string;
  lines: string;
  code: string;
}

export interface Stage2LlmContextPacket {
  packet_id: string;
  root_cause_label: string;
  priority_tier: 1 | 2 | 3;
  token_budget: 3500;
  target_tool: 'cursor' | 'lovable' | 'bolt' | 'replit';
  verified_static_findings: Stage1NoApiFinding[];
  code_slices: Stage2CodeSlice[];
  repo_patterns: string[];
}

export interface Stage3FinalReviewedIssue {
  id: string;
  rank: number;
  severity: SeverityLevel;
  confidence: number;
  verified_by: 'deterministic_probe' | 'static_rule' | 'llm_judge';
  title: string;
  plain_english_risk: string;
  location: string;
  blast_radius_files: string[];
  evidence_proof: string;
  fix_prompt: string;
  verification_check: string;
  status: 'UNRESOLVED';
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

export interface PrAuditJob {
  runId: string;
  installationId: number;
  owner: string;
  repo: string;
  repoFullName: string;
  prNumber: number;
  headSha: string;
  baseSha?: string;
  title?: string;
  htmlUrl?: string;
}

export interface AuditStartRequest {
  prAudit?: PrAuditJob;
  repoUrl?: string;
  localRepoPath?: string;
  gitRef?: string;
  baseSha?: string;
  url?: string;
  stagingUrl?: string;
  zipPath?: string;
  uploadedDir?: string;
  depth: ScanDepth;
  mode?: AuditMode;
  planTier?: 'free' | 'paid' | 'pro';
  targetTool?: 'cursor' | 'lovable' | 'bolt' | 'replit';
  unlockLayer2?: boolean;
  ownershipToken?: string;
  maxFiles?: number;
  parentAuditId?: string;
  sourceLabel?: string;
  allowLoopbackForTest?: boolean;
}

export interface AuditEventPayload {
  seq: number;
  auditId: string;
  type: 'queued' | 'stage' | 'progress' | 'finding' | 'complete' | 'error';
  stage?: string;
  label?: string;
  percent?: number;
  filesScanned?: number;
  totalFiles?: number;
  cacheHitRatio?: number;
  currentFile?: string;
  finding?: NormalizedFinding;
  report?: AuditReport;
  error?: string;
  timestamp: string;
}

export interface ArchitectureOverview {
  projectSummary: string;
  techStack: string[];
  structureNotes: string[];
  fileTree: string[];
  entrypoints: string[];
}

export interface AuditReport {
  id: string;
  userId?: string;
  repoId: string;
  commitSha: string;
  baseSha?: string | null;
  mode: AuditMode;
  depth: ScanDepth;
  status: AuditStatus;
  sourceLabel: string;
  repoUrl?: string | null;
  targetUrl?: string | null;
  filesScanned: number;
  linesScanned: number;
  cacheHits: number;
  cacheMisses: number;
  cacheHitRatio: number;
  isPartial: boolean;
  skippedBreakdown: SkippedBreakdown;
  score: number;
  mergeRiskScore: number;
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
  findings: NormalizedFinding[];
  notes: string[];
  verificationSummary?: VerificationSummary | null;
  llmTelemetry?: LlmTelemetry | null;
  planTier?: 'free' | 'paid' | 'pro';
  stage1FindingsJson?: Stage1NoApiFinding[];
  stage3ReviewedIssues?: Stage3FinalReviewedIssue[];
  promptVersions?: PromptVersionTelemetry | null;
  symbolsCount: number;
  edgesCount: number;
  chunksCount: number;
  parentAuditId?: string | null;
  errorMessage?: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt?: string | null;
}

export interface ChatCitation {
  file: string;
  startLine: number;
  endLine: number;
  symbolName?: string;
  score: number;
}

export interface ChatResponse {
  answer: string;
  citations: ChatCitation[];
  grounded: boolean;
  unseenFilesRefused: string[];
  llmStatus: 'live' | 'fallback_no_key' | 'fallback_error';
  model?: string | null;
  provider?: string | null;
}
