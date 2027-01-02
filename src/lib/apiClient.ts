import type {
  ArchitectureOverview,
  AttackChain,
  BlastRadiusSummary,
  ChatCitation,
  DismissedRuleRecord,
  LlmTelemetry,
  PromptVersionTelemetry,
  RoeAuditSummary,
  ScanDepth,
  ScanSourceKind,
  ScanSummary,
  SecurityFinding,
  SkippedBreakdown,
  TrustCertificate,
  VerificationLoopReport,
  VerificationSummary,
} from '../types/audit';

export interface EngineHealth {
  ok: boolean;
  runtime?: string;
  queueBackend: string;
  indexBackend: string;
  dockerSandboxEnabled: boolean;
  llmProvider: string;
  failoverProvider?: string | null;
  providerChain?: string[];
  fastModel: string | null;
  reasoningModel: string | null;
  judgeModel?: string | null;
  dbConfigured?: boolean;
}

export interface ServerAuditReport {
  id: string;
  repoId: string;
  commitSha: string;
  baseSha?: string | null;
  mode: 'diff' | 'full' | 'url' | 'archive';
  depth: ScanDepth;
  status: 'queued' | 'running' | 'completed' | 'partial' | 'failed';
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
  counts: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW', number>;
  findings: SecurityFinding[];
  notes: string[];
  verificationSummary?: VerificationSummary | null;
  llmTelemetry?: LlmTelemetry | null;
  planTier?: 'free' | 'paid' | 'pro';
  promptVersions?: PromptVersionTelemetry | null;
  symbolsCount: number;
  edgesCount: number;
  chunksCount: number;
  createdAt: string;
  updatedAt: string;
  completedAt?: string | null;
  errorMessage?: string | null;
}

export interface AuditStreamEvent {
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
  finding?: SecurityFinding;
  report?: ServerAuditReport;
  error?: string;
  timestamp: string;
}

export function inferSourceKindFromReport(report: ServerAuditReport): ScanSourceKind {
  if (report.mode === 'url') return 'url';
  if (report.repoUrl) return 'github';
  if (report.sourceLabel.includes('live workspace')) return 'workspace';
  return 'archive';
}

export function mapReportToScanSummary(
  report: ServerAuditReport,
  sourceKind?: ScanSourceKind,
): ScanSummary {
  return {
    id: report.id,
    auditId: report.id,
    repoId: report.repoId,
    commitSha: report.commitSha,
    mode: report.mode,
    title: report.sourceLabel,
    sourceKind: sourceKind ?? inferSourceKindFromReport(report),
    sourceLabel: report.sourceLabel,
    createdAt: report.createdAt,
    filesScanned: report.filesScanned,
    linesScanned: report.linesScanned,
    cacheHitRatio: report.cacheHitRatio,
    cacheHits: report.cacheHits,
    cacheMisses: report.cacheMisses,
    isPartial: report.isPartial,
    skippedBreakdown: report.skippedBreakdown,
    symbolsCount: report.symbolsCount,
    edgesCount: report.edgesCount,
    chunksCount: report.chunksCount,
    verificationSummary: report.verificationSummary,
    llmTelemetry: report.llmTelemetry,
    planTier: report.planTier,
    promptVersions: report.promptVersions ?? null,
    score: report.score,
    mergeRiskScore: report.mergeRiskScore ?? 0,
    blastRadiusSummary: report.blastRadiusSummary ?? null,
    architectureMermaid: report.architectureMermaid ?? '',
    attackChains: report.attackChains ?? [],
    attackChainMermaid: report.attackChainMermaid ?? '',
    roePolicy: report.roePolicy ?? null,
    trustCertificate: report.trustCertificate ?? null,
    architectureOverview: report.architectureOverview ?? null,
    repoRulesLoaded: report.repoRulesLoaded ?? [],
    suppressedCount: report.suppressedCount ?? 0,
    unreachableFilteredCount: report.unreachableFilteredCount ?? 0,
    verdict: report.verdict,
    totalFixUsd: report.totalFixUsd,
    counts: report.counts,
    findings: report.findings,
    notes: report.notes,
  };
}

export async function checkEngineHealth(): Promise<EngineHealth | null> {
  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 2200);
    try {
      const res = await fetch('/api/health', { signal: controller.signal });
      if (!res.ok) return null;
      return (await res.json()) as EngineHealth;
    } finally {
      window.clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

let sessionPromise: Promise<void> | null = null;
let syncedTokenKey: string | null = null;

export async function syncServerSession(explicitAccessToken?: string | null): Promise<void> {
  const accessToken = explicitAccessToken ?? null;
  const nextKey = accessToken ? `tok:${accessToken.slice(-24)}` : 'cookie';
  if (sessionPromise && syncedTokenKey === nextKey) {
    return sessionPromise;
  }

  syncedTokenKey = nextKey;
  const headers: Record<string, string> = {};
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }

  sessionPromise = fetch('/api/auth/session', {
    method: 'POST',
    headers,
    credentials: 'include',
  })
    .then(() => undefined)
    .catch(() => {
      sessionPromise = null;
      syncedTokenKey = null;
    });

  return sessionPromise;
}

export async function clearServerSession(): Promise<void> {
  sessionPromise = null;
  syncedTokenKey = null;
  try {
    await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'include',
    });
  } catch {
    // Ignore network errors when backend is offline
  }
}

async function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  await syncServerSession();
  return fetch(input, {
    ...init,
    credentials: 'include',
  });
}

export async function fetchPersistedAudits(): Promise<ServerAuditReport[]> {
  try {
    const res = await apiFetch('/api/audits');
    if (!res.ok) return [];
    const data = (await res.json()) as { audits?: ServerAuditReport[] };
    return (data.audits ?? []).filter(
      (a) => a.status === 'completed' || a.status === 'partial',
    );
  } catch {
    return [];
  }
}

export async function startWorkspaceSelfAudit(
  depth: ScanDepth,
): Promise<{ auditId: string; eventsUrl: string }> {
  const res = await apiFetch('/api/audits/workspace', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ depth }),
  });
  const data = (await res.json()) as {
    auditId?: string;
    audit_id?: string;
    eventsUrl?: string;
    stream_url?: string;
    error?: string;
  };
  const resolvedId = data.audit_id || data.auditId;
  if (!res.ok || !resolvedId) {
    throw new Error(data.error || `Workspace audit failed (HTTP ${res.status}).`);
  }
  return {
    auditId: resolvedId,
    eventsUrl: data.stream_url || data.eventsUrl || `/api/audits/${resolvedId}/events`,
  };
}

export async function dismissFindingApi(params: {
  auditId: string;
  findingId: string;
  reason: string;
}): Promise<{ dismissed: DismissedRuleRecord; report: ServerAuditReport }> {
  const res = await apiFetch(
    `/api/audits/${encodeURIComponent(params.auditId)}/findings/${encodeURIComponent(params.findingId)}/dismiss`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: params.reason }),
    },
  );
  const data = (await res.json()) as {
    ok?: boolean;
    dismissed?: DismissedRuleRecord;
    report?: ServerAuditReport;
    error?: string;
  };
  if (!res.ok || !data.report || !data.dismissed) {
    throw new Error(data.error || `Failed to dismiss finding (HTTP ${res.status}).`);
  }
  return { dismissed: data.dismissed, report: data.report };
}

export async function fetchDismissedRules(repoId?: string): Promise<DismissedRuleRecord[]> {
  const qs = repoId ? `?repoId=${encodeURIComponent(repoId)}` : '';
  const res = await apiFetch(`/api/dismissed-rules${qs}`);
  if (!res.ok) return [];
  const data = (await res.json()) as { rules?: DismissedRuleRecord[] };
  return data.rules ?? [];
}

export async function deleteDismissedRuleApi(ruleId: string): Promise<boolean> {
  const res = await apiFetch(`/api/dismissed-rules/${encodeURIComponent(ruleId)}`, {
    method: 'DELETE',
  });
  return res.ok;
}

export async function startServerAuditJson(body: {
  repoUrl?: string;
  gitRef?: string;
  baseSha?: string;
  url?: string;
  stagingUrl?: string;
  ownershipToken?: string;
  depth: ScanDepth;
  mode?: 'diff' | 'full' | 'url' | 'archive';
  sourceLabel?: string;
}): Promise<{ auditId: string; eventsUrl: string; cacheHit?: boolean; report?: ServerAuditReport }> {
  const idemKey = `idem-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const res = await apiFetch('/api/audits', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': idemKey,
    },
    body: JSON.stringify(body),
  });
  const data = (await res.json()) as {
    auditId?: string;
    audit_id?: string;
    eventsUrl?: string;
    stream_url?: string;
    cache_hit?: boolean;
    report?: ServerAuditReport;
    error?: string;
  };
  const resolvedId = data.audit_id || data.auditId;
  if (!res.ok || !resolvedId) {
    throw new Error(data.error || `Audit failed to start (HTTP ${res.status}).`);
  }
  return {
    auditId: resolvedId,
    eventsUrl: data.stream_url || data.eventsUrl || `/api/audits/${resolvedId}/events`,
    cacheHit: data.cache_hit,
    report: data.report,
  };
}

export async function startServerAuditUpload(params: {
  zipFile?: File;
  files?: File[];
  relativePaths?: string[];
  depth: ScanDepth;
  sourceLabel?: string;
}): Promise<{ auditId: string; eventsUrl: string }> {
  const form = new FormData();
  form.append('depth', params.depth);
  if (params.sourceLabel) form.append('sourceLabel', params.sourceLabel);

  if (params.zipFile) {
    form.append('zipUpload', params.zipFile, params.zipFile.name);
  } else if (params.files && params.files.length > 0) {
    params.files.forEach((f, idx) => {
      form.append('files', f, f.name);
      form.append('relativePaths', params.relativePaths?.[idx] || f.name);
    });
  }

  const idemKey = `idem-up-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const res = await apiFetch('/api/audits', {
    method: 'POST',
    headers: { 'Idempotency-Key': idemKey },
    body: form,
  });
  const data = (await res.json()) as {
    auditId?: string;
    audit_id?: string;
    eventsUrl?: string;
    stream_url?: string;
    error?: string;
  };
  const resolvedId = data.audit_id || data.auditId;
  if (!res.ok || !resolvedId) {
    throw new Error(data.error || `Upload audit failed to start (HTTP ${res.status}).`);
  }
  return {
    auditId: resolvedId,
    eventsUrl: data.stream_url || data.eventsUrl || `/api/audits/${resolvedId}/events`,
  };
}

export async function startServerRescan(
  auditId: string,
  depth: ScanDepth,
): Promise<{ auditId: string; eventsUrl: string }> {
  const res = await apiFetch(`/api/audits/${encodeURIComponent(auditId)}/rescan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ depth }),
  });
  const data = (await res.json()) as {
    auditId?: string;
    audit_id?: string;
    eventsUrl?: string;
    stream_url?: string;
    error?: string;
  };
  const resolvedId = data.audit_id || data.auditId;
  if (!res.ok || !resolvedId) {
    throw new Error(data.error || `Re-scan failed (HTTP ${res.status}).`);
  }
  return {
    auditId: resolvedId,
    eventsUrl: data.stream_url || data.eventsUrl || `/api/audits/${resolvedId}/events`,
  };
}

export function streamAuditEvents(
  eventsUrl: string,
  onEvent: (event: AuditStreamEvent) => void,
): Promise<ServerAuditReport> {
  return new Promise((resolve, reject) => {
    const es = new EventSource(eventsUrl, { withCredentials: true });
    let settled = false;

    es.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data) as AuditStreamEvent;
        onEvent(parsed);
        if (parsed.type === 'complete' && parsed.report && !settled) {
          settled = true;
          es.close();
          resolve(parsed.report);
        } else if (parsed.type === 'error' && !settled) {
          settled = true;
          es.close();
          reject(new Error(parsed.error || 'Audit failed on server.'));
        }
      } catch {
        // ignore heartbeat comment
      }
    };

    es.onerror = () => {
      if (settled) return;
      settled = true;
      es.close();
      reject(new Error('Lost SSE stream connection to auditing engine.'));
    };
  });
}

export interface LiveAnalyzeRequest {
  kind: 'github' | 'url' | 'files' | 'folder' | 'snippet';
  repoUrl?: string;
  gitRef?: string;
  selectedPaths?: string[];
  url?: string;
  ownershipToken?: string;
  sourceLabel?: string;
  depth: ScanDepth;
  targetTool?: 'cursor' | 'lovable' | 'bolt' | 'replit';
  fileTree?: string[];
  files?: Array<{ path: string; content: string }>;
}

export async function streamLiveAnalyze(
  payload: LiveAnalyzeRequest,
  onEvent: (event: AuditStreamEvent) => void,
): Promise<ServerAuditReport> {
  const res = await apiFetch('/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    let message = `Live analysis failed (HTTP ${res.status}).`;
    try {
      const errJson = (await res.json()) as { error?: string };
      if (errJson.error) message = errJson.error;
    } catch {
      // ignore non-json error body
    }
    throw new Error(message);
  }

  if (!res.body) {
    throw new Error('Streaming response body unavailable.');
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalReport: ServerAuditReport | null = null;

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    let sepIdx: number;
    while ((sepIdx = buffer.indexOf('\n\n')) !== -1) {
      const rawBlock = buffer.slice(0, sepIdx);
      buffer = buffer.slice(sepIdx + 2);
      const dataLine = rawBlock
        .split('\n')
        .find((line) => line.startsWith('data:'));
      if (!dataLine) continue;
      const jsonText = dataLine.slice(5).trim();
      if (!jsonText) continue;

      let parsed: AuditStreamEvent;
      try {
        parsed = JSON.parse(jsonText) as AuditStreamEvent;
      } catch {
        continue;
      }
      onEvent(parsed);
      if (parsed.type === 'complete' && parsed.report) {
        finalReport = parsed.report;
      } else if (parsed.type === 'error') {
        throw new Error(parsed.error || 'Analysis failed on server.');
      }
    }
  }

  if (!finalReport) {
    throw new Error('Stream ended before analysis report was received.');
  }
  return finalReport;
}

export async function askLiveChat(params: {
  auditId?: string | null;
  question: string;
  history?: Array<{ role: 'user' | 'assistant'; content: string }>;
  report?: ScanSummary | null;
}): Promise<{
  answer: string;
  citations: ChatCitation[];
  grounded: boolean;
  unseenFilesRefused: string[];
  llmStatus?: 'live' | 'fallback_no_key' | 'fallback_error';
  model?: string | null;
  provider?: string | null;
}> {
  const res = await apiFetch('/api/chat', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': `chat-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`,
    },
    body: JSON.stringify({
      auditId: params.auditId ?? undefined,
      question: params.question,
      history: params.history,
      report: params.report ?? undefined,
    }),
  });
  if (res.status === 402) {
    const payload = (await res.json().catch(() => ({}))) as { error?: string; upgradeUrl?: string };
    const err = new Error(payload.error || 'Insufficient AI chat credits.') as Error & {
      statusCode?: number;
      code?: string;
      upgradeUrl?: string;
    };
    err.statusCode = 402;
    err.code = 'INSUFFICIENT_CREDITS';
    err.upgradeUrl = payload.upgradeUrl || '/billing';
    throw err;
  }
  if (!res.ok) {
    const payload = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(payload.error || `Live chat returned HTTP ${res.status}`);
  }
  return (await res.json()) as {
    answer: string;
    citations: ChatCitation[];
    grounded: boolean;
    unseenFilesRefused: string[];
    llmStatus?: 'live' | 'fallback_no_key' | 'fallback_error';
    model?: string | null;
    provider?: string | null;
  };
}

export interface WalletApiSummary {
  plan: 'free' | 'launch_pass' | 'pro_monthly';
  scansAvailable: number;
  fixUnlocksAvailable: number;
  chatsAvailable: number;
  aiBudgetPaiseAvailable?: number;
  subscriptionStatus: 'none' | 'active' | 'pending' | 'halted' | 'cancelled';
  currentPeriodEnd: string | null;
  isAdmin?: boolean;
  dbConfigured?: boolean;
  billingProvider?: 'dodo' | 'razorpay' | 'none';
  dodoConfigured?: boolean;
}

export async function fetchWalletSummary(): Promise<WalletApiSummary | null> {
  try {
    const res = await apiFetch('/api/billing/wallet');
    if (!res.ok) return null;
    return (await res.json()) as WalletApiSummary;
  } catch {
    return null;
  }
}

export async function createRazorpayOrder(planKey: 'launch_pass' | 'topup_pack'): Promise<{
  orderId: string;
  amountPaise: number;
  currency: 'INR';
  keyId: string;
  planKey: 'launch_pass' | 'topup_pack';
  planName: string;
}> {
  const res = await apiFetch('/api/billing/create-order', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ planKey }),
  });
  const data = (await res.json()) as {
    orderId?: string;
    amountPaise?: number;
    currency?: 'INR';
    keyId?: string;
    planKey?: 'launch_pass' | 'topup_pack';
    planName?: string;
    error?: string;
  };
  if (!res.ok || !data.orderId) {
    throw new Error(data.error || `Unable to create Razorpay order (HTTP ${res.status}).`);
  }
  return {
    orderId: data.orderId,
    amountPaise: data.amountPaise ?? 0,
    currency: 'INR',
    keyId: data.keyId ?? '',
    planKey: data.planKey ?? planKey,
    planName: data.planName ?? planKey,
  };
}

export async function createRazorpaySubscription(): Promise<{
  subscriptionId: string;
  keyId: string;
  planKey: 'pro_monthly';
  planName: string;
  amountPaise: number;
}> {
  const res = await apiFetch('/api/billing/create-subscription', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ planKey: 'pro_monthly' }),
  });
  const data = (await res.json()) as {
    subscriptionId?: string;
    keyId?: string;
    planKey?: 'pro_monthly';
    planName?: string;
    amountPaise?: number;
    error?: string;
  };
  if (!res.ok || !data.subscriptionId) {
    throw new Error(data.error || `Unable to create Razorpay subscription (HTTP ${res.status}).`);
  }
  return {
    subscriptionId: data.subscriptionId,
    keyId: data.keyId ?? '',
    planKey: 'pro_monthly',
    planName: data.planName ?? 'Pro Monthly',
    amountPaise: data.amountPaise ?? 110_000,
  };
}

export async function createDodoCheckout(params: {
  planKey: 'launch_pass' | 'pro_monthly' | 'topup_pack';
  returnUrl?: string;
}): Promise<{
  provider: 'dodo';
  sessionId: string;
  checkoutUrl: string;
  planKey: 'launch_pass' | 'pro_monthly' | 'topup_pack';
  planName: string;
  amountPaise: number;
  currency: 'INR';
  scansGranted: number;
}> {
  const res = await apiFetch('/api/billing/create-checkout', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  const data = (await res.json().catch(() => ({}))) as {
    provider?: 'dodo';
    sessionId?: string;
    checkoutUrl?: string;
    planKey?: 'launch_pass' | 'pro_monthly' | 'topup_pack';
    planName?: string;
    amountPaise?: number;
    currency?: 'INR';
    scansGranted?: number;
    error?: string;
  };
  if (!res.ok || !data.checkoutUrl || !data.sessionId) {
    throw new Error(data.error || `Unable to start Dodo Payments checkout (HTTP ${res.status}).`);
  }
  return {
    provider: 'dodo',
    sessionId: data.sessionId,
    checkoutUrl: data.checkoutUrl,
    planKey: data.planKey ?? params.planKey,
    planName: data.planName ?? 'Pro Monthly',
    amountPaise: data.amountPaise ?? 110_000,
    currency: 'INR',
    scansGranted: data.scansGranted ?? 50,
  };
}

export interface AdminMarginsApiData {
  totalRevenuePaise: number;
  totalRefundedPaise: number;
  netRevenuePaise: number;
  totalAiSpendPaise: number;
  netGrossMarginPaise: number;
  grossMarginPercent: number;
  prepayTracker: {
    estimatedPrepayPaiseRemaining: number;
    lowBalanceAlertThresholdPaise: number;
    lastAlertSentAt: string | null;
    updatedAt: string;
  };
  perModelBreakdown: Array<{
    modelName: string;
    featureTag: string;
    calls: number;
    inputTokens: number;
    cachedInputTokens: number;
    outputTokens: number;
    costPaise: number;
  }>;
  recentLedger: Array<{
    id: string;
    userId: string;
    creditType: string;
    delta: number;
    balanceAfter: number;
    reason: string;
    referenceId: string | null;
    createdAt: string;
  }>;
  recentReservations: Array<{
    id: string;
    userId: string;
    auditId: string | null;
    creditType: string;
    creditsHeld: number;
    budgetPaiseHeld: number;
    actualCostPaise: number | null;
    status: string;
    expiresAt: string;
    createdAt: string;
    closedAt: string | null;
  }>;
  todayIst: {
    istDate: string;
    revenuePaise: number;
    aiCostPaise: number;
    netMarginPaise: number;
    grossMarginPercent: number;
  };
}

export async function fetchAdminMargins(): Promise<AdminMarginsApiData> {
  const res = await apiFetch('/api/admin/margins');
  const data = (await res.json()) as AdminMarginsApiData & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Admin margins unavailable (HTTP ${res.status}).`);
  }
  return data;
}

export async function recordManualPrepayTopUp(params: {
  newRemainingPaise?: number;
  addPaise?: number;
  lowBalanceThresholdPaise?: number;
}): Promise<void> {
  const res = await apiFetch('/api/admin/prepay-topup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(data.error || `Prepay top-up failed (HTTP ${res.status}).`);
  }
}

export async function trackUserActivity(params: {
  eventType:
    | 'guest_continue'
    | 'login_google'
    | 'login_email'
    | 'signup_email'
    | 'logout'
    | 'report_viewed'
    | 'fix_prompt_copied';
  sourceKind?: string;
  targetLabel?: string;
  metadata?: Record<string, unknown>;
}): Promise<void> {
  try {
    await apiFetch('/api/activity', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
  } catch {
    // Non-blocking telemetry
  }
}

export interface GitHubConnectedAccountInfo {
  githubUserId: string;
  login: string;
  name: string | null;
  avatarUrl: string | null;
  scope: string;
  connectedAt: string;
}

export interface GitHubStatusResponse {
  configured: boolean;
  connected: boolean;
  account: GitHubConnectedAccountInfo | null;
  callbackUrl: string;
  appInstallUrl: string | null;
}

export interface GitHubRepoSummary {
  id: number;
  name: string;
  fullName: string;
  owner: string;
  private: boolean;
  defaultBranch: string;
  language: string | null;
  description: string | null;
  updatedAt: string;
  htmlUrl: string;
}

export interface GitHubRepoTreeFile {
  path: string;
  folder: string;
  size: number;
}

export interface GitHubRepoTreeResponse {
  owner: string;
  repo: string;
  branch: string;
  commitSha: string;
  truncated: boolean;
  files: GitHubRepoTreeFile[];
}

export async function fetchGitHubConnectionStatus(): Promise<GitHubStatusResponse | null> {
  try {
    const res = await apiFetch('/api/github/status');
    if (!res.ok) return null;
    return (await res.json()) as GitHubStatusResponse;
  } catch {
    return null;
  }
}

export async function disconnectGitHubAccount(): Promise<boolean> {
  try {
    const res = await apiFetch('/api/github/disconnect', { method: 'POST' });
    return res.ok;
  } catch {
    return false;
  }
}

export async function fetchConnectedGitHubRepos(): Promise<{
  account: GitHubConnectedAccountInfo;
  repos: GitHubRepoSummary[];
}> {
  const res = await apiFetch('/api/github/repos');
  const data = (await res.json().catch(() => ({}))) as {
    account?: GitHubConnectedAccountInfo;
    repos?: GitHubRepoSummary[];
    error?: string;
  };
  if (!res.ok || !data.repos || !data.account) {
    throw new Error(data.error || `Unable to load GitHub repositories (HTTP ${res.status}).`);
  }
  return { account: data.account, repos: data.repos };
}

export async function fetchConnectedGitHubRepoTree(params: {
  owner: string;
  repo: string;
  branch?: string;
}): Promise<GitHubRepoTreeResponse> {
  const qs = params.branch ? `?branch=${encodeURIComponent(params.branch)}` : '';
  const res = await apiFetch(
    `/api/github/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/tree${qs}`,
  );
  const data = (await res.json().catch(() => ({}))) as GitHubRepoTreeResponse & { error?: string };
  if (!res.ok || !Array.isArray(data.files)) {
    throw new Error(data.error || `Unable to load repository files (HTTP ${res.status}).`);
  }
  return data;
}

export async function askGroundedChat(
  auditId: string,
  question: string,
): Promise<{
  answer: string;
  citations: ChatCitation[];
  grounded: boolean;
  unseenFilesRefused: string[];
}> {
  const res = await apiFetch(`/api/audits/${encodeURIComponent(auditId)}/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ question }),
  });
  if (!res.ok) {
    throw new Error(`Grounded chat returned HTTP ${res.status}`);
  }
  return (await res.json()) as {
    answer: string;
    citations: ChatCitation[];
    grounded: boolean;
    unseenFilesRefused: string[];
  };
}

export async function runVerifyLoop(params: {
  auditId?: string | null;
  repoUrl?: string;
  gitRef?: string;
  selectedPaths?: string[];
  sourceLabel?: string;
  files?: Array<{ path: string; content: string }>;
  maxIterations?: number;
}): Promise<VerificationLoopReport> {
  const res = await apiFetch('/api/verify-loop', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  const data = (await res.json().catch(() => ({}))) as VerificationLoopReport & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Verification loop failed (HTTP ${res.status}).`);
  }
  return data;
}
