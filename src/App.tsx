import { useEffect, useRef, useState, type DragEvent } from 'react';
import JSZip from 'jszip';
import { FolderUp } from 'lucide-react';
import { useTheme } from './lib/theme';
import {
  identifyAnalyticsUser,
  resetAnalyticsUser,
  trackPageView,
} from './lib/analytics';
import {
  askLiveChat,
  checkEngineHealth,
  clearServerSession,
  disconnectGitHubAccount,
  dismissFindingApi,
  fetchConnectedGitHubRepos,
  fetchGitHubConnectionStatus,
  fetchPersistedAudits,
  fetchWalletSummary,
  mapReportToScanSummary,
  runVerifyLoop,
  startServerAuditUpload,
  startServerRescan,
  startWorkspaceSelfAudit,
  streamAuditEvents,
  streamLiveAnalyze,
  trackUserActivity,
  type AuditStreamEvent,
  type GitHubRepoSummary,
  type GitHubStatusResponse,
  type WalletApiSummary,
} from './lib/apiClient';
import { buildFollowUpReply, buildScanAssistantMessage } from './lib/assistant';
import { authClient, getDisplayUser, signOutBetterAuth } from './lib/authClient';
import { fetchPublicGitHubFiles, parseGitHubUrl } from './lib/github';
import {
  MAX_FILE_BYTES,
  MAX_SCAN_FILES,
  scanFiles,
  scanWebUrl,
  shouldScanFile,
} from './lib/scanner';
import type {
  ChatMessage,
  ScanDepth,
  ScanSession,
  ScannableFile,
  SecurityFinding,
  VerificationLoopReport,
  WorkspaceMode,
} from './types/audit';
import { AdminMarginsView } from './components/AdminMarginsView';
import { BillingView } from './components/BillingView';
import {
  ChatThread,
  type ActiveStatus,
  type UploadProgress,
} from './components/ChatThread';
import { Composer, type AttachedPreview } from './components/Composer';
import { EmptyState } from './components/EmptyState';
import { GitHubConnectModal } from './components/GitHubConnectModal';
import { LoginPage } from './components/LoginPage';
import { RankedReportView } from './components/RankedReportView';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { WorkspaceModals, type ModalKind, type RepoSubmitPayload, type UrlSubmitPayload } from './components/WorkspaceModals';

const STORAGE_KEY = 'codecherry_sessions_v1';

function loadSessions(): ScanSession[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as ScanSession[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function wait(ms: number) {
  await new Promise((r) => setTimeout(r, ms));
}

async function readDroppedEntries(
  items: DataTransferItemList,
): Promise<{ files: ScannableFile[]; rootLabel: string; kind: 'folder' | 'files' }> {
  const collected: ScannableFile[] = [];
  let rootLabel = 'Dropped files';
  let sawDir = false;

  async function walkEntry(entry: FileSystemEntry, prefix = ''): Promise<void> {
    if (collected.length >= MAX_SCAN_FILES) return;
    if (entry.isFile) {
      const fileEntry = entry as FileSystemFileEntry;
      const fullPath = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (!shouldScanFile(fullPath)) return;
      const file = await new Promise<File | null>((resolve) => {
        fileEntry.file(resolve, () => resolve(null));
      });
      if (!file || file.size > MAX_FILE_BYTES) return;
      const content = await file.text();
      collected.push({ path: fullPath, content });
    } else if (entry.isDirectory) {
      sawDir = true;
      const dirEntry = entry as FileSystemDirectoryEntry;
      if (!prefix) rootLabel = entry.name;
      if (/^(node_modules|\.git|dist|build|\.next|coverage|vendor)$/.test(entry.name)) {
        return;
      }
      const reader = dirEntry.createReader();
      let batch: FileSystemEntry[] = [];
      do {
        batch = await new Promise<FileSystemEntry[]>((resolve) => {
          reader.readEntries(resolve, () => resolve([]));
        });
        for (const child of batch) {
          await walkEntry(child, prefix ? `${prefix}/${entry.name}` : entry.name);
        }
      } while (batch.length > 0 && collected.length < MAX_SCAN_FILES);
    }
  }

  const entries: FileSystemEntry[] = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const entry = item.webkitGetAsEntry?.();
    if (entry) entries.push(entry);
  }

  for (const entry of entries) {
    await walkEntry(entry, '');
  }

  if (!sawDir && collected.length === 1) {
    rootLabel = collected[0].path;
  } else if (!sawDir && collected.length > 1) {
    rootLabel = `${collected.length} files`;
  }

  return { files: collected, rootLabel, kind: sawDir ? 'folder' : 'files' };
}

function extractOAuthCallbackError(): string | null {
  if (typeof window === 'undefined') return null;
  const searchParams = new URLSearchParams(window.location.search);
  const hashRaw = window.location.hash.startsWith('#')
    ? window.location.hash.slice(1)
    : window.location.hash;
  const hashParams = new URLSearchParams(hashRaw);

  const errDesc =
    searchParams.get('error_description') ||
    hashParams.get('error_description') ||
    searchParams.get('error') ||
    hashParams.get('error');

  if (errDesc) {
    const cleanUrl = window.location.pathname;
    window.history.replaceState({}, document.title, cleanUrl);
    return errDesc.replace(/\+/g, ' ');
  }
  return null;
}

function extractGitHubCallbackParams(): {
  connected: boolean;
  error: string | null;
} {
  if (typeof window === 'undefined') return { connected: false, error: null };
  const sp = new URLSearchParams(window.location.search);
  const ghFlag = sp.get('github');
  const ghErr = sp.get('github_error');
  if (ghFlag || ghErr) {
    sp.delete('github');
    sp.delete('github_error');
    const rest = sp.toString();
    const cleanUrl = `${window.location.pathname}${rest ? `?${rest}` : ''}${window.location.hash}`;
    window.history.replaceState({}, document.title, cleanUrl);
    return {
      connected: ghFlag === 'connected',
      error: ghErr ? ghErr.replace(/\+/g, ' ') : null,
    };
  }
  return { connected: false, error: null };
}

export function App() {
  const { theme, toggleTheme } = useTheme();
  const { data: betterAuthSession, isPending: authLoading } = authClient.useSession();
  const authUser = betterAuthSession?.user ?? null;
  const [loginDismissed, setLoginDismissed] = useState(false);
  const [oauthError] = useState<string | null>(extractOAuthCallbackError);
  const [githubCallback] = useState(extractGitHubCallbackParams);

  const [sessions, setSessions] = useState<ScanSession[]>(loadSessions);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [mode, setMode] = useState<WorkspaceMode>('chat');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(
    () => typeof window !== 'undefined' && window.innerWidth < 820,
  );
  const [depth, setDepth] = useState<ScanDepth>('deep');
  const [inputValue, setInputValue] = useState('');
  const [status, setStatus] = useState<ActiveStatus | null>(null);
  const [uploadProgress, setUploadProgress] = useState<UploadProgress | null>(null);
  const [engineOnline, setEngineOnline] = useState(false);
  const [rescanning, setRescanning] = useState(false);
  const [verifyingLoop, setVerifyingLoop] = useState(false);
  const [verifyLoopsBySession, setVerifyLoopsBySession] = useState<
    Record<string, VerificationLoopReport>
  >({});
  const [verifyLoopErrorsBySession, setVerifyLoopErrorsBySession] = useState<
    Record<string, string>
  >({});
  const scanSourcesRef = useRef<
    Record<
      string,
      {
        files?: Array<{ path: string; content: string }>;
        repoUrl?: string;
        gitRef?: string;
        selectedPaths?: string[];
        sourceLabel?: string;
      }
    >
  >({});
  const [activeModal, setActiveModal] = useState<ModalKind>(null);
  const [githubStatus, setGithubStatus] = useState<GitHubStatusResponse | null>(null);
  const [githubStatusLoading, setGithubStatusLoading] = useState(false);
  const [githubRepos, setGithubRepos] = useState<GitHubRepoSummary[]>([]);
  const [githubReposLoading, setGithubReposLoading] = useState(false);
  const [githubReposError, setGithubReposError] = useState<string | null>(null);
  const [githubOAuthError] = useState<string | null>(githubCallback.error);
  const [githubInitialRepo, setGithubInitialRepo] = useState<GitHubRepoSummary | null>(null);
  const githubCallbackHandledRef = useRef(false);
  const [isDragging, setIsDragging] = useState(false);
  const [wallet, setWallet] = useState<WalletApiSummary | null>(null);
  const [billingNotice, setBillingNotice] = useState<string | null>(null);
  const [routeView, setRouteView] = useState<'workspace' | 'pricing' | 'billing' | 'admin_margins'>(() => {
    if (typeof window === 'undefined') return 'workspace';
    const p = window.location.pathname.replace(/\/+$/, '');
    if (p === '/pricing') return 'pricing';
    if (p === '/billing') return 'billing';
    if (p === '/admin/margins') return 'admin_margins';
    return 'workspace';
  });

  function navigateRoute(next: 'workspace' | 'pricing' | 'billing' | 'admin_margins', notice?: string | null) {
    setRouteView(next);
    if (notice !== undefined) setBillingNotice(notice);
    if (typeof window !== 'undefined') {
      const targetPath =
        next === 'pricing'
          ? '/pricing'
          : next === 'billing'
            ? '/billing'
            : next === 'admin_margins'
              ? '/admin/margins'
              : '/';
      if (window.location.pathname !== targetPath) {
        window.history.pushState({}, '', targetPath);
      }
    }
  }

  useEffect(() => {
    const onPopState = () => {
      const p = window.location.pathname.replace(/\/+$/, '');
      if (p === '/pricing') setRouteView('pricing');
      else if (p === '/billing') setRouteView('billing');
      else if (p === '/admin/margins') setRouteView('admin_margins');
      else setRouteView('workspace');
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    trackPageView(routeView);
  }, [routeView]);

  useEffect(() => {
    if (authUser?.id) {
      identifyAnalyticsUser({
        id: authUser.id,
        email: authUser.email,
        name: authUser.name || null,
      });
    }
  }, [authUser]);

  const showLoginScreen = !authUser && !loginDismissed && routeView !== 'pricing';

  async function refreshGitHubReposList() {
    setGithubReposLoading(true);
    setGithubReposError(null);
    try {
      const data = await fetchConnectedGitHubRepos();
      setGithubRepos(data.repos);
      setGithubStatus((prev) =>
        prev ? { ...prev, connected: true, account: data.account } : prev,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to fetch repositories.';
      setGithubReposError(msg);
      if (/expired|not connected/i.test(msg)) {
        setGithubRepos([]);
        setGithubStatus((prev) => (prev ? { ...prev, connected: false, account: null } : prev));
      }
    } finally {
      setGithubReposLoading(false);
    }
  }

  async function refreshGitHubConnectionState(openPickerIfConnected = false) {
    setGithubStatusLoading(true);
    try {
      const statusRes = await fetchGitHubConnectionStatus();
      setGithubStatus(statusRes);
      if (statusRes?.connected) {
        await refreshGitHubReposList();
        if (openPickerIfConnected) {
          setGithubInitialRepo(null);
          setActiveModal('repo');
        }
      } else {
        setGithubRepos([]);
        if (openPickerIfConnected) {
          setActiveModal('repo');
        }
      }
    } finally {
      setGithubStatusLoading(false);
    }
  }

  async function handleDisconnectGitHub() {
    await disconnectGitHubAccount();
    setGithubRepos([]);
    setGithubReposError(null);
    setGithubInitialRepo(null);
    setGithubStatus((prev) => (prev ? { ...prev, connected: false, account: null } : null));
  }

  useEffect(() => {
    if (showLoginScreen) return;
    const shouldAutoOpen =
      !githubCallbackHandledRef.current && (githubCallback.connected || Boolean(githubCallback.error));
    if (shouldAutoOpen) {
      githubCallbackHandledRef.current = true;
    }
    void refreshGitHubConnectionState(shouldAutoOpen);
    void fetchWalletSummary().then((w) => {
      if (w) setWallet(w);
    });
    void checkEngineHealth().then(async (h) => {
      const online = Boolean(h?.ok);
      setEngineOnline(online);
      if (online) {
        const persisted = await fetchPersistedAudits();
        if (persisted.length > 0) {
          setSessions((prev) => {
            const byAuditId = new Set(prev.map((p) => p.auditId || p.scan?.auditId));
            const hydrated: ScanSession[] = persisted
              .filter((rep) => !byAuditId.has(rep.id))
              .slice(0, 15)
              .map((rep) => {
                const summary = mapReportToScanSummary(rep);
                return {
                  id: `session-${rep.id}`,
                  auditId: rep.id,
                  title: rep.sourceLabel,
                  sourceKind: summary.sourceKind,
                  sourceLabel: rep.sourceLabel,
                  updatedAt: rep.updatedAt,
                  scan: summary,
                  messages: [buildScanAssistantMessage(summary)],
                };
              });
            return [...prev, ...hydrated].slice(0, 20);
          });
        }
      }
    });
  }, [showLoginScreen, authUser?.id]);

  const [pendingFiles, setPendingFiles] = useState<ScannableFile[]>([]);
  const [attachedPreview, setAttachedPreview] = useState<AttachedPreview | null>(
    null,
  );

  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const filesInputRef = useRef<HTMLInputElement | null>(null);
  const dragCounter = useRef(0);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(sessions.slice(0, 20)));
    } catch {
      // Ignore quota errors
    }
  }, [sessions]);

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 820px)');
    const onChange = (event: MediaQueryListEvent) => {
      if (event.matches) setSidebarCollapsed(true);
    };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const activeSession =
    sessions.find((s) => s.id === activeSessionId) ?? null;

  function upsertSession(next: ScanSession) {
    setSessions((prev) => [next, ...prev.filter((s) => s.id !== next.id)]);
    setActiveSessionId(next.id);
    setMode('chat');
  }

  function appendMessages(
    sessionId: string,
    additions: ChatMessage[],
    updatedScan?: ScanSession['scan'],
  ) {
    setSessions((prev) =>
      prev.map((s) =>
        s.id === sessionId
          ? {
              ...s,
              updatedAt: new Date().toISOString(),
              scan: updatedScan !== undefined ? updatedScan : s.scan,
              messages: [...s.messages, ...additions],
            }
          : s,
      ),
    );
  }

  function handleNewScan() {
    setActiveSessionId(null);
    setInputValue('');
    setPendingFiles([]);
    setAttachedPreview(null);
    setMode('chat');
    if (window.innerWidth < 820) setSidebarCollapsed(true);
  }

  async function handleAuditWorkspace() {
    if (window.innerWidth < 820) setSidebarCollapsed(true);
    const startedAt = Date.now();
    const now = new Date(startedAt).toISOString();
    const sessionId = `session-ws-${startedAt}`;
    const userMsg: ChatMessage = {
      id: `m-ws-u-${startedAt}`,
      role: 'user',
      createdAt: now,
      content: 'Run a live database-backed audit on this project workspace (AST dependency graph, Blast Radius, AI Slop, Mermaid architecture & fix prompts).',
      attachment: {
        kind: 'workspace',
        label: 'Live Workspace',
        detail: 'src/ + server/ + supabase/',
      },
    };

    upsertSession({
      id: sessionId,
      title: 'Live Workspace Audit',
      sourceKind: 'workspace',
      sourceLabel: 'Live Workspace',
      updatedAt: now,
      scan: null,
      messages: [userMsg],
    });

    try {
      setStatus({ variant: 'reading', label: 'Starting live workspace audit...', startedAt });
      const { eventsUrl } = await startWorkspaceSelfAudit(depth);
      const report = await streamAuditEvents(eventsUrl, (ev) =>
        applyStreamEvent(ev, startedAt, 'Auditing live workspace'),
      );
      setEngineOnline(true);
      const summary = mapReportToScanSummary(report, 'workspace');
      const aiMsg = buildScanAssistantMessage(summary);
      appendMessages(sessionId, [aiMsg], summary);
    } catch (err) {
      appendMessages(sessionId, [
        {
          id: `m-ws-err-${Date.now()}`,
          role: 'assistant',
          createdAt: new Date().toISOString(),
          content: `Live workspace audit failed: ${err instanceof Error ? err.message : 'Ensure backend engine is running.'}`,
        },
      ]);
    } finally {
      setUploadProgress(null);
      setStatus(null);
    }
  }

  async function handleDismissFinding(
    auditId: string | undefined,
    finding: SecurityFinding,
    reason: string,
  ) {
    if (!activeSession || !auditId) return;
    try {
      const { report } = await dismissFindingApi({
        auditId,
        findingId: finding.id,
        reason,
      });
      const updatedSummary = mapReportToScanSummary(report, activeSession.sourceKind);
      setSessions((prev) =>
        prev.map((s) => {
          if (s.id !== activeSession.id) return s;
          return {
            ...s,
            updatedAt: new Date().toISOString(),
            scan: updatedSummary,
            messages: s.messages.map((m) =>
              m.scan?.auditId === auditId ? { ...m, scan: updatedSummary } : m,
            ),
          };
        }),
      );
    } catch (err) {
      appendMessages(activeSession.id, [
        {
          id: `m-dsm-err-${Date.now()}`,
          role: 'assistant',
          createdAt: new Date().toISOString(),
          content: `Couldn't save Team Memory rule: ${err instanceof Error ? err.message : 'error'}`,
        },
      ]);
    }
  }

  async function runFilesScan(
    files: ScannableFile[],
    label: string,
    kind: 'folder' | 'files' | 'snippet',
    userPromptText?: string,
    existingSessionId?: string,
  ) {
    const startedAt = Date.now();
    const sessionId = existingSessionId ?? `session-${startedAt}`;
    if (!existingSessionId) {
      const userMsg: ChatMessage = {
        id: `m-u-${startedAt}`,
        role: 'user',
        createdAt: new Date(startedAt).toISOString(),
        content:
          userPromptText?.trim() ||
          `Scan ${label} and rank every security issue with copy-ready fix prompts.`,
        attachment: {
          kind,
          label,
          detail: `${files.length} file${files.length === 1 ? '' : 's'}`,
        },
      };

      upsertSession({
        id: sessionId,
        title: label,
        sourceKind: kind,
        sourceLabel: label,
        updatedAt: new Date(startedAt).toISOString(),
        scan: null,
        messages: [userMsg],
      });
    }
    scanSourcesRef.current[sessionId] = {
      files: files.slice(0, 100).map((f) => ({ path: f.path, content: f.content })),
      sourceLabel: label,
    };

    // Prefer real backend AI + AST + SAST streaming engine (works on Vercel & local Express)
    try {
      const health = engineOnline ? { ok: true } : await checkEngineHealth();
      if (health?.ok) {
        setEngineOnline(true);
        const fileTree = files.map((f) => f.path).slice(0, 400);
        const prioritized = [...files].sort((a, b) => {
          const boost = (p: string) =>
            /(package\.json|\.sql$|auth|security|stripe|webhook|billing|api\/|server\/|route|middleware)/i.test(p)
              ? 1
              : 0;
          return boost(b.path) - boost(a.path);
        });
        const payloadFiles: Array<{ path: string; content: string }> = [];
        let totalBytes = 0;
        const MAX_BODY_BYTES = 3_200_000;
        for (const f of prioritized) {
          if (payloadFiles.length >= 100) break;
          const bytes = f.content.length;
          if (totalBytes + bytes > MAX_BODY_BYTES && payloadFiles.length > 0) continue;
          payloadFiles.push({ path: f.path, content: f.content });
          totalBytes += bytes;
        }

        const report = await streamLiveAnalyze(
          {
            kind,
            sourceLabel: label,
            depth,
            fileTree,
            files: payloadFiles,
          },
          (ev) => applyStreamEvent(ev, startedAt, `Analyzing ${label}`),
        );
        const summary = mapReportToScanSummary(report, kind);
        appendMessages(sessionId, [buildScanAssistantMessage(summary)], summary);
        setUploadProgress(null);
        setStatus(null);
        return;
      }
    } catch (err) {
      appendMessages(sessionId, [
        {
          id: `m-err-${Date.now()}`,
          role: 'assistant',
          createdAt: new Date().toISOString(),
          content: `Live AI scan failed: ${err instanceof Error ? err.message : 'Server error.'}`,
        },
      ]);
      setUploadProgress(null);
      setStatus(null);
      return;
    }

    setStatus({
      variant: 'reading',
      label: `Reading ${files.length} file${files.length === 1 ? '' : 's'}...`,
      startedAt,
    });
    const sampleStepCount = Math.min(5, files.length);
    for (let i = 0; i < sampleStepCount; i++) {
      const idx = Math.min(
        files.length - 1,
        Math.floor(((i + 1) / sampleStepCount) * (files.length - 1)),
      );
      const processed = Math.max(1, Math.round(((i + 1) / sampleStepCount) * files.length));
      setUploadProgress({
        title: `Reading ${label}`,
        currentFile: files[idx]?.path ?? label,
        processedFiles: processed,
        totalFiles: files.length,
        percent: Math.round(((i + 1) / sampleStepCount) * 44),
        phase: 'reading',
      });
      await wait(115);
    }

    setStatus({ variant: 'analysing', label: 'Checking security rules...', startedAt });
    setUploadProgress({
      title: `Analysing ${label}`,
      currentFile: 'Scanning patterns across all files',
      processedFiles: files.length,
      totalFiles: files.length,
      percent: 72,
      phase: 'analysing',
    });
    const summary = scanFiles(files, kind, label, depth);
    await wait(340);

    setStatus({ variant: 'ranking', label: 'Ranking issues & drafting prompts...', startedAt });
    setUploadProgress({
      title: `Ranking ${label}`,
      currentFile: `${summary.findings.length} finding${summary.findings.length === 1 ? '' : 's'} prepared`,
      processedFiles: files.length,
      totalFiles: files.length,
      percent: 94,
      phase: 'ranking',
    });
    await wait(280);

    setUploadProgress({
      title: 'Scan complete',
      currentFile: `${summary.findings.length} finding${summary.findings.length === 1 ? '' : 's'} ready`,
      processedFiles: files.length,
      totalFiles: files.length,
      percent: 100,
      phase: 'done',
    });
    setStatus({ variant: 'ranking', label: 'Ready', startedAt });
    await wait(200);

    const aiMsg = buildScanAssistantMessage(summary);
    appendMessages(sessionId, [aiMsg], summary);
    setUploadProgress(null);
    setStatus(null);
  }

  function applyStreamEvent(ev: AuditStreamEvent, startedAt: number, fallbackTitle: string) {
    if (ev.type === 'complete' || ev.type === 'error') return;
    const phase: UploadProgress['phase'] =
      ev.stage === 'stage4'
        ? 'ranking'
        : ev.stage === 'stage2' || ev.stage === 'stage3'
          ? 'analysing'
          : 'reading';
    setStatus({
      variant: phase === 'ranking' ? 'ranking' : phase === 'analysing' ? 'analysing' : 'reading',
      label: ev.label || 'Running audit...',
      startedAt,
    });
    setUploadProgress({
      title: fallbackTitle,
      currentFile: ev.currentFile || ev.label || 'Working...',
      processedFiles: ev.filesScanned ?? 0,
      totalFiles: Math.max(ev.totalFiles ?? 0, ev.filesScanned ?? 1),
      percent: ev.percent ?? 10,
      cacheHitRatio: ev.cacheHitRatio,
      phase,
    });
  }

  async function runRescan(auditId: string) {
    if (!activeSession || rescanning) return;
    setRescanning(true);
    const startedAt = Date.now();
    try {
      const { eventsUrl } = await startServerRescan(auditId, depth);
      const report = await streamAuditEvents(eventsUrl, (ev) =>
        applyStreamEvent(ev, startedAt, `Rescanning ${activeSession.title}`),
      );
      const summary = mapReportToScanSummary(report, activeSession.sourceKind);
      const fixed = report.verificationSummary?.verifiedFixedCount ?? 0;
      const persistent = report.verificationSummary?.persistentCount ?? 0;
      const added = report.verificationSummary?.newCount ?? 0;
      const aiMsg: ChatMessage = {
        id: `m-rescan-${Date.now()}`,
        role: 'assistant',
        createdAt: new Date().toISOString(),
        content: `Incremental re-scan complete (**${Math.round(report.cacheHitRatio * 100)}% cache hit**). Verification delta: **${fixed} fixed**, **${persistent} persistent**, **${added} new**.`,
        scan: summary,
      };
      appendMessages(activeSession.id, [aiMsg], summary);
    } catch (err) {
      appendMessages(activeSession.id, [
        {
          id: `m-rescan-err-${Date.now()}`,
          role: 'assistant',
          createdAt: new Date().toISOString(),
          content: `Re-scan failed: ${err instanceof Error ? err.message : 'Server error.'}`,
        },
      ]);
    } finally {
      setUploadProgress(null);
      setStatus(null);
      setRescanning(false);
    }
  }

  async function handleRunVerifyLoop() {
    if (!activeSession?.scan || verifyingLoop) return;
    const sessionId = activeSession.id;
    const scan = activeSession.scan;
    const cachedSource = scanSourcesRef.current[sessionId];
    const fallbackRepoUrl =
      scan.repoId && scan.repoId.startsWith('github.com/')
        ? `https://${scan.repoId}`
        : undefined;

    if (!cachedSource?.files?.length && !cachedSource?.repoUrl && !fallbackRepoUrl && !scan.auditId) {
      setVerifyLoopErrorsBySession((prev) => ({
        ...prev,
        [sessionId]: 'Re-upload this folder or re-scan the repository once to run the live verification loop.',
      }));
      setMode('report');
      return;
    }

    setVerifyingLoop(true);
    setVerifyLoopErrorsBySession((prev) => {
      const next = { ...prev };
      delete next[sessionId];
      return next;
    });

    try {
      const loopResult = await runVerifyLoop({
        auditId: scan.auditId ?? null,
        files: cachedSource?.files,
        repoUrl: cachedSource?.repoUrl ?? fallbackRepoUrl,
        gitRef: cachedSource?.gitRef ?? (scan.commitSha && scan.commitSha !== 'local' ? scan.commitSha : undefined),
        selectedPaths: cachedSource?.selectedPaths,
        sourceLabel: cachedSource?.sourceLabel ?? scan.sourceLabel,
        maxIterations: 3,
      });
      setVerifyLoopsBySession((prev) => ({ ...prev, [sessionId]: loopResult }));
      setMode('report');
    } catch (err) {
      setVerifyLoopErrorsBySession((prev) => ({
        ...prev,
        [sessionId]: err instanceof Error ? err.message : 'Verification loop failed.',
      }));
      setMode('report');
    } finally {
      setVerifyingLoop(false);
    }
  }

  async function runGitHubScan(payload: RepoSubmitPayload | string) {
    const repoUrl = typeof payload === 'string' ? payload : payload.repoUrl;
    const gitRef = typeof payload === 'string' ? undefined : payload.gitRef;
    const baseSha = typeof payload === 'string' ? undefined : payload.baseSha;
    const stagingUrl = typeof payload === 'string' ? undefined : payload.stagingUrl;
    const selectedPaths = typeof payload === 'string' ? undefined : payload.selectedPaths;

    const parsed = parseGitHubUrl(repoUrl);
    if (!parsed) return;

    const label =
      (typeof payload !== 'string' && payload.sourceLabel) || `${parsed.owner}/${parsed.repo}`;
    const hasSelectiveFiles = Boolean(selectedPaths && selectedPaths.length > 0);
    const sessionId = `session-${Date.now()}`;
    const userMsg: ChatMessage = {
      id: `m-u-${Date.now()}`,
      role: 'user',
      createdAt: new Date().toISOString(),
      content: hasSelectiveFiles
        ? `Import and scan ${selectedPaths!.length} selected file${selectedPaths!.length === 1 ? '' : 's'} from ${label}${gitRef ? ` (${gitRef})` : ''}.`
        : `Scan repository ${repoUrl}${gitRef ? ` (${gitRef})` : ''}${baseSha ? ` (diff from ${baseSha})` : ''}${stagingUrl ? ` + staging ${stagingUrl}` : ''}.`,
      attachment: {
        kind: 'github',
        label,
        detail: hasSelectiveFiles ? `${selectedPaths!.length} selected files` : gitRef,
      },
    };

    upsertSession({
      id: sessionId,
      title: label,
      sourceKind: 'github',
      sourceLabel: label,
      updatedAt: new Date().toISOString(),
      scan: null,
      messages: [userMsg],
    });
    scanSourcesRef.current[sessionId] = {
      repoUrl,
      gitRef,
      selectedPaths: hasSelectiveFiles ? selectedPaths : undefined,
      sourceLabel: label,
    };

    const startedAt = Date.now();
    try {
      const health = engineOnline ? { ok: true } : await checkEngineHealth();
      if (health?.ok) {
        setEngineOnline(true);
        const report = await streamLiveAnalyze(
          {
            kind: 'github',
            repoUrl,
            gitRef,
            selectedPaths: hasSelectiveFiles ? selectedPaths : undefined,
            depth,
            sourceLabel: label,
          },
          (ev) => applyStreamEvent(ev, startedAt, `Auditing ${label}`),
        );
        const summary = mapReportToScanSummary(report, 'github');
        const aiMsg = buildScanAssistantMessage(summary);
        appendMessages(sessionId, [aiMsg], summary);
        return;
      }

      setStatus({ variant: 'reading', label: `Fetching ${label}...`, startedAt });
      setUploadProgress({
        title: `Fetching ${label}`,
        currentFile: 'Connecting to GitHub API...',
        processedFiles: 0,
        totalFiles: 1,
        percent: 22,
        phase: 'reading',
      });
      const result = await fetchPublicGitHubFiles(parsed, (msg) =>
        setStatus({
          variant: msg.includes('Scanning') ? 'analysing' : 'reading',
          label: msg,
          startedAt,
        }),
      );
      setStatus({ variant: 'analysing', label: 'Checking security rules...', startedAt });
      setUploadProgress({
        title: `Analysing ${result.label}`,
        currentFile: result.files[result.files.length - 1]?.path ?? result.label,
        processedFiles: result.files.length,
        totalFiles: result.files.length,
        percent: 78,
        phase: 'analysing',
      });
      const summary = scanFiles(result.files, 'github', result.label, depth);
      await wait(260);
      setStatus({ variant: 'ranking', label: 'Ranking issues & drafting prompts...', startedAt });
      setUploadProgress({
        title: 'Scan complete',
        currentFile: `${summary.findings.length} finding${summary.findings.length === 1 ? '' : 's'} ready`,
        processedFiles: result.files.length,
        totalFiles: result.files.length,
        percent: 100,
        phase: 'done',
      });
      await wait(200);
      const aiMsg = buildScanAssistantMessage(summary);
      appendMessages(sessionId, [aiMsg], summary);
    } catch (err) {
      setUploadProgress(null);
      const message =
        err instanceof Error ? err.message : 'Unable to fetch repository.';
      appendMessages(sessionId, [
        {
          id: `m-err-${Date.now()}`,
          role: 'assistant',
          createdAt: new Date().toISOString(),
          content: `Couldn't scan **${label}**: ${message}`,
        },
      ]);
    } finally {
      setUploadProgress(null);
      setStatus(null);
    }
  }

  async function runUrlScan(rawUrlOrPayload: string | UrlSubmitPayload, legacyOptionalCode = '') {
    const rawUrl = typeof rawUrlOrPayload === 'string' ? rawUrlOrPayload : rawUrlOrPayload.webUrl;
    const optionalCode = typeof rawUrlOrPayload === 'string' ? legacyOptionalCode : rawUrlOrPayload.optionalCode;
    const ownershipToken = typeof rawUrlOrPayload === 'string' ? undefined : rawUrlOrPayload.ownershipToken;

    const sessionId = `session-${Date.now()}`;
    const userMsg: ChatMessage = {
      id: `m-u-${Date.now()}`,
      role: 'user',
      createdAt: new Date().toISOString(),
      content: optionalCode
        ? `Check ${rawUrl} and scan the pasted code snippet.`
        : `Run live security posture probe on ${rawUrl}.`,
      attachment: {
        kind: 'url',
        label: rawUrl,
        detail: optionalCode ? 'with pasted code' : undefined,
      },
    };

    upsertSession({
      id: sessionId,
      title: rawUrl.replace(/^https?:\/\//i, '').slice(0, 32),
      sourceKind: 'url',
      sourceLabel: rawUrl,
      updatedAt: new Date().toISOString(),
      scan: null,
      messages: [userMsg],
    });

    const startedAt = Date.now();
    setStatus({ variant: 'analysing', label: `Probing ${rawUrl}...`, startedAt });

    try {
      const health = engineOnline ? { ok: true } : await checkEngineHealth();
      if (health?.ok && !optionalCode) {
        setEngineOnline(true);
        const normalizedUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
        const report = await streamLiveAnalyze(
          {
            kind: 'url',
            url: normalizedUrl,
            ownershipToken,
            depth,
            sourceLabel: normalizedUrl,
          },
          (ev) => applyStreamEvent(ev, startedAt, `Probing ${normalizedUrl}`),
        );
        const summary = mapReportToScanSummary(report, 'url');
        const aiMsg = buildScanAssistantMessage(summary);
        appendMessages(sessionId, [aiMsg], summary);
        return;
      }

      const summary = optionalCode
        ? scanFiles(
            [{ path: 'pasted-source.tsx', content: optionalCode }],
            'url',
            rawUrl,
            depth,
            [
              'Scanned the code you pasted alongside the target URL. Upload your full folder for complete SQL/API coverage.',
            ],
          )
        : scanWebUrl(rawUrl);

      setStatus({ variant: 'ranking', label: 'Ranking issues & drafting prompts...', startedAt });
      await wait(240);
      const aiMsg = buildScanAssistantMessage(summary);
      appendMessages(sessionId, [aiMsg], summary);
    } catch (err) {
      appendMessages(sessionId, [
        {
          id: `m-err-${Date.now()}`,
          role: 'assistant',
          createdAt: new Date().toISOString(),
          content:
            err instanceof Error ? err.message : 'Please enter a valid URL.',
        },
      ]);
    } finally {
      setUploadProgress(null);
      setStatus(null);
    }
  }

  async function handleFileInputChange(
    fileList: FileList | null,
    kind: 'folder' | 'files',
  ) {
    if (!fileList || fileList.length === 0) return;

    // Handle .zip archive upload directly via isolated backend sandbox
    if (fileList.length === 1 && fileList[0].name.toLowerCase().endsWith('.zip')) {
      const zipFile = fileList[0];
      const sessionId = `session-${Date.now()}`;
      upsertSession({
        id: sessionId,
        title: zipFile.name,
        sourceKind: 'archive',
        sourceLabel: zipFile.name,
        updatedAt: new Date().toISOString(),
        scan: null,
        messages: [
          {
            id: `m-u-${Date.now()}`,
            role: 'user',
            createdAt: new Date().toISOString(),
            content: `Extract and audit archive ${zipFile.name} with sandboxed static, AST, and synthesis stages.`,
            attachment: { kind: 'archive', label: zipFile.name },
          },
        ],
      });
      const startedAt = Date.now();
      try {
        // First extract client-side via JSZip and stream through unified live AI engine (/api/analyze)
        const zip = await JSZip.loadAsync(await zipFile.arrayBuffer());
        const extracted: ScannableFile[] = [];
        const entries = Object.values(zip.files).filter((e) => !e.dir);
        for (const entry of entries) {
          if (extracted.length >= 90) break;
          if (!shouldScanFile(entry.name)) continue;
          const content = await entry.async('string');
          if (content.length > MAX_FILE_BYTES || content.includes('\u0000')) continue;
          extracted.push({ path: entry.name.replace(/^\/+/, ''), content });
        }

        if (extracted.length > 0 && (engineOnline || (await checkEngineHealth())?.ok)) {
          setEngineOnline(true);
          await runFilesScan(extracted, zipFile.name, 'folder', undefined, sessionId);
          return;
        }

        const { eventsUrl } = await startServerAuditUpload({
          zipFile,
          depth,
          sourceLabel: zipFile.name,
        });
        const report = await streamAuditEvents(eventsUrl, (ev) =>
          applyStreamEvent(ev, startedAt, `Auditing ${zipFile.name}`),
        );
        const summary = mapReportToScanSummary(report, 'archive');
        appendMessages(sessionId, [buildScanAssistantMessage(summary)], summary);
      } catch (err) {
        appendMessages(sessionId, [
          {
            id: `m-err-${Date.now()}`,
            role: 'assistant',
            createdAt: new Date().toISOString(),
            content: `Archive audit failed: ${err instanceof Error ? err.message : 'Ensure the auditing engine server is running.'}`,
          },
        ]);
      } finally {
        setUploadProgress(null);
        setStatus(null);
      }
      return;
    }

    const files: ScannableFile[] = [];
    const totalCandidates = Math.min(fileList.length, MAX_SCAN_FILES);
    let rootLabel = kind === 'folder' ? 'Uploaded folder' : `${fileList.length} files`;

    const firstFile = fileList[0];
    const firstRel =
      (firstFile as File & { webkitRelativePath?: string }).webkitRelativePath ||
      firstFile.name;
    if (kind === 'folder' && firstRel.includes('/')) {
      rootLabel = firstRel.split('/')[0];
    } else if (kind === 'files' && fileList.length === 1) {
      rootLabel = firstRel;
    }

    const startedAt = Date.now();
    setStatus({ variant: 'reading', label: `Uploading ${rootLabel}...`, startedAt });
    setUploadProgress({
      title: `Uploading ${rootLabel}`,
      currentFile: firstRel,
      processedFiles: 0,
      totalFiles: totalCandidates,
      percent: 6,
      phase: 'reading',
    });

    for (let i = 0; i < fileList.length && files.length < MAX_SCAN_FILES; i++) {
      const file = fileList[i];
      const relPath =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
        file.name;
      if (!shouldScanFile(relPath) || file.size > MAX_FILE_BYTES) continue;
      const content = await file.text();
      files.push({ path: relPath, content });
      if (files.length === 1 || files.length % 4 === 0 || i === fileList.length - 1) {
        setUploadProgress({
          title: `Uploading ${rootLabel}`,
          currentFile: relPath,
          processedFiles: files.length,
          totalFiles: totalCandidates,
          percent: Math.min(48, Math.round((files.length / Math.max(1, totalCandidates)) * 48)),
          phase: 'reading',
        });
        await new Promise((r) => requestAnimationFrame(() => r(undefined)));
      }
    }

    if (kind === 'files' && files.length === 1) {
      rootLabel = files[0].path;
    }

    if (files.length === 0) {
      setUploadProgress(null);
      setStatus(null);
      setPendingFiles([]);
      setAttachedPreview(null);
      const sessionId = `session-${Date.now()}`;
      upsertSession({
        id: sessionId,
        title: rootLabel,
        sourceKind: kind,
        sourceLabel: rootLabel,
        updatedAt: new Date().toISOString(),
        scan: null,
        messages: [
          {
            id: `m-ai-${Date.now()}`,
            role: 'assistant',
            createdAt: new Date().toISOString(),
            content:
              'I didn’t find scannable source files (`.ts`, `.tsx`, `.js`, `.sql`, `.py`, `.env`, etc.) inside that selection. Try uploading your project root or `src/` + `supabase/` folders.',
          },
        ],
      });
      return;
    }

    if (inputValue.trim() === '') {
      setPendingFiles([]);
      setAttachedPreview(null);
      await runFilesScan(files, rootLabel, kind);
    } else {
      setUploadProgress(null);
      setStatus(null);
      setPendingFiles(files);
      setAttachedPreview({
        kind,
        label: rootLabel,
        count: files.length,
      });
    }
  }

  async function handleSubmit() {
    const trimmed = inputValue.trim();

    if (pendingFiles.length > 0 && attachedPreview) {
      const files = pendingFiles;
      const preview = attachedPreview;
      setInputValue('');
      setPendingFiles([]);
      setAttachedPreview(null);
      await runFilesScan(files, preview.label, preview.kind, trimmed);
      return;
    }

    if (!trimmed) return;
    setInputValue('');

    if (parseGitHubUrl(trimmed) && !/\s/.test(trimmed)) {
      await runGitHubScan(trimmed);
      return;
    }

    if (/^https?:\/\/[^\s]+$/i.test(trimmed)) {
      await runUrlScan(trimmed, '');
      return;
    }

    const looksLikeCode =
      /(CREATE POLICY|SELECT\s+\*|sk_live_|sk-|AIza|SUPABASE_|stripe\.webhooks|dangerouslySetInnerHTML|signInWithPassword|import\s+|export\s+|function\s+)/i.test(
        trimmed,
      ) && (trimmed.includes('\n') || !activeSession);

    if (looksLikeCode && (!activeSession || !activeSession.scan || trimmed.includes('\n'))) {
      await runFilesScan(
        [{ path: 'pasted-snippet.tsx', content: trimmed }],
        'Pasted code snippet',
        'snippet',
        'Analyze this pasted code snippet and rank every issue with fix prompts.',
      );
      return;
    }

    if (activeSession) {
      await sendFollowUp(trimmed);
      return;
    }

    const sessionId = `session-${Date.now()}`;
    upsertSession({
      id: sessionId,
      title: trimmed.slice(0, 32),
      sourceKind: 'snippet',
      sourceLabel: 'Quick question',
      updatedAt: new Date().toISOString(),
      scan: null,
      messages: [
        {
          id: `m-u-${Date.now()}`,
          role: 'user',
          createdAt: new Date().toISOString(),
          content: trimmed,
        },
      ],
    });

    const health = engineOnline ? { ok: true } : await checkEngineHealth();
    if (health?.ok) {
      setEngineOnline(true);
      setStatus({ variant: 'thinking', label: 'Thinking...', startedAt: Date.now() });
      try {
        const liveReply = await askLiveChat({ question: trimmed, report: null });
        appendMessages(sessionId, [
          {
            id: `m-ai-${Date.now()}`,
            role: 'assistant',
            createdAt: new Date().toISOString(),
            content: liveReply.answer,
            citations: liveReply.citations,
          },
        ]);
        void fetchWalletSummary().then((w) => {
          if (w) setWallet(w);
        });
        setStatus(null);
        return;
      } catch (err) {
        setStatus(null);
        if (err && typeof err === 'object' && 'statusCode' in err && (err as { statusCode?: number }).statusCode === 402) {
          void fetchWalletSummary().then((w) => {
            if (w) setWallet(w);
          });
          navigateRoute('billing', err instanceof Error ? err.message : 'Upgrade to continue AI chat.');
          return;
        }
        appendMessages(sessionId, [
          {
            id: `m-ai-err-${Date.now()}`,
            role: 'assistant',
            createdAt: new Date().toISOString(),
            content: `Live Gemini chat error: ${err instanceof Error ? err.message : 'Temporary provider issue — please retry.'}`,
          },
        ]);
        return;
      }
    }

    appendMessages(sessionId, [buildFollowUpReply(trimmed, null)]);
  }

  async function sendFollowUp(question: string) {
    if (!activeSession || status !== null) return;
    const priorHistory = activeSession.messages
      .filter((m) => (m.role === 'user' || m.role === 'assistant') && m.content.trim().length > 0)
      .slice(-12)
      .map((m) => ({ role: m.role, content: m.content }));
    const userMsg: ChatMessage = {
      id: `m-u-${Date.now()}`,
      role: 'user',
      createdAt: new Date().toISOString(),
      content: question,
    };
    appendMessages(activeSession.id, [userMsg]);
    setStatus({ variant: 'thinking', label: 'Thinking...', startedAt: Date.now() });

    const health = engineOnline ? { ok: true } : await checkEngineHealth();
    if (health?.ok) {
      setEngineOnline(true);
      try {
        const grounded = await askLiveChat({
          auditId: activeSession.scan?.auditId ?? null,
          question,
          history: priorHistory,
          report: activeSession.scan ?? null,
        });
        appendMessages(activeSession.id, [
          {
            id: `m-ai-${Date.now()}`,
            role: 'assistant',
            createdAt: new Date().toISOString(),
            content: grounded.answer,
            citations: grounded.citations,
          },
        ]);
        void fetchWalletSummary().then((w) => {
          if (w) setWallet(w);
        });
        setStatus(null);
        return;
      } catch (err) {
        setStatus(null);
        if (err && typeof err === 'object' && 'statusCode' in err && (err as { statusCode?: number }).statusCode === 402) {
          void fetchWalletSummary().then((w) => {
            if (w) setWallet(w);
          });
          navigateRoute('billing', err instanceof Error ? err.message : 'Upgrade to continue AI chat.');
          return;
        }
        appendMessages(activeSession.id, [
          {
            id: `m-ai-err-${Date.now()}`,
            role: 'assistant',
            createdAt: new Date().toISOString(),
            content: `Live Gemini chat error: ${err instanceof Error ? err.message : 'Temporary provider issue — please retry.'}`,
          },
        ]);
        return;
      }
    }

    await wait(380);
    const aiReply = buildFollowUpReply(question, activeSession.scan);
    appendMessages(activeSession.id, [aiReply]);
    setStatus(null);
  }

  async function handleAskAboutFinding(finding: SecurityFinding) {
    setMode('chat');
    await sendFollowUp(
      `Explain #${finding.rank} (${finding.title}) in ${finding.file} in plain English and how to fix it safely.`,
    );
  }

  function handleDragEnter(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    dragCounter.current++;
    if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
      setIsDragging(true);
    }
  }

  function handleDragLeave(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    dragCounter.current--;
    if (dragCounter.current <= 0) {
      dragCounter.current = 0;
      setIsDragging(false);
    }
  }

  async function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    dragCounter.current = 0;
    setIsDragging(false);

    if (!e.dataTransfer.items || e.dataTransfer.items.length === 0) return;
    const dropped = await readDroppedEntries(e.dataTransfer.items);
    if (dropped.files.length > 0) {
      await runFilesScan(dropped.files, dropped.rootLabel, dropped.kind);
    }
  }

  const pickFolder = () => {
    if (folderInputRef.current) {
      folderInputRef.current.value = '';
      folderInputRef.current.click();
    }
  };

  const pickFiles = () => {
    if (filesInputRef.current) {
      filesInputRef.current.value = '';
      filesInputRef.current.click();
    }
  };

  async function handleSignOut() {
    resetAnalyticsUser();
    await trackUserActivity({ eventType: 'logout' });
    await signOutBetterAuth();
    await clearServerSession();
    setLoginDismissed(false);
  }

  const userProfile = authUser ? getDisplayUser(authUser) : null;

  if (routeView === 'pricing' && !authUser && !loginDismissed) {
    return (
      <div className="app-shell">
        <BillingView
          wallet={wallet}
          isAuthenticated={false}
          userEmail={null}
          userName={null}
          theme={theme}
          onToggleTheme={toggleTheme}
          showHeaderBrand
          onWalletUpdated={setWallet}
          onRequireAuth={() => {
            setLoginDismissed(false);
            navigateRoute('workspace', null);
          }}
          highlightNotice={billingNotice}
          onBack={() => navigateRoute('workspace', null)}
        />
      </div>
    );
  }

  if (showLoginScreen) {
    return (
      <LoginPage
        authInitializing={authLoading}
        initialError={oauthError}
        theme={theme}
        onToggleTheme={toggleTheme}
        onOpenPricing={() => navigateRoute('pricing', null)}
        onBack={() => {
          void trackUserActivity({ eventType: 'guest_continue', targetLabel: 'Workspace' });
          setLoginDismissed(true);
        }}
      />
    );
  }

  return (
    <div
      className="app-shell"
      onDragEnter={handleDragEnter}
      onDragOver={(e) => e.preventDefault()}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
    >
      <input
        ref={folderInputRef}
        type="file"
        multiple
        webkitdirectory=""
        className="sr-only"
        onChange={(e) => void handleFileInputChange(e.target.files, 'folder')}
      />
      <input
        ref={filesInputRef}
        type="file"
        multiple
        className="sr-only"
        onChange={(e) => void handleFileInputChange(e.target.files, 'files')}
      />

      <Sidebar
        sessions={sessions}
        activeSessionId={activeSessionId}
        collapsed={sidebarCollapsed}
        userAccount={userProfile}
        isSubscribed={Boolean(
          wallet && (wallet.plan === 'pro_monthly' || wallet.subscriptionStatus === 'active'),
        )}
        githubStatus={githubStatus}
        githubRepos={githubRepos}
        onCollapse={() => setSidebarCollapsed(true)}
        onNewScan={handleNewScan}
        onSelectSession={(id) => {
          setActiveSessionId(id);
          if (window.innerWidth < 820) setSidebarCollapsed(true);
        }}
        onDeleteSession={(id) => {
          setSessions((prev) => prev.filter((s) => s.id !== id));
          if (activeSessionId === id) setActiveSessionId(null);
        }}
        onConnectGitHub={() => {
          setGithubInitialRepo(null);
          setActiveModal('repo');
          void refreshGitHubConnectionState(false);
        }}
        onSelectGitHubRepo={(repo) => {
          setGithubInitialRepo(repo);
          setActiveModal('repo');
          if (window.innerWidth < 820) setSidebarCollapsed(true);
        }}
        onAuditWorkspace={() => void handleAuditWorkspace()}
        onOpenRules={() => {
          setActiveModal('rules');
          if (window.innerWidth < 820) setSidebarCollapsed(true);
        }}
        onOpenPricing={() => navigateRoute('pricing', null)}
        onOpenSettings={() => {
          setActiveModal('settings');
          if (window.innerWidth < 820) setSidebarCollapsed(true);
        }}
        onOpenLogin={() => setLoginDismissed(false)}
        onSignOut={() => void handleSignOut()}
      />

      <main className="main-panel">
        <TopBar
          sidebarCollapsed={sidebarCollapsed}
          onExpandSidebar={() => setSidebarCollapsed(false)}
          mode={mode}
          onChangeMode={(nextMode) => {
            setMode(nextMode);
            if (nextMode === 'report' && activeSession?.scan) {
              void trackUserActivity({
                eventType: 'report_viewed',
                sourceKind: activeSession.sourceKind,
                targetLabel: activeSession.scan.sourceLabel,
                metadata: { score: activeSession.scan.score },
              });
            }
          }}
          sessionTitle={activeSession?.title ?? null}
          findingCount={activeSession?.scan?.findings.length ?? 0}
          engineOnline={engineOnline}
          wallet={wallet}
          theme={theme}
          onToggleTheme={toggleTheme}
          onOpenPricing={() => navigateRoute('pricing', null)}
          onOpenBilling={() => navigateRoute('billing', null)}
          onOpenAdminMargins={() => navigateRoute('admin_margins')}
          onNewScan={() => {
            navigateRoute('workspace', null);
            handleNewScan();
          }}
        />

        {routeView === 'pricing' || routeView === 'billing' ? (
          <BillingView
            wallet={wallet}
            isAuthenticated={Boolean(authUser)}
            userEmail={authUser?.email ?? null}
            userName={authUser?.name ?? null}
            onWalletUpdated={setWallet}
            onRequireAuth={() => {
              setLoginDismissed(false);
              navigateRoute('workspace', null);
            }}
            highlightNotice={billingNotice}
            onBack={() => navigateRoute('workspace', null)}
          />
        ) : routeView === 'admin_margins' ? (
          <AdminMarginsView onBack={() => navigateRoute('workspace', null)} />
        ) : mode === 'report' ? (
          <RankedReportView
            scan={activeSession?.scan ?? null}
            onStartScan={() => setMode('chat')}
            onAuditWorkspace={() => void handleAuditWorkspace()}
            onAskFinding={(finding) => void handleAskAboutFinding(finding)}
            onDismissFinding={
              activeSession?.scan?.auditId
                ? (f, reason) => handleDismissFinding(activeSession.scan!.auditId, f, reason)
                : undefined
            }
            onRescan={(id) => void runRescan(id)}
            rescanning={rescanning}
            verifyLoopReport={activeSession ? (verifyLoopsBySession[activeSession.id] ?? null) : null}
            verifyLoopError={activeSession ? (verifyLoopErrorsBySession[activeSession.id] ?? null) : null}
            verifyingLoop={verifyingLoop}
            onRunVerifyLoop={() => void handleRunVerifyLoop()}
          />
        ) : !activeSession ? (
          <EmptyState
            inputValue={inputValue}
            onInputChange={setInputValue}
            onSubmit={() => void handleSubmit()}
            depth={depth}
            onChangeDepth={setDepth}
            attached={attachedPreview}
            onClearAttached={() => {
              setPendingFiles([]);
              setAttachedPreview(null);
            }}
            onPickFolder={pickFolder}
            onPickFiles={pickFiles}
            onOpenRepoModal={() => {
              setGithubInitialRepo(null);
              setActiveModal('repo');
            }}
            onOpenUrlModal={() => setActiveModal('url')}
            onAuditWorkspace={() => void handleAuditWorkspace()}
            githubConnected={Boolean(githubStatus?.connected)}
            githubLogin={githubStatus?.account?.login ?? null}
            githubRepoCount={githubRepos.length}
            busy={status !== null || uploadProgress !== null}
            uploadState={uploadProgress}
          />
        ) : (
          <>
            <ChatThread
              messages={activeSession.messages}
              status={status}
              uploadProgress={uploadProgress}
              onOpenReport={() => setMode('report')}
              onAskFinding={(finding) => void handleAskAboutFinding(finding)}
              onDismissFinding={handleDismissFinding}
              onRescan={(id) => void runRescan(id)}
              rescanning={rescanning}
              onRunVerifyLoop={() => void handleRunVerifyLoop()}
              verifyingLoop={verifyingLoop}
            />
            <div className="chat-dock">
              <div className="chat-dock__inner">
                {activeSession.scan && status === null && (
                  <div className="chat-quick-chips" role="group" aria-label="Suggested follow-up questions">
                    {[
                      'What should I fix first?',
                      'Explain #1 in plain English',
                      'Give me a combined fix prompt',
                      'Is my fair fix cost estimate reasonable?',
                    ].map((prompt) => (
                      <button
                        key={prompt}
                        type="button"
                        className="chat-chip"
                        onClick={() => void sendFollowUp(prompt)}
                      >
                        {prompt}
                      </button>
                    ))}
                  </div>
                )}
                <Composer
                  value={inputValue}
                  onChange={setInputValue}
                  onSubmit={() => void handleSubmit()}
                  disabled={status !== null || uploadProgress !== null}
                  busy={status !== null || uploadProgress !== null}
                  uploadState={uploadProgress}
                  placeholder="Ask about a finding (e.g. 'explain #1', 'fix all'), or drop another folder..."
                  depth={depth}
                  onChangeDepth={setDepth}
                  attached={attachedPreview}
                  onClearAttached={() => {
                    setPendingFiles([]);
                    setAttachedPreview(null);
                  }}
                  onPickFolder={pickFolder}
                  onPickFiles={pickFiles}
                  onOpenRepoModal={() => setActiveModal('repo')}
                  onOpenUrlModal={() => setActiveModal('url')}
                />
                <p className="chat-dock__hint">
                  {engineOnline
                    ? 'Live AI Engine · Static + AST graph + Gemini/NVIDIA analysis'
                    : 'Offline local fallback · Start engine for live AI analysis'}
                </p>
              </div>
            </div>
          </>
        )}

        {isDragging && (
          <div className="drop-overlay" role="status">
            <FolderUp size={36} strokeWidth={1.5} aria-hidden="true" />
            <p style={{ fontSize: '18px', fontWeight: 500 }}>
              Drop your code folder or files to scan
            </p>
            <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>
              Analyzed locally — skips node_modules, .git, and binaries
            </p>
          </div>
        )}
      </main>

      <GitHubConnectModal
        open={activeModal === 'repo'}
        onClose={() => {
          setActiveModal(null);
          setGithubInitialRepo(null);
        }}
        status={githubStatus}
        statusLoading={githubStatusLoading}
        repos={githubRepos}
        reposLoading={githubReposLoading}
        reposError={githubReposError}
        oauthError={githubOAuthError}
        initialRepo={githubInitialRepo}
        onRefreshRepos={() => void refreshGitHubReposList()}
        onDisconnect={handleDisconnectGitHub}
        onStartScan={(payload) => void runGitHubScan(payload)}
      />

      <WorkspaceModals
        active={activeModal}
        onClose={() => setActiveModal(null)}
        onSubmitUrl={(payload) => void runUrlScan(payload)}
        historyCount={sessions.length}
        onClearHistory={() => {
          setSessions([]);
          setActiveSessionId(null);
          localStorage.removeItem(STORAGE_KEY);
        }}
      />
    </div>
  );
}
