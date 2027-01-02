import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Check,
  ChevronRight,
  Copy,
  ExternalLink,
  FileCode2,
  Folder,
  GitBranch,
  Globe,
  Lock,
  LogOut,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import {
  fetchConnectedGitHubRepoTree,
  type GitHubRepoSummary,
  type GitHubRepoTreeFile,
  type GitHubStatusResponse,
} from '../lib/apiClient';
import type { RepoSubmitPayload } from './WorkspaceModals';

const MAX_SELECTABLE_FILES = 120;

interface GitHubConnectModalProps {
  open: boolean;
  onClose: () => void;
  status: GitHubStatusResponse | null;
  statusLoading: boolean;
  repos: GitHubRepoSummary[];
  reposLoading: boolean;
  reposError: string | null;
  oauthError: string | null;
  initialRepo?: GitHubRepoSummary | null;
  onRefreshRepos: () => void;
  onDisconnect: () => Promise<void>;
  onStartScan: (payload: RepoSubmitPayload) => void;
}

function GitHubLogoMark({ size = 18 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
    >
      <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2z" />
    </svg>
  );
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  return kb < 10 ? `${kb.toFixed(1)} KB` : `${Math.round(kb)} KB`;
}

function formatRelativeDate(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(diffMs) || diffMs < 0) return 'recently';
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 60) return `${Math.max(1, mins)}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function GitHubConnectModal({
  open,
  onClose,
  status,
  statusLoading,
  repos,
  reposLoading,
  reposError,
  oauthError,
  initialRepo = null,
  onRefreshRepos,
  onDisconnect,
  onStartScan,
}: GitHubConnectModalProps) {
  const [repoQuery, setRepoQuery] = useState('');
  const [visibilityFilter, setVisibilityFilter] = useState<'all' | 'private' | 'public'>('all');
  const [selectedRepo, setSelectedRepo] = useState<GitHubRepoSummary | null>(null);
  const [importMode, setImportMode] = useState<'full' | 'selected'>('full');
  const [branchInput, setBranchInput] = useState('');
  const [treeFiles, setTreeFiles] = useState<GitHubRepoTreeFile[]>([]);
  const [treeLoading, setTreeLoading] = useState(false);
  const [treeError, setTreeError] = useState<string | null>(null);
  const [treeTruncated, setTreeTruncated] = useState(false);
  const [fileQuery, setFileQuery] = useState('');
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(new Set());
  const [expandedFolders, setExpandedFolders] = useState<Set<string>>(new Set());
  const [copiedCallback, setCopiedCallback] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [showPublicFallback, setShowPublicFallback] = useState(false);
  const [manualUrl, setManualUrl] = useState('');
  const [manualError, setManualError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setSelectedRepo(initialRepo);
    setImportMode('full');
    setBranchInput(initialRepo?.defaultBranch || '');
    setFileQuery('');
    setSelectedPaths(new Set());
    setTreeFiles([]);
    setTreeError(null);
    setManualError(null);
  }, [open, initialRepo]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  async function loadRepoTree(repo: GitHubRepoSummary, branchOverride?: string) {
    setTreeLoading(true);
    setTreeError(null);
    try {
      const data = await fetchConnectedGitHubRepoTree({
        owner: repo.owner,
        repo: repo.name,
        branch: branchOverride?.trim() || repo.defaultBranch,
      });
      setTreeFiles(data.files);
      setTreeTruncated(data.truncated);
      setBranchInput(data.branch);
      const uniqueFolders = Array.from(new Set(data.files.map((f) => f.folder))).sort();
      setExpandedFolders(new Set(uniqueFolders.slice(0, 6)));
    } catch (err) {
      setTreeError(err instanceof Error ? err.message : 'Unable to load repository file tree.');
    } finally {
      setTreeLoading(false);
    }
  }

  function handleOpenRepoPicker(repo: GitHubRepoSummary, defaultMode: 'full' | 'selected') {
    setSelectedRepo(repo);
    setImportMode(defaultMode);
    setBranchInput(repo.defaultBranch);
    setSelectedPaths(new Set());
    setFileQuery('');
    void loadRepoTree(repo, repo.defaultBranch);
  }

  useEffect(() => {
    if (open && initialRepo) {
      void loadRepoTree(initialRepo, initialRepo.defaultBranch);
    }
  }, [open, initialRepo]);

  const filteredRepos = useMemo(() => {
    const q = repoQuery.trim().toLowerCase();
    return repos.filter((r) => {
      if (visibilityFilter === 'private' && !r.private) return false;
      if (visibilityFilter === 'public' && r.private) return false;
      if (!q) return true;
      return (
        r.fullName.toLowerCase().includes(q) ||
        (r.language || '').toLowerCase().includes(q) ||
        (r.description || '').toLowerCase().includes(q)
      );
    });
  }, [repos, repoQuery, visibilityFilter]);

  const filteredTreeFiles = useMemo(() => {
    const q = fileQuery.trim().toLowerCase();
    if (!q) return treeFiles;
    return treeFiles.filter((f) => f.path.toLowerCase().includes(q));
  }, [treeFiles, fileQuery]);

  const groupedFolders = useMemo(() => {
    const map = new Map<string, GitHubRepoTreeFile[]>();
    for (const f of filteredTreeFiles) {
      const list = map.get(f.folder) ?? [];
      list.push(f);
      map.set(f.folder, list);
    }
    return Array.from(map.entries()).sort((a, b) => {
      if (a[0] === '(root)') return -1;
      if (b[0] === '(root)') return 1;
      return a[0].localeCompare(b[0]);
    });
  }, [filteredTreeFiles]);

  if (!open) return null;

  const callbackUrl =
    status?.callbackUrl ||
    (typeof window !== 'undefined' ? `${window.location.origin}/api/github/callback` : '');

  function toggleSingleFile(path: string) {
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
      } else if (next.size < MAX_SELECTABLE_FILES) {
        next.add(path);
      }
      return next;
    });
  }

  function toggleFolderFiles(folderFiles: GitHubRepoTreeFile[]) {
    const allSelected = folderFiles.every((f) => selectedPaths.has(f.path));
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        for (const f of folderFiles) next.delete(f.path);
      } else {
        for (const f of folderFiles) {
          if (next.size >= MAX_SELECTABLE_FILES) break;
          next.add(f.path);
        }
      }
      return next;
    });
  }

  function handleSelectAllVisible() {
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      for (const f of filteredTreeFiles) {
        if (next.size >= MAX_SELECTABLE_FILES) break;
        next.add(f.path);
      }
      return next;
    });
  }

  function handleConfirmImport() {
    if (!selectedRepo) return;
    if (importMode === 'selected' && selectedPaths.size === 0) return;

    onStartScan({
      repoUrl: selectedRepo.htmlUrl,
      gitRef: branchInput.trim() || selectedRepo.defaultBranch,
      selectedPaths: importMode === 'selected' ? Array.from(selectedPaths) : undefined,
      sourceLabel: selectedRepo.fullName,
    });
    onClose();
  }

  function handleManualUrlSubmit(e: FormEvent) {
    e.preventDefault();
    if (!manualUrl.trim().includes('github.com/')) {
      setManualError('Enter a valid public GitHub repository URL (https://github.com/owner/repo).');
      return;
    }
    onStartScan({ repoUrl: manualUrl.trim() });
    setManualUrl('');
    onClose();
  }

  async function handleCopyCallback() {
    if (!callbackUrl) return;
    try {
      await navigator.clipboard.writeText(callbackUrl);
      setCopiedCallback(true);
      setTimeout(() => setCopiedCallback(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  }

  async function handleDisconnectClick() {
    setDisconnecting(true);
    try {
      await onDisconnect();
      setSelectedRepo(null);
    } finally {
      setDisconnecting(false);
    }
  }

  const isWide = Boolean(status?.connected);

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`modal-card ${isWide ? 'modal-card--github' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-label="Connect GitHub"
      >
        {/* Header */}
        <div className="modal-head">
          <div className="modal-head__lead">
            {selectedRepo ? (
              <button
                type="button"
                className="modal-close"
                onClick={() => setSelectedRepo(null)}
                aria-label="Back to repositories"
              >
                <ArrowLeft size={15} strokeWidth={1.8} aria-hidden="true" />
              </button>
            ) : (
              <span className="modal-head__icon">
                <GitHubLogoMark size={16} />
              </span>
            )}
            <div className="modal-head__text">
              <div className="gh-modal-head__title-row">
                <h2>
                  {selectedRepo
                    ? selectedRepo.fullName
                    : status?.connected
                      ? 'GitHub repositories'
                      : 'Connect GitHub'}
                </h2>
                {selectedRepo && (
                  <span className="gh-vis-badge">
                    {selectedRepo.private ? (
                      <>
                        <Lock size={11} aria-hidden="true" />
                        <span>Private</span>
                      </>
                    ) : (
                      <>
                        <Globe size={11} aria-hidden="true" />
                        <span>Public</span>
                      </>
                    )}
                  </span>
                )}
              </div>
              <p className="modal-head__sub">
                {selectedRepo
                  ? 'Scan the full repository or pick specific files from a branch.'
                  : status?.connected
                    ? 'Browse synced repositories and import any branch for review.'
                    : 'Authorize read-only access to audit public and private repos.'}
              </p>
            </div>
          </div>
          <button
            type="button"
            className="modal-close"
            onClick={onClose}
            aria-label="Close GitHub modal"
          >
            <X size={15} strokeWidth={1.8} aria-hidden="true" />
          </button>
        </div>

        {/* Body */}
        <div className="modal-body gh-modal-body">
          {statusLoading && !status ? (
            <p className="modal-desc">Checking GitHub connection...</p>
          ) : !status?.configured ? (
            /* State 1: OAuth env vars not configured yet */
            <div className="gh-setup">
              <div className="gh-hero">
                <h3>Enable 1-click GitHub authorization</h3>
                <p className="modal-desc">
                  Add a free GitHub OAuth App once so users can authorize directly on GitHub, see all public &amp; private repositories in the sidebar, and import a full repo or specific files.
                </p>
              </div>

              <ol className="gh-setup__steps">
                <li>
                  Open{' '}
                  <a
                    href="https://github.com/settings/developers"
                    target="_blank"
                    rel="noreferrer"
                    className="gh-link"
                  >
                    GitHub → Developer Settings → OAuth Apps
                    <ExternalLink size={11} aria-hidden="true" />
                  </a>{' '}
                  and click <strong>New OAuth App</strong>.
                </li>
                <li>
                  Set <strong>Authorization callback URL</strong> to:
                  <div className="gh-copy-row">
                    <code className="gh-copy-row__code">{callbackUrl}</code>
                    <button
                      type="button"
                      className="tool-pill"
                      onClick={() => void handleCopyCallback()}
                    >
                      {copiedCallback ? (
                        <>
                          <Check size={11} aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy size={11} aria-hidden="true" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                </li>
                <li>
                  Add <code>GITHUB_CLIENT_ID</code> and <code>GITHUB_CLIENT_SECRET</code> to your Vercel Environment Variables (and redeploy).
                </li>
              </ol>

              <div className="gh-fallback-wrap">
                <button
                  type="button"
                  className="gh-fallback-toggle"
                  onClick={() => setShowPublicFallback((p) => !p)}
                >
                  <ChevronRight
                    size={13}
                    className={showPublicFallback ? 'gh-chev gh-chev--open' : 'gh-chev'}
                    aria-hidden="true"
                  />
                  <span>Or scan a public repo URL while configuring OAuth</span>
                </button>
                {showPublicFallback && (
                  <form className="gh-fallback-form" onSubmit={handleManualUrlSubmit}>
                    <input
                      type="url"
                      className="field-input"
                      placeholder="https://github.com/owner/repo"
                      value={manualUrl}
                      onChange={(e) => {
                        setManualUrl(e.target.value);
                        setManualError(null);
                      }}
                    />
                    <button type="submit" className="btn-primary">
                      Scan
                    </button>
                    {manualError && <p className="modal-error gh-fallback-error">{manualError}</p>}
                  </form>
                )}
              </div>
            </div>
          ) : !status.connected ? (
            /* State 2: OAuth configured, ready to redirect to GitHub authorize page */
            <div className="gh-connect-cta">
              <span className="gh-hero__icon">
                <GitHubLogoMark size={28} />
              </span>
              <h3>Authorize CodeCherry on GitHub</h3>
              <p className="modal-desc">
                One click redirects you to GitHub to grant read-only access. After authorizing, every public and private repository appears right here — import a full repo or pick specific files to scan.
              </p>

              {oauthError && (
                <div className="gh-error-banner" role="alert">
                  <AlertCircle size={14} aria-hidden="true" />
                  <span>GitHub authorization error: {oauthError}</span>
                </div>
              )}

              <a href="/api/github/connect" className="btn-primary gh-authorize-btn">
                <GitHubLogoMark size={16} />
                <span>Authorize with GitHub</span>
                <ExternalLink size={14} aria-hidden="true" />
              </a>

              <p className="gh-security-note">
                Read-only scopes (<code>repo</code>, <code>read:user</code>) · Token encrypted with AES-256-GCM at rest · Never exposed in browser storage.
              </p>
            </div>
          ) : !selectedRepo ? (
            /* State 3: Connected — Browse All User Repositories */
            <>
              <div className="gh-account-bar">
                <div className="gh-account-bar__left">
                  {status.account?.avatarUrl ? (
                    <img
                      src={status.account.avatarUrl}
                      alt={status.account.login}
                      className="gh-avatar"
                    />
                  ) : (
                    <GitHubLogoMark size={18} />
                  )}
                  <div className="gh-account-bar__meta">
                    <span className="gh-account-bar__login">@{status.account?.login}</span>
                    <span className="gh-account-bar__sub">
                      {repos.length} repositor{repos.length === 1 ? 'y' : 'ies'} synced
                    </span>
                  </div>
                </div>

                <div className="gh-account-bar__actions">
                  {status.appInstallUrl && (
                    <a
                      href={status.appInstallUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="tool-pill"
                    >
                      <span>PR App</span>
                      <ExternalLink size={11} aria-hidden="true" />
                    </a>
                  )}
                  <button
                    type="button"
                    className="tool-pill"
                    onClick={onRefreshRepos}
                    disabled={reposLoading}
                  >
                    <RefreshCw
                      size={11}
                      className={reposLoading ? 'spin' : undefined}
                      aria-hidden="true"
                    />
                    <span>Refresh</span>
                  </button>
                  <button
                    type="button"
                    className="tool-pill"
                    onClick={() => void handleDisconnectClick()}
                    disabled={disconnecting}
                  >
                    <LogOut size={11} aria-hidden="true" />
                    <span>Disconnect</span>
                  </button>
                </div>
              </div>

              <div className="gh-filter-bar">
                <div className="gh-search-wrap">
                  <Search size={14} className="gh-search-wrap__icon" aria-hidden="true" />
                  <input
                    type="search"
                    className="field-input gh-search-input"
                    placeholder="Search repositories by name or language..."
                    value={repoQuery}
                    onChange={(e) => setRepoQuery(e.target.value)}
                    autoFocus
                  />
                </div>
                <div className="filter-pills" role="group" aria-label="Filter visibility">
                  {(['all', 'private', 'public'] as const).map((vis) => (
                    <button
                      key={vis}
                      type="button"
                      className={`filter-pill ${visibilityFilter === vis ? 'filter-pill--active' : ''}`}
                      onClick={() => setVisibilityFilter(vis)}
                    >
                      {vis[0].toUpperCase() + vis.slice(1)}
                    </button>
                  ))}
                </div>
              </div>

              {reposError && (
                <div className="gh-error-banner" role="alert">
                  <AlertCircle size={14} aria-hidden="true" />
                  <span>{reposError}</span>
                </div>
              )}

              <div className="gh-repo-list">
                {reposLoading && repos.length === 0 ? (
                  <p className="gh-empty">Loading all GitHub repositories...</p>
                ) : filteredRepos.length === 0 ? (
                  <p className="gh-empty">No repositories match your filter.</p>
                ) : (
                  filteredRepos.map((repo) => (
                    <div key={repo.id} className="gh-repo-row">
                      <button
                        type="button"
                        className="gh-repo-row__main"
                        onClick={() => handleOpenRepoPicker(repo, 'selected')}
                      >
                        <div className="gh-repo-row__top">
                          <span className="gh-repo-row__name">{repo.fullName}</span>
                          <span className="gh-vis-badge">
                            {repo.private ? (
                              <>
                                <Lock size={10} aria-hidden="true" />
                                <span>Private</span>
                              </>
                            ) : (
                              <>
                                <Globe size={10} aria-hidden="true" />
                                <span>Public</span>
                              </>
                            )}
                          </span>
                        </div>
                        {repo.description && (
                          <p className="gh-repo-row__desc">{repo.description}</p>
                        )}
                        <div className="gh-repo-row__meta">
                          {repo.language && <span>{repo.language}</span>}
                          <span>
                            <GitBranch size={10} aria-hidden="true" /> {repo.defaultBranch}
                          </span>
                          <span>Updated {formatRelativeDate(repo.updatedAt)}</span>
                        </div>
                      </button>

                      <div className="gh-repo-row__actions">
                        <button
                          type="button"
                          className="btn-secondary gh-row-btn"
                          onClick={() => handleOpenRepoPicker(repo, 'selected')}
                        >
                          Select files
                        </button>
                        <button
                          type="button"
                          className="btn-primary gh-row-btn"
                          onClick={() => {
                            onStartScan({
                              repoUrl: repo.htmlUrl,
                              gitRef: repo.defaultBranch,
                              sourceLabel: repo.fullName,
                            });
                            onClose();
                          }}
                        >
                          Scan repo
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </>
          ) : (
            /* State 4: Import Mode — Full Repo vs Specific Files Tree Picker */
            <>
              <div className="gh-import-controls">
                <div className="gh-mode-switch" role="tablist" aria-label="Import scope">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={importMode === 'full'}
                    className={`gh-mode-switch__btn ${importMode === 'full' ? 'gh-mode-switch__btn--active' : ''}`}
                    onClick={() => setImportMode('full')}
                  >
                    Full repository
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={importMode === 'selected'}
                    className={`gh-mode-switch__btn ${importMode === 'selected' ? 'gh-mode-switch__btn--active' : ''}`}
                    onClick={() => setImportMode('selected')}
                  >
                    Specific files {selectedPaths.size > 0 ? `(${selectedPaths.size})` : ''}
                  </button>
                </div>

                <div className="gh-branch-wrap">
                  <GitBranch size={13} aria-hidden="true" />
                  <input
                    type="text"
                    className="field-input gh-branch-input"
                    value={branchInput}
                    onChange={(e) => setBranchInput(e.target.value)}
                    aria-label="Branch name"
                    placeholder="main"
                  />
                  <button
                    type="button"
                    className="icon-btn icon-btn--bordered"
                    onClick={() => void loadRepoTree(selectedRepo, branchInput)}
                    aria-label="Reload branch file tree"
                    title="Reload branch files"
                  >
                    <RefreshCw
                      size={13}
                      className={treeLoading ? 'spin' : undefined}
                      aria-hidden="true"
                    />
                  </button>
                </div>
              </div>

              {importMode === 'full' ? (
                <div className="gh-full-summary">
                  <p className="gh-full-summary__title">
                    Full repository import &amp; security audit
                  </p>
                  <p className="modal-desc">
                    CodeCherry automatically prioritizes manifests, SQL migrations, auth/middleware, payment webhooks, API routes, and source files (up to {MAX_SELECTABLE_FILES} files, skipping <code>node_modules</code>, lockfiles, and binaries).
                  </p>
                  <div className="gh-full-summary__stats">
                    <span>
                      <strong>{treeFiles.length}</strong> scannable file{treeFiles.length === 1 ? '' : 's'} detected
                      {treeTruncated ? ' (truncated)' : ''}
                    </span>
                    <span>Branch: <code>{branchInput || selectedRepo.defaultBranch}</code></span>
                  </div>
                </div>
              ) : (
                <>
                  <div className="gh-tree-toolbar">
                    <div className="gh-search-wrap">
                      <Search size={14} className="gh-search-wrap__icon" aria-hidden="true" />
                      <input
                        type="search"
                        className="field-input gh-search-input"
                        placeholder="Filter files or folders..."
                        value={fileQuery}
                        onChange={(e) => setFileQuery(e.target.value)}
                      />
                    </div>
                    <div className="gh-tree-toolbar__actions">
                      <button
                        type="button"
                        className="tool-pill"
                        onClick={handleSelectAllVisible}
                        disabled={filteredTreeFiles.length === 0}
                      >
                        Select visible
                      </button>
                      <button
                        type="button"
                        className="tool-pill"
                        onClick={() => setSelectedPaths(new Set())}
                        disabled={selectedPaths.size === 0}
                      >
                        Clear
                      </button>
                    </div>
                  </div>

                  {treeError && (
                    <div className="gh-error-banner" role="alert">
                      <AlertCircle size={14} aria-hidden="true" />
                      <span>{treeError}</span>
                    </div>
                  )}

                  <div className="gh-tree-list">
                    {treeLoading ? (
                      <p className="gh-empty">Loading repository file tree...</p>
                    ) : groupedFolders.length === 0 ? (
                      <p className="gh-empty">No matching files found on this branch.</p>
                    ) : (
                      groupedFolders.map(([folder, files]) => {
                        const expanded = expandedFolders.has(folder) || Boolean(fileQuery.trim());
                        const selectedInFolder = files.filter((f) => selectedPaths.has(f.path)).length;
                        const allChecked = selectedInFolder === files.length && files.length > 0;
                        return (
                          <div key={folder} className="gh-folder-group">
                            <div className="gh-folder-row">
                              <input
                                type="checkbox"
                                checked={allChecked}
                                ref={(el) => {
                                  if (el) el.indeterminate = selectedInFolder > 0 && !allChecked;
                                }}
                                onChange={() => toggleFolderFiles(files)}
                                aria-label={`Select all files in ${folder}`}
                              />
                              <button
                                type="button"
                                className="gh-folder-toggle"
                                onClick={() => {
                                  setExpandedFolders((prev) => {
                                    const next = new Set(prev);
                                    if (next.has(folder)) next.delete(folder);
                                    else next.add(folder);
                                    return next;
                                  });
                                }}
                              >
                                <ChevronRight
                                  size={13}
                                  className={expanded ? 'gh-chev gh-chev--open' : 'gh-chev'}
                                  aria-hidden="true"
                                />
                                <Folder size={13} aria-hidden="true" />
                                <span className="gh-folder-name">{folder}</span>
                                <span className="gh-folder-count">
                                  {selectedInFolder > 0 ? `${selectedInFolder}/` : ''}
                                  {files.length}
                                </span>
                              </button>
                            </div>

                            {expanded && (
                              <div className="gh-folder-files">
                                {files.map((file) => {
                                  const checked = selectedPaths.has(file.path);
                                  const baseName = file.path.split('/').pop() || file.path;
                                  return (
                                    <label key={file.path} className="gh-file-row">
                                      <input
                                        type="checkbox"
                                        checked={checked}
                                        disabled={!checked && selectedPaths.size >= MAX_SELECTABLE_FILES}
                                        onChange={() => toggleSingleFile(file.path)}
                                      />
                                      <FileCode2 size={13} aria-hidden="true" />
                                      <span className="gh-file-name" title={file.path}>
                                        {baseName}
                                      </span>
                                      <span className="gh-file-size">{formatBytes(file.size)}</span>
                                    </label>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        );
                      })
                    )}
                  </div>
                </>
              )}

              <div className="gh-import-footer">
                <span className="gh-import-footer__meta">
                  {importMode === 'full'
                    ? `Full repo · up to ${MAX_SELECTABLE_FILES} priority files`
                    : `${selectedPaths.size} / ${MAX_SELECTABLE_FILES} files selected`}
                </span>
                <div className="modal-actions">
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => setSelectedRepo(null)}
                  >
                    Back
                  </button>
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={importMode === 'selected' && selectedPaths.size === 0}
                    onClick={handleConfirmImport}
                  >
                    {importMode === 'full'
                      ? 'Import & Scan Full Repo'
                      : `Import & Scan ${selectedPaths.size} File${selectedPaths.size === 1 ? '' : 's'}`}
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
