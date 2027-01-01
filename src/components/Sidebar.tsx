import {
  BookOpen,
  CreditCard,
  FileSearch,
  GitBranch,
  Globe,
  Lock,
  LogIn,
  LogOut,
  PanelLeftClose,
  Plus,
  Settings,
  Trash2,
} from 'lucide-react';
import type { GitHubRepoSummary, GitHubStatusResponse } from '../lib/apiClient';
import type { ScanSession } from '../types/audit';
import { BrandMark } from './BrandMark';

export interface SidebarUserAccount {
  id: string;
  name: string;
  email: string;
  avatarUrl: string | null;
  initials: string;
}

interface SidebarProps {
  sessions: ScanSession[];
  activeSessionId: string | null;
  collapsed: boolean;
  userAccount?: SidebarUserAccount | null;
  isSubscribed?: boolean;
  githubStatus?: GitHubStatusResponse | null;
  githubRepos?: GitHubRepoSummary[];
  onCollapse: () => void;
  onNewScan: () => void;
  onSelectSession: (id: string) => void;
  onDeleteSession: (id: string) => void;
  onConnectGitHub: () => void;
  onSelectGitHubRepo?: (repo: GitHubRepoSummary) => void;
  onAuditWorkspace: () => void;
  onOpenRules: () => void;
  onOpenPricing?: () => void;
  onOpenSettings: () => void;
  onOpenLogin?: () => void;
  onSignOut?: () => void;
}

function scoreToneClass(score: number): string {
  if (score < 50) return 'sidebar__session-meta sidebar__session-meta--crit';
  if (score < 80) return 'sidebar__session-meta sidebar__session-meta--high';
  return 'sidebar__session-meta sidebar__session-meta--good';
}

export function Sidebar({
  sessions,
  activeSessionId,
  collapsed,
  userAccount = null,
  isSubscribed = false,
  githubStatus = null,
  githubRepos = [],
  onCollapse,
  onNewScan,
  onSelectSession,
  onDeleteSession,
  onConnectGitHub,
  onSelectGitHubRepo,
  onAuditWorkspace,
  onOpenRules,
  onOpenPricing,
  onOpenSettings,
  onOpenLogin,
  onSignOut,
}: SidebarProps) {
  return (
    <>
      {!collapsed && (
        <div
          className="sidebar-backdrop"
          onClick={onCollapse}
          aria-hidden="true"
        />
      )}
      <aside
        className={`sidebar ${collapsed ? 'sidebar--collapsed' : ''}`}
        aria-label="Scan history and navigation"
      >
        <div className="sidebar__header">
          <button
            type="button"
            className="sidebar__brand"
            onClick={onNewScan}
            aria-label="CodeCherry new audit"
          >
            <BrandMark className="sidebar__brand-mark" />
            <span className="sidebar__brand-name">CodeCherry</span>
            <span className="sidebar__brand-dot" aria-hidden="true" />
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={onCollapse}
            aria-label="Collapse sidebar"
          >
            <PanelLeftClose size={16} strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>

        <div className="sidebar__new-wrap sidebar__new-stack">
          <button
            type="button"
            className="sidebar__new-btn"
            onClick={onNewScan}
          >
            <Plus size={15} strokeWidth={2} aria-hidden="true" />
            <span>New audit</span>
          </button>
          <button
            type="button"
            className={`sidebar__gh-btn ${githubStatus?.connected ? 'sidebar__gh-btn--connected' : ''}`}
            onClick={onConnectGitHub}
          >
            <span className="sidebar__gh-btn-left">
              <GitBranch size={14} strokeWidth={1.8} aria-hidden="true" />
              <span>
                {githubStatus?.connected
                  ? `@${githubStatus.account?.login || 'GitHub'}`
                  : 'Connect GitHub'}
              </span>
            </span>
            {githubStatus?.connected && (
              <span className="sidebar__gh-status">
                <span className="sidebar__gh-dot" aria-hidden="true" />
                <span>{githubRepos.length}</span>
              </span>
            )}
          </button>
        </div>

        <nav className="sidebar__nav" aria-label="Workspace tools">
          <button
            type="button"
            className="sidebar__nav-item"
            onClick={onAuditWorkspace}
          >
            <FileSearch size={15} strokeWidth={1.6} aria-hidden="true" />
            <span>Audit workspace</span>
          </button>
          <button
            type="button"
            className="sidebar__nav-item"
            onClick={onOpenRules}
          >
            <BookOpen size={15} strokeWidth={1.6} aria-hidden="true" />
            <span>Security rules</span>
          </button>
          {onOpenPricing && (
            <button
              type="button"
              className="sidebar__nav-item"
              onClick={onOpenPricing}
            >
              <CreditCard size={15} strokeWidth={1.6} aria-hidden="true" />
              <span>{isSubscribed ? 'Pro plan & wallet' : 'Pricing & plans'}</span>
            </button>
          )}
        </nav>

        <div className="sidebar__section">
          {githubStatus?.connected && githubRepos.length > 0 && (
            <div className="sidebar__repos-block">
              <div className="sidebar__section-head">
                <p className="sidebar__section-label">Repositories</p>
                <button
                  type="button"
                  className="sidebar__section-action"
                  onClick={onConnectGitHub}
                >
                  All ({githubRepos.length})
                </button>
              </div>
              <ul className="sidebar__sessions sidebar__repos-list">
                {githubRepos.slice(0, 6).map((repo) => (
                  <li key={repo.id} className="sidebar__session-row">
                    <button
                      type="button"
                      className="sidebar__session-btn sidebar__repo-btn"
                      onClick={() =>
                        onSelectGitHubRepo ? onSelectGitHubRepo(repo) : onConnectGitHub()
                      }
                      title={`${repo.fullName} — click to import full repo or pick files`}
                    >
                      <span className="sidebar__repo-item-left">
                        {repo.private ? (
                          <Lock size={12} strokeWidth={1.7} aria-hidden="true" />
                        ) : (
                          <Globe size={12} strokeWidth={1.7} aria-hidden="true" />
                        )}
                        <span className="sidebar__session-title">{repo.name}</span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <p className="sidebar__section-label">Recent audits</p>
          {sessions.length === 0 ? (
            <p className="sidebar__empty">
              No audits yet. Upload a folder, connect a GitHub repo, or probe a live URL.
            </p>
          ) : (
            <ul className="sidebar__sessions">
              {sessions.map((session) => {
                const isActive = session.id === activeSessionId;
                return (
                  <li
                    key={session.id}
                    className={`sidebar__session-row ${isActive ? 'sidebar__session-row--active' : ''}`}
                  >
                    <button
                      type="button"
                      className="sidebar__session-btn"
                      onClick={() => onSelectSession(session.id)}
                    >
                      <span className="sidebar__session-title">
                        {session.title}
                      </span>
                      {session.scan && (
                        <span className={scoreToneClass(session.scan.score)}>
                          {session.scan.score}
                        </span>
                      )}
                    </button>
                    <button
                      type="button"
                      className="sidebar__delete-btn"
                      onClick={(e) => {
                        e.stopPropagation();
                        onDeleteSession(session.id);
                      }}
                      aria-label={`Delete audit ${session.title}`}
                    >
                      <Trash2 size={13} strokeWidth={1.6} aria-hidden="true" />
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div className="sidebar__footer">
          {userAccount ? (
            <div className="sidebar__account">
              <div className="sidebar__account-info">
                {userAccount.avatarUrl ? (
                  <img
                    src={userAccount.avatarUrl}
                    alt={userAccount.name}
                    className="sidebar__avatar"
                    referrerPolicy="no-referrer"
                  />
                ) : (
                  <span className="sidebar__avatar sidebar__avatar--fallback" aria-hidden="true">
                    {userAccount.initials}
                  </span>
                )}
                <div className="sidebar__account-meta">
                  <span className="sidebar__account-name">
                    <span>{userAccount.name}</span>
                    {isSubscribed && <span className="pro-tag">PRO</span>}
                  </span>
                  {userAccount.email && (
                    <span className="sidebar__account-email">{userAccount.email}</span>
                  )}
                </div>
              </div>
              {onSignOut && (
                <button
                  type="button"
                  className="icon-btn"
                  onClick={onSignOut}
                  aria-label="Sign out"
                  title="Sign out"
                >
                  <LogOut size={15} strokeWidth={1.6} aria-hidden="true" />
                </button>
              )}
            </div>
          ) : (
            onOpenLogin && (
              <button
                type="button"
                className="sidebar__nav-item"
                onClick={onOpenLogin}
              >
                <LogIn size={15} strokeWidth={1.6} aria-hidden="true" />
                <span>Sign in</span>
              </button>
            )
          )}
          <button
            type="button"
            className="sidebar__nav-item"
            onClick={onOpenSettings}
          >
            <Settings size={15} strokeWidth={1.6} aria-hidden="true" />
            <span>Settings</span>
          </button>
        </div>
      </aside>
    </>
  );
}
