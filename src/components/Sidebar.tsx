import {
  BookOpen,
  FileSearch,
  LogIn,
  LogOut,
  PanelLeftClose,
  Plus,
  Settings,
  Trash2,
} from 'lucide-react';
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
  onCollapse: () => void;
  onNewScan: () => void;
  onSelectSession: (id: string) => void;
  onDeleteSession: (id: string) => void;
  onAuditWorkspace: () => void;
  onOpenRules: () => void;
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
  onCollapse,
  onNewScan,
  onSelectSession,
  onDeleteSession,
  onAuditWorkspace,
  onOpenRules,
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
            aria-label="CodeCherry new scan"
          >
            <BrandMark className="sidebar__brand-mark" />
            <span className="sidebar__brand-name">CodeCherry</span>
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={onCollapse}
            aria-label="Collapse sidebar"
          >
            <PanelLeftClose size={17} strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>

        <div className="sidebar__new-wrap">
          <button
            type="button"
            className="sidebar__new-btn"
            onClick={onNewScan}
          >
            <Plus size={16} strokeWidth={1.8} aria-hidden="true" />
            <span>New scan</span>
          </button>
        </div>

        <nav className="sidebar__nav" aria-label="Tools">
          <button
            type="button"
            className="sidebar__nav-item"
            onClick={onAuditWorkspace}
          >
            <FileSearch size={15} strokeWidth={1.6} aria-hidden="true" />
            <span>Audit live workspace</span>
          </button>
          <button
            type="button"
            className="sidebar__nav-item"
            onClick={onOpenRules}
          >
            <BookOpen size={15} strokeWidth={1.6} aria-hidden="true" />
            <span>Security rules</span>
          </button>
        </nav>

        <div className="sidebar__section">
          <p className="sidebar__section-label">Recent scans</p>
          {sessions.length === 0 ? (
            <p className="sidebar__empty">
              No scans yet. Upload a folder, attach files, or connect a repo.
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
                      aria-label={`Delete scan ${session.title}`}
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
                  <span
                    className="sidebar__account-name"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
                  >
                    <span>{userAccount.name}</span>
                    {isSubscribed && (
                      <span
                        style={{
                          fontSize: 10,
                          fontWeight: 700,
                          letterSpacing: '0.04em',
                          padding: '1px 6px',
                          borderRadius: 999,
                          color: 'var(--accent-green)',
                          background: 'var(--accent-green-soft)',
                          border: '1px solid var(--accent-green-border)',
                        }}
                      >
                        PRO
                      </span>
                    )}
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
                <span>Sign in with Google</span>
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
