import {
  BookOpen,
  FileSearch,
  PanelLeftClose,
  Plus,
  Settings,
  Trash2,
} from 'lucide-react';
import type { ScanSession } from '../types/audit';
import { BrandMark } from './BrandMark';

interface SidebarProps {
  sessions: ScanSession[];
  activeSessionId: string | null;
  collapsed: boolean;
  onCollapse: () => void;
  onNewScan: () => void;
  onSelectSession: (id: string) => void;
  onDeleteSession: (id: string) => void;
  onAuditWorkspace: () => void;
  onOpenRules: () => void;
  onOpenSettings: () => void;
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
  onCollapse,
  onNewScan,
  onSelectSession,
  onDeleteSession,
  onAuditWorkspace,
  onOpenRules,
  onOpenSettings,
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
            aria-label="Secondread new scan"
          >
            <BrandMark className="sidebar__brand-mark" />
            <span className="sidebar__brand-name">Secondread</span>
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
