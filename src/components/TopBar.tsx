import { PanelLeftOpen, Plus } from 'lucide-react';
import type { WorkspaceMode } from '../types/audit';

interface TopBarProps {
  sidebarCollapsed: boolean;
  onExpandSidebar: () => void;
  mode: WorkspaceMode;
  onChangeMode: (mode: WorkspaceMode) => void;
  sessionTitle: string | null;
  findingCount: number;
  engineOnline?: boolean;
  onNewScan: () => void;
}

export function TopBar({
  sidebarCollapsed,
  onExpandSidebar,
  mode,
  onChangeMode,
  sessionTitle,
  findingCount,
  engineOnline = false,
  onNewScan,
}: TopBarProps) {
  return (
    <header className="topbar">
      <div className="topbar__left">
        {sidebarCollapsed && (
          <button
            type="button"
            className="icon-btn"
            onClick={onExpandSidebar}
            aria-label="Open sidebar"
          >
            <PanelLeftOpen size={17} strokeWidth={1.6} aria-hidden="true" />
          </button>
        )}
        {sessionTitle && <span className="topbar__title">{sessionTitle}</span>}
      </div>

      <div className="mode-toggle" role="tablist" aria-label="Workspace view">
        <span
          className={`mode-toggle__thumb ${mode === 'report' ? 'mode-toggle__thumb--report' : ''}`}
          aria-hidden="true"
        />
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'chat'}
          className={`mode-toggle__btn ${mode === 'chat' ? 'mode-toggle__btn--active' : ''}`}
          onClick={() => onChangeMode('chat')}
        >
          Chat
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'report'}
          className={`mode-toggle__btn ${mode === 'report' ? 'mode-toggle__btn--active' : ''}`}
          onClick={() => onChangeMode('report')}
        >
          <span>Report</span>
          {findingCount > 0 && (
            <span className="mode-toggle__count">{findingCount}</span>
          )}
        </button>
      </div>

      <div className="topbar__right">
        <span
          className="status-pill"
          title={
            engineOnline
              ? 'Connected to live Secondread auditing engine (async queue, AST graph, hybrid index, DAST)'
              : 'Engine server offline — running browser-local static fallback'
          }
        >
          <span
            className="status-pill__dot"
            style={{ backgroundColor: engineOnline ? 'var(--accent-green)' : 'var(--accent-amber)' }}
            aria-hidden="true"
          />
          <span>{engineOnline ? 'Engine · Live' : 'Browser · Local'}</span>
        </span>
        <button
          type="button"
          className="icon-btn"
          onClick={onNewScan}
          aria-label="Start new scan"
          title="New scan"
        >
          <Plus size={17} strokeWidth={1.6} aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}
