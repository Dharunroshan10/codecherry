import { BarChart3, Crown, PanelLeftOpen, Plus, Wallet } from 'lucide-react';
import type { WalletApiSummary } from '../lib/apiClient';
import type { WorkspaceMode } from '../types/audit';

interface TopBarProps {
  sidebarCollapsed: boolean;
  onExpandSidebar: () => void;
  mode: WorkspaceMode;
  onChangeMode: (mode: WorkspaceMode) => void;
  sessionTitle: string | null;
  findingCount: number;
  engineOnline?: boolean;
  wallet?: WalletApiSummary | null;
  onOpenPricing?: () => void;
  onOpenBilling?: () => void;
  onOpenAdminMargins?: () => void;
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
  wallet = null,
  onOpenPricing,
  onOpenBilling,
  onOpenAdminMargins,
  onNewScan,
}: TopBarProps) {
  const isSubscribed = Boolean(
    wallet && (wallet.plan === 'pro_monthly' || wallet.subscriptionStatus === 'active'),
  );
  const planBadge =
    wallet?.plan === 'pro_monthly'
      ? 'Pro'
      : wallet?.plan === 'launch_pass'
        ? 'Launch'
        : 'Free';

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
        {isSubscribed && (
          <button
            type="button"
            className="status-pill"
            onClick={onOpenPricing ?? onOpenBilling}
            title="Active CodeCherry Pro subscription"
            style={{
              cursor: 'pointer',
              color: 'var(--accent-green)',
              background: 'var(--accent-green-soft)',
              borderColor: 'var(--accent-green-border)',
              fontWeight: 600,
            }}
          >
            <Crown size={13} strokeWidth={1.8} aria-hidden="true" />
            <span>Subscribed · Pro</span>
          </button>
        )}

        {onOpenPricing && !isSubscribed && (
          <button
            type="button"
            className="status-pill"
            onClick={onOpenPricing}
            title="View CodeCherry pricing plans (Pro ₹1,100/mo)"
            style={{ cursor: 'pointer' }}
          >
            <span>Pricing</span>
          </button>
        )}

        {onOpenBilling && (
          <button
            type="button"
            className="status-pill"
            onClick={onOpenBilling}
            title="View CodeCherry AI credit wallet & Razorpay plans"
            style={{ cursor: 'pointer' }}
          >
            <Wallet size={13} strokeWidth={1.7} aria-hidden="true" />
            <span>
              {planBadge} · {wallet?.scansAvailable ?? 0} scans · {wallet?.chatsAvailable ?? 3} chats
            </span>
          </button>
        )}

        {wallet?.isAdmin && onOpenAdminMargins && (
          <button
            type="button"
            className="icon-btn"
            onClick={onOpenAdminMargins}
            aria-label="Open admin margins dashboard"
            title="Admin Margins & Prepay Tracker"
          >
            <BarChart3 size={16} strokeWidth={1.6} aria-hidden="true" />
          </button>
        )}

        <span
          className="status-pill"
          title={
            engineOnline
              ? 'Connected to live CodeCherry auditing engine (metered Gemini gateway, AST graph, DAST)'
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
