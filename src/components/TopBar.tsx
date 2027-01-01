import { BarChart3, Crown, Moon, PanelLeftOpen, Plus, Sun, Wallet } from 'lucide-react';
import type { WalletApiSummary } from '../lib/apiClient';
import type { ThemeMode } from '../lib/theme';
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
  theme: ThemeMode;
  onToggleTheme: () => void;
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
  theme,
  onToggleTheme,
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
            <PanelLeftOpen size={16} strokeWidth={1.6} aria-hidden="true" />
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
        {isSubscribed ? (
          <button
            type="button"
            className="status-pill status-pill--clickable status-pill--pro topbar__hide-mobile"
            onClick={onOpenPricing ?? onOpenBilling}
            title="Active CodeCherry Pro subscription"
          >
            <Crown size={13} strokeWidth={1.8} aria-hidden="true" />
            <span>Subscribed · Pro</span>
          </button>
        ) : (
          onOpenPricing && (
            <button
              type="button"
              className="status-pill status-pill--clickable topbar__hide-mobile"
              onClick={onOpenPricing}
              title="View CodeCherry pricing plans (Pro ₹1,100/mo)"
            >
              <span>Pricing</span>
            </button>
          )
        )}

        {onOpenBilling && (
          <button
            type="button"
            className="status-pill status-pill--clickable topbar__hide-mobile"
            onClick={onOpenBilling}
            title="View CodeCherry AI credit wallet & Razorpay plans"
          >
            <Wallet size={13} strokeWidth={1.7} aria-hidden="true" />
            <span>
              {planBadge} · {wallet?.scansAvailable ?? 0} scans
            </span>
          </button>
        )}

        {wallet?.isAdmin && onOpenAdminMargins && (
          <button
            type="button"
            className="icon-btn icon-btn--bordered topbar__hide-mobile"
            onClick={onOpenAdminMargins}
            aria-label="Open admin margins dashboard"
            title="Admin Margins & Prepay Tracker"
          >
            <BarChart3 size={15} strokeWidth={1.6} aria-hidden="true" />
          </button>
        )}

        <span
          className="status-pill topbar__hide-mobile"
          title={
            engineOnline
              ? 'Connected to live CodeCherry auditing engine (metered Gemini gateway, AST graph, DAST)'
              : 'Engine server offline — running browser-local static fallback'
          }
        >
          <span
            className={`status-pill__dot ${engineOnline ? '' : 'status-pill__dot--local'}`}
            aria-hidden="true"
          />
          <span>{engineOnline ? 'Live' : 'Local'}</span>
        </span>

        <button
          type="button"
          className="icon-btn icon-btn--bordered"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
        >
          {theme === 'dark' ? (
            <Sun size={15} strokeWidth={1.7} aria-hidden="true" />
          ) : (
            <Moon size={15} strokeWidth={1.7} aria-hidden="true" />
          )}
        </button>

        <button
          type="button"
          className="icon-btn icon-btn--bordered"
          onClick={onNewScan}
          aria-label="Start new audit"
          title="New audit"
        >
          <Plus size={16} strokeWidth={1.7} aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}
