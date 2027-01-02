import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  ChevronRight,
  Globe,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-react';
import { SECURITY_RULES_CATALOG } from '../lib/scanner';

export type ModalKind = null | 'repo' | 'url' | 'rules' | 'settings';

export interface RepoSubmitPayload {
  repoUrl: string;
  gitRef?: string;
  baseSha?: string;
  stagingUrl?: string;
  selectedPaths?: string[];
  sourceLabel?: string;
}

export interface UrlSubmitPayload {
  webUrl: string;
  optionalCode: string;
  ownershipToken?: string;
}

interface WorkspaceModalsProps {
  active: ModalKind;
  onClose: () => void;
  onSubmitUrl: (payload: UrlSubmitPayload) => void;
  historyCount: number;
  onClearHistory: () => void;
}

type RuleFilter = 'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export function WorkspaceModals({
  active,
  onClose,
  onSubmitUrl,
  historyCount,
  onClearHistory,
}: WorkspaceModalsProps) {
  const [webUrl, setWebUrl] = useState('');
  const [optionalCode, setOptionalCode] = useState('');
  const [ownershipToken, setOwnershipToken] = useState('');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [ruleFilter, setRuleFilter] = useState<RuleFilter>('ALL');
  const [confirmClear, setConfirmClear] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    setConfirmClear(false);
    if (!active) {
      setAdvancedOpen(false);
      setRuleFilter('ALL');
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [active, onClose]);

  const ruleCounts = useMemo(() => {
    const counts: Record<RuleFilter, number> = {
      ALL: SECURITY_RULES_CATALOG.length,
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    for (const rule of SECURITY_RULES_CATALOG) {
      if (rule.severity in counts) {
        counts[rule.severity as keyof typeof counts] += 1;
      }
    }
    return counts;
  }, []);

  const filteredRules = useMemo(() => {
    if (ruleFilter === 'ALL') return SECURITY_RULES_CATALOG;
    return SECURITY_RULES_CATALOG.filter((r) => r.severity === ruleFilter);
  }, [ruleFilter]);

  if (!active || active === 'repo') return null;

  function handleUrlSubmit(e: FormEvent) {
    e.preventDefault();
    const cleaned = webUrl.trim();
    if (!cleaned) {
      setError('Enter a website URL to inspect.');
      return;
    }
    onSubmitUrl({
      webUrl: cleaned,
      optionalCode: optionalCode.trim(),
      ownershipToken: ownershipToken.trim() || undefined,
    });
    setWebUrl('');
    setOptionalCode('');
    setOwnershipToken('');
    setAdvancedOpen(false);
    onClose();
  }

  const headerMeta =
    active === 'url'
      ? {
          icon: <Globe size={16} strokeWidth={1.7} aria-hidden="true" />,
          title: 'Scan a live web link',
          sub: 'Checks headers, cookies, exposed bundles, and public endpoints.',
        }
      : active === 'rules'
        ? {
            icon: <ShieldCheck size={16} strokeWidth={1.7} aria-hidden="true" />,
            title: 'Active security rules',
            sub: `${SECURITY_RULES_CATALOG.length} deterministic checks run locally before any AI call.`,
          }
        : {
            icon: <SlidersHorizontal size={16} strokeWidth={1.7} aria-hidden="true" />,
            title: 'Workspace settings',
            sub: 'Local scan storage, privacy model, and history controls.',
          };

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`modal-card ${active === 'rules' ? 'modal-card--wide' : active === 'url' ? 'modal-card--form' : 'modal-card--compact'}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby="workspace-modal-title"
      >
        <div className="modal-head">
          <div className="modal-head__lead">
            <span className="modal-head__icon">{headerMeta.icon}</span>
            <div className="modal-head__text">
              <h2 id="workspace-modal-title">{headerMeta.title}</h2>
              <p className="modal-head__sub">{headerMeta.sub}</p>
            </div>
          </div>
          <button
            type="button"
            className="modal-close"
            onClick={onClose}
            aria-label="Close dialog"
          >
            <X size={15} strokeWidth={1.8} aria-hidden="true" />
          </button>
        </div>

        {active === 'url' && (
          <form className="modal-form" onSubmit={handleUrlSubmit}>
            <div className="modal-body">
              <div className="field-group">
                <label htmlFor="web-url-input" className="field-label">
                  Website URL
                </label>
                <div className="field-icon-wrap">
                  <Globe size={14} strokeWidth={1.7} className="field-icon-wrap__icon" aria-hidden="true" />
                  <input
                    id="web-url-input"
                    type="text"
                    inputMode="url"
                    className="field-input field-input--with-icon"
                    autoFocus
                    value={webUrl}
                    onChange={(e) => {
                      setWebUrl(e.target.value);
                      setError(null);
                    }}
                    placeholder="https://yourapp.com"
                  />
                </div>
                <p className="field-hint">
                  Private IPs and metadata hosts are blocked automatically.
                </p>
              </div>

              <div className="modal-disclosure">
                <button
                  type="button"
                  className="modal-disclosure__toggle"
                  onClick={() => setAdvancedOpen((prev) => !prev)}
                  aria-expanded={advancedOpen}
                >
                  <ChevronRight
                    size={13}
                    strokeWidth={2}
                    className={`modal-disclosure__chev ${advancedOpen ? 'modal-disclosure__chev--open' : ''}`}
                    aria-hidden="true"
                  />
                  <span>Advanced options</span>
                  <span className="modal-disclosure__meta">Ownership token &amp; pasted code</span>
                </button>

                {advancedOpen && (
                  <div className="modal-disclosure__body">
                    <div className="field-group">
                      <label htmlFor="web-owner-token" className="field-label">
                        Ownership verify token
                        <span className="field-label__opt">Optional</span>
                      </label>
                      <input
                        id="web-owner-token"
                        type="text"
                        className="field-input field-input--mono"
                        value={ownershipToken}
                        onChange={(e) => setOwnershipToken(e.target.value)}
                        placeholder="Matches /.well-known/codecherry-verify.txt"
                      />
                      <p className="field-hint">
                        Unlocks safe read-only checks on discovered API and RLS endpoints.
                      </p>
                    </div>

                    <div className="field-group">
                      <label htmlFor="optional-code-input" className="field-label">
                        Code, SQL, or HTML snippet
                        <span className="field-label__opt">Optional</span>
                      </label>
                      <textarea
                        id="optional-code-input"
                        className="field-textarea"
                        value={optionalCode}
                        onChange={(e) => setOptionalCode(e.target.value)}
                        placeholder="Paste any .sql policy, route handler, or webhook snippet..."
                      />
                    </div>
                  </div>
                )}
              </div>

              {error && (
                <p className="modal-error" role="alert">
                  {error}
                </p>
              )}
            </div>

            <div className="modal-foot">
              <span className="modal-foot__hint">Press Esc to cancel</span>
              <div className="modal-actions">
                <button type="button" className="btn-secondary" onClick={onClose}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary">
                  Analyze link
                </button>
              </div>
            </div>
          </form>
        )}

        {active === 'rules' && (
          <>
            <div className="modal-toolbar">
              <div className="modal-seg-filters" role="tablist" aria-label="Filter rules by severity">
                {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as RuleFilter[])
                  .filter((k) => k === 'ALL' || ruleCounts[k] > 0)
                  .map((key) => {
                    const label = key === 'ALL' ? 'All' : key[0] + key.slice(1).toLowerCase();
                    const isActive = ruleFilter === key;
                    return (
                      <button
                        key={key}
                        type="button"
                        role="tab"
                        aria-selected={isActive}
                        className={`modal-filter-chip ${isActive ? 'modal-filter-chip--active' : ''}`}
                        onClick={() => setRuleFilter(key)}
                      >
                        <span>{label}</span>
                        <span className="modal-filter-chip__count">{ruleCounts[key]}</span>
                      </button>
                    );
                  })}
              </div>
            </div>

            <div className="modal-body modal-body--flush">
              <div className="rules-ledger">
                {filteredRules.map((rule) => (
                  <div key={rule.id} className="rules-ledger__row">
                    <div className="rules-ledger__main">
                      <div className="rules-ledger__title-row">
                        <span className="rules-ledger__title">{rule.title}</span>
                        <span
                          className={`sev-pill sev-pill--${rule.severity.toLowerCase()}`}
                        >
                          <span className="sev-pill__dot" aria-hidden="true" />
                          {rule.severity}
                        </span>
                      </div>
                      <p className="rules-ledger__desc">{rule.description}</p>
                    </div>
                    <span className="rules-ledger__est" title="Estimated fair fix cost">
                      ${rule.fixEstimateUsd}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="modal-foot">
              <span className="modal-foot__hint">
                Showing {filteredRules.length} of {SECURITY_RULES_CATALOG.length} rules
              </span>
              <div className="modal-actions">
                <button type="button" className="btn-primary" onClick={onClose}>
                  Done
                </button>
              </div>
            </div>
          </>
        )}

        {active === 'settings' && (
          <>
            <div className="modal-body">
              <div className="settings-list">
                <div className="settings-row">
                  <div className="settings-row__text">
                    <span className="settings-row__title">Secret redaction</span>
                    <span className="settings-row__desc">
                      API keys, tokens, and private keys are masked automatically before any finding is displayed or sent to AI models.
                    </span>
                  </div>
                  <span className="settings-state settings-state--on">Active</span>
                </div>

                <div className="settings-row">
                  <div className="settings-row__text">
                    <span className="settings-row__title">Browser scan history</span>
                    <span className="settings-row__desc">
                      Scan summaries saved in this browser’s local storage. Source files stay in memory during local scans.
                    </span>
                  </div>
                  <span className="settings-state">
                    {historyCount} saved
                  </span>
                </div>

                <div className="settings-row settings-row--danger">
                  <div className="settings-row__text">
                    <span className="settings-row__title">Clear local history</span>
                    <span className="settings-row__desc">
                      Removes saved scan summaries from this browser. Connected account audits are not affected.
                    </span>
                  </div>
                  <button
                    type="button"
                    className={`btn-danger btn-danger--sm ${confirmClear ? 'btn-danger--armed' : ''}`}
                    disabled={historyCount === 0}
                    onClick={() => {
                      if (!confirmClear) {
                        setConfirmClear(true);
                        return;
                      }
                      onClearHistory();
                      setConfirmClear(false);
                      onClose();
                    }}
                  >
                    <Trash2 size={13} strokeWidth={1.8} aria-hidden="true" />
                    <span>{confirmClear ? 'Confirm clear' : 'Clear history'}</span>
                  </button>
                </div>
              </div>
            </div>

            <div className="modal-foot">
              <span className="modal-foot__hint">Changes apply immediately</span>
              <div className="modal-actions">
                <button type="button" className="btn-primary" onClick={onClose}>
                  Done
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
