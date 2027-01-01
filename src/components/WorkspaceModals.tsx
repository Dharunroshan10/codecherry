import { useEffect, useState, type FormEvent } from 'react';
import { X } from 'lucide-react';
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
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    if (!active) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [active, onClose]);

  if (!active || active === 'repo') return null;

  function handleUrlSubmit(e: FormEvent) {
    e.preventDefault();
    if (!webUrl.trim()) {
      setError('Enter a website URL to inspect.');
      return;
    }
    onSubmitUrl({
      webUrl: webUrl.trim(),
      optionalCode: optionalCode.trim(),
      ownershipToken: ownershipToken.trim() || undefined,
    });
    setWebUrl('');
    setOptionalCode('');
    setOwnershipToken('');
    onClose();
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`modal-card ${active === 'rules' ? 'modal-card--wide' : ''}`}
        role="dialog"
        aria-modal="true"
      >
        <div className="modal-head">
          <h2>
            {active === 'url' && 'Scan a Web Link'}
            {active === 'rules' && `Active Security Rules (${SECURITY_RULES_CATALOG.length})`}
            {active === 'settings' && 'Workspace Settings'}
          </h2>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="Close modal"
          >
            <X size={16} strokeWidth={1.7} aria-hidden="true" />
          </button>
        </div>

        {active === 'url' && (
          <form className="modal-body" onSubmit={handleUrlSubmit}>
            <p className="modal-desc">
              Paste a live web app URL. Because browsers block reading another site’s source directly (CORS), you can optionally paste HTML, SQL, or code snippets below for an instant deep scan.
            </p>
            <div>
              <label htmlFor="web-url-input" className="field-label">
                Website URL
              </label>
              <input
                id="web-url-input"
                type="text"
                className="field-input"
                autoFocus
                value={webUrl}
                onChange={(e) => {
                  setWebUrl(e.target.value);
                  setError(null);
                }}
                placeholder="https://myapp.com"
              />
            </div>
            <div>
              <label htmlFor="web-owner-token" className="field-label">
                Ownership verify token (optional, unlocks read-only endpoint checks)
              </label>
              <input
                id="web-owner-token"
                type="text"
                className="field-input"
                value={ownershipToken}
                onChange={(e) => setOwnershipToken(e.target.value)}
                placeholder="Matches /.well-known/codecherry-verify.txt"
              />
            </div>
            <div>
              <label htmlFor="optional-code-input" className="field-label">
                Optional pasted code / SQL / HTML to scan deeper
              </label>
              <textarea
                id="optional-code-input"
                className="field-textarea"
                value={optionalCode}
                onChange={(e) => setOptionalCode(e.target.value)}
                placeholder="Paste any .sql policy, component, or webhook code here..."
              />
            </div>
            {error && <p className="modal-error">{error}</p>}
            <div className="modal-actions">
              <button type="button" className="btn-secondary" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="btn-primary">
                Analyze link
              </button>
            </div>
          </form>
        )}

        {active === 'rules' && (
          <div className="modal-body">
            <p className="modal-desc">
              Every uploaded file or fetched repo is scanned locally against these ranked rules — secrets are automatically redacted before display.
            </p>
            <div className="rules-list">
              {SECURITY_RULES_CATALOG.map((rule) => (
                <div key={rule.id} className="rule-row">
                  <div className="rule-row__top">
                    <span className="rule-row__title">{rule.title}</span>
                    <span
                      className={`sev-pill sev-pill--${rule.severity.toLowerCase()}`}
                    >
                      <span className="sev-pill__dot" aria-hidden="true" />
                      {rule.severity}
                    </span>
                  </div>
                  <p className="rule-row__desc">
                    {rule.description} · Est. fix: ${rule.fixEstimateUsd}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {active === 'settings' && (
          <div className="modal-body">
            <div className="rule-row">
              <p className="rule-row__title">Privacy &amp; storage</p>
              <p className="rule-row__desc">
                No login required. Code folders and files are scanned directly in your browser memory and never uploaded to any backend. Scan summaries stay in your browser’s localStorage ({historyCount} saved scan{historyCount === 1 ? '' : 's'}).
              </p>
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-danger"
                onClick={() => {
                  onClearHistory();
                  onClose();
                }}
              >
                Clear local scan history
              </button>
              <button type="button" className="btn-primary" onClick={onClose}>
                Done
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
