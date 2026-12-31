import { useEffect, useState } from 'react';
import {
  BookmarkX,
  Check,
  ChevronRight,
  Copy,
  GitFork,
  MessageSquare,
  ShieldCheck,
  Syringe,
  Terminal,
} from 'lucide-react';
import type { SecurityFinding, SeverityLevel, ToolTarget } from '../types/audit';
import { BrandMark } from './BrandMark';

const PILL_CLASS: Record<SeverityLevel, string> = {
  CRITICAL: 'sev-pill sev-pill--critical',
  HIGH: 'sev-pill sev-pill--high',
  MEDIUM: 'sev-pill sev-pill--medium',
  LOW: 'sev-pill sev-pill--low',
};

const TOOL_ORDER: Array<{ id: ToolTarget; label: string }> = [
  { id: 'antigravity', label: 'Antigravity' },
  { id: 'cursor', label: 'Cursor' },
  { id: 'claude-code', label: 'Claude Code' },
  { id: 'lovable', label: 'Lovable' },
  { id: 'bolt', label: 'Bolt' },
  { id: 'replit', label: 'Replit' },
  { id: 'codex', label: 'Codex' },
];

const STATUS_LABEL: Record<string, string> = {
  VERIFIED_FIXED: 'Verified Fixed',
  PERSISTENT: 'Persistent',
  REGRESSION: 'Regression',
  NEW: 'New',
};

interface FindingCardProps {
  finding: SecurityFinding;
  defaultOpenPrompt?: boolean;
  focused?: boolean;
  cardId?: string;
  onAskFinding?: (finding: SecurityFinding) => void;
  onDismissFinding?: (finding: SecurityFinding, reason: string) => Promise<void> | void;
}

export function FindingCard({
  finding,
  defaultOpenPrompt = false,
  focused = false,
  cardId,
  onAskFinding,
  onDismissFinding,
}: FindingCardProps) {
  const [cardOpen, setCardOpen] = useState(true);
  const [promptOpen, setPromptOpen] = useState(defaultOpenPrompt);
  const [copied, setCopied] = useState(false);
  const [copiedPath, setCopiedPath] = useState(false);
  const [selectedTool, setSelectedTool] = useState<ToolTarget>(
    finding.toolPrompts?.antigravity ? 'antigravity' : 'cursor',
  );
  const [blastOpen, setBlastOpen] = useState(false);
  const [vaccineOpen, setVaccineOpen] = useState(false);
  const [dismissOpen, setDismissOpen] = useState(false);
  const [dismissReason, setDismissReason] = useState('');
  const [dismissBusy, setDismissBusy] = useState(false);

  const activeToolPayload = finding.toolPrompts?.[selectedTool];
  const activePromptText = activeToolPayload?.prompt ?? finding.fixPrompt;

  useEffect(() => {
    if (focused) {
      setCardOpen(true);
      setPromptOpen(true);
    }
  }, [focused]);

  async function handleCopyPrompt() {
    try {
      await navigator.clipboard.writeText(activePromptText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked
    }
  }

  async function handleCopyPath() {
    try {
      await navigator.clipboard.writeText(`${finding.file}:${finding.line}`);
      setCopiedPath(true);
      setTimeout(() => setCopiedPath(false), 1600);
    } catch {
      // Clipboard blocked
    }
  }

  const rawLines =
    finding.codeContext && finding.codeContext.length > 0
      ? finding.codeContext
      : [{ line: finding.line, text: finding.snippet, highlight: true }];

  // Build CodeRabbit-style red (vulnerable) + green (recommended fix) diff lines
  function getSuggestedFixLine(f: SecurityFinding): string | null {
    const t = f.snippet;
    if (f.ruleId === 'permissive-rls') {
      return t
        .replace(/USING\s*\(\s*true\s*\)/i, 'USING (auth.uid() = user_id)')
        .replace(/WITH\s+CHECK\s*\(\s*true\s*\)/i, 'WITH CHECK (auth.uid() = user_id)')
        .replace(/DISABLE\s+ROW\s+LEVEL\s+SECURITY/i, 'ENABLE ROW LEVEL SECURITY');
    }
    if (f.ruleId.startsWith('secret-') || f.ruleId === 'hardcoded-credential') {
      const m = t.match(/([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/);
      const envKey = m ? m[1].toUpperCase() : 'SECRET_KEY';
      return t.replace(/['"`][^'"`]+['"`]/, `process.env.${envKey} ?? ''`);
    }
    if (f.ruleId === 'sql-injection') {
      return '// Use parameterized query: db.query("... WHERE id = $1", [id])';
    }
    if (f.ruleId === 'dep-unpinned-package') {
      return t.replace(/"\*"|"latest"/i, '"^exact.pinned.version"');
    }
    if (f.ruleId === 'dep-possible-typosquat') {
      return '// Verify package name on npm/PyPI before installing';
    }
    if (f.ruleId === 'xss-dom-sink') {
      return '// Sanitize with DOMPurify.sanitize(input) or render as plain JSX text';
    }
    if (f.ruleId === 'unverified-webhook') {
      return "const event = stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET!);";
    }
    return null;
  }

  const diffRows: Array<{ line: number; sign: '-' | '+' | ' '; text: string; kind: 'del' | 'add' | 'ctx' }> = [];
  for (const entry of rawLines) {
    if (entry.highlight) {
      diffRows.push({ line: entry.line, sign: '-', text: entry.text || ' ', kind: 'del' });
      const suggested = getSuggestedFixLine(finding);
      if (suggested && suggested !== entry.text) {
        diffRows.push({ line: entry.line, sign: '+', text: suggested, kind: 'add' });
      }
    } else {
      diffRows.push({ line: entry.line, sign: '+', text: entry.text || ' ', kind: 'add' });
    }
  }
  const delCount = diffRows.filter((r) => r.kind === 'del').length;
  const addCount = diffRows.filter((r) => r.kind === 'add').length;
  const startLineNum = rawLines[0]?.line ?? finding.line;
  const endLineNum = rawLines[rawLines.length - 1]?.line ?? finding.line;

  return (
    <article
      id={cardId}
      className={`comment-card ${focused ? 'comment-card--focused' : ''}`}
      aria-label={`Rank ${finding.rank}: ${finding.title}`}
    >
      {/* Collapsible file path header (matches CodeRabbit reference!) */}
      <button
        type="button"
        className="comment-card__filebar"
        aria-expanded={cardOpen}
        onClick={() => setCardOpen((prev) => !prev)}
      >
        <span className="comment-card__file-left">
          <ChevronRight
            size={15}
            strokeWidth={2}
            className={`comment-card__file-chev ${cardOpen ? 'comment-card__file-chev--open' : ''}`}
            aria-hidden="true"
          />
          <span className="comment-card__filepath">{finding.file}</span>
        </span>
        <span className="comment-card__file-right">
          {finding.verificationStatus && (
            <span
              className={`verif-pill verif-pill--${finding.verificationStatus.toLowerCase()}`}
            >
              {STATUS_LABEL[finding.verificationStatus] ?? finding.verificationStatus}
            </span>
          )}
          <span className="rank-badge">#{finding.rank}</span>
          <span className={PILL_CLASS[finding.severity]}>
            <span className="sev-pill__dot" aria-hidden="true" />
            <span>{finding.severity}</span>
          </span>
        </span>
      </button>

      <div
        className={`collapse-grid ${cardOpen ? 'collapse-grid--open' : ''}`}
        aria-hidden={!cardOpen}
      >
        <div className="collapse-grid__inner">
          <div className="comment-card__subbar">
            <span className="comment-card__diff-range">
              <span>
                Comment on {startLineNum === endLineNum ? `line ${startLineNum}` : `lines +${startLineNum} to +${endLineNum}`}
              </span>
              {delCount > 0 && <span className="diff-stat--del">-{delCount}</span>}
              {addCount > 0 && <span className="diff-stat--add">+{addCount}</span>}
            </span>
            <div className="comment-card__subbar-right">
              <span>
                {finding.category}
                {finding.fixEstimateUsd > 0 ? ` · Fair fix: $${finding.fixEstimateUsd}` : ''}
              </span>
              <button
                type="button"
                className="copy-path-btn"
                onClick={handleCopyPath}
                title="Copy file and line reference"
              >
                {copiedPath ? (
                  <>
                    <Check size={11} strokeWidth={2.2} aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy size={11} strokeWidth={1.7} aria-hidden="true" />
                    <span>Copy location</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* CodeRabbit-style green/red diff code-gutter block */}
          {diffRows.length > 0 && (
            <div className="code-gutter" role="region" aria-label="Code diff excerpt">
              {diffRows.map((entry, idx) => (
                <div
                  key={`${entry.line}-${entry.kind}-${idx}`}
                  className={`code-gutter__line ${
                    entry.kind === 'del'
                      ? 'code-gutter__line--hit'
                      : entry.kind === 'add'
                        ? 'code-gutter__line--add'
                        : ''
                  }`}
                >
                  <span className="code-gutter__num">{entry.line}</span>
                  <span className="code-gutter__sign" aria-hidden="true">{entry.sign}</span>
                  <code className="code-gutter__text">{entry.text || ' '}</code>
                </div>
              ))}
            </div>
          )}

          {/* Crystal-clear plain-English finding body */}
          <div className="comment-card__body">
            <div className="comment-card__author-row">
              <div className="comment-card__author-left">
                <BrandMark className="comment-card__author-mark" />
                <span className="comment-card__author-meta">
                  CodeCherry · {finding.severity[0]}
                  {finding.severity.slice(1).toLowerCase()} · {finding.category}
                  {finding.symbol ? ` · ${finding.symbol}` : ''}
                </span>
              </div>

              <div className="finding-telemetry-pills">
                {finding.verifierVerdict?.verified && (
                  <span
                    className="telemetry-badge"
                    style={{
                      color: 'var(--accent-green)',
                      borderColor: 'var(--accent-green-border)',
                      background: 'var(--accent-green-soft)',
                    }}
                    title={finding.verifierVerdict.negativeControlNotes}
                  >
                    <ShieldCheck size={11} strokeWidth={1.9} aria-hidden="true" />
                    <span>
                      Verified · {finding.verifierVerdict.corroboratingSignals} signal
                      {finding.verifierVerdict.corroboratingSignals === 1 ? '' : 's'}
                    </span>
                  </span>
                )}
                {finding.vaccinePatch?.vaccineStatus === 'VACCINE_VERIFIED' && (
                  <button
                    type="button"
                    className="telemetry-badge telemetry-badge--btn"
                    style={{
                      color: 'var(--accent-green)',
                      borderColor: 'var(--accent-green-border)',
                      background: 'var(--accent-green-soft)',
                    }}
                    onClick={() => setVaccineOpen((p) => !p)}
                    title="Surgical patch verified via in-memory re-scan"
                  >
                    <Syringe size={11} strokeWidth={1.9} aria-hidden="true" />
                    <span>VACCINE VERIFIED</span>
                  </button>
                )}
                {finding.isAiSlop && (
                  <span className="telemetry-badge telemetry-badge--slop" title="Detected deterministically at $0 LLM token cost">
                    AI Slop · $0
                  </span>
                )}
                {finding.reachability === 'PUBLIC_ENTRYPOINT' && (
                  <span className="telemetry-badge telemetry-badge--public" title="Directly reachable from a public route or URL">
                    Public Route
                  </span>
                )}
                {typeof finding.findingRiskScore === 'number' && finding.findingRiskScore > 0 && (
                  <span
                    className={`telemetry-badge ${finding.findingRiskScore >= 65 ? 'telemetry-badge--risk-high' : ''}`}
                    title="Deterministic Risk Score weighted by critical path, blast radius, and public exposure"
                  >
                    Risk {finding.findingRiskScore}/100
                  </span>
                )}
                {typeof finding.blastRadiusCount === 'number' && (
                  <button
                    type="button"
                    className="telemetry-badge telemetry-badge--btn"
                    onClick={() => setBlastOpen((p) => !p)}
                    title="Click to inspect downstream dependent files affected if this file changes"
                  >
                    <GitFork size={11} strokeWidth={1.9} aria-hidden="true" />
                    <span>
                      Blast Radius: {finding.blastRadiusCount} file
                      {finding.blastRadiusCount === 1 ? '' : 's'}
                    </span>
                  </button>
                )}
              </div>
            </div>

            {blastOpen && (
              <div className="blast-drawer">
                <span className="blast-drawer__title">
                  Downstream Blast Radius ({finding.blastRadiusCount ?? 0} affected files):
                </span>
                {(finding.blastRadiusFiles?.length ?? 0) === 0 ? (
                  <span className="blast-drawer__empty">
                    Isolated leaf file — no downstream modules import this file directly.
                  </span>
                ) : (
                  <div className="blast-drawer__list">
                    {finding.blastRadiusFiles!.map((bf) => (
                      <code key={bf} className="citation-chip">
                        {bf}
                      </code>
                    ))}
                  </div>
                )}
              </div>
            )}

            <h3 className="comment-card__title">{finding.title}</h3>
            <p className="comment-card__summary">{finding.summary}</p>

            {vaccineOpen && finding.vaccinePatch && (
              <div
                style={{
                  marginTop: 12,
                  padding: '12px 14px',
                  borderRadius: 10,
                  background: 'var(--bg-code)',
                  border: '1px solid var(--accent-green-border)',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    marginBottom: 8,
                    fontSize: 12,
                    fontWeight: 600,
                    color: 'var(--accent-green)',
                  }}
                >
                  <span>Closed-Loop Vaccine Patch ({finding.vaccinePatch.vaccineStatus})</span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 500, color: 'var(--text-dim)' }}>
                    {finding.vaccinePatch.targetFile}:{finding.vaccinePatch.startLine}
                  </span>
                </div>
                <pre
                  style={{
                    margin: 0,
                    fontFamily: 'var(--font-mono)',
                    fontSize: 11.5,
                    lineHeight: 1.55,
                    overflowX: 'auto',
                  }}
                >
                  {finding.vaccinePatch.unifiedDiff.split('\n').map((line, i) => (
                    <div
                      key={`${i}-${line.slice(0, 10)}`}
                      style={{
                        color: line.startsWith('+') && !line.startsWith('+++')
                          ? 'var(--diff-add-text)'
                          : line.startsWith('-') && !line.startsWith('---')
                            ? 'var(--diff-del-text)'
                            : 'var(--text-dim)',
                        background: line.startsWith('+') && !line.startsWith('+++')
                          ? 'var(--diff-add-bg)'
                          : line.startsWith('-') && !line.startsWith('---')
                            ? 'var(--diff-del-bg)'
                            : 'transparent',
                        padding: '0 6px',
                      }}
                    >
                      {line}
                    </div>
                  ))}
                </pre>
                <div style={{ marginTop: 8, fontSize: 11.5, color: 'var(--text-muted)' }}>
                  <strong>Verification check:</strong> {finding.vaccinePatch.verificationCheck}
                </div>
              </div>
            )}
          </div>

          {/* Prompt for AI agents + 1-Click Copy + Dismiss & Learn bar */}
          <div className="comment-card__prompt-bar">
            <button
              type="button"
              className="prompt-toggle"
              onClick={() => setPromptOpen((prev) => !prev)}
              aria-expanded={promptOpen}
            >
              <ChevronRight
                size={14}
                strokeWidth={2}
                className={`prompt-toggle__chev ${promptOpen ? 'prompt-toggle__chev--open' : ''}`}
                aria-hidden="true"
              />
              <Terminal size={14} strokeWidth={1.7} aria-hidden="true" />
              <span>{promptOpen ? 'Hide prompt for AI agents' : 'Prompt for AI agents'}</span>
            </button>

            <div className="comment-card__actions-right">
              {onDismissFinding && (
                <button
                  type="button"
                  className="copy-btn copy-btn--ghost"
                  onClick={() => setDismissOpen((p) => !p)}
                  title="Suppress this rule+file+symbol in Team Memory for future scans"
                >
                  <BookmarkX size={14} strokeWidth={1.7} aria-hidden="true" />
                  <span>Dismiss &amp; Learn</span>
                </button>
              )}
              {onAskFinding && (
                <button
                  type="button"
                  className="copy-btn copy-btn--ghost"
                  onClick={() => onAskFinding(finding)}
                >
                  <MessageSquare size={14} strokeWidth={1.7} aria-hidden="true" />
                  <span>Ask AI</span>
                </button>
              )}
              <button
                type="button"
                className="copy-btn"
                onClick={handleCopyPrompt}
              >
                {copied ? (
                  <>
                    <Check size={14} strokeWidth={2.2} aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy size={14} strokeWidth={1.8} aria-hidden="true" />
                    <span>Copy Fix Prompt</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {dismissOpen && onDismissFinding && (
            <form
              className="dismiss-panel"
              onSubmit={async (e) => {
                e.preventDefault();
                if (dismissBusy) return;
                setDismissBusy(true);
                try {
                  await onDismissFinding(
                    finding,
                    dismissReason.trim() || 'Handled in upstream architecture / accepted team rule',
                  );
                } finally {
                  setDismissBusy(false);
                }
              }}
            >
              <input
                type="text"
                className="dismiss-panel__input"
                value={dismissReason}
                onChange={(e) => setDismissReason(e.target.value)}
                placeholder="Reason for Team Memory (e.g. 'Auth is handled in upstream middleware')..."
                aria-label="Dismissal reason"
                autoFocus
              />
              <div className="dismiss-panel__actions">
                <button
                  type="button"
                  className="tool-pill"
                  onClick={() => setDismissOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="tool-pill tool-pill--active"
                  disabled={dismissBusy}
                >
                  {dismissBusy ? 'Saving...' : 'Save & Suppress Future Scans'}
                </button>
              </div>
            </form>
          )}

          <div
            className={`collapse-grid ${promptOpen ? 'collapse-grid--open' : ''}`}
            aria-hidden={!promptOpen}
          >
            <div className="collapse-grid__inner">
              <div className="prompt-panel">
                <div className="prompt-panel__label">
                  <span>Ready to paste into your AI builder</span>
                  <span>
                    Rank #{finding.rank}
                    {typeof finding.confidence === 'number'
                      ? ` · ${Math.round(finding.confidence * 100)}% conf`
                      : ''}
                  </span>
                </div>
                {finding.toolPrompts && (
                  <div className="tool-target-pills" role="group" aria-label="Target AI tool">
                    {TOOL_ORDER.filter((t) => finding.toolPrompts?.[t.id]).map((t) => (
                      <button
                        key={t.id}
                        type="button"
                        className={`tool-pill ${selectedTool === t.id ? 'tool-pill--active' : ''}`}
                        onClick={() => setSelectedTool(t.id)}
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>
                )}
                <pre className="prompt-panel__text">{activePromptText}</pre>
                {activeToolPayload?.verificationCommand && (
                  <div className="prompt-verify-row">
                    <span className="prompt-verify-row__label">Verify:</span>
                    <code className="prompt-verify-row__cmd">
                      {activeToolPayload.verificationCommand}
                    </code>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </article>
  );
}
