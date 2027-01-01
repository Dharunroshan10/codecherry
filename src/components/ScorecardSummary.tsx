import { useState } from 'react';
import {
  Check,
  ChevronRight,
  Copy,
  FileCode2,
  FlaskConical,
  GitFork,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { buildAllPromptsText } from '../lib/scanner';
import type { ScanSummary, SecurityFinding } from '../types/audit';
import { MermaidArchitectureView } from './MermaidArchitectureView';

interface ScorecardSummaryProps {
  scan: ScanSummary;
  onOpenReport?: () => void;
  onRescan?: () => void;
  rescanning?: boolean;
  onRunVerifyLoop?: () => void;
  verifyingLoop?: boolean;
  onJumpToFinding?: (finding: SecurityFinding) => void;
}

export function ScorecardSummary({
  scan,
  onOpenReport,
  onRescan,
  rescanning = false,
  onRunVerifyLoop,
  verifyingLoop = false,
  onJumpToFinding,
}: ScorecardSummaryProps) {
  const [copiedAll, setCopiedAll] = useState(false);
  const [promptOpen, setPromptOpen] = useState(false);
  const [walkOpen, setWalkOpen] = useState(false);
  const [archOpen, setArchOpen] = useState(true);
  const [overviewOpen, setOverviewOpen] = useState(true);
  const [treeOpen, setTreeOpen] = useState(false);

  const allPromptsText = buildAllPromptsText(scan);
  const riskLabel =
    scan.counts.CRITICAL > 0
      ? 'High'
      : scan.counts.HIGH > 0
        ? 'Moderate'
        : scan.counts.MEDIUM > 0
          ? 'Low'
          : 'Minimal';

  async function handleCopyAll() {
    try {
      await navigator.clipboard.writeText(allPromptsText);
      setCopiedAll(true);
      setTimeout(() => setCopiedAll(false), 1800);
    } catch {
      // Clipboard blocked
    }
  }

  return (
    <section className="summary-card" aria-label="Findings summary">
      {/* Header row */}
      <div className="summary-card__head">
        <div className="summary-card__identity">
          <div className="summary-card__title-block">
            <p className="summary-card__repo">{scan.sourceLabel}</p>
            <p className="summary-card__meta">
              {scan.linesScanned > 0 ? `${scan.linesScanned.toLocaleString()} lines` : 'Live audit'}
              {scan.blastRadiusSummary
                ? ` · ${scan.blastRadiusSummary.totalGraphEdges} graph edges`
                : ''}
              {scan.repoRulesLoaded && scan.repoRulesLoaded.length > 0
                ? ` · Rules: ${scan.repoRulesLoaded.join(', ')}`
                : ''}
              {(scan.suppressedCount ?? 0) > 0
                ? ` · ${scan.suppressedCount} suppressed`
                : ''}
              {scan.llmTelemetry?.llmStatus === 'live'
                ? ` · AI Verified (${scan.llmTelemetry.reasoningModel || scan.llmTelemetry.provider})`
                : scan.llmTelemetry?.llmStatus === 'fallback_no_key'
                  ? ' · Static + AST'
                  : scan.planTier === 'free'
                    ? ' · Layer 1 ($0 AI)'
                    : ''}
            </p>
          </div>
        </div>

        <div className="summary-card__actions">
          {onRunVerifyLoop && scan.sourceKind !== 'url' && (
            <button
              type="button"
              className="copy-btn copy-btn--ghost"
              onClick={onRunVerifyLoop}
              disabled={verifyingLoop}
              title="Run multi-iteration verification & patch-rescan loop to prove findings are real and deterministic"
            >
              <FlaskConical size={13} strokeWidth={1.8} aria-hidden="true" />
              <span>{verifyingLoop ? 'Testing Loop...' : 'Run Test Loop'}</span>
            </button>
          )}
          {onRescan && scan.auditId && (
            <button
              type="button"
              className="copy-btn copy-btn--ghost"
              onClick={onRescan}
              disabled={rescanning}
            >
              <RefreshCw size={13} strokeWidth={1.8} aria-hidden="true" />
              <span>{rescanning ? 'Rescanning...' : 'Re-scan'}</span>
            </button>
          )}
          {onOpenReport && (
            <button
              type="button"
              className="copy-btn copy-btn--ghost"
              onClick={onOpenReport}
            >
              Open full report
            </button>
          )}
          {scan.findings.length > 0 && (
            <button type="button" className="copy-btn" onClick={handleCopyAll}>
              {copiedAll ? (
                <>
                  <Check size={14} strokeWidth={2.2} aria-hidden="true" />
                  <span>Copied all</span>
                </>
              ) : (
                <>
                  <Copy size={14} strokeWidth={1.8} aria-hidden="true" />
                  <span>Copy all prompts</span>
                </>
              )}
            </button>
          )}
        </div>
      </div>

      {/* 4-Cell Architectural Metric Strip */}
      <div className="metric-strip" aria-label="Key audit metrics">
        <div className="metric-cell">
          <span className="metric-cell__label">Safety Score</span>
          <span
            className={`metric-cell__value ${
              scan.score >= 80
                ? 'metric-cell__value--good'
                : scan.score >= 50
                  ? 'metric-cell__value--warn'
                  : 'metric-cell__value--crit'
            }`}
          >
            <span>{scan.score}</span>
            <span className="metric-cell__unit">/100</span>
          </span>
        </div>

        <div className="metric-cell">
          <span className="metric-cell__label">Merge Risk</span>
          <span
            className={`metric-cell__value ${
              (scan.mergeRiskScore ?? 0) >= 65
                ? 'metric-cell__value--crit'
                : (scan.mergeRiskScore ?? 0) >= 35
                  ? 'metric-cell__value--warn'
                  : ''
            }`}
          >
            <span>{typeof scan.mergeRiskScore === 'number' ? scan.mergeRiskScore : '—'}</span>
            {typeof scan.mergeRiskScore === 'number' && (
              <span className="metric-cell__unit">/100</span>
            )}
          </span>
        </div>

        <div className="metric-cell">
          <span className="metric-cell__label">Files Scanned</span>
          <span className="metric-cell__value">
            <span>{scan.filesScanned}</span>
            <span className="metric-cell__unit">
              file{scan.filesScanned === 1 ? '' : 's'}
            </span>
          </span>
        </div>

        <div className="metric-cell">
          <span className="metric-cell__label">Fair Fix Est.</span>
          <span className="metric-cell__value">
            <span>{scan.totalFixUsd > 0 ? `$${scan.totalFixUsd}` : '$0'}</span>
          </span>
        </div>
      </div>

      {/* AI Codebase & File Structure Overview */}
      {scan.architectureOverview && (
        <div className="summary-disclosure">
          <button
            type="button"
            className="summary-disclosure__trigger"
            aria-expanded={overviewOpen}
            onClick={() => setOverviewOpen((p) => !p)}
          >
            <span className="summary-disclosure__left">
              <ChevronRight
                size={15}
                strokeWidth={2}
                className={`summary-disclosure__chev ${overviewOpen ? 'summary-disclosure__chev--open' : ''}`}
                aria-hidden="true"
              />
              <FileCode2 size={14} strokeWidth={1.7} aria-hidden="true" />
              <span>AI Codebase &amp; Structure Overview</span>
            </span>
            <span className="summary-card__meta">
              {scan.architectureOverview.techStack.slice(0, 3).join(' · ') ||
                `${scan.architectureOverview.fileTree.length} paths`}
            </span>
          </button>

          <div
            className={`collapse-grid ${overviewOpen ? 'collapse-grid--open' : ''}`}
            aria-hidden={!overviewOpen}
          >
            <div className="collapse-grid__inner">
              <div className="summary-disclosure__body" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <p style={{ fontSize: '0.86rem', color: 'var(--text-body)', lineHeight: 1.55 }}>
                  {scan.architectureOverview.projectSummary}
                </p>

                {scan.architectureOverview.techStack.length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                    {scan.architectureOverview.techStack.map((tech) => (
                      <span key={tech} className="tech-tag">
                        {tech}
                      </span>
                    ))}
                  </div>
                )}

                {scan.architectureOverview.structureNotes.length > 0 && (
                  <ul style={{ paddingLeft: '18px', display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    {scan.architectureOverview.structureNotes.map((note, idx) => (
                      <li key={idx}>{note}</li>
                    ))}
                  </ul>
                )}

                {scan.architectureOverview.fileTree.length > 0 && (
                  <div>
                    <button
                      type="button"
                      className="copy-btn copy-btn--ghost"
                      style={{ fontSize: '0.74rem', padding: '4px 10px' }}
                      onClick={() => setTreeOpen((t) => !t)}
                    >
                      {treeOpen
                        ? 'Hide file tree'
                        : `Inspect file tree (${scan.architectureOverview.fileTree.length} paths)`}
                    </button>
                    {treeOpen && (
                      <pre className="prompt-panel__text" style={{ marginTop: '8px', maxHeight: '190px', overflow: 'auto', fontSize: '0.73rem' }}>
                        {scan.architectureOverview.fileTree.slice(0, 120).join('\n')}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* CodeRabbit-style Findings bulleted index */}
      <div className="summary-card__section">
        <h3 className="summary-card__heading">
          Findings{scan.findings.length > 0 ? ` (${scan.findings.length})` : ''}
        </h3>

        {scan.findings.length === 0 ? (
          <p className="summary-card__meta">
            No exposed secrets, open database rules, or vulnerable patterns were flagged.
          </p>
        ) : (
          <ul className="findings-index">
            {scan.findings.map((finding) => {
              const sevText =
                finding.severity[0] + finding.severity.slice(1).toLowerCase();
              const sevMod = `findings-index__sev--${finding.severity.toLowerCase()}`;
              return (
                <li key={finding.id}>
                  <button
                    type="button"
                    className="findings-index__btn"
                    onClick={() => onJumpToFinding?.(finding)}
                  >
                    <span className="rank-badge">#{finding.rank}</span>
                    <span className={`findings-index__sev ${sevMod}`}>
                      <span className="findings-index__dot" aria-hidden="true" />
                      <span>{sevText}</span>
                    </span>
                    <ChevronRight
                      size={14}
                      strokeWidth={2}
                      className="findings-index__chev"
                      aria-hidden="true"
                    />
                    <span className="findings-index__title">{finding.title}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* Collapsible: Prompt for AI agents */}
      {scan.findings.length > 0 && (
        <div className="summary-disclosure">
          <button
            type="button"
            className="summary-disclosure__trigger"
            aria-expanded={promptOpen}
            onClick={() => setPromptOpen((p) => !p)}
          >
            <span className="summary-disclosure__left">
              <ChevronRight
                size={15}
                strokeWidth={2}
                className={`summary-disclosure__chev ${promptOpen ? 'summary-disclosure__chev--open' : ''}`}
                aria-hidden="true"
              />
              <Terminal size={14} strokeWidth={1.7} aria-hidden="true" />
              <span>Prompt for AI agents</span>
            </span>
            <span className="summary-card__meta">All {scan.findings.length} ranked issues</span>
          </button>

          <div
            className={`collapse-grid ${promptOpen ? 'collapse-grid--open' : ''}`}
            aria-hidden={!promptOpen}
          >
            <div className="collapse-grid__inner">
              <div className="prompt-panel">
                <div className="prompt-panel__label">
                  <span>Paste into Cursor, Lovable, Bolt, or Replit</span>
                  <span>Ordered #1 → #{scan.findings.length}</span>
                </div>
                <pre className="prompt-panel__text">{allPromptsText}</pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Collapsible: Visual Architecture Walkthrough (Mermaid.js) */}
      {scan.architectureMermaid && (
        <div className="summary-disclosure">
          <button
            type="button"
            className="summary-disclosure__trigger"
            aria-expanded={archOpen}
            onClick={() => setArchOpen((p) => !p)}
          >
            <span className="summary-disclosure__left">
              <ChevronRight
                size={15}
                strokeWidth={2}
                className={`summary-disclosure__chev ${archOpen ? 'summary-disclosure__chev--open' : ''}`}
                aria-hidden="true"
              />
              <GitFork size={14} strokeWidth={1.7} aria-hidden="true" />
              <span>Visual Architecture &amp; Blast Graph</span>
            </span>
            {scan.blastRadiusSummary && (
              <span className="summary-card__meta">
                {scan.blastRadiusSummary.totalGraphNodes} modules ·{' '}
                {scan.blastRadiusSummary.publicRoutesCount} routes ·{' '}
                {scan.blastRadiusSummary.reactComponentsCount} components
              </span>
            )}
          </button>

          <div
            className={`collapse-grid ${archOpen ? 'collapse-grid--open' : ''}`}
            aria-hidden={!archOpen}
          >
            <div className="collapse-grid__inner">
              <div className="summary-disclosure__body">
                <MermaidArchitectureView mermaid={scan.architectureMermaid} />
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Collapsible: Walkthrough */}
      <div className="summary-disclosure">
        <button
          type="button"
          className="summary-disclosure__trigger"
          aria-expanded={walkOpen}
          onClick={() => setWalkOpen((p) => !p)}
        >
          <span className="summary-disclosure__left">
            <ChevronRight
              size={15}
              strokeWidth={2}
              className={`summary-disclosure__chev ${walkOpen ? 'summary-disclosure__chev--open' : ''}`}
              aria-hidden="true"
            />
            <FileCode2 size={14} strokeWidth={1.7} aria-hidden="true" />
            <span>Walkthrough</span>
          </span>
        </button>

        <div
          className={`collapse-grid ${walkOpen ? 'collapse-grid--open' : ''}`}
          aria-hidden={!walkOpen}
        >
          <div className="collapse-grid__inner">
            <div className="summary-disclosure__body">
              <p>{scan.verdict}</p>
              {scan.verificationSummary && (
                <p style={{ marginTop: 6, color: 'var(--accent-green)' }}>
                  Delta vs previous run: {scan.verificationSummary.verifiedFixedCount} fixed ·{' '}
                  {scan.verificationSummary.persistentCount} persistent ·{' '}
                  {scan.verificationSummary.newCount} new ·{' '}
                  {scan.verificationSummary.regressionCount} regression
                </p>
              )}
              {scan.skippedBreakdown && (
                <p style={{ marginTop: 6, color: 'var(--text-dim)', fontSize: '0.8rem' }}>
                  Skipped: {scan.skippedBreakdown.gitignore} gitignore ·{' '}
                  {scan.skippedBreakdown.vendored} vendored ·{' '}
                  {scan.skippedBreakdown.lockfile} lockfile ·{' '}
                  {scan.skippedBreakdown.binary} binary ·{' '}
                  {scan.skippedBreakdown.oversized} &gt;500KB
                  {scan.isPartial ? ` · ${scan.skippedBreakdown.capExceeded} cap-exceeded (partial)` : ''}
                </p>
              )}
              {scan.symbolsCount !== undefined && scan.symbolsCount > 0 && (
                <p style={{ marginTop: 4, color: 'var(--text-dim)', fontSize: '0.8rem' }}>
                  Index graph: {scan.symbolsCount} symbols · {scan.edgesCount ?? 0} edges ·{' '}
                  {scan.chunksCount ?? 0} AST chunks
                </p>
              )}
              {scan.promptVersions && (
                <p style={{ marginTop: 4, color: 'var(--text-dim)', fontSize: '0.8rem' }}>
                  Pipeline: {scan.planTier === 'free' ? 'Layer 1 Deterministic ($0 LLM spend)' : '2-Layer Hybrid (Pass A → B → C Judge)'}
                  {scan.promptVersions.pass_a_model ? ` · A: ${scan.promptVersions.pass_a_model} (${scan.promptVersions.pass_a_version})` : ''}
                  {scan.promptVersions.pass_b_model ? ` · B: ${scan.promptVersions.pass_b_model} (${scan.promptVersions.pass_b_version})` : ''}
                  {scan.promptVersions.pass_c_model ? ` · C: ${scan.promptVersions.pass_c_model} (${scan.promptVersions.pass_c_version})` : ''}
                </p>
              )}
              {scan.promptVersions?.failover_events && scan.promptVersions.failover_events.length > 0 && (
                <p style={{ marginTop: 4, color: 'var(--accent-amber)', fontSize: '0.8rem' }}>
                  Provider failover: {scan.promptVersions.failover_events.join(' | ')}
                </p>
              )}
              {scan.promptVersions?.judge_drift_alerts && scan.promptVersions.judge_drift_alerts.length > 0 && (
                <p style={{ marginTop: 4, color: 'var(--accent-amber)', fontSize: '0.8rem' }}>
                  Guardrail alerts: {scan.promptVersions.judge_drift_alerts.join(' · ')}
                </p>
              )}
              {scan.notes.map((note) => (
                <p key={note} style={{ marginTop: 6, color: 'var(--text-muted)' }}>
                  {note}
                </p>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Risk Status Row */}
      <div className="summary-meta-rows">
        <span className="summary-meta-row">
          <ShieldAlert size={14} strokeWidth={1.7} aria-hidden="true" />
          <span>
            Security risk: <strong>{riskLabel}</strong>
          </span>
        </span>
        <span className="summary-meta-row">
          <span>
            {scan.counts.CRITICAL} Critical · {scan.counts.HIGH} High ·{' '}
            {scan.counts.MEDIUM} Medium · {scan.counts.LOW} Low
          </span>
        </span>
      </div>
    </section>
  );
}
