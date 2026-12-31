import { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  FolderOpen,
  Layers,
  ShieldCheck,
  Swords,
} from 'lucide-react';
import type {
  ScanSummary,
  SecurityFinding,
  SemanticStackName,
  SeverityLevel,
} from '../types/audit';
import { FindingCard } from './FindingCard';
import { MermaidArchitectureView } from './MermaidArchitectureView';
import { ScorecardSummary } from './ScorecardSummary';

type FilterKind = 'ALL' | SeverityLevel;

const STACK_ORDER: SemanticStackName[] = [
  '1. Data Layer & Schema',
  '2. Auth, Billing & Security',
  '3. API Routes & Backend',
  '4. Frontend UI & Components',
  '5. Supply Chain & Runtime Config',
];

interface RankedReportViewProps {
  scan: ScanSummary | null;
  onStartScan: () => void;
  onAuditWorkspace: () => void;
  onAskFinding?: (finding: SecurityFinding) => void;
  onDismissFinding?: (finding: SecurityFinding, reason: string) => Promise<void> | void;
  onRescan?: (auditId: string) => void;
  rescanning?: boolean;
}

export function RankedReportView({
  scan,
  onStartScan,
  onAuditWorkspace,
  onAskFinding,
  onDismissFinding,
  onRescan,
  rescanning = false,
}: RankedReportViewProps) {
  const [filter, setFilter] = useState<FilterKind>('ALL');
  const [query, setQuery] = useState('');
  const [diagramMode, setDiagramMode] = useState<'architecture' | 'attack_chains'>('architecture');
  const [copiedBadge, setCopiedBadge] = useState(false);

  const filtered = useMemo(() => {
    if (!scan) return [];
    const q = query.trim().toLowerCase();
    return scan.findings.filter((f) => {
      if (filter !== 'ALL' && f.severity !== filter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.file.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q) ||
        f.summary.toLowerCase().includes(q) ||
        (f.semanticStack || '').toLowerCase().includes(q)
      );
    });
  }, [scan, filter, query]);

  const groupedStacks = useMemo(() => {
    const groups = new Map<SemanticStackName, SecurityFinding[]>();
    for (const st of STACK_ORDER) groups.set(st, []);
    for (const f of filtered) {
      const key = f.semanticStack ?? '3. API Routes & Backend';
      const arr = groups.get(key) ?? [];
      arr.push(f);
      groups.set(key, arr);
    }
    return STACK_ORDER.map((stack) => ({
      stack,
      items: groups.get(stack) ?? [],
    })).filter((g) => g.items.length > 0);
  }, [filtered]);

  async function handleCopyBadgeMarkdown() {
    if (!scan?.trustCertificate?.badgeMarkdown) return;
    try {
      await navigator.clipboard.writeText(scan.trustCertificate.badgeMarkdown);
      setCopiedBadge(true);
      setTimeout(() => setCopiedBadge(false), 1800);
    } catch {
      // clipboard blocked
    }
  }

  if (!scan) {
    return (
      <div className="empty-state">
        <div className="empty-state__hero">
          <FolderOpen
            size={36}
            strokeWidth={1.4}
            style={{ color: 'var(--text-dim)' }}
            aria-hidden="true"
          />
          <h2 className="empty-state__heading">No report yet</h2>
          <p className="empty-state__sub">
            Run a live scan on a folder, zip archive, repo, or URL to generate your Blast Radius graph, Attack Chains, Verified Vaccine fixes, and signed Trust Certificate.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', justifyContent: 'center' }}>
          <button type="button" className="btn-primary" onClick={onStartScan}>
            Go to Chat
          </button>
          <button type="button" className="btn-secondary" onClick={onAuditWorkspace}>
            Audit this workspace live
          </button>
        </div>
      </div>
    );
  }

  const cert = scan.trustCertificate;
  const attackChains = scan.attackChains ?? [];
  const hasAttackDiagram = Boolean(scan.attackChainMermaid?.trim());
  const activeMermaid =
    diagramMode === 'attack_chains' && hasAttackDiagram
      ? scan.attackChainMermaid!
      : scan.architectureMermaid || '';

  return (
    <div className="report-view">
      <div className="report-view__inner">
        <ScorecardSummary
          scan={scan}
          onRescan={onRescan && scan.auditId ? () => onRescan(scan.auditId!) : undefined}
          rescanning={rescanning}
          onJumpToFinding={(finding) => {
            const el = document.getElementById(`report-finding-${finding.id}`);
            el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
          }}
        />

        {/* Signed Security Trust Certificate Strip */}
        {cert && (
          <section
            aria-label="Security Trust Certificate"
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 12,
              padding: '14px 18px',
              borderRadius: 14,
              background: 'var(--bg-surface)',
              border:
                cert.status === 'PASS'
                  ? '1px solid var(--accent-green-border)'
                  : '1px solid var(--border-default)',
              marginBottom: 18,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  minWidth: 42,
                  height: 36,
                  padding: '0 10px',
                  borderRadius: 10,
                  fontWeight: 700,
                  fontSize: 16,
                  color: cert.status === 'PASS' ? 'var(--accent-green)' : 'var(--sev-high-text)',
                  background:
                    cert.status === 'PASS'
                      ? 'var(--accent-green-soft)'
                      : 'var(--sev-high-bg)',
                  border:
                    cert.status === 'PASS'
                      ? '1px solid var(--accent-green-border)'
                      : '1px solid var(--sev-high-border)',
                }}
              >
                {cert.grade}
              </span>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13.5, fontWeight: 600 }}>
                  <ShieldCheck size={14} style={{ color: 'var(--accent-green)' }} aria-hidden="true" />
                  <span>
                    Trust Certificate · {cert.status === 'PASS' ? 'PASS' : 'ACTION REQUIRED'}
                  </span>
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                  ID {cert.certificateId} · HMAC {cert.signatureHmac.slice(0, 12)}… · {cert.verifiedFixesCount} vaccine-verified fix{cert.verifiedFixesCount === 1 ? '' : 'es'}
                  {scan.roePolicy ? ` · RoE: ${scan.roePolicy.mode}` : ''}
                </div>
              </div>
            </div>

            <button
              type="button"
              className="tool-pill"
              onClick={() => void handleCopyBadgeMarkdown()}
              title="Copy signed Markdown badge snippet for your README"
            >
              {copiedBadge ? (
                <>
                  <Check size={12} strokeWidth={2.2} aria-hidden="true" />
                  <span>Copied Badge</span>
                </>
              ) : (
                <>
                  <Copy size={12} strokeWidth={1.8} aria-hidden="true" />
                  <span>Copy Security Badge</span>
                </>
              )}
            </button>
          </section>
        )}

        {/* Multi-Hop Attack Chains Section */}
        {attackChains.length > 0 && (
          <section
            aria-label="Multi-Hop Attack Chains"
            style={{
              padding: '16px 18px',
              borderRadius: 14,
              background: 'var(--bg-surface)',
              border: '1px solid var(--sev-critical-border)',
              marginBottom: 18,
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                marginBottom: 12,
                flexWrap: 'wrap',
              }}
            >
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 13.5, fontWeight: 600 }}>
                <Swords size={15} style={{ color: 'var(--sev-critical-text)' }} aria-hidden="true" />
                <span>Multi-Hop Attack Chains ({attackChains.length})</span>
              </div>
              {hasAttackDiagram && (
                <button
                  type="button"
                  className="tool-pill"
                  onClick={() =>
                    setDiagramMode((m) => (m === 'attack_chains' ? 'architecture' : 'attack_chains'))
                  }
                >
                  {diagramMode === 'attack_chains' ? 'Show Architecture Graph' : 'Visualize Attack Graph'}
                </button>
              )}
            </div>

            <div style={{ display: 'grid', gap: 10 }}>
              {attackChains.slice(0, 4).map((chain) => (
                <div
                  key={chain.id}
                  style={{
                    padding: '11px 14px',
                    borderRadius: 10,
                    background: 'rgba(255, 255, 255, 0.025)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: 6, flexWrap: 'wrap' }}>
                    <span style={{ fontSize: 13, fontWeight: 600 }}>{chain.title}</span>
                    <span
                      style={{
                        fontSize: 11,
                        fontWeight: 600,
                        padding: '2px 8px',
                        borderRadius: 999,
                        color: chain.severity === 'CRITICAL' ? 'var(--sev-critical-text)' : 'var(--sev-high-text)',
                        background: chain.severity === 'CRITICAL' ? 'var(--sev-critical-bg)' : 'var(--sev-high-bg)',
                      }}
                    >
                      Exploitability {chain.exploitabilityScore}/100
                    </span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 6, fontSize: 11.5, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                    {chain.hops.map((hop, idx) => (
                      <span key={`${chain.id}-hop-${hop.step}`} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span
                          style={{
                            padding: '2px 7px',
                            borderRadius: 6,
                            background:
                              hop.role === 'impact'
                                ? 'var(--sev-critical-bg)'
                                : hop.role === 'entry'
                                  ? 'rgba(96, 165, 250, 0.14)'
                                  : 'rgba(255, 255, 255, 0.06)',
                            color:
                              hop.role === 'impact'
                                ? 'var(--sev-critical-text)'
                                : 'var(--text-primary)',
                          }}
                        >
                          {hop.label}
                        </span>
                        {idx < chain.hops.length - 1 && <span aria-hidden="true">→</span>}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Diagram Toggle + SVG Mermaid View */}
        {activeMermaid && (
          <div>
            {hasAttackDiagram && (
              <div style={{ display: 'flex', gap: 6, marginBottom: 8 }}>
                <button
                  type="button"
                  className={`tool-pill ${diagramMode === 'architecture' ? 'tool-pill--active' : ''}`}
                  onClick={() => setDiagramMode('architecture')}
                >
                  Architecture Map
                </button>
                <button
                  type="button"
                  className={`tool-pill ${diagramMode === 'attack_chains' ? 'tool-pill--active' : ''}`}
                  onClick={() => setDiagramMode('attack_chains')}
                >
                  Attack-Chain Graph
                </button>
              </div>
            )}
            <MermaidArchitectureView mermaid={activeMermaid} />
          </div>
        )}

        <div className="report-toolbar">
          <div className="filter-pills" role="group" aria-label="Filter by severity">
            {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as FilterKind[]).map(
              (kind) => (
                <button
                  key={kind}
                  type="button"
                  className={`filter-pill ${filter === kind ? 'filter-pill--active' : ''}`}
                  onClick={() => setFilter(kind)}
                >
                  {kind === 'ALL'
                    ? `All (${scan.findings.length})`
                    : `${kind[0]}${kind.slice(1).toLowerCase()} (${scan.counts[kind]})`}
                </button>
              ),
            )}
          </div>

          <input
            type="search"
            className="report-search"
            placeholder="Filter by file, title, stack, or category..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter findings"
          />
        </div>

        {filtered.length === 0 ? (
          <div className="report-empty">
            No findings match the current filter.
          </div>
        ) : (
          <div className="semantic-stacks">
            {groupedStacks.map((group) => (
              <section key={group.stack} className="semantic-stack">
                <header className="semantic-stack__head">
                  <div className="semantic-stack__title">
                    <Layers size={14} strokeWidth={1.8} aria-hidden="true" />
                    <span>{group.stack}</span>
                  </div>
                  <span className="semantic-stack__count">
                    {group.items.length} issue{group.items.length === 1 ? '' : 's'}
                  </span>
                </header>
                <div className="report-list">
                  {group.items.map((finding) => (
                    <FindingCard
                      key={finding.id}
                      cardId={`report-finding-${finding.id}`}
                      finding={finding}
                      onAskFinding={onAskFinding}
                      onDismissFinding={onDismissFinding}
                    />
                  ))}
                </div>
              </section>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
