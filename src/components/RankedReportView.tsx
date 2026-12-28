import { useMemo, useState } from 'react';
import { FolderOpen, Layers } from 'lucide-react';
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
            Run a live scan on a folder, zip archive, repo, or URL to generate your Blast Radius graph, Mermaid walkthrough, and ranked fix prompts.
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

        {scan.architectureMermaid && (
          <MermaidArchitectureView mermaid={scan.architectureMermaid} />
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
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by file, stack, bug, or category..."
            aria-label="Filter findings"
          />
        </div>

        {groupedStacks.length === 0 ? (
          <div className="rule-row">
            <p className="rule-row__title">No matching issues</p>
            <p className="rule-row__desc">
              Try clearing your filter or search query.
            </p>
          </div>
        ) : (
          <div className="semantic-stacks">
            {groupedStacks.map(({ stack, items }) => (
              <section key={stack} className="semantic-stack-group" aria-label={stack}>
                <header className="semantic-stack-head">
                  <div className="semantic-stack-head__title">
                    <Layers size={14} strokeWidth={1.8} aria-hidden="true" />
                    <span>{stack}</span>
                  </div>
                  <span className="semantic-stack-head__count">
                    {items.length} finding{items.length === 1 ? '' : 's'}
                  </span>
                </header>

                <div className="findings-stack">
                  {items.map((finding) => (
                    <FindingCard
                      key={finding.id}
                      cardId={`report-finding-${finding.id}`}
                      finding={finding}
                      defaultOpenPrompt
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
