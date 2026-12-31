import crypto from 'node:crypto';
import path from 'node:path';
import type {
  AttackChain,
  AttackChainHop,
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  NormalizedFinding,
  SeverityLevel,
} from '../types.ts';
import type { FileBlastInfo } from './blastRadius.ts';

const SEVERITY_WEIGHT: Record<SeverityLevel, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function sanitizeMermaidLabel(raw: string): string {
  return raw
    .replace(/["`<>[\]{}]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 34);
}

function shortFileLabel(filePath: string): string {
  if (/^https?:\/\//i.test(filePath)) {
    try {
      const u = new URL(filePath);
      return `${u.host}${u.pathname === '/' ? '' : u.pathname}`;
    } catch {
      return filePath.slice(0, 30);
    }
  }
  const base = path.posix.basename(filePath);
  const dir = path.posix.dirname(filePath);
  const parent = dir && dir !== '.' ? path.posix.basename(dir) : '';
  return parent ? `${parent}/${base}` : base;
}

function isImpactFinding(f: Pick<NormalizedFinding, 'severity' | 'category' | 'ruleId'>): boolean {
  if (f.severity !== 'CRITICAL' && f.severity !== 'HIGH') return false;
  return /(database|auth|payments|secrets|injection|ssrf|xss|cors|cookies|transport)/i.test(
    f.category,
  ) || /rls|sql|command|webhook|secret|jwt|idor|price|ssrf|xss|env/i.test(f.ruleId);
}

function impactDescriptionForFinding(f: Pick<NormalizedFinding, 'category' | 'ruleId' | 'title'>): string {
  const r = f.ruleId.toLowerCase();
  if (r.includes('rls') || f.category === 'Database') return 'Unrestricted Database Data Exposure';
  if (r.includes('sql')) return 'Arbitrary SQL Read/Write Compromise';
  if (r.includes('command')) return 'Remote Server Command Execution';
  if (r.includes('secret') || r.includes('env')) return 'Credential & Cloud Account Takeover';
  if (r.includes('webhook') || r.includes('price')) return 'Forged Payments & Free Access Bypass';
  if (r.includes('jwt')) return 'Admin / Account Impersonation';
  if (r.includes('idor')) return 'Cross-User Private Data Breach';
  if (r.includes('ssrf')) return 'Internal Network / Metadata Access';
  if (r.includes('xss')) return 'Session Hijacking via Script Injection';
  if (r.includes('mass-assignment')) return 'Privilege Escalation via Mass Assignment';
  return f.title.slice(0, 42);
}

/**
 * Multi-Hop Attack-Chain Builder (Kill-Chain Graph).
 *
 * Traces how an attacker actually chains entrypoints -> intermediate modules -> vulnerable sinks
 * using the real AST dependency graph, symbol routes, and verified findings.
 */
export function buildAttackChains(params: {
  files: CollectedFile[];
  symbols: CodeSymbol[];
  edges: CodeEdge[];
  blastByFile: Map<string, FileBlastInfo>;
  findings: Array<
    Pick<
      NormalizedFinding,
      'id' | 'ruleId' | 'severity' | 'category' | 'title' | 'file' | 'line' | 'reachability' | 'sourceStage'
    >
  >;
}): {
  chains: AttackChain[];
  mermaid: string;
} {
  const { symbols, edges, blastByFile, findings } = params;
  const knownFiles = new Set(params.files.map((f) => f.path));

  // Forward adjacency: caller/route -> imported/called file
  const forward = new Map<string, Set<string>>();
  for (const f of knownFiles) forward.set(f, new Set());
  for (const e of edges) {
    if (
      (e.kind === 'import' || e.kind === 'export' || e.kind === 'call' || e.kind === 'route_handler') &&
      e.fromFile !== e.toFile &&
      knownFiles.has(e.toFile)
    ) {
      const set = forward.get(e.fromFile) ?? new Set<string>();
      set.add(e.toFile);
      forward.set(e.fromFile, set);
    }
  }

  const findingsByFile = new Map<string, typeof findings>();
  for (const f of findings) {
    const arr = findingsByFile.get(f.file) ?? [];
    arr.push(f);
    findingsByFile.set(f.file, arr);
  }

  const symbolsByFile = new Map<string, CodeSymbol[]>();
  for (const s of symbols) {
    const arr = symbolsByFile.get(s.file) ?? [];
    arr.push(s);
    symbolsByFile.set(s.file, arr);
  }

  // Entry points: files with routes, public reachability, or API/handler naming
  const entryFiles = new Set<string>();
  for (const f of knownFiles) {
    const fileSyms = symbolsByFile.get(f) ?? [];
    const isRouteFile =
      fileSyms.some((s) => s.isRoute) ||
      /(^|\/)(api|routes?|pages?|app|handlers?|controllers?|functions?)\//i.test(f);
    if (isRouteFile) entryFiles.add(f);
  }

  const chains: AttackChain[] = [];
  const seenKeys = new Set<string>();

  // 1. Multi-hop BFS from public entrypoints to files hosting CRITICAL/HIGH impact sinks
  for (const entryFile of entryFiles) {
    const entrySyms = symbolsByFile.get(entryFile) ?? [];
    const hasAuthMiddleware = entrySyms.some((s) => s.isAuthMiddleware);

    const queue: Array<{ path: string[] }> = [{ path: [entryFile] }];
    const visited = new Set<string>([entryFile]);

    while (queue.length > 0 && chains.length < 24) {
      const cur = queue.shift()!;
      const tail = cur.path[cur.path.length - 1];

      // Check if tail (when length >= 2) has a high-impact finding
      if (cur.path.length >= 2) {
        const sinkHits = (findingsByFile.get(tail) ?? [])
          .filter(isImpactFinding)
          .sort((a, b) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity]);

        if (sinkHits.length > 0) {
          const topSink = sinkHits[0];
          const key = `${entryFile}=>${tail}:${topSink.ruleId}`;
          if (!seenKeys.has(key)) {
            seenKeys.add(key);

            const hops: AttackChainHop[] = cur.path.map((p, idx) => {
              const isFirst = idx === 0;
              const isLast = idx === cur.path.length - 1;
              return {
                step: idx + 1,
                file: p,
                line: isLast ? topSink.line : undefined,
                role: isFirst ? 'entry' : isLast ? 'sink' : 'pivot',
                label: isFirst
                  ? `Public entry: ${shortFileLabel(p)}`
                  : isLast
                    ? `${topSink.title}`
                    : `Calls ${shortFileLabel(p)}`,
                findingId: isLast ? topSink.id : undefined,
              };
            });

            const impactLabel = impactDescriptionForFinding(topSink);
            hops.push({
              step: hops.length + 1,
              file: topSink.file,
              line: topSink.line,
              role: 'impact',
              label: impactLabel,
              findingId: topSink.id,
            });

            const blastCount = blastByFile.get(tail)?.downstreamFiles.length ?? 0;
            const exploitabilityScore = Math.min(
              100,
              (topSink.severity === 'CRITICAL' ? 76 : 58) +
                (hasAuthMiddleware ? -8 : 12) +
                Math.min(12, blastCount * 3),
            );

            const id = `chain-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 8)}`;
            chains.push({
              id,
              title: `${shortFileLabel(entryFile)} → ${impactLabel}`,
              severity: topSink.severity,
              exploitabilityScore: Math.max(25, exploitabilityScore),
              entryPoint: entryFile,
              impactTarget: `${tail}:${topSink.line}`,
              hops,
              summary: `An external caller hitting ${shortFileLabel(entryFile)} traverses ${cur.path.length - 1} import/call hop(s) into ${shortFileLabel(tail)}:${topSink.line} (${topSink.ruleId}).`,
              mitigationPriority: 0,
            });
          }
        }
      }

      if (cur.path.length >= 4) continue;
      for (const next of forward.get(tail) ?? []) {
        if (!visited.has(next)) {
          visited.add(next);
          queue.push({ path: [...cur.path, next] });
        }
      }
    }
  }

  // 2. Direct high-impact exposure chains (standalone CRITICAL/HIGH on routes, SQL policies, or live URLs)
  for (const f of findings) {
    if (!isImpactFinding(f)) continue;
    if (f.severity !== 'CRITICAL' && f.sourceStage !== 'stage3_dast') continue;

    const directCovered = chains.some((c) => c.hops.some((h) => h.findingId === f.id));
    if (directCovered) continue;

    const key = `direct:${f.file}:${f.ruleId}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);

    const impactLabel = impactDescriptionForFinding(f);
    const id = `chain-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 8)}`;
    const isPublic =
      f.sourceStage === 'stage3_dast' ||
      f.reachability === 'PUBLIC_ENTRYPOINT' ||
      entryFiles.has(f.file) ||
      f.file.endsWith('.sql');

    const hops: AttackChainHop[] = [
      {
        step: 1,
        file: f.file,
        role: 'entry',
        label: f.sourceStage === 'stage3_dast'
          ? 'Internet Attacker / Browser'
          : f.file.endsWith('.sql')
            ? 'Unauthenticated PostgREST / Anon Key'
            : 'Public HTTP Caller',
      },
      {
        step: 2,
        file: f.file,
        line: f.line,
        role: 'sink',
        label: `${shortFileLabel(f.file)}:${f.line} (${f.ruleId})`,
        findingId: f.id,
      },
      {
        step: 3,
        file: f.file,
        line: f.line,
        role: 'impact',
        label: impactLabel,
        findingId: f.id,
      },
    ];

    const blastCount = blastByFile.get(f.file)?.downstreamFiles.length ?? 0;
    const exploitabilityScore = Math.min(
      100,
      (f.severity === 'CRITICAL' ? 78 : 54) + (isPublic ? 10 : 0) + Math.min(12, blastCount * 3),
    );

    chains.push({
      id,
      title: `${shortFileLabel(f.file)} → ${impactLabel}`,
      severity: f.severity,
      exploitabilityScore,
      entryPoint: hops[0].label,
      impactTarget: `${f.file}:${f.line}`,
      hops,
      summary: `Direct exposure at ${f.file}:${f.line} enables ${impactLabel.toLowerCase()} without requiring multi-service pivoting.`,
      mitigationPriority: 0,
    });
  }

  // Sort strictly by severity & exploitability score, keep top 8
  chains.sort(
    (a, b) =>
      SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity] ||
      b.exploitabilityScore - a.exploitabilityScore,
  );
  const topChains = chains.slice(0, 8).map((c, idx) => ({
    ...c,
    mitigationPriority: idx + 1,
  }));

  const mermaid = renderAttackChainMermaid(topChains);
  return { chains: topChains, mermaid };
}

export function renderAttackChainMermaid(chains: AttackChain[]): string {
  if (chains.length === 0) return '';

  const lines: string[] = [
    'flowchart LR',
    '  subgraph SGEntry["Entrypoints"]',
  ];

  const entryIds: string[] = [];
  const pivotIds: string[] = [];
  const impactIds: string[] = [];
  const nodeMap = new Map<string, string>();
  let nextIdx = 0;

  const ensureNode = (key: string, label: string, role: AttackChainHop['role']): string => {
    const existing = nodeMap.get(key);
    if (existing) return existing;
    const id = `AC${++nextIdx}`;
    nodeMap.set(key, id);
    const clean = sanitizeMermaidLabel(label);
    if (role === 'entry') entryIds.push(`    ${id}["${clean}"]`);
    else if (role === 'impact') impactIds.push(`    ${id}["${clean}"]`);
    else pivotIds.push(`    ${id}["${clean}"]`);
    return id;
  };

  const edgeLines: string[] = [];
  const seenEdges = new Set<string>();

  for (const chain of chains.slice(0, 5)) {
    const hopIds = chain.hops.map((h) => {
      const k =
        h.role === 'impact'
          ? `impact:${h.label}`
          : `${h.role}:${h.file}:${h.line ?? 0}`;
      return ensureNode(k, h.role === 'impact' ? h.label : shortFileLabel(h.file), h.role);
    });
    for (let i = 0; i < hopIds.length - 1; i++) {
      const edgeKey = `${hopIds[i]}->${hopIds[i + 1]}`;
      if (!seenEdges.has(edgeKey)) {
        seenEdges.add(edgeKey);
        edgeLines.push(`  ${hopIds[i]} --> ${hopIds[i + 1]}`);
      }
    }
  }

  lines.push(...entryIds, '  end');
  if (pivotIds.length > 0) {
    lines.push('  subgraph SGPivot["Pivots & Vulnerable Sinks"]', ...pivotIds, '  end');
  }
  lines.push('  subgraph SGImpact["Business Impact"]', ...impactIds, '  end');
  lines.push(...edgeLines);

  // Use class names compatible with MermaidArchitectureView SVG renderer (`crit`, `warn`, `clean`)
  for (const id of entryIds) {
    const m = id.trim().match(/^(AC\d+)/);
    if (m) lines.push(`  class ${m[1]} warn`);
  }
  for (const id of pivotIds) {
    const m = id.trim().match(/^(AC\d+)/);
    if (m) lines.push(`  class ${m[1]} warn`);
  }
  for (const id of impactIds) {
    const m = id.trim().match(/^(AC\d+)/);
    if (m) lines.push(`  class ${m[1]} crit`);
  }

  return lines.join('\n');
}
