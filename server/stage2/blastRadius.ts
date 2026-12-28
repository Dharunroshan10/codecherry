import path from 'node:path';
import type {
  BlastRadiusSummary,
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  NormalizedFinding,
  SemanticStackName,
} from '../types.ts';

const CRITICAL_PATH_RE =
  /(?:auth|login|signin|signup|jwt|session|security|billing|stripe|payment|webhook|rls|migration|\.sql$|database|ledger|credit)/i;

export function classifySemanticStack(
  filePath: string,
  category?: string,
  symbols?: CodeSymbol[],
): SemanticStackName {
  const p = filePath.toLowerCase();
  const cat = (category || '').toLowerCase();

  if (
    p.endsWith('.sql') ||
    /(?:migration|prisma|schema|database|storage|models?|db|pgvector|sqlite|ledger)/i.test(p) ||
    cat === 'database'
  ) {
    return '1. Data Layer & Schema';
  }

  if (
    /(?:auth|security|ssrf|scrubber|webhook|billing|stripe|payment|rls|rate[-_]?limit)/i.test(p) ||
    /(?:auth|payment|secrets)/i.test(cat)
  ) {
    return '2. Auth, Billing & Security';
  }

  if (
    p.endsWith('.tsx') ||
    p.endsWith('.jsx') ||
    p.endsWith('.css') ||
    p.endsWith('.html') ||
    /(?:^src\/components\/|^src\/pages\/|^components\/|^pages\/|ui\/)/i.test(p) ||
    symbols?.some((s) => s.kind === 'component')
  ) {
    return '4. Frontend UI & Components';
  }

  if (
    /(?:package\.json|requirements\.txt|pyproject\.toml|dockerfile|docker-compose|\.env|vite\.config|tsconfig|headers|cookies|cors|exposure)/i.test(
      p,
    ) ||
    /(?:supply chain|headers|cookies|cors|transport|exposure)/i.test(cat)
  ) {
    return '5. Supply Chain & Runtime Config';
  }

  return '3. API Routes & Backend';
}

export interface FileBlastInfo {
  file: string;
  downstreamFiles: string[];
  affectedRoutes: string[];
  affectedComponents: string[];
  isCriticalPath: boolean;
  hasPublicRoute: boolean;
  fileRiskScore: number;
  stack: SemanticStackName;
}

export interface WholeCodebaseGraphResult {
  blastByFile: Map<string, FileBlastInfo>;
  summary: BlastRadiusSummary;
  mermaidFlowchart: string;
}

/**
 * Builds the reverse-dependency graph across all files, computes transitive
 * downstream Blast Radius for every file, calculates deterministic Risk Scores (0-100),
 * and generates a valid Mermaid.js flowchart of the real audited architecture.
 */
export function buildWholeCodebaseGraph(params: {
  files: CollectedFile[];
  symbols: CodeSymbol[];
  edges: CodeEdge[];
  findings: Array<Pick<NormalizedFinding, 'file' | 'severity' | 'category'>>;
}): WholeCodebaseGraphResult {
  const { files, symbols, edges, findings } = params;
  const knownFiles = new Set(files.map((f) => f.path));

  // Reverse adjacency: targetFile -> Set<importerFile>
  const reverseDeps = new Map<string, Set<string>>();
  // Forward adjacency: importerFile -> Set<targetFile>
  const forwardDeps = new Map<string, Set<string>>();

  for (const f of knownFiles) {
    reverseDeps.set(f, new Set());
    forwardDeps.set(f, new Set());
  }

  let internalEdgeCount = 0;
  for (const e of edges) {
    if ((e.kind === 'import' || e.kind === 'export') && e.fromFile !== e.toFile && knownFiles.has(e.toFile)) {
      const rev = reverseDeps.get(e.toFile) ?? new Set<string>();
      if (!rev.has(e.fromFile)) {
        rev.add(e.fromFile);
        reverseDeps.set(e.toFile, rev);
        internalEdgeCount++;
      }
      const fwd = forwardDeps.get(e.fromFile) ?? new Set<string>();
      fwd.add(e.toFile);
      forwardDeps.set(e.fromFile, fwd);
    }
  }

  const symbolsByFile = new Map<string, CodeSymbol[]>();
  for (const s of symbols) {
    const arr = symbolsByFile.get(s.file) ?? [];
    arr.push(s);
    symbolsByFile.set(s.file, arr);
  }

  const findingsByFile = new Map<string, Array<Pick<NormalizedFinding, 'file' | 'severity' | 'category'>>>();
  for (const f of findings) {
    const arr = findingsByFile.get(f.file) ?? [];
    arr.push(f);
    findingsByFile.set(f.file, arr);
  }

  const blastByFile = new Map<string, FileBlastInfo>();

  // Transitive BFS reverse walk for every file to find exact downstream blast radius
  for (const file of knownFiles) {
    const visited = new Set<string>();
    const queue: string[] = [...(reverseDeps.get(file) ?? [])];
    while (queue.length > 0 && visited.size < 250) {
      const next = queue.shift()!;
      if (next === file || visited.has(next)) continue;
      visited.add(next);
      for (const upstreamCaller of reverseDeps.get(next) ?? []) {
        if (!visited.has(upstreamCaller) && upstreamCaller !== file) {
          queue.push(upstreamCaller);
        }
      }
    }

    const downstreamFiles = [...visited].sort();
    const fileSyms = symbolsByFile.get(file) ?? [];
    const affectedRoutes: string[] = [];
    const affectedComponents: string[] = [];

    for (const s of fileSyms) {
      if (s.isRoute) affectedRoutes.push(`${file} (${s.name})`);
      if (s.kind === 'component') affectedComponents.push(s.name);
    }
    for (const df of downstreamFiles) {
      for (const s of symbolsByFile.get(df) ?? []) {
        if (s.isRoute && affectedRoutes.length < 12) affectedRoutes.push(`${df} (${s.name})`);
        if (s.kind === 'component' && affectedComponents.length < 12) affectedComponents.push(s.name);
      }
    }

    const isCriticalPath =
      CRITICAL_PATH_RE.test(file) ||
      fileSyms.some((s) => s.isAuthMiddleware || s.kind === 'policy' || s.kind === 'table');
    const hasPublicRoute = fileSyms.some((s) => s.isRoute) || affectedRoutes.length > 0;
    const fHits = findingsByFile.get(file) ?? [];

    // Deterministic File Risk Score (0-100)
    let risk = 0;
    if (isCriticalPath) risk += 28;
    if (hasPublicRoute) risk += 22;
    risk += Math.min(25, downstreamFiles.length * 4);
    for (const h of fHits) {
      if (h.severity === 'CRITICAL') risk += 25;
      else if (h.severity === 'HIGH') risk += 15;
      else if (h.severity === 'MEDIUM') risk += 8;
      else risk += 3;
    }
    const fileRiskScore = Math.min(100, risk);
    const stack = classifySemanticStack(file, fHits[0]?.category, fileSyms);

    blastByFile.set(file, {
      file,
      downstreamFiles,
      affectedRoutes,
      affectedComponents,
      isCriticalPath,
      hasPublicRoute,
      fileRiskScore,
      stack,
    });
  }

  // Also ensure findings on external URLs or manifests not in knownFiles get deterministic blast info
  for (const f of findings) {
    if (blastByFile.has(f.file)) continue;
    const isCrit = CRITICAL_PATH_RE.test(f.file) || f.severity === 'CRITICAL';
    const stack = classifySemanticStack(f.file, f.category);
    const risk = Math.min(
      100,
      (isCrit ? 32 : 12) +
        (f.severity === 'CRITICAL' ? 40 : f.severity === 'HIGH' ? 26 : f.severity === 'MEDIUM' ? 14 : 6),
    );
    blastByFile.set(f.file, {
      file: f.file,
      downstreamFiles: [],
      affectedRoutes: /^https?:\/\//i.test(f.file) ? [f.file] : [],
      affectedComponents: [],
      isCriticalPath: isCrit,
      hasPublicRoute: /^https?:\/\//i.test(f.file),
      fileRiskScore: risk,
      stack,
    });
  }

  // Deterministic Merge Risk Score (0-100) across the audit
  const publicRoutesCount = symbols.filter((s) => s.isRoute).length;
  const reactComponentsCount = symbols.filter((s) => s.kind === 'component').length;
  const dbModelsCount = symbols.filter((s) => s.kind === 'table' || s.kind === 'policy').length;

  let weightedRisk = 0;
  for (const f of findings) {
    const info = blastByFile.get(f.file);
    const sevBase =
      f.severity === 'CRITICAL' ? 28 : f.severity === 'HIGH' ? 16 : f.severity === 'MEDIUM' ? 7 : 3;
    const pathMult = info?.isCriticalPath ? 1.35 : 1.0;
    const routeBonus = info?.hasPublicRoute ? 5 : 0;
    const blastBonus = Math.min(14, (info?.downstreamFiles.length ?? 0) * 2);
    weightedRisk += Math.round(sevBase * pathMult + routeBonus + blastBonus);
  }
  const mergeRiskScore = findings.length === 0 ? 0 : Math.max(8, Math.min(100, weightedRisk));
  const mergeRiskLabel: BlastRadiusSummary['mergeRiskLabel'] =
    mergeRiskScore >= 75
      ? 'Critical'
      : mergeRiskScore >= 48
        ? 'High'
        : mergeRiskScore >= 22
          ? 'Moderate'
          : 'Low';

  const highImpactFiles = [...blastByFile.values()]
    .filter((b) => b.downstreamFiles.length > 0 || (findingsByFile.get(b.file)?.length ?? 0) > 0)
    .sort((a, b) => b.fileRiskScore - a.fileRiskScore || b.downstreamFiles.length - a.downstreamFiles.length)
    .slice(0, 8)
    .map((b) => ({
      file: b.file,
      downstreamCount: b.downstreamFiles.length,
      riskScore: b.fileRiskScore,
      stack: b.stack,
    }));

  const mermaidFlowchart = generateArchitectureMermaid({
    files,
    blastByFile,
    forwardDeps,
    findingsByFile,
  });

  return {
    blastByFile,
    summary: {
      mergeRiskScore,
      mergeRiskLabel,
      totalGraphNodes: knownFiles.size,
      totalGraphEdges: internalEdgeCount,
      publicRoutesCount,
      reactComponentsCount,
      dbModelsCount,
      highImpactFiles,
    },
    mermaidFlowchart,
  };
}

function sanitizeMermaidLabel(text: string): string {
  return text.replace(/["[\]<>`]/g, '').slice(0, 44);
}

/**
 * Generates a valid, syntax-safe Mermaid.js `flowchart LR` from the real AST graph,
 * selecting the highest-signal files (flagged files + their direct callers/callees + top entrypoints)
 * grouped into clean architectural subgraphs.
 */
function generateArchitectureMermaid(params: {
  files: CollectedFile[];
  blastByFile: Map<string, FileBlastInfo>;
  forwardDeps: Map<string, Set<string>>;
  findingsByFile: Map<string, Array<Pick<NormalizedFinding, 'file' | 'severity' | 'category'>>>;
}): string {
  const { files, blastByFile, forwardDeps, findingsByFile } = params;

  // Pick up to 14 most relevant files for a readable architecture diagram
  const selected = new Set<string>();

  // 1. Flagged files first
  for (const f of findingsByFile.keys()) {
    if (selected.size >= 10) break;
    selected.add(f);
  }

  // 2. Direct neighbors in import graph so edges connect meaningfully
  for (const f of [...selected]) {
    for (const target of forwardDeps.get(f) ?? []) {
      if (selected.size < 14) selected.add(target);
    }
    for (const [src, targets] of forwardDeps.entries()) {
      if (targets.has(f) && selected.size < 14) selected.add(src);
    }
  }

  // 3. Fill remaining slots with highest-blast or entrypoint files from the real scan
  if (selected.size < 10) {
    const ranked = [...files]
      .sort(
        (a, b) =>
          (blastByFile.get(b.path)?.downstreamFiles.length ?? 0) -
          (blastByFile.get(a.path)?.downstreamFiles.length ?? 0),
      )
      .slice(0, 12);
    for (const r of ranked) {
      if (selected.size >= 12) break;
      selected.add(r.path);
    }
  }

  if (selected.size === 0) {
    return 'flowchart LR\n  Empty["No source files indexed in this target"]';
  }

  const nodeIds = new Map<string, string>();
  let idx = 1;
  for (const f of selected) {
    nodeIds.set(f, `N${idx++}`);
  }

  const groups = new Map<SemanticStackName, string[]>();
  const stackOrder: SemanticStackName[] = [
    '4. Frontend UI & Components',
    '3. API Routes & Backend',
    '2. Auth, Billing & Security',
    '1. Data Layer & Schema',
    '5. Supply Chain & Runtime Config',
  ];
  for (const st of stackOrder) groups.set(st, []);

  for (const f of selected) {
    const st = blastByFile.get(f)?.stack ?? classifySemanticStack(f);
    const list = groups.get(st) ?? [];
    list.push(f);
    groups.set(st, list);
  }

  const lines: string[] = ['flowchart LR'];
  let sgIdx = 1;
  for (const st of stackOrder) {
    const items = groups.get(st) ?? [];
    if (items.length === 0) continue;
    const cleanTitle = sanitizeMermaidLabel(st.replace(/^\d+\.\s*/, ''));
    lines.push(`  subgraph SG${sgIdx++}["${cleanTitle}"]`);
    for (const file of items) {
      const id = nodeIds.get(file)!;
      const base = /^https?:\/\//i.test(file)
        ? file.replace(/^https?:\/\//i, '').slice(0, 32)
        : path.posix.basename(file);
      const hits = findingsByFile.get(file) ?? [];
      const badge = hits.length > 0 ? ` (${hits.length} issue${hits.length === 1 ? '' : 's'})` : '';
      lines.push(`    ${id}["${sanitizeMermaidLabel(base + badge)}"]`);
    }
    lines.push('  end');
  }

  // Emit real AST import/dependency edges
  let emittedEdges = 0;
  for (const src of selected) {
    const srcId = nodeIds.get(src)!;
    for (const dst of forwardDeps.get(src) ?? []) {
      const dstId = nodeIds.get(dst);
      if (!dstId || srcId === dstId) continue;
      lines.push(`  ${srcId} --> ${dstId}`);
      emittedEdges++;
    }
  }

  // If target was a single snippet/archive without explicit relative imports, connect layers logically only when multi-layer
  if (emittedEdges === 0 && selected.size > 1) {
    const orderedIds = stackOrder
      .flatMap((st) => (groups.get(st) ?? []).slice(0, 1))
      .map((f) => nodeIds.get(f)!)
      .filter(Boolean);
    for (let i = 0; i < orderedIds.length - 1; i++) {
      lines.push(`  ${orderedIds[i]} -.-> ${orderedIds[i + 1]}`);
    }
  }

  // Highlight flagged nodes in Mermaid style classes
  lines.push('  classDef crit fill:#2d1215,stroke:#f85149,color:#ffdcd7,stroke-width:1.5px;');
  lines.push('  classDef warn fill:#2b1d0e,stroke:#f97316,color:#ffedd5,stroke-width:1.5px;');
  lines.push('  classDef clean fill:#141418,stroke:#3f3f46,color:#e4e4e7,stroke-width:1px;');

  for (const f of selected) {
    const id = nodeIds.get(f)!;
    const hits = findingsByFile.get(f) ?? [];
    if (hits.some((h) => h.severity === 'CRITICAL')) {
      lines.push(`  class ${id} crit;`);
    } else if (hits.length > 0) {
      lines.push(`  class ${id} warn;`);
    } else {
      lines.push(`  class ${id} clean;`);
    }
  }

  return lines.join('\n');
}

export function computeFindingRiskScore(params: {
  finding: Pick<NormalizedFinding, 'severity' | 'confidence' | 'reachability' | 'isAiSlop'>;
  blast?: FileBlastInfo;
}): number {
  const { finding, blast } = params;
  const sevScore =
    finding.severity === 'CRITICAL'
      ? 52
      : finding.severity === 'HIGH'
        ? 36
        : finding.severity === 'MEDIUM'
          ? 20
          : 10;
  const pathBonus = blast?.isCriticalPath ? 18 : 0;
  const routeBonus =
    finding.reachability === 'PUBLIC_ENTRYPOINT' || blast?.hasPublicRoute ? 14 : 0;
  const blastBonus = Math.min(16, (blast?.downstreamFiles.length ?? 0) * 3);
  const deadPenalty = finding.reachability === 'UNREACHABLE_DEAD_CODE' ? -22 : 0;
  const slopCap = finding.isAiSlop ? 48 : 100;
  const raw = Math.round((sevScore + pathBonus + routeBonus + blastBonus + deadPenalty) * Math.max(0.65, finding.confidence));
  return Math.max(5, Math.min(slopCap, raw));
}
