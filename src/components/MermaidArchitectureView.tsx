import { useMemo, useState } from 'react';
import { Check, Code2, Copy, GitFork } from 'lucide-react';

interface ParsedSubgraph {
  id: string;
  title: string;
  nodes: Array<{
    id: string;
    label: string;
    tone: 'crit' | 'warn' | 'clean';
  }>;
}

interface ParsedEdge {
  from: string;
  to: string;
  dashed: boolean;
}

function parseMermaidFlowchart(source: string): {
  subgraphs: ParsedSubgraph[];
  edges: ParsedEdge[];
} {
  const subgraphs: ParsedSubgraph[] = [];
  const edges: ParsedEdge[] = [];
  const classMap = new Map<string, 'crit' | 'warn' | 'clean'>();
  let currentSg: ParsedSubgraph | null = null;
  const standaloneNodes: ParsedSubgraph['nodes'] = [];

  for (const rawLine of source.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('flowchart') || line.startsWith('classDef')) continue;

    const sgMatch = line.match(/^subgraph\s+([A-Za-z0-9_]+)\s*\["([^"]+)"\]/);
    if (sgMatch) {
      currentSg = { id: sgMatch[1], title: sgMatch[2], nodes: [] };
      subgraphs.push(currentSg);
      continue;
    }

    if (line === 'end') {
      currentSg = null;
      continue;
    }

    const clsMatch = line.match(/^class\s+([A-Za-z0-9_]+)\s+(crit|warn|clean);?$/);
    if (clsMatch) {
      classMap.set(clsMatch[1], clsMatch[2] as 'crit' | 'warn' | 'clean');
      continue;
    }

    const edgeMatch = line.match(/^([A-Za-z0-9_]+)\s*(-\.->|-->)\s*([A-Za-z0-9_]+)$/);
    if (edgeMatch) {
      edges.push({
        from: edgeMatch[1],
        to: edgeMatch[3],
        dashed: edgeMatch[2] === '-.->',
      });
      continue;
    }

    const nodeMatch = line.match(/^([A-Za-z0-9_]+)\s*\["([^"]+)"\]$/);
    if (nodeMatch) {
      const node = { id: nodeMatch[1], label: nodeMatch[2], tone: 'clean' as const };
      if (currentSg) currentSg.nodes.push(node);
      else standaloneNodes.push(node);
    }
  }

  if (standaloneNodes.length > 0 && subgraphs.length === 0) {
    subgraphs.push({ id: 'SG0', title: 'Audited Target', nodes: standaloneNodes });
  }

  for (const sg of subgraphs) {
    for (const n of sg.nodes) {
      n.tone = classMap.get(n.id) ?? 'clean';
    }
  }

  return { subgraphs: subgraphs.filter((s) => s.nodes.length > 0), edges };
}

export function MermaidArchitectureView({ mermaid }: { mermaid: string }) {
  const [showRaw, setShowRaw] = useState(false);
  const [copied, setCopied] = useState(false);

  const parsed = useMemo(() => parseMermaidFlowchart(mermaid), [mermaid]);

  const layout = useMemo(() => {
    const colWidth = 224;
    const colGap = 44;
    const padX = 20;
    const padY = 20;
    const headerH = 30;
    const nodeH = 36;
    const nodeGap = 12;

    const coords = new Map<string, { x: number; y: number; w: number; h: number }>();
    let maxColHeight = 140;

    parsed.subgraphs.forEach((sg, colIdx) => {
      const colX = padX + colIdx * (colWidth + colGap);
      const sgHeight = headerH + 16 + sg.nodes.length * (nodeH + nodeGap);
      if (sgHeight + padY * 2 > maxColHeight) maxColHeight = sgHeight + padY * 2;

      sg.nodes.forEach((node, nIdx) => {
        const nx = colX + 12;
        const ny = padY + headerH + 8 + nIdx * (nodeH + nodeGap);
        coords.set(node.id, { x: nx, y: ny, w: colWidth - 24, h: nodeH });
      });
    });

    const totalWidth = Math.max(
      360,
      padX * 2 + parsed.subgraphs.length * colWidth + Math.max(0, parsed.subgraphs.length - 1) * colGap,
    );

    return { coords, totalWidth, totalHeight: maxColHeight, colWidth, colGap, padX, padY, headerH, nodeH, nodeGap };
  }, [parsed]);

  async function handleCopyMermaid() {
    try {
      await navigator.clipboard.writeText(mermaid);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // clipboard blocked
    }
  }

  if (!mermaid.trim()) return null;

  return (
    <div className="mermaid-card" aria-label="Visual architecture data-flow diagram">
      <div className="mermaid-card__head">
        <div className="mermaid-card__title">
          <GitFork size={14} strokeWidth={1.8} aria-hidden="true" />
          <span>Architecture Data-Flow &amp; Blast Graph (Mermaid.js)</span>
        </div>

        <div className="mermaid-card__actions">
          <button
            type="button"
            className="tool-pill"
            onClick={() => setShowRaw((p) => !p)}
          >
            <Code2 size={12} strokeWidth={1.8} aria-hidden="true" />
            <span>{showRaw ? 'Visual Diagram' : 'Mermaid Source'}</span>
          </button>
          <button
            type="button"
            className="tool-pill"
            onClick={handleCopyMermaid}
          >
            {copied ? (
              <>
                <Check size={12} strokeWidth={2.2} aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy size={12} strokeWidth={1.8} aria-hidden="true" />
                <span>Copy Mermaid</span>
              </>
            )}
          </button>
        </div>
      </div>

      {showRaw ? (
        <pre className="mermaid-card__raw">{mermaid}</pre>
      ) : (
        <div className="mermaid-card__canvas">
          <svg
            viewBox={`0 0 ${layout.totalWidth} ${layout.totalHeight}`}
            width={layout.totalWidth}
            height={layout.totalHeight}
            className="mermaid-svg"
            role="img"
            aria-label="AST architecture flowchart"
          >
            <defs>
              <marker
                id="mermaid-arrow"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--diagram-edge)" />
              </marker>
            </defs>

            {/* Subgraph containers */}
            {parsed.subgraphs.map((sg, colIdx) => {
              const colX = layout.padX + colIdx * (layout.colWidth + layout.colGap);
              const boxH =
                layout.headerH + 14 + sg.nodes.length * (layout.nodeH + layout.nodeGap);
              return (
                <g key={sg.id}>
                  <rect
                    x={colX}
                    y={layout.padY}
                    width={layout.colWidth}
                    height={boxH}
                    rx="8"
                    fill="var(--diagram-sg-bg)"
                    stroke="var(--diagram-sg-border)"
                  />
                  <text
                    x={colX + 12}
                    y={layout.padY + 20}
                    fill="var(--diagram-sg-title)"
                    fontSize="11"
                    fontWeight="600"
                  >
                    {sg.title}
                  </text>
                </g>
              );
            })}

            {/* Directed AST import/flow edges */}
            {parsed.edges.map((edge, idx) => {
              const from = layout.coords.get(edge.from);
              const to = layout.coords.get(edge.to);
              if (!from || !to) return null;

              const sameCol = Math.abs(from.x - to.x) < 10;
              let d = '';
              if (sameCol) {
                const startX = from.x + from.w;
                const startY = from.y + from.h / 2;
                const endX = to.x + to.w;
                const endY = to.y + to.h / 2;
                d = `M ${startX} ${startY} C ${startX + 26} ${startY}, ${endX + 26} ${endY}, ${endX} ${endY}`;
              } else if (from.x < to.x) {
                const startX = from.x + from.w;
                const startY = from.y + from.h / 2;
                const endX = to.x;
                const endY = to.y + to.h / 2;
                const midX = (startX + endX) / 2;
                d = `M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${endY}, ${endX} ${endY}`;
              } else {
                const startX = from.x;
                const startY = from.y + from.h / 2;
                const endX = to.x + to.w;
                const endY = to.y + to.h / 2;
                const midX = (startX + endX) / 2;
                d = `M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${endY}, ${endX} ${endY}`;
              }

              return (
                <path
                  key={`${edge.from}-${edge.to}-${idx}`}
                  d={d}
                  fill="none"
                  stroke="var(--diagram-edge)"
                  strokeWidth="1.25"
                  strokeDasharray={edge.dashed ? '4 4' : undefined}
                  markerEnd="url(#mermaid-arrow)"
                />
              );
            })}

            {/* File / module nodes */}
            {parsed.subgraphs.flatMap((sg) =>
              sg.nodes.map((node) => {
                const box = layout.coords.get(node.id);
                if (!box) return null;
                const fill =
                  node.tone === 'crit'
                    ? 'var(--sev-critical-bg)'
                    : node.tone === 'warn'
                      ? 'var(--sev-high-bg)'
                      : 'var(--diagram-node-bg)';
                const stroke =
                  node.tone === 'crit'
                    ? 'var(--sev-critical-border)'
                    : node.tone === 'warn'
                      ? 'var(--sev-high-border)'
                      : 'var(--diagram-node-border)';
                const textFill =
                  node.tone === 'crit'
                    ? 'var(--sev-critical-text)'
                    : node.tone === 'warn'
                      ? 'var(--sev-high-text)'
                      : 'var(--diagram-node-text)';

                return (
                  <g key={node.id}>
                    <rect
                      x={box.x}
                      y={box.y}
                      width={box.w}
                      height={box.h}
                      rx="6"
                      fill={fill}
                      stroke={stroke}
                      strokeWidth="1.2"
                    />
                    <text
                      x={box.x + 10}
                      y={box.y + 22}
                      fill={textFill}
                      fontSize="11.5"
                      fontFamily="var(--font-mono)"
                    >
                      {node.label.length > 26 ? `${node.label.slice(0, 24)}..` : node.label}
                    </text>
                  </g>
                );
              }),
            )}
          </svg>
        </div>
      )}
    </div>
  );
}
