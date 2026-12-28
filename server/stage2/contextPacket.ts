import type {
  ChangedHunk,
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  ContextPacket,
  NormalizedFinding,
} from '../types.ts';

function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

export function assembleContextPacket(params: {
  id: string;
  file: CollectedFile;
  hunks: ChangedHunk[];
  allSymbols: CodeSymbol[];
  allEdges: CodeEdge[];
  fileFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>;
  tokenBudget?: number;
  priorityScore: number;
}): ContextPacket {
  const budget = params.tokenBudget ?? 3200;
  const { file, hunks, allSymbols, allEdges, fileFindings } = params;

  const lines = file.content.split(/\r?\n/);
  const fileHunks = hunks.filter((h) => h.file === file.path);

  let targetCode = '';
  let startLine = 1;
  let endLine = Math.min(lines.length, 160);

  if (fileHunks.length > 0) {
    const first = fileHunks[0];
    startLine = Math.max(1, first.newStart - 12);
    endLine = Math.min(lines.length, first.newStart + Math.max(first.newLines, 20) + 12);
    targetCode = lines.slice(startLine - 1, endLine).join('\n');
  } else if (fileFindings.length > 0) {
    const hitLine = fileFindings[0].line;
    startLine = Math.max(1, hitLine - 20);
    endLine = Math.min(lines.length, hitLine + 25);
    targetCode = lines.slice(startLine - 1, endLine).join('\n');
  } else {
    targetCode = lines.slice(0, endLine).join('\n');
  }

  // Enforce strict token budget on targetCode first (70% of packet budget)
  const maxTargetChars = Math.floor(budget * 4 * 0.7);
  if (targetCode.length > maxTargetChars) {
    targetCode = `${targetCode.slice(0, maxTargetChars)}\n// ... [truncated to fit context token budget]`;
  }

  const fileSymbols = allSymbols.filter((s) => s.file === file.path);
  const primarySymbol = fileSymbols[0]?.name;

  const callers = allEdges
    .filter((e) => e.toFile === file.path && e.fromFile !== file.path)
    .slice(0, 6)
    .map((e) => ({
      file: e.fromFile,
      symbol: e.fromSymbol,
      signature: allSymbols.find((s) => s.file === e.fromFile && s.name === e.fromSymbol)?.signature,
    }));

  const callees = allEdges
    .filter((e) => e.fromFile === file.path && e.toFile !== file.path)
    .slice(0, 6)
    .map((e) => ({
      file: e.toFile,
      symbol: e.toSymbol,
      signature: allSymbols.find((s) => s.file === e.toFile && s.name === e.toSymbol)?.signature,
    }));

  const authDefinitions = allSymbols
    .filter((s) => s.isAuthMiddleware || s.kind === 'policy')
    .slice(0, 4)
    .map((s) => ({
      file: s.file,
      symbol: s.name,
      excerpt: s.signature,
    }));

  const deterministicFindings = fileFindings.slice(0, 8).map((f) => ({
    ruleId: f.ruleId,
    severity: f.severity,
    line: f.line,
    title: f.title,
    evidence: f.evidence,
  }));

  const combinedText = JSON.stringify({
    targetCode,
    callers,
    callees,
    authDefinitions,
    deterministicFindings,
  });

  return {
    id: params.id,
    targetFile: file.path,
    symbolName: primarySymbol,
    startLine,
    endLine,
    targetCode,
    hunks: fileHunks,
    callers,
    callees,
    authDefinitions,
    deterministicFindings,
    estimatedTokens: Math.min(budget, estimateTokens(combinedText)),
    priorityScore: params.priorityScore,
  };
}
