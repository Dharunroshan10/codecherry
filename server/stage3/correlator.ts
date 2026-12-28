import type { CodeSymbol, NormalizedFinding } from '../types.ts';

/**
 * Correlates Stage 3 dynamic web findings back to Stage 2 static symbols/routes/files
 * when both a repository and a live/staging URL were audited together.
 */
export function correlateRuntimeToStatic(
  dastFindings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>,
  symbols: CodeSymbol[],
): Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> {
  if (symbols.length === 0 || dastFindings.length === 0) return dastFindings;

  const routeSymbols = symbols.filter((s) => s.isRoute);
  const authSymbols = symbols.filter((s) => s.isAuthMiddleware);

  return dastFindings.map((finding) => {
    // 1. Try matching URL path against route symbol names
    try {
      const u = new URL(finding.file);
      const pathname = u.pathname;
      const routeMatch = routeSymbols.find((s) => {
        const parts = s.name.split(/\s+/);
        const routePath = parts[parts.length - 1] ?? '';
        return routePath.length > 1 && pathname.startsWith(routePath);
      });
      if (routeMatch) {
        return {
          ...finding,
          correlatedStaticFile: routeMatch.file,
          correlatedSymbol: routeMatch.name,
          evidence: `${finding.evidence} Correlated to static route "${routeMatch.name}" in ${routeMatch.file}.`,
        };
      }
    } catch {
      // non-URL file reference
    }

    // 2. Match header/CORS/cookie findings to auth middleware or server entry
    if (/header|cors|cookie|csp|hsts/i.test(finding.category)) {
      const serverOrConfig = authSymbols[0] ?? symbols.find((s) => /(server|index|app|middleware|next\.config|vite\.config)/i.test(s.file));
      if (serverOrConfig) {
        return {
          ...finding,
          correlatedStaticFile: serverOrConfig.file,
          correlatedSymbol: serverOrConfig.name,
        };
      }
    }

    return finding;
  });
}
