import path from 'node:path';
import type { CodeEdge, CodeSymbol, CollectedFile } from '../types.ts';

export interface ParsedFileAst {
  symbols: Omit<CodeSymbol, 'repoId' | 'commitSha'>[];
  edges: Omit<CodeEdge, 'repoId' | 'commitSha'>[];
}

const AUTH_NAME_RE = /(requireAuth|withAuth|verifyJwt|verifyToken|authMiddleware|authenticate|checkAuth|isAuthenticated|getUser|getSession|protectRoute|ensureAuth)/i;
const BUILTIN_IGNORE = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'typeof', 'await',
  'map', 'filter', 'forEach', 'push', 'pop', 'log', 'warn', 'error', 'trim',
  'split', 'join', 'slice', 'find', 'some', 'every', 'reduce', 'toString', 'includes',
  'replace', 'match', 'test', 'json', 'text', 'status', 'send', 'set', 'get', 'has',
]);

function resolveImportPath(fromFile: string, specifier: string, knownPaths: Set<string>): string {
  if (!specifier.startsWith('.')) return specifier;
  const baseDir = path.posix.dirname(fromFile);
  const raw = path.posix.normalize(path.posix.join(baseDir, specifier));
  const candidates = [
    raw,
    `${raw}.ts`,
    `${raw}.tsx`,
    `${raw}.js`,
    `${raw}.jsx`,
    `${raw}.mjs`,
    `${raw}/index.ts`,
    `${raw}/index.tsx`,
    `${raw}/index.js`,
  ];
  for (const c of candidates) {
    if (knownPaths.has(c)) return c;
  }
  return raw;
}

function findBlockEndLine(lines: string[], startIdx: number): number {
  let depth = 0;
  let sawOpen = false;
  for (let i = startIdx; i < lines.length; i++) {
    const line = lines[i];
    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      if (ch === '{') {
        depth++;
        sawOpen = true;
      } else if (ch === '}') {
        depth--;
        if (sawOpen && depth <= 0) return i + 1;
      }
    }
    if (!sawOpen && i > startIdx + 3) {
      return i + 1;
    }
  }
  return lines.length;
}

function parseTypeScriptLike(file: CollectedFile, knownPaths: Set<string>): ParsedFileAst {
  const symbols: ParsedFileAst['symbols'] = [];
  const edges: ParsedFileAst['edges'] = [];
  const lines = file.content.split(/\r?\n/);

  let activeSymbolName: string | undefined;
  let activeSymbolEndLine = 0;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) continue;

    if (lineNum > activeSymbolEndLine) {
      activeSymbolName = undefined;
    }

    // Import / Re-export edges
    const impMatch = trimmed.match(/^(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/);
    if (impMatch) {
      const target = resolveImportPath(file.path, impMatch[1], knownPaths);
      edges.push({
        fromFile: file.path,
        toFile: target,
        kind: trimmed.startsWith('export') ? 'export' : 'import',
      });
      continue;
    }
    const reqMatch = trimmed.match(/require\s*\(\s*['"]([^'"]+)['"]\s*\)/);
    if (reqMatch) {
      const target = resolveImportPath(file.path, reqMatch[1], knownPaths);
      edges.push({ fromFile: file.path, toFile: target, kind: 'import' });
    }

    // Route registrations: app.post('/api/...', requireAuth, handler)
    const routeMatch = trimmed.match(/^(?:app|router|server)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`](.*)$/i);
    if (routeMatch) {
      const [, method, routePath, rest] = routeMatch;
      const endLine = findBlockEndLine(lines, i);
      const isAuth = AUTH_NAME_RE.test(rest) || AUTH_NAME_RE.test(lines.slice(i, Math.min(lines.length, i + 4)).join(' '));
      const name = `${method.toUpperCase()} ${routePath}`;
      symbols.push({
        id: `${file.path}:${name}:${lineNum}`,
        file: file.path,
        name,
        kind: 'route',
        startLine: lineNum,
        endLine,
        signature: trimmed.slice(0, 140),
        isRoute: true,
        isAuthMiddleware: isAuth,
      });
      edges.push({ fromFile: file.path, toFile: file.path, fromSymbol: name, kind: 'route_handler' });
      activeSymbolName = name;
      activeSymbolEndLine = endLine;
      continue;
    }

    // Function declarations
    const fnMatch = trimmed.match(/^(export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (fnMatch) {
      const isExported = Boolean(fnMatch[1]);
      const name = fnMatch[2];
      const endLine = findBlockEndLine(lines, i);
      const isNextRoute = /^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)$/.test(name) && /(route\.|\/api\/)/i.test(file.path);
      const isAuthMiddleware = AUTH_NAME_RE.test(name);
      const isReactComponent =
        !isNextRoute &&
        /^[A-Z][A-Za-z0-9]*$/.test(name) &&
        (file.language === 'tsx' || file.language === 'jsx');
      symbols.push({
        id: `${file.path}:${name}:${lineNum}`,
        file: file.path,
        name,
        kind: isNextRoute
          ? 'route'
          : isAuthMiddleware
            ? 'middleware'
            : isReactComponent
              ? 'component'
              : 'function',
        startLine: lineNum,
        endLine,
        signature: trimmed.split('{')[0].trim().slice(0, 140),
        isRoute: isNextRoute,
        isAuthMiddleware,
        isExported,
      });
      activeSymbolName = name;
      activeSymbolEndLine = endLine;
      continue;
    }

    // Class declarations
    const clsMatch = trimmed.match(/^(export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (clsMatch) {
      const isExported = Boolean(clsMatch[1]);
      const name = clsMatch[2];
      const endLine = findBlockEndLine(lines, i);
      symbols.push({
        id: `${file.path}:${name}:${lineNum}`,
        file: file.path,
        name,
        kind: 'class',
        startLine: lineNum,
        endLine,
        signature: trimmed.split('{')[0].trim().slice(0, 140),
        isRoute: false,
        isAuthMiddleware: AUTH_NAME_RE.test(name),
        isExported,
      });
      activeSymbolName = name;
      activeSymbolEndLine = endLine;
      continue;
    }

    // Arrow / function expressions: export const foo = async (...) => {
    const arrowMatch = trimmed.match(/^(export\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>/);
    if (arrowMatch) {
      const isExported = Boolean(arrowMatch[1]);
      const name = arrowMatch[2];
      const endLine = findBlockEndLine(lines, i);
      const isAuthMiddleware = AUTH_NAME_RE.test(name);
      const isReactComponent =
        /^[A-Z][A-Za-z0-9]*$/.test(name) &&
        (file.language === 'tsx' || file.language === 'jsx');
      symbols.push({
        id: `${file.path}:${name}:${lineNum}`,
        file: file.path,
        name,
        kind: isAuthMiddleware ? 'middleware' : isReactComponent ? 'component' : 'function',
        startLine: lineNum,
        endLine,
        signature: trimmed.split('=>')[0].trim().slice(0, 120) + ' => ...',
        isRoute: false,
        isAuthMiddleware,
        isExported,
      });
      activeSymbolName = name;
      activeSymbolEndLine = endLine;
      continue;
    }

    // Exported constants (e.g. export const MY_HELPER = ...)
    const expConst = trimmed.match(/^export\s+const\s+([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/);
    if (expConst) {
      const name = expConst[1];
      symbols.push({
        id: `${file.path}:${name}:${lineNum}`,
        file: file.path,
        name,
        kind: 'const',
        startLine: lineNum,
        endLine: lineNum,
        signature: trimmed.slice(0, 120),
        isRoute: false,
        isAuthMiddleware: false,
        isExported: true,
      });
    }

    // Call graph extraction inside active symbol
    if (activeSymbolName) {
      const callRe = /\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(/g;
      let cm: RegExpExecArray | null;
      let callsOnLine = 0;
      while ((cm = callRe.exec(trimmed)) !== null && callsOnLine < 4) {
        const callee = cm[1];
        if (BUILTIN_IGNORE.has(callee) || callee === activeSymbolName) continue;
        edges.push({
          fromFile: file.path,
          toFile: file.path,
          fromSymbol: activeSymbolName,
          toSymbol: callee,
          kind: AUTH_NAME_RE.test(callee) ? 'middleware' : 'call',
        });
        callsOnLine++;
      }
    }
  }

  return { symbols, edges };
}

function parsePythonAst(file: CollectedFile): ParsedFileAst {
  const symbols: ParsedFileAst['symbols'] = [];
  const edges: ParsedFileAst['edges'] = [];
  const lines = file.content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const imp = line.match(/^\s*(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+))/);
    if (imp) {
      edges.push({ fromFile: file.path, toFile: imp[1] || imp[2], kind: 'import' });
      continue;
    }

    const fn = line.match(/^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/);
    if (fn) {
      const name = fn[2];
      const indent = fn[1].length;
      const prevLine = i > 0 ? lines[i - 1] : '';
      const isRoute = /@(?:app|router|bp)\.(?:route|get|post|put|patch|delete)/i.test(prevLine);
      let endLine = i + 1;
      for (let j = i + 1; j < lines.length; j++) {
        if (lines[j].trim() === '') continue;
        const nextIndent = lines[j].match(/^(\s*)/)?.[1].length ?? 0;
        if (nextIndent <= indent) break;
        endLine = j + 1;
      }
      symbols.push({
        id: `${file.path}:${name}:${i + 1}`,
        file: file.path,
        name,
        kind: isRoute ? 'route' : AUTH_NAME_RE.test(name) ? 'middleware' : 'function',
        startLine: i + 1,
        endLine,
        signature: line.trim().slice(0, 140),
        isRoute,
        isAuthMiddleware: AUTH_NAME_RE.test(name),
      });
      continue;
    }

    const cls = line.match(/^(\s*)class\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (cls) {
      const name = cls[2];
      const indent = cls[1].length;
      let endLine = i + 1;
      for (let j = i + 1; j < lines.length; j++) {
        if (lines[j].trim() === '') continue;
        const nextIndent = lines[j].match(/^(\s*)/)?.[1].length ?? 0;
        if (nextIndent <= indent) break;
        endLine = j + 1;
      }
      symbols.push({
        id: `${file.path}:${name}:${i + 1}`,
        file: file.path,
        name,
        kind: 'class',
        startLine: i + 1,
        endLine,
        signature: line.trim().slice(0, 140),
        isRoute: false,
        isAuthMiddleware: false,
      });
    }
  }

  return { symbols, edges };
}

function parseSqlAst(file: CollectedFile): ParsedFileAst {
  const symbols: ParsedFileAst['symbols'] = [];
  const lines = file.content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const tableMatch = line.match(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."]+)/i);
    if (tableMatch) {
      let endLine = i + 1;
      for (let j = i; j < lines.length; j++) {
        endLine = j + 1;
        if (lines[j].includes(';')) break;
      }
      symbols.push({
        id: `${file.path}:table_${tableMatch[1]}:${i + 1}`,
        file: file.path,
        name: tableMatch[1].replace(/"/g, ''),
        kind: 'table',
        startLine: i + 1,
        endLine,
        signature: line.trim().slice(0, 140),
        isRoute: false,
        isAuthMiddleware: false,
      });
      continue;
    }

    const policyMatch = line.match(/CREATE\s+POLICY\s+['"]?([^'"]+)['"]?\s+ON\s+([A-Za-z0-9_."]+)/i);
    if (policyMatch) {
      let endLine = i + 1;
      for (let j = i; j < lines.length; j++) {
        endLine = j + 1;
        if (lines[j].includes(';')) break;
      }
      symbols.push({
        id: `${file.path}:policy_${policyMatch[1].trim()}:${i + 1}`,
        file: file.path,
        name: `POLICY ${policyMatch[1].trim()} ON ${policyMatch[2].replace(/"/g, '')}`,
        kind: 'policy',
        startLine: i + 1,
        endLine,
        signature: line.trim().slice(0, 140),
        isRoute: false,
        isAuthMiddleware: true,
      });
    }
  }

  return { symbols, edges: [] };
}

export function parseFileAst(file: CollectedFile, knownPaths: Set<string>): ParsedFileAst {
  if (
    file.language === 'typescript' ||
    file.language === 'tsx' ||
    file.language === 'javascript' ||
    file.language === 'jsx'
  ) {
    return parseTypeScriptLike(file, knownPaths);
  }
  if (file.language === 'python') return parsePythonAst(file);
  if (file.language === 'sql') return parseSqlAst(file);

  const symbols: ParsedFileAst['symbols'] = [];
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const fn = lines[i].match(/^(?:\s*)(?:func|fn|function|def|public\s+function)\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (fn) {
      symbols.push({
        id: `${file.path}:${fn[1]}:${i + 1}`,
        file: file.path,
        name: fn[1],
        kind: 'function',
        startLine: i + 1,
        endLine: Math.min(lines.length, i + 25),
        signature: lines[i].trim().slice(0, 120),
        isRoute: false,
        isAuthMiddleware: AUTH_NAME_RE.test(fn[1]),
      });
    }
  }
  return { symbols, edges: [] };
}
