import { useState, type ReactNode } from 'react';
import { Check, Copy } from 'lucide-react';

function isSafeHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function CodeBlock({ language, code }: { language: string; code: string }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API may be blocked in non-HTTPS contexts
    }
  }

  return (
    <div className="md-codeblock">
      <div className="md-codeblock__bar">
        <span className="md-codeblock__lang">{language || 'code'}</span>
        <button
          type="button"
          className={`md-codeblock__copy ${copied ? 'md-codeblock__copy--copied' : ''}`}
          onClick={handleCopy}
          aria-label="Copy code snippet"
        >
          {copied ? (
            <>
              <Check size={12} strokeWidth={2.2} aria-hidden="true" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy size={12} strokeWidth={1.8} aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="md-codeblock__pre">
        <code>{code}</code>
      </pre>
    </div>
  );
}

/**
 * Single-pass recursive inline tokenizer (XSS-safe, zero dangerouslySetInnerHTML).
 * Supports: `code`, **bold**, *italic*, ~~strike~~, [label](https://...), and #1 rank pills.
 */
function renderInline(text: string, keyPrefix: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const pattern =
    /(`[^`\n]+`|\*\*(?:(?!\*\*).)+\*\*|\*(?!\s)[^*\n]+?(?<!\s)\*|~~[^~\n]+?~~|\[[^\]\n]+\]\(([^)\s]+)\)|(?<![a-zA-Z0-9_])#\d+\b)/g;

  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }

    const tok = match[0];
    const key = `${keyPrefix}-${idx++}`;

    if (tok.startsWith('`') && tok.endsWith('`')) {
      nodes.push(
        <code key={key} className="msg-ai__code">
          {tok.slice(1, -1)}
        </code>,
      );
    } else if (tok.startsWith('**') && tok.endsWith('**')) {
      nodes.push(<strong key={key}>{renderInline(tok.slice(2, -2), `${key}-b`)}</strong>);
    } else if (tok.startsWith('*') && tok.endsWith('*')) {
      nodes.push(<em key={key}>{renderInline(tok.slice(1, -1), `${key}-i`)}</em>);
    } else if (tok.startsWith('~~') && tok.endsWith('~~')) {
      nodes.push(<del key={key}>{renderInline(tok.slice(2, -2), `${key}-d`)}</del>);
    } else if (tok.startsWith('[') && match[2]) {
      const labelEnd = tok.indexOf('](');
      const label = tok.slice(1, labelEnd);
      const url = match[2];
      if (isSafeHttpUrl(url)) {
        nodes.push(
          <a
            key={key}
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            className="md-link"
          >
            {renderInline(label, `${key}-a`)}
          </a>,
        );
      } else {
        nodes.push(tok);
      }
    } else if (/^#\d+$/.test(tok)) {
      nodes.push(
        <span key={key} className="rank-inline">
          {tok}
        </span>,
      );
    } else {
      nodes.push(tok);
    }

    lastIndex = pattern.lastIndex;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }

  return nodes;
}

interface ListEntry {
  indent: number;
  text: string;
}

function parseListItems(
  lines: string[],
  startIdx: number,
  ordered: boolean,
): { items: ListEntry[]; nextIdx: number } {
  const items: ListEntry[] = [];
  const itemRe = ordered ? /^(\s*)\d+[.)]\s+(.*)$/ : /^(\s*)[-*+]\s+(.*)$/;
  let i = startIdx;

  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === '') {
      // Peek ahead: keep list alive only if next non-empty line is another list item
      let look = i + 1;
      while (look < lines.length && lines[look].trim() === '') look++;
      if (look < lines.length && itemRe.test(lines[look])) {
        i = look;
        continue;
      }
      break;
    }

    const m = line.match(itemRe);
    if (m) {
      items.push({ indent: m[1].replace(/\t/g, '  ').length, text: m[2] });
      i++;
      continue;
    }

    // Continuation line indented under the previous list item
    if (items.length > 0 && /^\s{2,}\S/.test(line)) {
      items[items.length - 1].text += ` ${line.trim()}`;
      i++;
      continue;
    }

    break;
  }

  return { items, nextIdx: i };
}

function renderList(items: ListEntry[], ordered: boolean, keyPrefix: string): ReactNode {
  const Tag = ordered ? 'ol' : 'ul';
  const baseIndent = items[0]?.indent ?? 0;
  const rendered: ReactNode[] = [];

  for (let i = 0; i < items.length; i++) {
    const entry = items[i];
    const nested: ListEntry[] = [];
    let j = i + 1;
    while (j < items.length && items[j].indent > baseIndent) {
      nested.push(items[j]);
      j++;
    }

    rendered.push(
      <li key={`${keyPrefix}-${i}`} className="md-list__item">
        <span>{renderInline(entry.text, `${keyPrefix}-${i}`)}</span>
        {nested.length > 0 && renderList(nested, false, `${keyPrefix}-${i}-n`)}
      </li>,
    );
    i = j - 1;
  }

  return (
    <Tag
      key={keyPrefix}
      className={ordered ? 'md-list md-list--ordered' : 'md-list md-list--unordered'}
    >
      {rendered}
    </Tag>
  );
}

function splitTableRow(line: string): string[] {
  return line
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((cell) => cell.trim());
}

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes('|') && !trimmed.includes('-')) return false;
  return /^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?$/.test(trimmed);
}

function isBlockStart(line: string): boolean {
  const t = line.trim();
  return (
    /^```/.test(t) ||
    /^#{1,6}\s+/.test(t) ||
    /^(?:[-*_]\s*){3,}$/.test(t) ||
    /^>\s?/.test(t) ||
    /^[-*+]\s+/.test(t) ||
    /^\d+[.)]\s+/.test(t)
  );
}

export function MarkdownMessage({ content }: { content: string }) {
  const normalized = content.replace(/\r\n/g, '\n').trim();
  if (!normalized) return null;

  const lines = normalized.split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;
  let bIdx = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // 1. Fenced code block (also gracefully renders unclosed trailing fence during streaming)
    const fenceOpen = trimmed.match(/^```([a-zA-Z0-9_+-]*)/);
    if (fenceOpen) {
      const lang = fenceOpen[1] || '';
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++; // skip closing fence
      blocks.push(
        <CodeBlock key={`b-${bIdx++}`} language={lang} code={codeLines.join('\n').replace(/\n+$/, '')} />,
      );
      continue;
    }

    // 2. Horizontal rule (---, ***, ___)
    if (/^(?:[-*_]\s*){3,}$/.test(trimmed)) {
      blocks.push(<hr key={`b-${bIdx++}`} className="md-hr" />);
      i++;
      continue;
    }

    // 3. Headings (# .. ######)
    const headingMatch = trimmed.match(/^(#{1,6})\s+(.*)$/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const text = headingMatch[2].replace(/\s+#+\s*$/, '').trim();
      const key = `b-${bIdx++}`;
      const cls = level <= 2 ? 'md-h2' : level === 3 ? 'md-h3' : 'md-h4';
      if (level <= 2) {
        blocks.push(
          <h3 key={key} className={cls}>
            {renderInline(text, key)}
          </h3>,
        );
      } else {
        blocks.push(
          <h4 key={key} className={cls}>
            {renderInline(text, key)}
          </h4>,
        );
      }
      i++;
      continue;
    }

    // 4. Blockquote (> ...)
    if (/^>\s?/.test(trimmed)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i++;
      }
      const key = `b-${bIdx++}`;
      blocks.push(
        <blockquote key={key} className="md-quote">
          {renderInline(quoteLines.join(' '), key)}
        </blockquote>,
      );
      continue;
    }

    // 5. Markdown table
    if (
      trimmed.includes('|') &&
      i + 1 < lines.length &&
      isTableSeparator(lines[i + 1])
    ) {
      const headers = splitTableRow(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim() !== '') {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      const key = `b-${bIdx++}`;
      blocks.push(
        <div key={key} className="md-table-wrap">
          <table className="md-table">
            <thead>
              <tr>
                {headers.map((h, hIdx) => (
                  <th key={`${key}-h-${hIdx}`}>{renderInline(h, `${key}-h-${hIdx}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, rIdx) => (
                <tr key={`${key}-r-${rIdx}`}>
                  {headers.map((_, cIdx) => (
                    <td key={`${key}-r-${rIdx}-c-${cIdx}`}>
                      {renderInline(row[cIdx] ?? '', `${key}-r-${rIdx}-c-${cIdx}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // 6. Unordered or ordered list
    if (/^[-*+]\s+/.test(line)) {
      const { items, nextIdx } = parseListItems(lines, i, false);
      blocks.push(renderList(items, false, `b-${bIdx++}`));
      i = nextIdx;
      continue;
    }

    if (/^\d+[.)]\s+/.test(line)) {
      const { items, nextIdx } = parseListItems(lines, i, true);
      blocks.push(renderList(items, true, `b-${bIdx++}`));
      i = nextIdx;
      continue;
    }

    // 7. Paragraph — collect contiguous prose lines until blank line or next block
    const paraLines: string[] = [];
    while (i < lines.length && lines[i].trim() !== '' && !isBlockStart(lines[i])) {
      paraLines.push(lines[i]);
      i++;
    }
    const key = `b-${bIdx++}`;
    blocks.push(
      <p key={key} className="md-p">
        {paraLines.map((pLine, pLineIdx) => (
          <span key={`${key}-l-${pLineIdx}`}>
            {pLineIdx > 0 && <br />}
            {renderInline(pLine, `${key}-l-${pLineIdx}`)}
          </span>
        ))}
      </p>,
    );
  }

  return <div className="md-prose">{blocks}</div>;
}
