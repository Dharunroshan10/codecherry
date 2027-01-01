import { useEffect, useRef, useState, type ReactNode } from 'react';
import {
  Check,
  FileCode2,
  FileSearch,
  FolderOpen,
  GitBranch,
  Globe,
} from 'lucide-react';
import type { ChatMessage, ScanSourceKind, SecurityFinding } from '../types/audit';
import { BrandMark } from './BrandMark';
import { FindingCard } from './FindingCard';
import { ScorecardSummary } from './ScorecardSummary';
import { StatusLoader, type LoaderVariant } from './StatusLoader';

export interface ActiveStatus {
  variant: LoaderVariant;
  label: string;
  startedAt?: number;
}

export interface UploadProgress {
  title: string;
  currentFile: string;
  processedFiles: number;
  totalFiles: number;
  percent: number;
  cacheHitRatio?: number;
  phase?: 'reading' | 'analysing' | 'ranking' | 'done';
}

export function useSmoothedProgress(targetPercent: number, active: boolean): number {
  const [display, setDisplay] = useState(active ? Math.max(0, targetPercent) : 0);
  const currentRef = useRef(display);
  const targetRef = useRef(targetPercent);

  useEffect(() => {
    targetRef.current = targetPercent;
  }, [targetPercent]);

  useEffect(() => {
    if (!active) {
      currentRef.current = 0;
      setDisplay(0);
      return;
    }

    let rafId = 0;
    let lastTs = performance.now();

    const tick = (now: number) => {
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;
      const target = Math.min(100, Math.max(0, targetRef.current));
      const curr = currentRef.current;
      // Gentle forward drift up to target so bar never looks frozen
      const ease = 1 - Math.exp(-8.5 * dt);
      let next = curr + (target - curr) * ease;
      if (Math.abs(target - next) < 0.15) next = target;
      currentRef.current = next;
      setDisplay(next);
      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [active]);

  return display;
}

function useElapsedSeconds(active: boolean, startedAt?: number): string {
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    if (!active) {
      setElapsed(0);
      return;
    }
    const start = startedAt ?? Date.now();
    const id = window.setInterval(() => {
      setElapsed((Date.now() - start) / 1000);
    }, 100);
    return () => window.clearInterval(id);
  }, [active, startedAt]);

  return `${elapsed.toFixed(1)}s`;
}

function sourceIcon(kind: ScanSourceKind): ReactNode {
  switch (kind) {
    case 'folder':
      return <FolderOpen size={12} strokeWidth={1.7} aria-hidden="true" />;
    case 'github':
      return <GitBranch size={12} strokeWidth={1.7} aria-hidden="true" />;
    case 'url':
      return <Globe size={12} strokeWidth={1.7} aria-hidden="true" />;
    case 'workspace':
      return <FileSearch size={12} strokeWidth={1.7} aria-hidden="true" />;
    default:
      return <FileCode2 size={12} strokeWidth={1.7} aria-hidden="true" />;
  }
}

function renderFormattedContent(content: string): ReactNode {
  const parts = content.split(/(```[\s\S]*?```)/g);
  return parts.map((part, i) => {
    if (part.startsWith('```') && part.endsWith('```')) {
      const code = part.replace(/^```[a-zA-Z]*\n?/, '').replace(/\n?```$/, '');
      return (
        <pre key={i} className="msg-ai__pre">
          <code>{code}</code>
        </pre>
      );
    }

    const paragraphs = part.split(/\n\n+/).filter((p) => p.trim().length > 0);
    return paragraphs.map((para, pIdx) => {
      const tokens = para.split(/(\*\*[^*]+\*\*|`[^`]+`|#\d+\b)/g);
      return (
        <p key={`${i}-${pIdx}`}>
          {tokens.map((tok, tIdx) => {
            if (tok.startsWith('**') && tok.endsWith('**')) {
              return <strong key={tIdx}>{tok.slice(2, -2)}</strong>;
            }
            if (tok.startsWith('`') && tok.endsWith('`')) {
              return (
                <code key={tIdx} className="msg-ai__code">
                  {tok.slice(1, -1)}
                </code>
              );
            }
            if (/^#\d+$/.test(tok)) {
              return (
                <span key={tIdx} className="rank-inline">
                  {tok}
                </span>
              );
            }
            return tok;
          })}
        </p>
      );
    });
  });
}

function CodexWorkBlock({
  status,
  uploadProgress,
}: {
  status: ActiveStatus | null;
  uploadProgress: UploadProgress | null;
}) {
  const isThinkingOnly =
    status?.variant === 'thinking' && !uploadProgress;
  const active = Boolean(status || uploadProgress);
  const elapsed = useElapsedSeconds(active, status?.startedAt);

  const phase: 'reading' | 'analysing' | 'ranking' | 'done' =
    uploadProgress?.phase ??
    (status?.variant === 'ranking'
      ? 'ranking'
      : status?.variant === 'analysing'
        ? 'analysing'
        : 'reading');

  const rawTarget = uploadProgress
    ? uploadProgress.percent
    : phase === 'reading'
      ? 28
      : phase === 'analysing'
        ? 64
        : phase === 'ranking'
          ? 88
          : 100;

  const smoothPercent = useSmoothedProgress(rawTarget, !isThinkingOnly && active);
  const isDone = phase === 'done';

  if (isThinkingOnly && status) {
    return (
      <div className="msg-ai msg-ai--working" role="status" aria-live="polite">
        <BrandMark className="msg-ai__avatar" />
        <div className="work-inline">
          <StatusLoader variant="thinking" label={status.label} />
          <span className="work-block__timer">{elapsed}</span>
        </div>
      </div>
    );
  }

  const steps: Array<{
    key: 'reading' | 'analysing' | 'ranking';
    label: string;
    tag: string;
    detail?: string;
  }> = [
    {
      key: 'reading',
      tag: 'AST',
      label: uploadProgress
        ? `Entering codebase (${uploadProgress.processedFiles}/${uploadProgress.totalFiles} files)`
        : 'Entering codebase & mapping imports',
      detail:
        phase === 'reading' && uploadProgress?.currentFile
          ? uploadProgress.currentFile
          : undefined,
    },
    {
      key: 'analysing',
      tag: 'SCAN',
      label: 'Analysing security rules & reachability',
      detail:
        phase === 'analysing'
          ? uploadProgress?.currentFile || 'Secrets, RLS, webhooks, auth & attack chains'
          : undefined,
    },
    {
      key: 'ranking',
      tag: 'RANK',
      label: 'Ranking issues & generating fix prompts',
      detail: phase === 'ranking' ? 'Ordering #1 → #N by real breach impact' : undefined,
    },
  ];

  const phaseOrder = { reading: 0, analysing: 1, ranking: 2, done: 3 };
  const activeIdx = phaseOrder[phase];

  const activeVariant: LoaderVariant =
    phase === 'analysing'
      ? 'analysing'
      : phase === 'ranking'
        ? 'ranking'
        : 'reading';

  return (
    <div className="msg-ai msg-ai--working" role="status" aria-live="polite">
      <BrandMark
        className="msg-ai__avatar"
        accent={isDone ? 'green' : uploadProgress ? 'green' : null}
      />
      <div className="work-block">
        <div className="work-block__head">
          <div className="work-block__title">
            {isDone ? (
              <span className="work-block__done-icon" aria-hidden="true">
                <Check size={13} strokeWidth={2.4} />
              </span>
            ) : (
              <StatusLoader variant={activeVariant} compact />
            )}
            <span className={isDone ? 'work-block__done-text' : 'status-label-text'}>
              {status?.label ?? uploadProgress?.title ?? 'Working...'}
            </span>
          </div>

          <div className="work-block__meta">
            {typeof uploadProgress?.cacheHitRatio === 'number' && uploadProgress.cacheHitRatio > 0 && (
              <>
                <span className="work-block__cache">
                  {Math.round(uploadProgress.cacheHitRatio * 100)}% cached
                </span>
                <span className="work-block__sep" aria-hidden="true">
                  ·
                </span>
              </>
            )}
            <span className="work-block__pct">{Math.round(smoothPercent)}%</span>
            <span className="work-block__sep" aria-hidden="true">
              ·
            </span>
            <span className="work-block__timer">{elapsed}</span>
          </div>
        </div>

        <div className="work-block__rail" aria-hidden="true">
          <div
            className={`work-block__rail-fill ${isDone ? 'work-block__rail-fill--done' : ''}`}
            style={{ transform: `scaleX(${Math.max(0.03, Math.min(1, smoothPercent / 100))})` }}
          />
        </div>

        {!isDone && (
          <div className="work-block__scanline" aria-hidden="true">
            <div className="work-block__scanline-bar" />
          </div>
        )}

        <ul className="work-block__steps" aria-label="Scan progress steps">
          {steps.map((step, idx) => {
            const stepState =
              idx < activeIdx ? 'done' : idx === activeIdx ? 'active' : 'pending';
            return (
              <li
                key={step.key}
                className={`work-step work-step--${stepState}`}
              >
                <span className="work-step__indicator" aria-hidden="true">
                  {stepState === 'done' ? (
                    <Check size={10} strokeWidth={2.6} />
                  ) : (
                    <span className="work-step__dot" />
                  )}
                </span>
                <div className="work-step__content">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span
                      className={`work-stage-badge ${
                        stepState === 'active' ? 'work-stage-badge--active' : ''
                      }`}
                    >
                      {step.tag}
                    </span>
                    <span className="work-step__label">{step.label}</span>
                  </div>
                  {step.detail && (
                    <span key={step.detail} className="work-step__ticker">
                      {step.detail}
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

interface ChatThreadProps {
  messages: ChatMessage[];
  status: ActiveStatus | null;
  uploadProgress?: UploadProgress | null;
  onOpenReport: () => void;
  onAskFinding?: (finding: SecurityFinding) => void;
  onDismissFinding?: (auditId: string | undefined, finding: SecurityFinding, reason: string) => Promise<void> | void;
  onRescan?: (auditId: string) => void;
  rescanning?: boolean;
  onRunVerifyLoop?: () => void;
  verifyingLoop?: boolean;
}

export function ChatThread({
  messages,
  status,
  uploadProgress = null,
  onOpenReport,
  onAskFinding,
  onDismissFinding,
  onRescan,
  rescanning = false,
  onRunVerifyLoop,
  verifyingLoop = false,
}: ChatThreadProps) {
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const [highlightedId, setHighlightedId] = useState<string | null>(null);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      bottomRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    });
    return () => cancelAnimationFrame(id);
  }, [messages.length, status?.variant, uploadProgress?.phase]);

  function handleJumpToFinding(finding: SecurityFinding) {
    setHighlightedId(finding.id);
    const el = document.getElementById(`finding-card-${finding.id}`);
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(() => {
      setHighlightedId((curr) => (curr === finding.id ? null : curr));
    }, 1500);
  }

  return (
    <div className="chat-scroll">
      <div className="chat-column">
        {messages.map((msg) => {
          if (msg.role === 'user') {
            return (
              <div key={msg.id} className="msg-user">
                {msg.attachment && (
                  <span className="msg-user__attachment">
                    {sourceIcon(msg.attachment.kind)}
                    <span>{msg.attachment.label}</span>
                    {msg.attachment.detail && (
                      <span className="msg-user__attachment-detail">
                        · {msg.attachment.detail}
                      </span>
                    )}
                  </span>
                )}
                {msg.content && (
                  <div className="msg-user__bubble">{msg.content}</div>
                )}
              </div>
            );
          }

          return (
            <div key={msg.id} className="msg-ai">
              <BrandMark className="msg-ai__avatar" />
              <div className="msg-ai__body">
                <div className="msg-ai__text">
                  {renderFormattedContent(msg.content)}
                </div>

                {msg.citations && msg.citations.length > 0 && (
                  <div className="chat-citations" aria-label="Grounded code citations">
                    {msg.citations.slice(0, 5).map((c) => (
                      <span
                        key={`${c.file}:${c.startLine}-${c.endLine}`}
                        className="citation-chip"
                        title={c.symbolName ? `${c.symbolName} (${c.file})` : c.file}
                      >
                        {c.file}:{c.startLine}-{c.endLine}
                      </span>
                    ))}
                  </div>
                )}

                {msg.scan && (
                  <>
                    <ScorecardSummary
                      scan={msg.scan}
                      onOpenReport={
                        msg.scan.findings.length > 0 ? onOpenReport : undefined
                      }
                      onRescan={
                        onRescan && msg.scan.auditId
                          ? () => onRescan(msg.scan!.auditId!)
                          : undefined
                      }
                      rescanning={rescanning}
                      onRunVerifyLoop={onRunVerifyLoop}
                      verifyingLoop={verifyingLoop}
                      onJumpToFinding={handleJumpToFinding}
                    />
                    {msg.scan.findings.length > 0 && (
                      <div className="findings-stack">
                        {msg.scan.findings.map((finding, idx) => (
                          <FindingCard
                            key={finding.id}
                            cardId={`finding-card-${finding.id}`}
                            finding={finding}
                            defaultOpenPrompt={idx === 0}
                            focused={
                              highlightedId === finding.id ||
                              msg.focusedFindingId === finding.id
                            }
                            onAskFinding={onAskFinding}
                            onDismissFinding={
                              onDismissFinding && msg.scan?.auditId
                                ? (f, reason) => onDismissFinding(msg.scan!.auditId, f, reason)
                                : undefined
                            }
                          />
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          );
        })}

        {(status || uploadProgress) && (
          <CodexWorkBlock status={status} uploadProgress={uploadProgress} />
        )}

        <div ref={bottomRef} />
      </div>
    </div>
  );
}
