import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import {
  ArrowUp,
  Check,
  FileCode2,
  FolderOpen,
  GitBranch,
  Globe,
  Plus,
  X,
} from 'lucide-react';
import type { ScanDepth } from '../types/audit';
import { useSmoothedProgress, type UploadProgress } from './ChatThread';

export interface AttachedPreview {
  kind: 'folder' | 'files';
  label: string;
  count: number;
}

const EFFORT_MODES: Array<{
  id: ScanDepth;
  label: string;
  desc: string;
  bars: 1 | 2 | 3;
}> = [
  { id: 'fast', label: 'Fast', desc: '7 rules · Critical & High', bars: 1 },
  { id: 'quick', label: 'Balanced', desc: '10 rules · Critical–Medium', bars: 2 },
  { id: 'deep', label: 'Deep', desc: '12 rules · All severities', bars: 3 },
];

function EffortBars({ bars, active }: { bars: 1 | 2 | 3; active?: boolean }) {
  return (
    <span
      className={`effort-bars ${active ? 'effort-bars--active' : ''}`}
      aria-hidden="true"
    >
      <span className={`effort-bar effort-bar--1 ${bars >= 1 ? 'effort-bar--on' : ''}`} />
      <span className={`effort-bar effort-bar--2 ${bars >= 2 ? 'effort-bar--on' : ''}`} />
      <span className={`effort-bar effort-bar--3 ${bars >= 3 ? 'effort-bar--on' : ''}`} />
    </span>
  );
}

function InlineUploadCard({ upload }: { upload: UploadProgress }) {
  const smooth = useSmoothedProgress(upload.percent, true);
  const done = upload.phase === 'done';
  const radius = 9;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - Math.max(0.04, Math.min(1, smooth / 100)));

  return (
    <div className={`composer__upload ${done ? 'composer__upload--done' : ''}`}>
      <div className="composer__upload-row">
        <span className="composer__upload-ring-wrap" aria-hidden="true">
          <svg viewBox="0 0 24 24" className="composer__upload-ring">
            <circle cx="12" cy="12" r={radius} className="composer__upload-ring-bg" />
            <circle
              cx="12"
              cy="12"
              r={radius}
              className="composer__upload-ring-fill"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
            />
          </svg>
          {done ? (
            <Check size={10} strokeWidth={2.6} className="composer__upload-check" />
          ) : (
            <FolderOpen size={10} strokeWidth={2} className="composer__upload-folder" />
          )}
        </span>

        <div className="composer__upload-info">
          <span className="composer__upload-title">{upload.title}</span>
          <span key={upload.currentFile} className="composer__upload-file">
            {upload.processedFiles}/{upload.totalFiles} files · {upload.currentFile}
          </span>
        </div>

        <span className="composer__upload-pct">{Math.round(smooth)}%</span>
      </div>

      <div className="composer__upload-rail" aria-hidden="true">
        <div
          className="composer__upload-rail-fill"
          style={{ transform: `scaleX(${Math.max(0.03, Math.min(1, smooth / 100))})` }}
        />
        {!done && <div className="composer__upload-rail-sheen" />}
      </div>
    </div>
  );
}

interface ComposerProps {
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  disabled?: boolean;
  busy?: boolean;
  uploadState?: UploadProgress | null;
  placeholder?: string;
  depth: ScanDepth;
  onChangeDepth: (depth: ScanDepth) => void;
  attached: AttachedPreview | null;
  onClearAttached: () => void;
  onPickFolder: () => void;
  onPickFiles: () => void;
  onOpenRepoModal: () => void;
  onOpenUrlModal: () => void;
  autoFocus?: boolean;
}

export function Composer({
  value,
  onChange,
  onSubmit,
  disabled = false,
  busy = false,
  uploadState = null,
  placeholder = 'Paste a GitHub repo URL, web link, code snippet, or ask about a scan...',
  depth,
  onChangeDepth,
  attached,
  onClearAttached,
  onPickFolder,
  onPickFiles,
  onOpenRepoModal,
  onOpenUrlModal,
  autoFocus = false,
}: ComposerProps) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [effortOpen, setEffortOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const effortRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 180)}px`;
  }, [value]);

  useEffect(() => {
    if (!menuOpen && !effortOpen) return;
    const handleClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
      if (effortRef.current && !effortRef.current.contains(e.target as Node)) {
        setEffortOpen(false);
      }
    };
    const handleEsc = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMenuOpen(false);
        setEffortOpen(false);
      }
    };
    window.addEventListener('mousedown', handleClick);
    window.addEventListener('keydown', handleEsc);
    return () => {
      window.removeEventListener('mousedown', handleClick);
      window.removeEventListener('keydown', handleEsc);
    };
  }, [menuOpen, effortOpen]);

  const activeMode = EFFORT_MODES.find((m) => m.id === depth) ?? EFFORT_MODES[2];
  const canSend = !disabled && (value.trim().length > 0 || attached !== null);

  function handleKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      if (canSend) onSubmit();
    }
  }

  return (
    <div className={`composer ${busy || uploadState ? 'composer--busy' : ''}`}>
      {(busy || uploadState) && (
        <span className="composer__beam-track" aria-hidden="true">
          <span className="composer__beam" />
        </span>
      )}
      {uploadState && <InlineUploadCard upload={uploadState} />}

      {!uploadState && attached && (
        <div className="composer__attached">
          <span className="attached-pill">
            <FolderOpen size={12} strokeWidth={1.7} aria-hidden="true" />
            <span>
              {attached.label} ({attached.count} file{attached.count === 1 ? '' : 's'})
            </span>
            <button
              type="button"
              className="attached-pill__remove"
              onClick={onClearAttached}
              aria-label="Remove attached files"
            >
              <X size={12} strokeWidth={1.8} aria-hidden="true" />
            </button>
          </span>
        </div>
      )}

      <textarea
        ref={textareaRef}
        className="composer__textarea"
        rows={1}
        autoFocus={autoFocus}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={handleKeyDown}
        placeholder={placeholder}
        aria-label="Security scan input or follow-up question"
      />

      <div className="composer__footer">
        <div className="composer__tools-left">
          <div className="composer__attach-wrap" ref={menuRef}>
            <button
              type="button"
              className={`composer__plus ${menuOpen ? 'composer__plus--open' : ''}`}
              onClick={() => {
                setEffortOpen(false);
                setMenuOpen((prev) => !prev);
              }}
              aria-label="Add code source or choose scan effort"
              aria-expanded={menuOpen}
            >
              <Plus size={15} strokeWidth={1.9} aria-hidden="true" />
            </button>

            {menuOpen && (
              <div className="attach-menu" role="menu">
                <span className="attach-menu__section-label">Add code source</span>
                <button
                  type="button"
                  role="menuitem"
                  className="attach-menu__item attach-menu__item--green"
                  onClick={() => {
                    setMenuOpen(false);
                    onPickFolder();
                  }}
                >
                  <FolderOpen size={14} strokeWidth={1.6} aria-hidden="true" />
                  <span>Upload code folder</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="attach-menu__item attach-menu__item--green"
                  onClick={() => {
                    setMenuOpen(false);
                    onPickFiles();
                  }}
                >
                  <FileCode2 size={14} strokeWidth={1.6} aria-hidden="true" />
                  <span>Attach source files</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="attach-menu__item attach-menu__item--blue"
                  onClick={() => {
                    setMenuOpen(false);
                    onOpenUrlModal();
                  }}
                >
                  <Globe size={14} strokeWidth={1.6} aria-hidden="true" />
                  <span>Scan web link</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="attach-menu__item attach-menu__item--violet"
                  onClick={() => {
                    setMenuOpen(false);
                    onOpenRepoModal();
                  }}
                >
                  <GitBranch size={14} strokeWidth={1.6} aria-hidden="true" />
                  <span>Connect GitHub repo</span>
                </button>

                <div className="attach-menu__sep" role="separator" />
                <span className="attach-menu__section-label">Scan effort</span>

                {EFFORT_MODES.map((mode) => {
                  const selected = mode.id === depth;
                  return (
                    <button
                      key={mode.id}
                      type="button"
                      role="menuitemradio"
                      aria-checked={selected}
                      className={`attach-menu__item attach-menu__effort ${selected ? 'attach-menu__item--active' : ''}`}
                      onClick={() => {
                        onChangeDepth(mode.id);
                        setMenuOpen(false);
                      }}
                    >
                      <EffortBars bars={mode.bars} active={selected} />
                      <span className="attach-menu__effort-text">
                        <span className="attach-menu__effort-name">{mode.label}</span>
                        <span className="attach-menu__effort-desc">{mode.desc}</span>
                      </span>
                      {selected && (
                        <Check
                          size={14}
                          strokeWidth={2.2}
                          className="attach-menu__check"
                          aria-hidden="true"
                        />
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="composer__attach-wrap" ref={effortRef}>
            <button
              type="button"
              className={`depth-select ${effortOpen ? 'depth-select--open' : ''}`}
              onClick={() => {
                setMenuOpen(false);
                setEffortOpen((prev) => !prev);
              }}
              aria-expanded={effortOpen}
              aria-label={`Scan effort: ${activeMode.label}`}
            >
              <EffortBars bars={activeMode.bars} active />
              <span>{activeMode.label}</span>
            </button>

            {effortOpen && (
              <div className="attach-menu attach-menu--effort" role="menu">
                <span className="attach-menu__section-label">Scan effort</span>
                {EFFORT_MODES.map((mode) => {
                  const selected = mode.id === depth;
                  return (
                    <button
                      key={mode.id}
                      type="button"
                      role="menuitemradio"
                      aria-checked={selected}
                      className={`attach-menu__item attach-menu__effort ${selected ? 'attach-menu__item--active' : ''}`}
                      onClick={() => {
                        onChangeDepth(mode.id);
                        setEffortOpen(false);
                      }}
                    >
                      <EffortBars bars={mode.bars} active={selected} />
                      <span className="attach-menu__effort-text">
                        <span className="attach-menu__effort-name">{mode.label}</span>
                        <span className="attach-menu__effort-desc">{mode.desc}</span>
                      </span>
                      {selected && (
                        <Check
                          size={14}
                          strokeWidth={2.2}
                          className="attach-menu__check"
                          aria-hidden="true"
                        />
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        <div className="composer__tools-right">
          <button
            type="button"
            className="composer__send"
            onClick={onSubmit}
            disabled={!canSend}
            aria-label="Run scan or send message"
          >
            <ArrowUp size={16} strokeWidth={2} aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}
