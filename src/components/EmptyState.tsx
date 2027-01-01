import { FileSearch, FolderOpen, GitBranch, Globe } from 'lucide-react';
import type { ScanDepth } from '../types/audit';
import { BrandMark } from './BrandMark';
import type { UploadProgress } from './ChatThread';
import { Composer, type AttachedPreview } from './Composer';

interface EmptyStateProps {
  inputValue: string;
  onInputChange: (val: string) => void;
  onSubmit: () => void;
  depth: ScanDepth;
  onChangeDepth: (depth: ScanDepth) => void;
  attached: AttachedPreview | null;
  onClearAttached: () => void;
  onPickFolder: () => void;
  onPickFiles: () => void;
  onOpenRepoModal: () => void;
  onOpenUrlModal: () => void;
  onAuditWorkspace: () => void;
  githubConnected?: boolean;
  githubLogin?: string | null;
  githubRepoCount?: number;
  busy: boolean;
  uploadState?: UploadProgress | null;
}

export function EmptyState({
  inputValue,
  onInputChange,
  onSubmit,
  depth,
  onChangeDepth,
  attached,
  onClearAttached,
  onPickFolder,
  onPickFiles,
  onOpenRepoModal,
  onOpenUrlModal,
  onAuditWorkspace,
  githubConnected = false,
  githubLogin = null,
  githubRepoCount = 0,
  busy,
  uploadState = null,
}: EmptyStateProps) {
  return (
    <div className="empty-state">
      <div className="empty-state__hero">
        <BrandMark className="empty-state__mark" />
        <h1 className="empty-state__heading">Audit code before it ships.</h1>
        <p className="empty-state__sub">
          Drop a folder, connect a GitHub repo, or probe a live URL — get a 0–100 scorecard, attack chains, verified diffs, and copy-ready fix prompts.
        </p>
      </div>

      <div className="empty-state__composer-wrap">
        <Composer
          value={inputValue}
          onChange={onInputChange}
          onSubmit={onSubmit}
          disabled={busy}
          busy={busy}
          uploadState={uploadState}
          depth={depth}
          onChangeDepth={onChangeDepth}
          attached={attached}
          onClearAttached={onClearAttached}
          onPickFolder={onPickFolder}
          onPickFiles={onPickFiles}
          onOpenRepoModal={onOpenRepoModal}
          onOpenUrlModal={onOpenUrlModal}
          autoFocus
        />

        <div className="source-grid" role="group" aria-label="Quick start audit sources">
          <button
            type="button"
            className="source-card"
            onClick={onPickFolder}
          >
            <span className="source-card__icon" aria-hidden="true">
              <FolderOpen size={15} strokeWidth={1.7} />
            </span>
            <span className="source-card__text">
              <span className="source-card__title">Upload folder</span>
              <span className="source-card__desc">Drop folder (zero prompt) or pick dir</span>
            </span>
          </button>

          <button
            type="button"
            className="source-card"
            onClick={onOpenRepoModal}
          >
            <span className="source-card__icon" aria-hidden="true">
              <GitBranch size={15} strokeWidth={1.7} />
            </span>
            <span className="source-card__text">
              <span className="source-card__title">
                {githubConnected ? 'Browse GitHub' : 'Connect GitHub'}
              </span>
              <span className="source-card__desc">
                {githubConnected
                  ? `@${githubLogin || 'connected'} · ${githubRepoCount} repo${githubRepoCount === 1 ? '' : 's'} ready`
                  : 'Authorize & pick repos or files'}
              </span>
            </span>
          </button>

          <button
            type="button"
            className="source-card"
            onClick={onOpenUrlModal}
          >
            <span className="source-card__icon" aria-hidden="true">
              <Globe size={15} strokeWidth={1.7} />
            </span>
            <span className="source-card__text">
              <span className="source-card__title">Probe live URL</span>
              <span className="source-card__desc">Headers, bundles, CSP &amp; RLS</span>
            </span>
          </button>

          <button
            type="button"
            className="source-card source-card--cherry"
            onClick={onAuditWorkspace}
          >
            <span className="source-card__icon" aria-hidden="true">
              <FileSearch size={15} strokeWidth={1.7} />
            </span>
            <span className="source-card__text">
              <span className="source-card__title">Audit workspace</span>
              <span className="source-card__desc">Run full live self-audit now</span>
            </span>
          </button>
        </div>

        <div className="spec-strip">
          <span>Drag &amp; drop folder or .zip (no browser popup)</span>
          <span className="spec-strip__sep" aria-hidden="true">/</span>
          <span>AST Blast Radius &amp; Attack Chains</span>
          <span className="spec-strip__sep" aria-hidden="true">/</span>
          <button
            type="button"
            className="spec-strip__link"
            onClick={onPickFiles}
          >
            Attach files / .zip
          </button>
        </div>
      </div>
    </div>
  );
}
