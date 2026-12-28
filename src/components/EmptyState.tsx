import { useState } from 'react';
import { FileCode2, FileSearch, FolderOpen, GitBranch, Globe } from 'lucide-react';
import type { ScanDepth } from '../types/audit';
import { BrandMark, type BrandAccent } from './BrandMark';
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
  busy,
  uploadState = null,
}: EmptyStateProps) {
  const [logoAccent, setLogoAccent] = useState<BrandAccent | null>(null);

  return (
    <div className="empty-state">
      <div className="empty-state__hero">
        <BrandMark className="empty-state__mark" accent={logoAccent} />
        <h1 className="empty-state__heading">What should we audit today?</h1>
        <p className="empty-state__sub">
          Upload a code folder, paste a web link, or connect a public repo — get every issue ranked with a copy-ready fix prompt.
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

        <div className="quick-strip" role="group" aria-label="Quick start options">
          <button
            type="button"
            className="quick-btn quick-btn--folder"
            onClick={onPickFolder}
            onMouseEnter={() => setLogoAccent('green')}
            onMouseLeave={() => setLogoAccent(null)}
          >
            <FolderOpen size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>Choose folder</span>
          </button>
          <button
            type="button"
            className="quick-btn quick-btn--folder"
            onClick={onPickFiles}
            onMouseEnter={() => setLogoAccent('green')}
            onMouseLeave={() => setLogoAccent(null)}
          >
            <FileCode2 size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>Attach files</span>
          </button>
          <button
            type="button"
            className="quick-btn quick-btn--blue"
            onClick={onOpenUrlModal}
            onMouseEnter={() => setLogoAccent('blue')}
            onMouseLeave={() => setLogoAccent(null)}
          >
            <Globe size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>Web link</span>
          </button>
          <button
            type="button"
            className="quick-btn quick-btn--violet"
            onClick={onOpenRepoModal}
            onMouseEnter={() => setLogoAccent('violet')}
            onMouseLeave={() => setLogoAccent(null)}
          >
            <GitBranch size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>Connect repo</span>
          </button>
          <button
            type="button"
            className="quick-btn quick-btn--accent quick-btn--amber"
            onClick={onAuditWorkspace}
            onMouseEnter={() => setLogoAccent('amber')}
            onMouseLeave={() => setLogoAccent(null)}
          >
            <FileSearch size={14} strokeWidth={1.6} aria-hidden="true" />
            <span>Audit this workspace</span>
          </button>
        </div>
      </div>
    </div>
  );
}
