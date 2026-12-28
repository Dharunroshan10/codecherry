export type BrandAccent = 'green' | 'blue' | 'violet' | 'amber';

interface BrandMarkProps {
  className?: string;
  highlighted?: boolean;
  accent?: BrandAccent | null;
}

export function BrandMark({
  className = 'sidebar__brand-mark',
  highlighted = false,
  accent = null,
}: BrandMarkProps) {
  const activeAccent = accent ?? (highlighted ? 'green' : null);

  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      className={`brand-mark ${activeAccent ? `brand-mark--${activeAccent}` : ''} ${className}`}
      aria-hidden="true"
    >
      <circle
        cx="16"
        cy="16"
        r="15.25"
        fill="var(--bg-surface-elevated)"
        stroke="var(--border-strong)"
        strokeWidth="1.2"
        className="brand-mark__ring"
      />
      <path
        d="M12.6 8.8L9.6 11.8V22.2C9.6 22.86 10.14 23.4 10.8 23.4H21.2C21.86 23.4 22.4 22.86 22.4 22.2V11.8L19.4 8.8H12.6Z"
        stroke="var(--text-white)"
        strokeWidth="1.65"
        strokeLinejoin="round"
        className="brand-mark__stroke"
      />
      <circle
        cx="16"
        cy="12"
        r="1.25"
        fill="var(--text-white)"
        className="brand-mark__dot"
      />
      <path
        d="M12.4 19.6A3.6 3.6 0 0 1 19.6 19.6"
        stroke="var(--text-white)"
        strokeWidth="1.65"
        strokeLinecap="round"
        className="brand-mark__stroke"
      />
      <path
        d="M16 19.6L18.1 17.5"
        stroke="var(--text-white)"
        strokeWidth="1.65"
        strokeLinecap="round"
        className="brand-mark__stroke"
      />
    </svg>
  );
}
