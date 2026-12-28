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
    <span
      className={`brand-mark ${activeAccent ? `brand-mark--${activeAccent}` : ''} ${className}`}
      aria-hidden="true"
    >
      <img
        src="/codewhale-mark.png"
        alt=""
        className="brand-mark__img"
        draggable={false}
      />
    </span>
  );
}
