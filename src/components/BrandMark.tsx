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
    <img
      src="/codecherry-mark.png"
      alt="CodeCherry"
      className={`brand-mark ${activeAccent ? `brand-mark--${activeAccent}` : ''} ${className}`}
      draggable={false}
    />
  );
}
