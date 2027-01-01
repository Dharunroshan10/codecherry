export type BrandAccent = 'green' | 'blue' | 'violet' | 'amber' | 'cherry';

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
  const isActive = Boolean(accent || highlighted);

  return (
    <img
      src="/codecherry-mark.png"
      alt="CodeCherry"
      className={`brand-mark ${isActive ? 'brand-mark--active' : ''} ${className}`}
      draggable={false}
    />
  );
}
