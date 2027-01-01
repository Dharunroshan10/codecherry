export type LoaderVariant = 'thinking' | 'reading' | 'analysing' | 'ranking';

const THINKING_DELAYS = [
  0.0, 0.25, 0.45, 0.25, 0.0,
  0.2, 0.55, 0.75, 0.55, 0.2,
  0.4, 0.75, -1, 0.75, 0.4,
  0.2, 0.55, 0.75, 0.55, 0.2,
  0.0, 0.25, 0.45, 0.25, 0.0,
];

interface StatusLoaderProps {
  variant: LoaderVariant;
  label?: string;
  compact?: boolean;
  card?: boolean;
}

export function StatusLoader({
  variant,
  label,
  compact = false,
  card = false,
}: StatusLoaderProps) {
  const iconClass = compact
    ? 'status-loader__icon status-loader__icon--sm'
    : 'status-loader__icon';

  return (
    <span
      className={`status-loader ${card ? 'status-loader--card' : ''}`}
      aria-hidden={label ? undefined : true}
    >
      <span className={iconClass} aria-hidden="true">
        {variant === 'thinking' && (
          <span className="loader-grid">
            {THINKING_DELAYS.map((delay, i) =>
              delay < 0 ? (
                <span key={i} className="loader-dot loader-dot--void" />
              ) : (
                <span
                  key={i}
                  className="loader-dot"
                  style={{ animationDelay: `${delay}s` }}
                />
              ),
            )}
          </span>
        )}

        {variant === 'reading' && (
          <svg viewBox="0 0 24 24" className="loader-svg">
            {[4, 9, 14, 19].map((x) =>
              [4, 9, 14, 19].map((y) => (
                <circle
                  key={`${x}-${y}`}
                  cx={x}
                  cy={y}
                  r="1.15"
                  className="loader-svg__grid-dot"
                />
              )),
            )}
            <path d="M5 16.5 L12.5 5.5 L19 17 Z" className="loader-svg__edge" />
            <circle cx="5" cy="16.5" r="1.9" className="loader-svg__node" />
            <circle
              cx="12.5"
              cy="5.5"
              r="1.9"
              className="loader-svg__node"
              style={{ animationDelay: '0.45s' }}
            />
            <circle
              cx="19"
              cy="17"
              r="1.9"
              className="loader-svg__node"
              style={{ animationDelay: '0.9s' }}
            />
          </svg>
        )}

        {variant === 'analysing' && (
          <span className="loader-radar">
            <span className="loader-radar__sweep" />
            <span className="loader-radar__core" />
          </span>
        )}

        {variant === 'ranking' && (
          <span className="loader-wave">
            {Array.from({ length: 25 }).map((_, i) => {
              const row = Math.floor(i / 5);
              const col = i % 5;
              const delay = (row * 0.11 + col * 0.13).toFixed(2);
              return (
                <span
                  key={i}
                  className="loader-wave__cell"
                  style={{ animationDelay: `${delay}s` }}
                />
              );
            })}
          </span>
        )}
      </span>

      {label && <span className="status-label-text">{label}</span>}
    </span>
  );
}
