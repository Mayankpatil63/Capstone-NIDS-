interface BrandMarkProps {
  size?: number;
  withWordmark?: boolean;
  subtitle?: string;
}

export function BrandMark({
  size = 24,
  withWordmark = true,
  subtitle,
}: BrandMarkProps) {
  const mark = (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      fill="none"
      aria-hidden="true"
      className="ns-brand-svg"
    >
      <g transform="translate(50 50) scale(0.92) translate(-50 -50)">
        <polygon points="47.6,13.5 19.5,29.5 30.5,65.5 47.6,47.0" style={{ fill: 'var(--ns-mark-l, #F8FAFC)' }} />
        <polygon points="52.4,13.5 80.5,29.5 69.5,65.5 52.4,47.0" style={{ fill: 'var(--ns-mark-r, #B6C2D2)' }} />
        <polygon points="50.0,51.2 66.8,69.5 50.0,88.2 33.2,69.5" style={{ fill: 'var(--ns-mark-b, #38BDF8)' }} />
      </g>
    </svg>
  );

  if (!withWordmark) return mark;

  return (
    <span className="ns-brand-lockup">
      {mark}
      <span className="ns-brand-text">
        <span className="ns-brand-name">NIDS Sentinel</span>
        {subtitle ? <span className="ns-brand-sub">{subtitle}</span> : null}
      </span>
    </span>
  );
}
