import { useRef, type ReactNode, type MouseEvent } from 'react';

interface TiltCardProps {
  className?: string;
  maxTilt?: number;
  children: ReactNode;
}

/**
 * Interactive CSS 3D perspective card with pointer-tracking specular edge sheen.
 * Respects prefers-reduced-motion automatically.
 */
export function TiltCard({ className = '', maxTilt = 7, children }: TiltCardProps) {
  const ref = useRef<HTMLDivElement>(null);

  const handleMove = (e: MouseEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    const rect = el.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top) / rect.height;
    const rx = (0.5 - py) * maxTilt * 2;
    const ry = (px - 0.5) * maxTilt * 2;

    el.style.transform = `perspective(1000px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg) translateZ(0)`;
    el.style.setProperty('--sheen-x', `${(px * 100).toFixed(1)}%`);
    el.style.setProperty('--sheen-y', `${(py * 100).toFixed(1)}%`);
    el.style.setProperty('--sheen-op', '1');
  };

  const handleLeave = () => {
    const el = ref.current;
    if (!el) return;
    el.style.transform = 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateZ(0)';
    el.style.setProperty('--sheen-op', '0');
  };

  return (
    <div
      ref={ref}
      className={`ns-tilt-card ${className}`}
      onMouseMove={handleMove}
      onMouseLeave={handleLeave}
    >
      <div className="ns-tilt-sheen" aria-hidden="true" />
      {children}
    </div>
  );
}
