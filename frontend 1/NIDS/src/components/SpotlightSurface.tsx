import { type PointerEvent, type ReactNode } from 'react';

interface SpotlightSurfaceProps {
  children: ReactNode;
  className?: string;
  as?: 'div' | 'aside' | 'article';
  id?: string;
}

/**
 * Resend-style pointer-tracked optical spotlight surface.
 * Mutates CSS custom properties directly on the DOM node (no React re-renders).
 */
export function SpotlightSurface({
  children,
  className = '',
  as = 'div',
  id,
}: SpotlightSurfaceProps) {
  const handlePointerMove = (e: PointerEvent<HTMLElement>) => {
    const el = e.currentTarget;
    const rect = el.getBoundingClientRect();
    el.style.setProperty('--mx', `${(e.clientX - rect.left).toFixed(1)}px`);
    el.style.setProperty('--my', `${(e.clientY - rect.top).toFixed(1)}px`);
  };

  const handlePointerLeave = (e: PointerEvent<HTMLElement>) => {
    const el = e.currentTarget;
    el.style.removeProperty('--mx');
    el.style.removeProperty('--my');
  };

  const cls = `ns-spotlight ${className}`.trim();

  if (as === 'aside') {
    return (
      <aside id={id} className={cls} onPointerMove={handlePointerMove} onPointerLeave={handlePointerLeave}>
        {children}
      </aside>
    );
  }
  if (as === 'article') {
    return (
      <article id={id} className={cls} onPointerMove={handlePointerMove} onPointerLeave={handlePointerLeave}>
        {children}
      </article>
    );
  }
  return (
    <div id={id} className={cls} onPointerMove={handlePointerMove} onPointerLeave={handlePointerLeave}>
      {children}
    </div>
  );
}
