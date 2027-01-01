import { useEffect, useRef } from 'react';

interface TickSample {
  x: number;
  h: number;
  kind: 'normal' | 'elevated' | 'rule';
}

/**
 * Hardware-instrument style live packet raster strip.
 * Renders via 2D Canvas with DPR clamping and pauses automatically offscreen
 * or under prefers-reduced-motion. Sample visualization only.
 */
export function PacketTapeCanvas() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let width = 0;
    let height = 0;
    let rafId = 0;
    let visible = true;
    let hovered = false;
    let frame = 0;

    const spacing = 9;
    let samples: TickSample[] = [];

    const seedSamples = () => {
      const count = Math.ceil(width / spacing) + 4;
      samples = Array.from({ length: count }, (_, i) => {
        const r = ((i * 73) % 100) / 100;
        const kind: TickSample['kind'] = r > 0.94 ? 'rule' : r > 0.78 ? 'elevated' : 'normal';
        const h =
          kind === 'rule'
            ? 0.72 + (r - 0.94) * 3.8
            : kind === 'elevated'
              ? 0.34 + (r - 0.78) * 1.4
              : 0.1 + r * 0.2;
        return { x: i * spacing, h: Math.min(0.92, h), kind };
      });
    };

    const resize = () => {
      const parent = canvas.parentElement;
      if (!parent) return;
      width = Math.max(parent.clientWidth, 1);
      height = Math.max(parent.clientHeight, 1);
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      seedSamples();
    };

    const draw = () => {
      const isLight = document.documentElement.dataset.theme === 'light';
      ctx.clearRect(0, 0, width, height);
      const midY = Math.round(height * 0.52);

      // Hairline baseline axis
      ctx.strokeStyle = isLight ? 'rgba(9, 9, 11, 0.12)' : 'rgba(255, 255, 255, 0.12)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, midY + 0.5);
      ctx.lineTo(width, midY + 0.5);
      ctx.stroke();

      for (const s of samples) {
        const barH = Math.max(4, s.h * (height - 14));
        const y0 = midY - barH * 0.5;
        ctx.fillStyle =
          s.kind === 'rule'
            ? isLight
              ? '#dc2626'
              : '#ef4444'
            : s.kind === 'elevated'
              ? isLight
                ? '#0284c7'
                : '#38bdf8'
              : isLight
                ? 'rgba(9, 9, 11, 0.24)'
                : 'rgba(161, 161, 170, 0.34)';
        ctx.fillRect(Math.round(s.x), Math.round(y0), s.kind === 'rule' ? 3 : 2, Math.round(barH));
      }
    };

    const step = () => {
      if (!visible) return;
      if (!hovered && !prefersReduced) {
        frame += 1;
        for (const s of samples) s.x -= 0.7;
        if (samples.length && samples[0].x < -spacing) {
          samples.shift();
          const lastX = samples[samples.length - 1]?.x ?? width;
          const seed = Math.abs(Math.sin(frame * 0.37) * 43758.5453) % 1;
          const kind: TickSample['kind'] =
            seed > 0.945 ? 'rule' : seed > 0.8 ? 'elevated' : 'normal';
          const h =
            kind === 'rule'
              ? 0.76 + (seed - 0.945) * 3.2
              : kind === 'elevated'
                ? 0.36 + (seed - 0.8) * 1.4
                : 0.1 + seed * 0.22;
          samples.push({ x: lastX + spacing, h: Math.min(0.92, h), kind });
        }
      }
      draw();
      if (!prefersReduced) rafId = requestAnimationFrame(step);
    };

    const onEnter = () => { hovered = true; };
    const onLeave = () => { hovered = false; };

    canvas.addEventListener('pointerenter', onEnter);
    canvas.addEventListener('pointerleave', onLeave);
    window.addEventListener('resize', resize);

    const obs = new IntersectionObserver(
      (entries) => {
        visible = entries.some((e) => e.isIntersecting);
        if (visible && !prefersReduced) {
          cancelAnimationFrame(rafId);
          rafId = requestAnimationFrame(step);
        }
      },
      { threshold: 0.05 },
    );
    obs.observe(canvas);

    resize();
    draw();
    if (!prefersReduced) rafId = requestAnimationFrame(step);

    return () => {
      cancelAnimationFrame(rafId);
      obs.disconnect();
      window.removeEventListener('resize', resize);
      canvas.removeEventListener('pointerenter', onEnter);
      canvas.removeEventListener('pointerleave', onLeave);
    };
  }, []);

  return (
    <div className="ns-tape-wrap">
      <div className="ns-tape-meta">
        <span className="ns-mono">Sample packet stream (hover to pause)</span>
        <span className="ns-tape-legend">
          <i className="is-norm" /> Routine
          <i className="is-elev" /> Elevated flow
          <i className="is-rule" /> Rule hit
        </span>
      </div>
      <div className="ns-tape-viewport">
        <canvas ref={canvasRef} aria-label="Animated sample packet stream raster" />
      </div>
    </div>
  );
}
