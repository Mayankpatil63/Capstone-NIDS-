import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

export interface FluidSheetProps {
  visible: boolean;
  onClose: () => void;
  ariaLabel?: string;
  maxWidth?: number;
  variant?: "sheet" | "centered";
  children: React.ReactNode;
}

/**
 * Apple WWDC 2018 "Designing Fluid Interfaces" momentum projection & rubber-banding.
 */
function projectMomentum(initialVelocityPxPerMs: number, decelerationRate = 0.998): number {
  return (initialVelocityPxPerMs * decelerationRate) / (1 - decelerationRate);
}

function rubberband(offset: number, dimension = 360, constant = 0.55): number {
  const abs = Math.abs(offset);
  const clamped = (abs * dimension * constant) / (dimension + constant * abs);
  return offset < 0 ? -clamped : clamped;
}

interface SpringState {
  value: number;
  velocity: number;
  target: number;
  stiffness: number;
  damping: number;
}

/**
 * Damped harmonic oscillator step for given damping ratio ζ and response time.
 * responseSec ≈ 0.34s, ζ = 1.0 (critically damped) or ζ = 0.82 (momentum bounce).
 */
function springParams(responseSec: number, dampingRatio: number) {
  const omega = (2 * Math.PI) / Math.max(0.08, responseSec);
  const stiffness = omega * omega;
  const damping = 2 * dampingRatio * omega;
  return { stiffness, damping };
}

export function FluidSheet({
  visible,
  onClose,
  ariaLabel = "Panel",
  maxWidth = 680,
  variant = "centered",
  children,
}: FluidSheetProps) {
  const [mounted, setMounted] = useState(visible);
  const [isMobile, setIsMobile] = useState(
    typeof window !== "undefined" ? window.innerWidth < 640 : false
  );

  const panelRef = useRef<HTMLDivElement | null>(null);
  const backdropRef = useRef<HTMLDivElement | null>(null);
  const rafRef = useRef<number | null>(null);
  const dragRef = useRef<{
    active: boolean;
    pointerId: number;
    startY: number;
    lastY: number;
    lastTime: number;
    velocityY: number;
  }>({
    active: false,
    pointerId: -1,
    startY: 0,
    lastY: 0,
    lastTime: 0,
    velocityY: 0,
  });

  const springRef = useRef<SpringState>({
    value: 1, // 0 = open, 1 = dismissed
    velocity: 0,
    target: visible ? 0 : 1,
    ...springParams(0.34, 1.0),
  });

  const reducedMotionRef = useRef(false);

  const applyTransform = useCallback((progress: number) => {
    const panel = panelRef.current;
    const backdrop = backdropRef.current;
    const clamped = Math.max(-0.22, Math.min(1.15, progress));
    const travelPx = typeof window !== "undefined" ? Math.min(540, window.innerHeight * 0.72) : 420;
    const ty = clamped * travelPx;
    const opacity = Math.max(0, Math.min(1, 1 - clamped));
    const blurPx = Math.max(0, Math.min(10, opacity * 10));

    if (panel) {
      if (reducedMotionRef.current) {
        panel.style.transform = "translate3d(0, 0, 0)";
        panel.style.opacity = String(opacity);
      } else {
        const scale = 1 - Math.max(0, clamped) * 0.035;
        panel.style.transform = `translate3d(0, ${ty.toFixed(1)}px, 0) scale(${scale.toFixed(4)})`;
        panel.style.opacity = String(Math.max(0, Math.min(1, 1 - clamped * 0.85)));
      }
    }
    if (backdrop) {
      backdrop.style.backgroundColor = `rgba(0, 0, 0, ${(0.84 * opacity).toFixed(3)})`;
      backdrop.style.backdropFilter = `blur(${blurPx.toFixed(1)}px)`;
      (backdrop.style as CSSStyleDeclaration & { webkitBackdropFilter?: string }).webkitBackdropFilter =
        `blur(${blurPx.toFixed(1)}px)`;
    }
  }, []);

  const stopRaf = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
  }, []);

  const startSpring = useCallback(
    (target: number, responseSec: number, dampingRatio: number, initialVel = 0, onSettled?: () => void) => {
      stopRaf();
      const s = springRef.current;
      const params = springParams(responseSec, dampingRatio);
      s.target = target;
      s.stiffness = params.stiffness;
      s.damping = params.damping;
      if (initialVel !== 0) {
        s.velocity = initialVel;
      }

      if (reducedMotionRef.current) {
        s.value = target;
        s.velocity = 0;
        applyTransform(target);
        onSettled?.();
        return;
      }

      let last = performance.now();
      const tick = (now: number) => {
        const dt = Math.min(0.032, Math.max(0.001, (now - last) / 1000));
        last = now;
        const disp = s.value - s.target;
        const force = -s.stiffness * disp - s.damping * s.velocity;
        s.velocity += force * dt;
        s.value += s.velocity * dt;
        applyTransform(s.value);

        if (Math.abs(disp) < 0.002 && Math.abs(s.velocity) < 0.005) {
          s.value = s.target;
          s.velocity = 0;
          applyTransform(s.target);
          rafRef.current = null;
          onSettled?.();
          return;
        }
        rafRef.current = requestAnimationFrame(tick);
      };
      rafRef.current = requestAnimationFrame(tick);
    },
    [applyTransform, stopRaf]
  );

  useEffect(() => {
    if (typeof window === "undefined") return;
    const mq = window.matchMedia?.("(prefers-reduced-motion: reduce)");
    reducedMotionRef.current = Boolean(mq?.matches);
    const onResize = () => setIsMobile(window.innerWidth < 640);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    if (visible) {
      setMounted(true);
      springRef.current.value = 1;
      requestAnimationFrame(() => {
        applyTransform(1);
        startSpring(0, 0.34, 1.0);
      });
    } else if (mounted) {
      startSpring(1, 0.28, 1.0, 0, () => setMounted(false));
    }
    return stopRaf;
  }, [visible, mounted, applyTransform, startSpring, stopRaf]);

  useEffect(() => {
    if (!mounted || !visible || typeof window === "undefined") return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      window.removeEventListener("keydown", onKey);
      document.body.style.overflow = prevOverflow;
    };
  }, [mounted, visible, onClose]);

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 && e.pointerType === "mouse") return;
    stopRaf();
    e.currentTarget.setPointerCapture(e.pointerId);
    dragRef.current = {
      active: true,
      pointerId: e.pointerId,
      startY: e.clientY,
      lastY: e.clientY,
      lastTime: performance.now(),
      velocityY: 0,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag.active || drag.pointerId !== e.pointerId) return;
    const now = performance.now();
    const dt = Math.max(1, now - drag.lastTime);
    const dy = e.clientY - drag.lastY;
    drag.velocityY = 0.65 * drag.velocityY + 0.35 * (dy / dt);
    drag.lastY = e.clientY;
    drag.lastTime = now;

    const totalOffset = e.clientY - drag.startY;
    const travelPx = Math.min(540, window.innerHeight * 0.72);
    const effective = totalOffset < 0 ? rubberband(totalOffset, 220, 0.45) : totalOffset;
    const progress = effective / travelPx;
    springRef.current.value = progress;
    applyTransform(progress);
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag.active || drag.pointerId !== e.pointerId) return;
    drag.active = false;
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      // ignore
    }

    const totalOffset = e.clientY - drag.startY;
    const projected = totalOffset + projectMomentum(drag.velocityY, 0.99);
    const travelPx = Math.min(540, window.innerHeight * 0.72);

    if (projected > 150 || totalOffset > 110) {
      const normVel = (drag.velocityY * 1000) / travelPx;
      startSpring(1, 0.3, 0.92, normVel, () => onClose());
    } else {
      const normVel = (drag.velocityY * 1000) / travelPx;
      startSpring(0, 0.36, 0.82, normVel);
    }
  };

  if (!mounted || typeof document === "undefined") {
    return null;
  }

  const alignBottom = variant === "sheet" || isMobile;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label={ariaLabel}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 9950,
        display: "flex",
        alignItems: alignBottom ? "flex-end" : "center",
        justifyContent: "center",
        padding: alignBottom ? 0 : 20,
      }}
    >
      {/* Live Blur Backdrop */}
      <div
        ref={backdropRef}
        onClick={onClose}
        aria-hidden="true"
        style={{
          position: "fixed",
          inset: 0,
          backgroundColor: "rgba(0, 0, 0, 0)",
          transition: reducedMotionRef.current ? "opacity 180ms ease" : undefined,
        }}
      />

      {/* Spring Sheet Container */}
      <div
        ref={panelRef}
        style={{
          position: "relative",
          zIndex: 1,
          width: "100%",
          maxWidth: alignBottom ? "100%" : maxWidth,
          maxHeight: alignBottom ? "90vh" : "88vh",
          display: "flex",
          flexDirection: "column",
          backgroundColor: "#0A0A0A",
          border: "1px solid rgba(255, 255, 255, 0.20)",
          borderTop: "1px solid rgba(255, 255, 255, 0.34)",
          borderRadius: 4,
          boxShadow: "0 18px 36px rgba(0, 0, 0, 0.90)",
          overflow: "hidden",
          willChange: "transform, opacity",
        }}
      >
        {/* 1:1 Pointer-Capture Drag Handle */}
        <div
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
          title="Drag down to dismiss"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "8px 0 6px",
            cursor: "grab",
            touchAction: "none",
            userSelect: "none",
            backgroundColor: "rgba(10, 10, 10, 0.96)",
          }}
        >
          <span
            style={{
              width: 38,
              height: 3,
              borderRadius: 999,
              backgroundColor: "rgba(255, 255, 255, 0.28)",
            }}
          />
        </div>

        <div
          style={{
            display: "flex",
            flexDirection: "column",
            flex: 1,
            minHeight: 0,
            overflow: "hidden",
          }}
        >
          {children}
        </div>
      </div>
    </div>,
    document.body
  );
}

export default FluidSheet;
