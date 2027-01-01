import React, { useEffect, useRef } from "react";
import "./AiOrbFace.css";

export type OrbPose =
  | "idle"
  | "listening"
  | "thinking"
  | "speaking"
  | "paused"
  | "review"
  | "done"
  | "blocked";

export interface AiOrbFaceProps {
  pose?: OrbPose;
  size?: number;
  gaze?: boolean;
  showCue?: boolean;
  statusDotColor?: string;
  ariaLabel?: string;
}

type EyeShape = [left: number, right: number, x: number, y: number, spacing: number];

const EYES: Record<OrbPose, EyeShape> = {
  blocked: [17, 17, -1, 5, 11.5],
  done: [29, 29, 0, -4, 12.5],
  idle: [30, 30, -1.5, -3, 11.5],
  listening: [36, 36, 0, -10, 14],
  paused: [30, 30, -1.5, -3, 11.5],
  review: [29, 31, 4, -3, 11.5],
  speaking: [30, 30, 0, -3, 11.5],
  thinking: [21, 26, 4, -8, 11.5],
};

const FOLLOWS_POINTER: ReadonlySet<OrbPose> = new Set([
  "idle",
  "listening",
  "speaking",
]);

const SETTLED = 0.04;
const FLAT_LINE = "M2 13 L50 13";

function usePointerGaze(
  root: React.RefObject<HTMLSpanElement | null>,
  active: boolean,
  strength = 1
) {
  useEffect(() => {
    const element = root.current;
    if (!(active && element && typeof window !== "undefined")) return;
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const finePointer = window.matchMedia("(hover: hover) and (pointer: fine)");
    const controller = new AbortController();
    const options = { passive: true, signal: controller.signal };
    let frame = 0;
    let last = 0;
    let x = 0;
    let y = 0;
    let targetX = 0;
    let targetY = 0;
    let cursor: { x: number; y: number } | null = null;

    const write = () => {
      element.style.setProperty("--gaze-x", `${x.toFixed(2)}%`);
      element.style.setProperty("--gaze-y", `${y.toFixed(2)}%`);
    };

    const reset = () => {
      cancelAnimationFrame(frame);
      frame = 0;
      last = 0;
      x = 0;
      y = 0;
      targetX = 0;
      targetY = 0;
      element.style.removeProperty("--gaze-x");
      element.style.removeProperty("--gaze-y");
    };

    const step = (time: number) => {
      frame = 0;
      const elapsed = Math.min(time - (last || time - 16), 46);
      const weight = 1 - Math.exp(-elapsed / (cursor ? 57 : 112));
      last = time;
      x += (targetX - x) * weight;
      y += (targetY - y) * weight;
      if (Math.abs(x - targetX) + Math.abs(y - targetY) < SETTLED) {
        x = targetX;
        y = targetY;
        last = 0;
      } else {
        frame = requestAnimationFrame(step);
      }
      write();
    };

    const aim = () => {
      if (reducedMotion.matches || !finePointer.matches || document.hidden) {
        reset();
        return;
      }
      const box = element.getBoundingClientRect();
      const dx = cursor ? cursor.x - box.left - box.width / 2 : 0;
      const dy = cursor ? cursor.y - box.top - box.height / 2 : 0;
      const distance = Math.hypot(dx, dy, Math.max(39, box.width * 0.51));
      targetX = (14 * strength * dx) / distance;
      targetY = (10.2 * strength * dy) / distance;
      if (!frame && Math.abs(x - targetX) + Math.abs(y - targetY) >= SETTLED) {
        frame = requestAnimationFrame(step);
      }
    };

    const leave = () => {
      cursor = null;
      aim();
    };

    window.addEventListener(
      "pointermove",
      (event) => {
        if (event.pointerType === "mouse") {
          cursor = { x: event.clientX, y: event.clientY };
          aim();
        }
      },
      options
    );
    document.documentElement.addEventListener("pointerleave", leave, options);
    window.addEventListener("blur", leave, options);
    window.addEventListener("scroll", aim, { ...options, capture: true });
    window.addEventListener("resize", aim, options);
    reducedMotion.addEventListener("change", aim, options);
    finePointer.addEventListener("change", aim, options);
    document.addEventListener("visibilitychange", leave, options);

    return () => {
      controller.abort();
      reset();
    };
  }, [active, root, strength]);
}

function SpeechWaveCue() {
  const pathRef = useRef<SVGPathElement | null>(null);

  useEffect(() => {
    if (typeof window === "undefined") return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      pathRef.current?.setAttribute("d", FLAT_LINE);
      return;
    }
    const start = performance.now();
    let frame = 0;
    let last = -Infinity;
    const tick = (now: number) => {
      if (now - last >= 33) {
        last = now;
        const t = (now - start) / 1000;
        const parts: string[] = [];
        for (let i = 0; i <= 24; i++) {
          const u = i / 24;
          const x = 2 + u * 48;
          const env = Math.sin(u * Math.PI);
          const wave =
            Math.sin(u * 14 - t * 9.5) * 0.6 +
            Math.sin(u * 23 + t * 13.2) * 0.4;
          const y = 13 + wave * env * 8.5;
          parts.push(`${i === 0 ? "M" : "L"}${x.toFixed(1)} ${y.toFixed(1)}`);
        }
        pathRef.current?.setAttribute("d", parts.join(" "));
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, []);

  return (
    <span className="sui-agent-orb-cue sui-agent-orb-cue-wave" aria-hidden="true">
      <svg focusable="false" viewBox="0 0 52 26">
        <path
          ref={pathRef}
          d={FLAT_LINE}
          fill="none"
          stroke="#e6c280"
          strokeLinecap="round"
          strokeWidth="1.8"
        />
      </svg>
    </span>
  );
}

function Eyes({ pose }: { pose: OrbPose }) {
  const [left, right, x, y, spacing] = EYES[pose];
  return (
    <g transform={`translate(${x} ${y})`}>
      {[left, right].map((height, index) => {
        const center = 50 + (index === 0 ? -spacing : spacing);
        if (pose === "done") {
          return (
            <path
              key={center}
              d={`M${center - 5} 50 Q${center} 36 ${center + 5} 50`}
              fill="none"
              stroke="currentColor"
              strokeLinecap="round"
              strokeWidth="7"
            />
          );
        }
        return (
          <rect
            key={center}
            fill="currentColor"
            height={height}
            rx="5"
            width="10"
            x={center - 5}
            y={48 - height / 2}
          />
        );
      })}
    </g>
  );
}

function CueGlyph({ pose }: { pose: OrbPose }) {
  if (pose === "speaking") return <SpeechWaveCue />;
  if (pose === "blocked") {
    return (
      <span className="sui-agent-orb-cue" data-tone="blocked" aria-hidden="true">
        <span style={{ fontSize: 10, fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>!</span>
      </span>
    );
  }
  if (pose === "done") {
    return (
      <span className="sui-agent-orb-cue" data-tone="done" aria-hidden="true">
        <span style={{ fontSize: 10, fontWeight: 700 }}>✓</span>
      </span>
    );
  }
  return null;
}

/**
 * Small Obsidian-styled SmoothUI AI Orb Face.
 * Features 8 poses, framerate-independent pointer gaze tracking, natural blinks,
 * and live speech waveform when speaking.
 */
export function AiOrbFace({
  pose = "idle",
  size = 32,
  gaze = true,
  showCue = false,
  statusDotColor,
  ariaLabel,
}: AiOrbFaceProps) {
  const rootRef = useRef<HTMLSpanElement | null>(null);
  usePointerGaze(
    rootRef,
    gaze && FOLLOWS_POINTER.has(pose),
    pose === "speaking" ? 0.68 : 1
  );

  return (
    <span
      ref={rootRef}
      className="sui-agent-orb-face"
      data-pose={pose}
      role={ariaLabel ? "img" : undefined}
      aria-label={ariaLabel}
      aria-hidden={ariaLabel ? undefined : true}
      style={{ ["--sui-agent-orb-size" as string]: `${size}px` }}
    >
      <span className="sui-agent-orb-face-acting" data-pose={pose} key={pose}>
        <span className="sui-agent-orb" data-motion={pose}>
          <span className="sui-agent-orb-body">
            <span className="sui-agent-orb-layer sui-agent-orb-layer-1" />
            <span className="sui-agent-orb-layer sui-agent-orb-layer-2" />
            <span className="sui-agent-orb-layer sui-agent-orb-layer-3" />
            <span className="sui-agent-orb-sheen" />
          </span>
        </span>
        <svg
          aria-hidden="true"
          className="sui-agent-orb-face-eyes"
          focusable="false"
          viewBox="0 0 100 100"
        >
          <g className="sui-agent-orb-face-gaze">
            <Eyes pose={pose} />
          </g>
        </svg>
      </span>
      {showCue ? <CueGlyph pose={pose} /> : null}
      {statusDotColor ? (
        <span
          className="sui-agent-orb-status-dot"
          style={{ backgroundColor: statusDotColor }}
          aria-hidden="true"
        />
      ) : null}
    </span>
  );
}

export default AiOrbFace;
