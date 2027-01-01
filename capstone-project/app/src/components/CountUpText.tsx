import React, { useEffect, useRef, useState } from "react";
import { Platform, Text, type StyleProp, type TextStyle } from "react-native";

export interface CountUpTextProps {
  value: number;
  format?: (n: number) => string;
  durationMs?: number;
  delayMs?: number;
  replayKey?: string | number;
  className?: string;
  style?: StyleProp<TextStyle>;
}

// Smooth ease-out cubic curve matching Corbel's [0.33, 1, 0.68, 1] settle.
function easeOutCubic(t: number): number {
  return 1 - Math.pow(1 - t, 3);
}

/**
 * Increments a counter every time a tab becomes focused so data numbers
 * replay their smooth 0 -> target animation on every tab switch.
 */
export function useTabFocusReplay(isFocused: boolean): number {
  const [replayKey, setReplayKey] = useState(0);
  const prevRef = useRef(false);

  useEffect(() => {
    if (isFocused && !prevRef.current) {
      setReplayKey((k) => k + 1);
    }
    prevRef.current = isFocused;
  }, [isFocused]);

  return replayKey;
}

/**
 * Animates a dynamic data number smoothly from 0 -> value on mount and
 * whenever replayKey changes (tab switch), then re-eases from its current
 * value on live data updates. Honors prefers-reduced-motion on web.
 */
export function CountUpText({
  value,
  format = (n) => Math.round(n).toLocaleString("en-US"),
  durationMs = 1100,
  delayMs = 0,
  replayKey = 0,
  className,
  style,
}: CountUpTextProps) {
  const safeTarget = Number.isFinite(value) ? value : 0;
  const [displayValue, setDisplayValue] = useState<number>(0);
  const currentRef = useRef<number>(0);
  const rafRef = useRef<number | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastReplayRef = useRef<string | number>(replayKey);
  const mountedRef = useRef(false);

  useEffect(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }

    const reducedMotion =
      Platform.OS === "web" &&
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    if (reducedMotion || Platform.OS !== "web") {
      currentRef.current = safeTarget;
      setDisplayValue(safeTarget);
      mountedRef.current = true;
      lastReplayRef.current = replayKey;
      return;
    }

    const isReplay = !mountedRef.current || lastReplayRef.current !== replayKey;
    const from = isReplay ? 0 : currentRef.current;
    const to = safeTarget;
    const wait = isReplay ? delayMs : 0;
    const dur = isReplay ? durationMs : Math.min(600, durationMs);
    mountedRef.current = true;
    lastReplayRef.current = replayKey;

    if (isReplay) {
      currentRef.current = 0;
      setDisplayValue(0);
    }

    if (Math.abs(to - from) < 0.0001) {
      currentRef.current = to;
      setDisplayValue(to);
      return;
    }

    const startTween = () => {
      const startTime = performance.now();
      const tick = (now: number) => {
        const elapsed = now - startTime;
        const progress = Math.min(1, elapsed / Math.max(1, dur));
        const eased = easeOutCubic(progress);
        const next = from + (to - from) * eased;
        currentRef.current = next;
        setDisplayValue(next);
        if (progress < 1) {
          rafRef.current = requestAnimationFrame(tick);
        } else {
          currentRef.current = to;
          setDisplayValue(to);
          rafRef.current = null;
        }
      };
      rafRef.current = requestAnimationFrame(tick);
    };

    if (wait > 0) {
      timerRef.current = setTimeout(startTween, wait);
    } else {
      startTween();
    }

    return () => {
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [delayMs, durationMs, replayKey, safeTarget]);

  return (
    <Text className={className} style={style}>
      {format(displayValue)}
    </Text>
  );
}

export default CountUpText;
