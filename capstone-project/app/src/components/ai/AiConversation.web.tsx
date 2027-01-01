import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowDown } from "lucide-react-native";

export interface AiConversationProps {
  children: React.ReactNode;
  contentKey?: string | number;
  maxHeight?: number;
}

const BOTTOM_THRESHOLD_PX = 48;

/**
 * SmoothUI ai-conversation adapted for InSpace Obsidian Monochrome.
 * Auto-scrolls to bottom ONLY while pinned; scrolling up releases pinning
 * and reveals a sharp 4px "Jump to latest" pill.
 */
export function AiConversation({
  children,
  contentKey,
  maxHeight = 360,
}: AiConversationProps) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const lastTopRef = useRef(0);
  const [isPinned, setIsPinned] = useState(true);
  const pinnedRef = useRef(true);

  const measure = useCallback(() => {
    const vp = viewportRef.current;
    if (!vp) return;
    const { clientHeight, scrollHeight, scrollTop } = vp;
    const movedUp = scrollTop < lastTopRef.current - 2;
    lastTopRef.current = scrollTop;
    if (scrollHeight - scrollTop - clientHeight <= BOTTOM_THRESHOLD_PX) {
      setIsPinned(true);
    } else if (movedUp) {
      setIsPinned(false);
    }
  }, []);

  const scrollToBottom = useCallback((smooth = true) => {
    const vp = viewportRef.current;
    if (!vp) return;
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (typeof vp.scrollTo === "function") {
      vp.scrollTo({
        top: vp.scrollHeight,
        behavior: smooth && !prefersReduced ? "smooth" : "auto",
      });
    } else {
      vp.scrollTop = vp.scrollHeight;
    }
    setIsPinned(true);
  }, []);

  useLayoutEffect(() => {
    pinnedRef.current = isPinned;
  }, [isPinned]);

  useLayoutEffect(() => {
    if (isPinned) {
      scrollToBottom(true);
    }
  }, [contentKey, isPinned, scrollToBottom]);

  useEffect(() => {
    const vp = viewportRef.current;
    if (!vp || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      if (pinnedRef.current) {
        vp.scrollTop = vp.scrollHeight;
      }
      measure();
    });
    for (const child of Array.from(vp.children)) {
      observer.observe(child);
    }
    return () => observer.disconnect();
  }, [measure]);

  return (
    <div style={{ position: "relative", width: "100%", minHeight: 0, flex: 1 }}>
      <div
        ref={viewportRef}
        onScroll={measure}
        style={{
          maxHeight,
          minHeight: 180,
          overflowY: "auto",
          overscrollBehavior: "contain",
          padding: "16px 18px",
          display: "flex",
          flexDirection: "column",
          gap: 12,
        }}
      >
        {children}
      </div>

      {!isPinned ? (
        <button
          type="button"
          onClick={() => scrollToBottom(true)}
          aria-label="Jump to latest"
          style={{
            position: "absolute",
            bottom: 12,
            left: "50%",
            transform: "translateX(-50%)",
            display: "inline-flex",
            alignItems: "center",
            gap: 6,
            padding: "6px 12px",
            borderRadius: 4,
            border: "1px solid rgba(255, 255, 255, 0.24)",
            backgroundColor: "rgba(12, 12, 12, 0.94)",
            color: "#FFFFFF",
            fontSize: 11,
            fontWeight: 600,
            fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif",
            cursor: "pointer",
            backdropFilter: "blur(12px)",
            boxShadow: "0 10px 24px rgba(0, 0, 0, 0.65)",
          }}
        >
          <ArrowDown size={12} color="#E6C280" />
          Jump to latest
        </button>
      ) : null}
    </div>
  );
}

export default AiConversation;
