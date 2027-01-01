import React, { useCallback, useEffect, useRef, useState } from "react";
import { Platform, Pressable, Text, View } from "react-native";

export interface VercelTabItem {
  id: string;
  label: string;
}

interface VercelTabsProps {
  tabs: readonly VercelTabItem[];
  activeId: string;
  onChange: (id: string) => void;
}

interface IndicatorRect {
  x: number;
  width: number;
}

/**
 * Desktop top navigation tabs with sliding translucent hover highlight (white/[0.08]),
 * sliding 2px solid white bottom active bar (300ms ease-out), ArrowLeft/ArrowRight keyboard
 * nav, and automatic re-measurement on resize & document.fonts.ready.
 */
export function VercelTabs({ tabs, activeId, onChange }: VercelTabsProps) {
  const containerRef = useRef<View | null>(null);
  const itemRefs = useRef<Record<string, View | null>>({});
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [rects, setRects] = useState<Record<string, IndicatorRect>>({});

  const measureAll = useCallback(() => {
    if (Platform.OS === "web") {
      const containerEl = containerRef.current as unknown as HTMLElement | null;
      if (!containerEl || !containerEl.getBoundingClientRect) return;
      const base = containerEl.getBoundingClientRect();
      const next: Record<string, IndicatorRect> = {};
      for (const tab of tabs) {
        const el = itemRefs.current[tab.id] as unknown as HTMLElement | null;
        if (!el || !el.getBoundingClientRect) continue;
        const r = el.getBoundingClientRect();
        next[tab.id] = { x: r.left - base.left, width: r.width };
      }
      setRects(next);
    }
  }, [tabs]);

  useEffect(() => {
    measureAll();
    if (Platform.OS !== "web" || typeof window === "undefined") return;
    window.addEventListener("resize", measureAll);
    const fonts = (document as Document & { fonts?: { ready?: Promise<unknown> } }).fonts;
    if (fonts?.ready) {
      void fonts.ready.then(() => measureAll());
    }
    return () => {
      window.removeEventListener("resize", measureAll);
    };
  }, [measureAll, activeId]);

  const activeRect = rects[activeId];
  const hoverRect = hoverId ? rects[hoverId] : undefined;

  const handleKeyDown = (idx: number) => (e: { key?: string; preventDefault?: () => void }) => {
    if (e.key === "ArrowRight") {
      e.preventDefault?.();
      const nextTab = tabs[(idx + 1) % tabs.length];
      if (nextTab) onChange(nextTab.id);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault?.();
      const prevTab = tabs[(idx - 1 + tabs.length) % tabs.length];
      if (prevTab) onChange(prevTab.id);
    }
  };

  return (
    <View
      ref={containerRef}
      accessibilityRole="tablist"
      style={{
        position: "relative",
        flexDirection: "row",
        alignItems: "center",
        height: 60,
        gap: 4,
      }}
    >
      {/* Translucent hover highlight pill */}
      {hoverRect ? (
        <View
          pointerEvents="none"
          style={{
            position: "absolute",
            top: 13,
            bottom: 13,
            left: 0,
            width: hoverRect.width,
            borderRadius: 4,
            backgroundColor: "rgba(255, 255, 255, 0.08)",
            transform: [{ translateX: hoverRect.x }],
            ...(Platform.OS === "web"
              ? ({
                  transition:
                    "transform 220ms cubic-bezier(0.22, 1, 0.36, 1), width 220ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease",
                } as Record<string, unknown>)
              : null),
          }}
        />
      ) : null}

      {/* Sliding 2px solid white bottom active bar */}
      {activeRect ? (
        <View
          pointerEvents="none"
          style={{
            position: "absolute",
            bottom: 0,
            left: 0,
            height: 2,
            width: activeRect.width,
            backgroundColor: "#FFFFFF",
            transform: [{ translateX: activeRect.x }],
            ...(Platform.OS === "web"
              ? ({
                  transition:
                    "transform 300ms ease-out, width 300ms ease-out",
                } as Record<string, unknown>)
              : null),
          }}
        />
      ) : null}

      {tabs.map((tab, idx) => {
        const isActive = tab.id === activeId;
        return (
          <View
            key={tab.id}
            ref={(el) => {
              itemRefs.current[tab.id] = el;
            }}
            onLayout={() => {
              if (Platform.OS === "web") {
                measureAll();
              } else {
                // fallback handled on web via measureAll
              }
            }}
          >
            <Pressable
              onPress={() => onChange(tab.id)}
              onHoverIn={() => setHoverId(tab.id)}
              onHoverOut={() => setHoverId((curr) => (curr === tab.id ? null : curr))}
              {...(Platform.OS === "web"
                ? ({ onKeyDown: handleKeyDown(idx) } as Record<string, unknown>)
                : null)}
              accessibilityRole="tab"
              accessibilityState={{ selected: isActive }}
              style={{
                height: 60,
                justifyContent: "center",
                paddingHorizontal: 14,
              }}
            >
              <Text
                className="text-[13px] font-medium"
                style={{
                  color: isActive ? "#FFFFFF" : hoverId === tab.id ? "#E5E5E5" : "#9E9E9E",
                  fontWeight: isActive ? "600" : "500",
                }}
              >
                {tab.label}
              </Text>
            </Pressable>
          </View>
        );
      })}
    </View>
  );
}

export default VercelTabs;
