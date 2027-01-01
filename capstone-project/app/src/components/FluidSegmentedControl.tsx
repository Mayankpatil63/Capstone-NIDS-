import React, { useState } from "react";
import { LayoutChangeEvent, Platform, Pressable, Text, View } from "react-native";

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  tone?: "default" | "crimson" | "brass";
}

interface FluidSegmentedControlProps<T extends string> {
  options: readonly SegmentedOption<T>[];
  value: T;
  onChange: (value: T) => void;
  mono?: boolean;
  compact?: boolean;
  accessibilityLabel?: string;
}

/**
 * Measures each option via onLayout and glides an absolute-positioned
 * white (or crimson/brass) thumb across options using .soc-segment-thumb
 * (280ms cubic-bezier(0.22, 1, 0.36, 1)).
 */
export function FluidSegmentedControl<T extends string>({
  options,
  value,
  onChange,
  mono = false,
  compact = false,
  accessibilityLabel,
}: FluidSegmentedControlProps<T>) {
  const [layouts, setLayouts] = useState<Record<string, { x: number; width: number }>>({});

  const activeOption = options.find((o) => o.value === value) ?? options[0];
  const activeLayout = activeOption ? layouts[activeOption.value] : undefined;

  const handleLayout = (optValue: string) => (e: LayoutChangeEvent) => {
    const { x, width } = e.nativeEvent.layout;
    setLayouts((prev) => {
      const curr = prev[optValue];
      if (curr && Math.abs(curr.x - x) < 0.5 && Math.abs(curr.width - width) < 0.5) {
        return prev;
      }
      return { ...prev, [optValue]: { x, width } };
    });
  };

  const thumbColor =
    activeOption?.tone === "crimson"
      ? "#EF4444"
      : activeOption?.tone === "brass"
        ? "#E6C280"
        : "#FFFFFF";

  const activeTextColor =
    activeOption?.tone === "crimson" ? "#FFFFFF" : "#050505";

  return (
    <View
      accessibilityRole="tablist"
      accessibilityLabel={accessibilityLabel}
      style={{
        position: "relative",
        flexDirection: "row",
        alignItems: "center",
        padding: 3,
        borderRadius: 4,
        backgroundColor: "rgba(18, 18, 18, 0.88)",
        borderWidth: 1,
        borderColor: "rgba(255, 255, 255, 0.12)",
      }}
    >
      {activeLayout ? (
        <View
          pointerEvents="none"
          className={Platform.OS === "web" ? "soc-segment-thumb" : undefined}
          style={{
            position: "absolute",
            top: 3,
            bottom: 3,
            left: 0,
            width: activeLayout.width,
            borderRadius: 3,
            backgroundColor: thumbColor,
            transform: [{ translateX: activeLayout.x }],
          }}
        />
      ) : null}

      {options.map((opt) => {
        const selected = opt.value === value;
        return (
          <Pressable
            key={opt.value}
            onLayout={handleLayout(opt.value)}
            onPress={() => onChange(opt.value)}
            accessibilityRole="tab"
            accessibilityState={{ selected }}
            style={{
              position: "relative",
              zIndex: 1,
              justifyContent: "center",
              alignItems: "center",
              paddingHorizontal: compact ? 10 : 12,
              paddingVertical: compact ? 5 : 6,
              minHeight: compact ? 28 : 32,
              borderRadius: 3,
            }}
          >
            <Text
              className={mono ? "font-mono text-[11px] font-bold" : "text-[12px] font-semibold"}
              style={{
                color: selected ? activeTextColor : "#B3B3B3",
                fontVariant: ["tabular-nums"],
              }}
            >
              {opt.label}
            </Text>
          </Pressable>
        );
      })}
    </View>
  );
}

export default FluidSegmentedControl;
