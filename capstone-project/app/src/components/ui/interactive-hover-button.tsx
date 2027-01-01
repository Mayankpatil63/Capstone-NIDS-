import React, { useState } from "react";
import { Platform, Pressable, Text, View } from "react-native";
import { ArrowRight } from "lucide-react-native";

interface InteractiveHoverButtonProps {
  label: string;
  onPress: () => void;
  accessibilityLabel?: string;
}

/**
 * Sharp 4px bordered CTA button with a tiny white dot at left:14%, top:42%
 * that expands to fill the button on hover while sliding text out right and
 * revealing inverted dark label + ArrowRight icon.
 */
export function InteractiveHoverButton({
  label,
  onPress,
  accessibilityLabel,
}: InteractiveHoverButtonProps) {
  const [hovered, setHovered] = useState(false);

  return (
    <Pressable
      onPress={onPress}
      onHoverIn={() => setHovered(true)}
      onHoverOut={() => setHovered(false)}
      accessibilityRole="button"
      accessibilityLabel={accessibilityLabel ?? label}
      style={{
        position: "relative",
        overflow: "hidden",
        height: 34,
        paddingHorizontal: 16,
        borderRadius: 4,
        borderWidth: 1,
        borderColor: hovered ? "#FFFFFF" : "rgba(255, 255, 255, 0.22)",
        backgroundColor: "rgba(18, 18, 18, 0.88)",
        justifyContent: "center",
        alignItems: "center",
        minWidth: 126,
      }}
    >
      {/* Expanding white dot reveal */}
      <View
        pointerEvents="none"
        style={{
          position: "absolute",
          left: hovered ? "0%" : "14%",
          top: hovered ? "0%" : "42%",
          width: hovered ? "100%" : 5,
          height: hovered ? "100%" : 5,
          borderRadius: hovered ? 0 : 999,
          backgroundColor: "#FFFFFF",
          ...(Platform.OS === "web"
            ? ({
                transition:
                  "all 280ms cubic-bezier(0.22, 1, 0.36, 1)",
              } as Record<string, unknown>)
            : null),
        }}
      />

      {/* Default resting label */}
      <Text
        className="text-[12px] font-semibold"
        style={{
          color: "#FFFFFF",
          paddingLeft: 10,
          opacity: hovered ? 0 : 1,
          transform: [{ translateX: hovered ? 18 : 0 }],
          ...(Platform.OS === "web"
            ? ({
                transition:
                  "transform 260ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease",
              } as Record<string, unknown>)
            : null),
        }}
      >
        {label}
      </Text>

      {/* Inverted dark hover reveal label + ArrowRight */}
      <View
        pointerEvents="none"
        style={{
          position: "absolute",
          top: 0,
          right: 0,
          bottom: 0,
          left: 0,
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "center",
          gap: 6,
          opacity: hovered ? 1 : 0,
          transform: [{ translateX: hovered ? 0 : -12 }],
          ...(Platform.OS === "web"
            ? ({
                transition:
                  "transform 260ms cubic-bezier(0.22, 1, 0.36, 1), opacity 200ms ease",
              } as Record<string, unknown>)
            : null),
        }}
      >
        <Text className="text-[12px] font-bold" style={{ color: "#050505" }}>
          {label}
        </Text>
        <ArrowRight size={13} color="#050505" />
      </View>
    </Pressable>
  );
}

export default InteractiveHoverButton;
