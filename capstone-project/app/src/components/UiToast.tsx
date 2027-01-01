import React from "react";
import { Platform, Pressable, Text, View } from "react-native";
import { useUiStore, type ToastTone } from "@/store/useUiStore";

const TONE_ACCENT: Record<ToastTone, { dot: string; text: string; border: string }> = {
  cyan: {
    dot: "#FFFFFF",
    text: "#FFFFFF",
    border: "rgba(255, 255, 255, 0.28)",
  },
  emerald: {
    dot: "#E6C280",
    text: "#F3D9A4",
    border: "rgba(230, 194, 128, 0.45)",
  },
  amber: {
    dot: "#E6C280",
    text: "#F3D9A4",
    border: "rgba(230, 194, 128, 0.45)",
  },
  crimson: {
    dot: "#EF4444",
    text: "#FCA5A5",
    border: "rgba(239, 68, 68, 0.48)",
  },
};

export function UiToast() {
  const toast = useUiStore((s) => s.toast);
  const dismissToast = useUiStore((s) => s.dismissToast);

  if (!toast) return null;

  const palette = TONE_ACCENT[toast.tone] ?? TONE_ACCENT.cyan;

  return (
    <View
      pointerEvents="box-none"
      style={{
        position:
          Platform.OS === "web"
            ? ("fixed" as unknown as "absolute")
            : "absolute",
        top: Platform.OS === "web" ? 74 : 52,
        left: Platform.OS === "web" ? "50%" : 24,
        right: Platform.OS === "web" ? undefined : 24,
        zIndex: 9990,
        alignItems: "center",
      }}
    >
      <Pressable
        key={toast.id}
        onPress={dismissToast}
        accessibilityRole="alert"
        accessibilityLiveRegion="polite"
        className={Platform.OS === "web" ? "soc-toast" : undefined}
        style={{
          flexDirection: "row",
          alignItems: "center",
          gap: 10,
          paddingHorizontal: 16,
          paddingVertical: 10,
          borderRadius: 4,
          backgroundColor: "rgba(12, 12, 12, 0.90)",
          borderWidth: 1,
          borderColor: palette.border,
          borderTopColor: "rgba(255, 255, 255, 0.34)",
          maxWidth: 460,
          ...(Platform.OS === "web"
            ? ({
                backdropFilter: "blur(20px) saturate(180%)",
                WebkitBackdropFilter: "blur(20px) saturate(180%)",
                boxShadow: "0 18px 36px rgba(0, 0, 0, 0.85)",
              } as Record<string, unknown>)
            : null),
        }}
      >
        <View
          style={{
            width: 7,
            height: 7,
            borderRadius: 999,
            backgroundColor: palette.dot,
          }}
        />
        <Text
          className="font-mono text-[12px] font-semibold"
          style={{ color: palette.text }}
        >
          {toast.message}
        </Text>
      </Pressable>
    </View>
  );
}

export default UiToast;
