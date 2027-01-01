import React from "react";
import { Platform, Pressable, View } from "react-native";
import { Moon, Sun } from "lucide-react-native";
import { useUiStore } from "@/store/useUiStore";

interface ThemeToggleProps {
  compact?: boolean;
}

/**
 * Sliding Moon / Sun pill theme toggle shared across the SOC software shell.
 * Marked with `soc-theme-toggle-keep` on web so light-mode surface inversion
 * leaves the pill's own black/white contrast untouched.
 */
export function ThemeToggle({ compact = false }: ThemeToggleProps) {
  const themeMode = useUiStore((s) => s.themeMode);
  const toggleTheme = useUiStore((s) => s.toggleTheme);
  const isDark = themeMode === "dark";

  return (
    <Pressable
      onPress={toggleTheme}
      accessibilityRole="switch"
      accessibilityState={{ checked: !isDark }}
      accessibilityLabel={isDark ? "Switch to light theme" : "Switch to dark theme"}
      className={Platform.OS === "web" ? "soc-theme-toggle-keep" : undefined}
      style={{
        width: compact ? 58 : 64,
        height: 32,
        padding: 3,
        borderRadius: 999,
        borderWidth: 1,
        borderColor: isDark ? "#27272A" : "#E4E4E7",
        backgroundColor: isDark ? "#09090B" : "#FFFFFF",
        justifyContent: "center",
      }}
    >
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          width: "100%",
        }}
      >
        <View
          style={{
            width: 24,
            height: 24,
            borderRadius: 999,
            alignItems: "center",
            justifyContent: "center",
            backgroundColor: isDark ? "#27272A" : "#E4E4E7",
            transform: [{ translateX: isDark ? 0 : compact ? 26 : 32 }],
            ...(Platform.OS === "web"
              ? ({
                  transition: "transform 260ms cubic-bezier(0.22, 1, 0.36, 1), background-color 220ms ease",
                } as Record<string, unknown>)
              : null),
          }}
        >
          {isDark ? (
            <Moon size={14} color="#FFFFFF" strokeWidth={1.6} />
          ) : (
            <Sun size={14} color="#3F3F46" strokeWidth={1.6} />
          )}
        </View>
        <View
          style={{
            width: 24,
            height: 24,
            borderRadius: 999,
            alignItems: "center",
            justifyContent: "center",
            transform: [{ translateX: isDark ? 0 : compact ? -26 : -32 }],
            ...(Platform.OS === "web"
              ? ({
                  transition: "transform 260ms cubic-bezier(0.22, 1, 0.36, 1)",
                } as Record<string, unknown>)
              : null),
          }}
        >
          {isDark ? (
            <Sun size={14} color="#71717A" strokeWidth={1.6} />
          ) : (
            <Moon size={14} color="#09090B" strokeWidth={1.6} />
          )}
        </View>
      </View>
    </Pressable>
  );
}

export default ThemeToggle;
