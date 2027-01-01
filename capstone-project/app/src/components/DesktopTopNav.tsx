import React from "react";
import { Platform, Pressable, Text, View } from "react-native";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react-native";
import { AiOrbFace } from "@/components/ai/AiOrbFace";
import { NidsSentinelLogo } from "@/components/NidsSentinelLogo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { VercelTabs } from "@/components/ui/vercel-tabs";
import { getApiBaseUrl } from "@/lib/api";
import { useNidsStore } from "@/store/useNidsStore";
import { useUiStore } from "@/store/useUiStore";

export const NAV_TABS = [
  { id: "index", label: "Live Monitor" },
  { id: "alerts", label: "Alert History" },
  { id: "architecture", label: "How It Works" },
] as const;

interface DesktopTopNavProps {
  activeRoute: string;
  onNavigate: (routeName: string) => void;
}

/**
 * 60px frosted sticky obsidian top navigation bar (max-width: 1280px)
 * shown on desktop viewports (>= 900px).
 */
export function DesktopTopNav({ activeRoute, onNavigate }: DesktopTopNavProps) {
  const connectionStatus = useNidsStore((s) => s.connectionStatus);
  const setCommandPaletteOpen = useUiStore((s) => s.setCommandPaletteOpen);
  const setHelpModalOpen = useUiStore((s) => s.setHelpModalOpen);
  const helpModalOpen = useUiStore((s) => s.helpModalOpen);

  const assistantStatus = useQuery({
    queryKey: ["assistant-status"],
    queryFn: async () => {
      const res = await fetch(`${getApiBaseUrl()}/api/assistant/status`);
      if (!res.ok) return null;
      return (await res.json()) as {
        internet_online?: boolean;
        model_installed?: boolean;
        ready?: boolean;
      };
    },
    refetchInterval: 20000,
    retry: 0,
  });

  const isOffline = assistantStatus.data?.internet_online === false;
  const isReady = assistantStatus.data?.ready === true;
  const orbPose = helpModalOpen ? "listening" : isOffline ? "blocked" : "idle";
  const orbDotColor = isOffline ? "#EF4444" : isReady ? "#E6C280" : "#8A8A8A";

  return (
    <View
      className={Platform.OS === "web" ? "soc-topnav" : undefined}
      style={{
        position: "relative",
        zIndex: 40,
        height: 60,
        width: "100%",
        backgroundColor: "rgba(5, 5, 5, 0.84)",
        borderBottomWidth: 1,
        borderBottomColor: "rgba(255, 255, 255, 0.10)",
        ...(Platform.OS === "web"
          ? ({
              backdropFilter: "blur(20px) saturate(100%)",
              WebkitBackdropFilter: "blur(20px) saturate(100%)",
              position: "sticky",
              top: 0,
            } as Record<string, unknown>)
          : null),
      }}
    >
      <View
        style={{
          flex: 1,
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          maxWidth: 1280,
          width: "100%",
          alignSelf: "center",
          paddingHorizontal: 16,
          gap: 16,
        }}
      >
        {/* Left: Brand mark lockup */}
        <Pressable
          onPress={() => onNavigate("index")}
          accessibilityRole="button"
          accessibilityLabel="NIDS Sentinel Home"
          style={{ flexDirection: "row", alignItems: "center" }}
        >
          <NidsSentinelLogo
            variant="lockup"
            tone="obsidian"
            subtitle="Security"
            showStatusDot={true}
            statusActive={connectionStatus === "connected"}
          />
        </Pressable>

        {/* Center: Vercel-style sliding tabs */}
        <VercelTabs
          tabs={NAV_TABS}
          activeId={activeRoute}
          onChange={onNavigate}
        />

        {/* Right: Theme Toggle + Search [⌘K] + Ask Helper CTA */}
        <View style={{ flexDirection: "row", alignItems: "center", gap: 10 }}>
          <ThemeToggle />
          <Pressable
            onPress={() => setCommandPaletteOpen(true)}
            accessibilityRole="button"
            accessibilityLabel="Open command palette (Ctrl+K)"
            style={{
              flexDirection: "row",
              alignItems: "center",
              gap: 8,
              height: 34,
              paddingHorizontal: 12,
              borderRadius: 4,
              borderWidth: 1,
              borderColor: "rgba(255, 255, 255, 0.12)",
              backgroundColor: "rgba(18, 18, 18, 0.82)",
            }}
          >
            <Search size={13} color="#8A8A8A" />
            <Text className="text-[12px] font-medium" style={{ color: "#B3B3B3" }}>
              Search
            </Text>
            <View
              style={{
                paddingHorizontal: 5,
                paddingVertical: 1,
                borderRadius: 3,
                borderWidth: 1,
                borderColor: "rgba(255, 255, 255, 0.14)",
                backgroundColor: "#050505",
              }}
            >
              <Text
                className="font-mono text-[10px] font-semibold"
                style={{ color: "#8A8A8A" }}
              >
                ⌘K
              </Text>
            </View>
          </Pressable>

          <Pressable
            onPress={() => setHelpModalOpen(true)}
            accessibilityRole="button"
            accessibilityLabel="Open NIDS Sentinel AI Helper Orb"
            style={{
              flexDirection: "row",
              alignItems: "center",
              gap: 8,
              height: 38,
              paddingLeft: 4,
              paddingRight: 11,
              borderRadius: 999,
              borderWidth: 1,
              borderColor: helpModalOpen
                ? "rgba(230, 194, 128, 0.58)"
                : "rgba(255, 255, 255, 0.16)",
              backgroundColor: "rgba(12, 12, 12, 0.88)",
            }}
          >
            <AiOrbFace
              pose={orbPose}
              size={28}
              gaze={true}
              statusDotColor={orbDotColor}
            />
            <Text
              className="text-[12px] font-semibold"
              style={{ color: "#FFFFFF" }}
            >
              Helper
            </Text>
          </Pressable>
        </View>
      </View>
    </View>
  );
}

export default DesktopTopNav;
