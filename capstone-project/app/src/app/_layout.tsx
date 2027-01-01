import "../../global.css";
import React, { Component, useEffect, useState } from "react";
import { Platform, Pressable, View, useWindowDimensions } from "react-native";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Tabs, usePathname, useRouter } from "expo-router";
import { StatusBar } from "expo-status-bar";
import { Activity, Database, Workflow } from "lucide-react-native";
import {
  SafeAreaProvider,
  initialWindowMetrics,
} from "react-native-safe-area-context";
import { AiOrbFace } from "@/components/ai/AiOrbFace";
import AmbientNetworkBackground from "@/components/AmbientNetworkBackground";
import { AuthGateOverlay, AuthLoginModal } from "@/components/AuthPanel";
import { CommandPaletteModal } from "@/components/CommandPaletteModal";
import { DesktopTopNav } from "@/components/DesktopTopNav";
import { HelpAssistantModal } from "@/components/HelpAssistantModal";
import {
  SystemStatusScreen,
  type SystemSiteStatus,
} from "@/components/SystemStatusScreen";
import { ThemeToggle } from "@/components/ThemeToggle";
import { UiToast } from "@/components/UiToast";
import { fetchHealthStatus } from "@/lib/api";
import { useNidsStore } from "@/store/useNidsStore";
import { applySocTheme, useUiStore } from "@/store/useUiStore";

class RootErrorBoundary extends Component<
  { children: React.ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <SystemStatusScreen
          status="critical_error"
          detailMessage={this.state.error.message}
          errorStack={this.state.error.stack ?? null}
          onRetry={() => {
            this.setState({ error: null });
          }}
        />
      );
    }
    return this.props.children;
  }
}

function SiteWideStatusGuard() {
  const previewStatusMode = useNidsStore((s) => s.previewStatusMode);
  const setPreviewStatusMode = useNidsStore((s) => s.setPreviewStatusMode);
  const authLoaded = useNidsStore((s) => s.authLoaded);
  const authEnabled = useNidsStore((s) => s.authEnabled);
  const allowPublicViewer = useNidsStore((s) => s.allowPublicViewer);
  const authenticated = useNidsStore((s) => s.authenticated);
  const loadAuthSession = useNidsStore((s) => s.loadAuthSession);
  const [degradedAcked, setDegradedAcked] = useState(false);

  const healthQuery = useQuery({
    queryKey: ["sitewide-system-health"],
    queryFn: fetchHealthStatus,
    refetchInterval: 6000,
    retry: 1,
  });

  useEffect(() => {
    if (healthQuery.data) {
      void loadAuthSession();
    }
  }, [healthQuery.data, loadAuthSession]);

  if (previewStatusMode) {
    return (
      <SystemStatusScreen
        status={previewStatusMode}
        isPreview={true}
        detailMessage={`Simulated site-wide outage preview (${previewStatusMode}).`}
        onRetry={() => void healthQuery.refetch()}
        onAcknowledgeDegraded={() => setPreviewStatusMode(null)}
        onExitPreview={() => setPreviewStatusMode(null)}
      />
    );
  }

  let liveStatus: SystemSiteStatus | null = null;
  let detailMsg: string | null = null;

  if (healthQuery.isError) {
    liveStatus = "offline";
    detailMsg =
      healthQuery.error instanceof Error
        ? healthQuery.error.message
        : "Cannot reach NIDS Sentinel FastAPI backend.";
  } else if (healthQuery.data) {
    const raw = (healthQuery.data.status || "").toLowerCase();
    if (raw === "maintenance") {
      liveStatus = "maintenance";
      detailMsg = healthQuery.data.fallback_reason ?? "Scheduled maintenance active.";
    } else if (raw === "critical_error") {
      liveStatus = "critical_error";
      detailMsg = healthQuery.data.fallback_reason ?? "Critical backend fault.";
    } else if ((raw === "degraded" || !healthQuery.data.models_loaded) && !degradedAcked) {
      liveStatus = "degraded";
      detailMsg =
        healthQuery.data.fallback_reason ??
        "ML/DL ensemble artifacts are not fully loaded; capture degraded.";
    }
  }

  if (!liveStatus) {
    if (authLoaded && authEnabled && !allowPublicViewer && !authenticated) {
      return <AuthGateOverlay />;
    }
    return <AuthLoginModal />;
  }

  return (
    <SystemStatusScreen
      status={liveStatus}
      detailMessage={detailMsg}
      onRetry={() => {
        setDegradedAcked(false);
        void healthQuery.refetch();
      }}
      onAcknowledgeDegraded={() => setDegradedAcked(true)}
    />
  );
}

function AppShell() {
  const { width } = useWindowDimensions();
  const isDesktop = width >= 900;
  const pathname = usePathname();
  const router = useRouter();
  const toggleCommandPalette = useUiStore((s) => s.toggleCommandPalette);
  const setHelpModalOpen = useUiStore((s) => s.setHelpModalOpen);
  const helpModalOpen = useUiStore((s) => s.helpModalOpen);
  const themeMode = useUiStore((s) => s.themeMode);

  useEffect(() => {
    if (Platform.OS !== "web") return;
    applySocTheme(themeMode);
  }, [themeMode]);

  const activeRoute =
    pathname?.startsWith("/alerts")
      ? "alerts"
      : pathname?.startsWith("/architecture")
        ? "architecture"
        : "index";

  const handleNavigate = (routeName: string) => {
    if (routeName === "alerts") router.push("/alerts");
    else if (routeName === "architecture") router.push("/architecture");
    else router.push("/");
  };

  // Global cursor-tracking specular light on .soc-glass and .soc-masthead
  useEffect(() => {
    if (Platform.OS !== "web" || typeof document === "undefined") return;
    const onMove = (e: PointerEvent) => {
      if (e.pointerType !== "mouse") return;
      const card = (e.target as HTMLElement | null)?.closest?.(
        ".soc-glass, .soc-masthead"
      ) as HTMLElement | null;
      if (!card) return;
      const r = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${(e.clientX - r.left).toFixed(1)}px`);
      card.style.setProperty("--my", `${(e.clientY - r.top).toFixed(1)}px`);
    };
    document.addEventListener("pointermove", onMove, { passive: true });
    return () => document.removeEventListener("pointermove", onMove);
  }, []);

  // Global Cmd+K / Ctrl+K shortcut for Command Palette
  useEffect(() => {
    if (Platform.OS !== "web" || typeof window === "undefined") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        toggleCommandPalette();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [toggleCommandPalette]);

  return (
    <View style={{ flex: 1, zIndex: 1, backgroundColor: "transparent" }}>
      <StatusBar
        style={themeMode === "dark" ? "light" : "dark"}
        backgroundColor={themeMode === "dark" ? "#050505" : "#fafafa"}
      />

      {/* Keyboard Skip-to-Content Link */}
      {Platform.OS === "web" ? (
        <a href="#main-content" className="soc-skip-link">
          Skip to dashboard content
        </a>
      ) : null}

      {/* Desktop Top Nav (60px frosted bar >= 900px) */}
      {isDesktop ? (
        <DesktopTopNav activeRoute={activeRoute} onNavigate={handleNavigate} />
      ) : null}

      {/* Global Guards, Modals & Toast */}
      <SiteWideStatusGuard />
      <CommandPaletteModal />
      <HelpAssistantModal />
      <UiToast />

      {/* Main Route Shell */}
      <View nativeID="main-content" style={{ flex: 1, backgroundColor: "transparent" }}>
        <Tabs
          screenOptions={({ navigation }) => ({
            headerShown: false,
            lazy: true,
            tabBarStyle: isDesktop
              ? { display: "none" }
              : {
                  backgroundColor: "rgba(5, 5, 5, 0.90)",
                  borderTopColor: "rgba(255, 255, 255, 0.12)",
                  borderTopWidth: 1,
                  height: 82,
                  paddingTop: 10,
                  paddingBottom: 14,
                  ...(Platform.OS === "web"
                    ? ({
                        backdropFilter: "blur(20px) saturate(100%)",
                        WebkitBackdropFilter: "blur(20px) saturate(100%)",
                      } as Record<string, unknown>)
                    : null),
                },
            tabBarActiveTintColor: "#FFFFFF",
            tabBarInactiveTintColor: "#8A8A8A",
            tabBarItemStyle: {
              borderRadius: 4,
              marginHorizontal: 8,
            },
            tabBarActiveBackgroundColor: "rgba(255, 255, 255, 0.08)",
            tabBarLabelStyle: {
              fontSize: 11,
              fontWeight: "600",
              fontFamily: "Inter",
              letterSpacing: 0.2,
            },
            sceneStyle: {
              backgroundColor: "transparent",
              display: navigation.isFocused() ? "flex" : "none",
            },
          })}
        >
          <Tabs.Screen
            name="index"
            options={{
              title: "Live Monitor",
              tabBarIcon: ({ color, size }) => (
                <Activity size={size - 2} color={color} />
              ),
            }}
          />
          <Tabs.Screen
            name="alerts"
            options={{
              title: "Alert History",
              tabBarIcon: ({ color, size }) => (
                <Database size={size - 2} color={color} />
              ),
            }}
          />
          <Tabs.Screen
            name="architecture"
            options={{
              title: "How It Works",
              tabBarIcon: ({ color, size }) => (
                <Workflow size={size - 2} color={color} />
              ),
            }}
          />
        </Tabs>
      </View>

      {/* Mobile Bottom Tab Bar 28px scroll fade edge + Theme toggle + compact AI Orb */}
      {!isDesktop && Platform.OS === "web" ? (
        <div className="soc-tabbar-edge" aria-hidden="true" />
      ) : null}
      {!isDesktop ? (
        <View
          style={{
            position: "absolute",
            right: 14,
            bottom: 96,
            zIndex: 60,
            flexDirection: "row",
            alignItems: "center",
            gap: 8,
          }}
        >
          <ThemeToggle compact={true} />
          <Pressable
            onPress={() => setHelpModalOpen(true)}
            accessibilityRole="button"
            accessibilityLabel="Open NIDS Sentinel AI Helper Orb"
            style={{
              padding: 4,
              borderRadius: 999,
              borderWidth: 1,
              borderColor: helpModalOpen
                ? "rgba(230, 194, 128, 0.58)"
                : "rgba(255, 255, 255, 0.18)",
              backgroundColor: "rgba(10, 10, 10, 0.90)",
            }}
          >
            <AiOrbFace pose={helpModalOpen ? "listening" : "idle"} size={34} gaze={false} />
          </Pressable>
        </View>
      ) : null}
    </View>
  );
}

export default function RootLayout() {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: 1,
            staleTime: 5000,
          },
        },
      })
  );

  return (
    <RootErrorBoundary>
      <SafeAreaProvider
        initialMetrics={initialWindowMetrics}
        style={{ flex: 1, backgroundColor: "#050505", position: "relative" }}
      >
        {/* 5-Layer Offline Eclipse SVG Backdrop at z-index: 0 */}
        <AmbientNetworkBackground />

        <QueryClientProvider client={queryClient}>
          <AppShell />
        </QueryClientProvider>
      </SafeAreaProvider>
    </RootErrorBoundary>
  );
}
