import React, { useEffect, useMemo, useState } from "react";
import { FlatList, Platform, Pressable, Text, View } from "react-native";
import { useIsFocused } from "@react-navigation/native";
import { useQuery } from "@tanstack/react-query";
import {
  ChevronDown,
  ChevronUp,
  Cpu,
  Lock,
  LogIn,
  LogOut,
  Network,
  Radio,
  RefreshCw,
  Server,
  ShieldCheck,
  Wifi,
  WifiOff,
  X,
} from "lucide-react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { AlertDetailSheet } from "@/components/AlertDetailSheet";
import { AlertFeedItem } from "@/components/AlertFeedItem";
import { AttackBreakdownCard } from "@/components/AttackBreakdownCard";
import { CaptureNicSwitcherBar } from "@/components/CaptureNicSwitcherBar";
import { useTabFocusReplay } from "@/components/CountUpText";
import GlitchText from "@/components/GlitchText";
import { LiveCaptureControls } from "@/components/LiveCaptureControls";
import { NidsSentinelLogo } from "@/components/NidsSentinelLogo";
import { SeverityCards } from "@/components/SeverityCards";
import { ThroughputChart } from "@/components/ThroughputChart";
import { fetchHealthStatus, fetchSystemProfile, getApiBaseUrl } from "@/lib/api";
import { SEVERITY_CONFIG, SEVERITY_ORDER } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import { useNidsStore } from "@/store/useNidsStore";
import type { AlertItem, Severity } from "@/types/nids";

const FILTER_OPTIONS: ("ALL" | Severity)[] = ["ALL", ...SEVERITY_ORDER];

export default function LiveMonitorScreen() {
  const isFocused = useIsFocused();
  const replayKey = useTabFocusReplay(isFocused);
  const [showSystemDrawer, setShowSystemDrawer] = useState(false);
  const connectionStatus = useNidsStore((s) => s.connectionStatus);
  const alerts = useNidsStore((s) => s.alerts);
  const stats = useNidsStore((s) => s.stats);
  const throughputHistory = useNidsStore((s) => s.throughputHistory);
  const severityFilter = useNidsStore((s) => s.severityFilter);
  const selectedAlert = useNidsStore((s) => s.selectedAlert);
  const captureMode = useNidsStore((s) => s.captureMode);
  const activeScenario = useNidsStore((s) => s.activeScenario);
  const demoSandbox = useNidsStore((s) => s.demoSandbox);
  const isCommandPending = useNidsStore((s) => s.isCommandPending);
  const lastError = useNidsStore((s) => s.lastError);
  const authLoaded = useNidsStore((s) => s.authLoaded);
  const authEnabled = useNidsStore((s) => s.authEnabled);
  const allowPublicViewer = useNidsStore((s) => s.allowPublicViewer);
  const allowLiveCapture = useNidsStore((s) => s.allowLiveCapture);
  const authenticated = useNidsStore((s) => s.authenticated);
  const userRole = useNidsStore((s) => s.userRole);
  const openLoginModal = useNidsStore((s) => s.openLoginModal);
  const signOut = useNidsStore((s) => s.signOut);

  const setSeverityFilter = useNidsStore((s) => s.setSeverityFilter);
  const setSelectedAlert = useNidsStore((s) => s.setSelectedAlert);
  const clearError = useNidsStore((s) => s.clearError);
  const hydrateInitial = useNidsStore((s) => s.hydrateInitial);
  const connectWebSocket = useNidsStore((s) => s.connectWebSocket);
  const disconnectWebSocket = useNidsStore((s) => s.disconnectWebSocket);
  const setCaptureMode = useNidsStore((s) => s.setCaptureMode);
  const triggerSimulation = useNidsStore((s) => s.triggerSimulation);
  const toggleDemoSandbox = useNidsStore((s) => s.toggleDemoSandbox);
  const clearStoredAlerts = useNidsStore((s) => s.clearStoredAlerts);

  const healthQuery = useQuery({
    queryKey: ["live-monitor-health"],
    queryFn: fetchHealthStatus,
    refetchInterval: 10000,
    enabled: isFocused,
  });

  const systemProfileQuery = useQuery({
    queryKey: ["system-profile"],
    queryFn: fetchSystemProfile,
    refetchInterval: 5000,
    enabled: isFocused,
  });

  const hostStatus = systemProfileQuery.data?.host_status;
  const apiHostLabel = useMemo(() => {
    try {
      const base = getApiBaseUrl();
      return base.replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    } catch {
      return `127.0.0.1:${hostStatus?.api_port ?? 8005}`;
    }
  }, [hostStatus?.api_port]);

  useEffect(() => {
    if (!authLoaded) return;
    if (authEnabled && !allowPublicViewer && !authenticated) return;
    void hydrateInitial();
    connectWebSocket();
    return () => {
      disconnectWebSocket();
    };
  }, [
    allowPublicViewer,
    authEnabled,
    authLoaded,
    authenticated,
    connectWebSocket,
    disconnectWebSocket,
    hydrateInitial,
  ]);

  const filteredAlerts = useMemo(() => {
    if (severityFilter === "ALL") return alerts;
    return alerts.filter((a) => a.severity === severityFilter);
  }, [alerts, severityFilter]);

  const filterCounts = useMemo(() => {
    const counts: Record<"ALL" | Severity, number> = {
      ALL: alerts.length,
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    for (const alert of alerts) {
      if (alert.severity in counts) {
        counts[alert.severity] += 1;
      }
    }
    return counts;
  }, [alerts]);

  const captureInterface = systemProfileQuery.data?.capture_interface ?? "";

  const statusMeta = useMemo(() => {
    switch (connectionStatus) {
      case "connected": {
        const capLower = captureInterface.trim().toLowerCase();
        const wifiLabel =
          hostStatus?.wifi_ssid && hostStatus.wifi_ssid !== "protected"
            ? `CONNECTED · WI-FI: ${hostStatus.wifi_ssid}`
            : "CONNECTED · WI-FI";

        let label = "CONNECTED";
        let BadgeIcon = Wifi;

        if (capLower.startsWith("auto/all")) {
          label = "CONNECTED · ALL NICS";
          BadgeIcon = Radio;
        } else if (capLower.includes("ethernet")) {
          label = "CONNECTED · ETHERNET";
          BadgeIcon = Network;
        } else if (capLower.includes("wi-fi") || capLower.includes("wlan")) {
          label = wifiLabel;
          BadgeIcon = Wifi;
        } else if (capLower.includes("local area connection*")) {
          label = "CONNECTED · HOTSPOT";
          BadgeIcon = Radio;
        } else if (capLower.includes("bluetooth")) {
          label = "CONNECTED · BLUETOOTH";
          BadgeIcon = Radio;
        } else if (capLower.includes("loopback")) {
          label = "CONNECTED · LOOPBACK";
          BadgeIcon = Server;
        } else if (hostStatus?.wifi_connected) {
          label = wifiLabel;
          BadgeIcon = Wifi;
        } else if (hostStatus?.ethernet_connected) {
          label = "CONNECTED · ETHERNET";
          BadgeIcon = Network;
        }

        return {
          label,
          text: "#FFFFFF",
          bg: "rgba(255, 255, 255, 0.07)",
          border: "rgba(255, 255, 255, 0.22)",
          dot: "#E6C280",
          Icon: BadgeIcon,
        };
      }
      case "connecting":
        return {
          label: "CONNECTING...",
          text: "#F3D9A4",
          bg: "rgba(230, 194, 128, 0.12)",
          border: "rgba(230, 194, 128, 0.42)",
          dot: "#E6C280",
          Icon: RefreshCw,
        };
      default:
        return {
          label: "DISCONNECTED",
          text: "#FCA5A5",
          bg: "rgba(239, 68, 68, 0.14)",
          border: "rgba(239, 68, 68, 0.48)",
          dot: "#EF4444",
          Icon: WifiOff,
        };
    }
  }, [
    captureInterface,
    connectionStatus,
    hostStatus?.ethernet_connected,
    hostStatus?.wifi_connected,
    hostStatus?.wifi_ssid,
  ]);

  const trafficSourceMeta = useMemo(() => {
    if (demoSandbox) {
      return {
        label: "DEMO SANDBOX",
        text: "#F3D9A4",
        bg: "rgba(230, 194, 128, 0.14)",
        border: "rgba(230, 194, 128, 0.50)",
        dot: "#E6C280",
      };
    }
    const liveActive = Boolean(healthQuery.data?.live_capture_active);
    const fallback = healthQuery.data?.fallback_reason;
    if (captureMode === "live" && liveActive) {
      return {
        label: "MONITORING LIVE",
        text: "#FFFFFF",
        bg: "rgba(255, 255, 255, 0.09)",
        border: "rgba(255, 255, 255, 0.28)",
        dot: "#E6C280",
      };
    }
    if (activeScenario !== "stop" || captureMode === "simulator") {
      return {
        label: `SIM: ${activeScenario.toUpperCase()}`,
        text: "#F3D9A4",
        bg: "rgba(230, 194, 128, 0.14)",
        border: "rgba(230, 194, 128, 0.45)",
        dot: "#E6C280",
      };
    }
    if (fallback) {
      return {
        label: "NO PCAP DRIVER",
        text: "#F3D9A4",
        bg: "rgba(230, 194, 128, 0.12)",
        border: "rgba(230, 194, 128, 0.42)",
        dot: "#E6C280",
      };
    }
    return {
      label: "NIC PAUSED",
      text: "#B3B3B3",
      bg: "rgba(255, 255, 255, 0.05)",
      border: "rgba(255, 255, 255, 0.14)",
      dot: "#737373",
    };
  }, [
    activeScenario,
    captureMode,
    demoSandbox,
    healthQuery.data?.fallback_reason,
    healthQuery.data?.live_capture_active,
  ]);

  const headerElement = (
    <View className="gap-4 pb-3">
      {/* Unified Obsidian Command Masthead */}
      <View
        style={{
          ...SURFACE_CARD_STYLE,
          borderTopColor: "rgba(255, 255, 255, 0.22)",
        }}
        className={
          Platform.OS === "web"
            ? "soc-masthead overflow-hidden border"
            : "overflow-hidden border"
        }
      >
        <View className="flex-row flex-wrap items-center justify-between gap-3 px-4 py-3.5">
          <Pressable
            onPress={() => setShowSystemDrawer((prev) => !prev)}
            accessibilityRole="button"
            accessibilityState={{ expanded: showSystemDrawer }}
            accessibilityLabel="Toggle live backend telemetry diagnostics"
            className="flex-row items-center gap-3.5 border border-transparent pr-2"
          >
            <View
              className="h-11 w-11 items-center justify-center overflow-hidden"
              style={{
                backgroundColor: "transparent",
              }}
            >
              <NidsSentinelLogo
                variant="mark"
                size={40}
                showStatusDot={true}
                statusActive={connectionStatus === "connected"}
              />
            </View>
            <View>
              <View className="flex-row items-center gap-2">
                <Text
                  className="font-display text-[21px] font-bold tracking-tight text-white"
                  style={{ letterSpacing: -0.6 }}
                >
                  Live Threat Telemetry<Text style={{ color: "#E6C280" }}>.</Text>
                </Text>
                {showSystemDrawer ? (
                  <ChevronUp size={15} color="#E6C280" />
                ) : (
                  <ChevronDown size={15} color="#8A8A8A" />
                )}
              </View>
              <Text
                className="font-mono mt-0.5 text-[10px] font-semibold uppercase"
                style={{ color: "#8A8A8A", letterSpacing: 1.2 }}
              >
                SYSTEM STATUS · REAL-TIME PACKET INSPECTION
              </Text>
            </View>
          </Pressable>

          <View className="flex-row flex-wrap items-center gap-2">
            <Pressable
              onPress={() => {
                void hydrateInitial();
                void healthQuery.refetch();
                connectWebSocket();
              }}
              accessibilityRole="button"
              accessibilityLabel={`Telemetry stream status: ${statusMeta.label}. Tap to resync stream.`}
              className="min-h-[34px] flex-row items-center gap-2 border px-3 py-1"
              style={{
                borderRadius: 4,
                backgroundColor: statusMeta.bg,
                borderColor: statusMeta.border,
              }}
            >
              <View
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: 999,
                  backgroundColor: statusMeta.dot,
                }}
              />
              <statusMeta.Icon size={12} color={statusMeta.text} />
              {connectionStatus === "disconnected" ? (
                <GlitchText
                  mode="rgb"
                  trigger="always"
                  speed={0.8}
                  intensity={0.45}
                  offset={4}
                  fontSize={11}
                  fontWeight={700}
                  color={statusMeta.text}
                  shadowColors={["#ef4444", "#A3A3A3"]}
                  style={{ letterSpacing: "0.06em" }}
                >
                  {statusMeta.label}
                </GlitchText>
              ) : (
                <Text
                  className="font-mono text-[10px] font-bold tracking-wider"
                  style={{ color: statusMeta.text }}
                >
                  {statusMeta.label}
                </Text>
              )}
            </Pressable>

            <Pressable
              onPress={() => setShowSystemDrawer((prev) => !prev)}
              accessibilityRole="button"
              accessibilityLabel={`Traffic capture status: ${trafficSourceMeta.label}`}
              className="min-h-[34px] flex-row items-center gap-2 border px-3 py-1"
              style={{
                borderRadius: 4,
                backgroundColor: trafficSourceMeta.bg,
                borderColor: trafficSourceMeta.border,
              }}
            >
              <View
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: 999,
                  backgroundColor: trafficSourceMeta.dot,
                }}
              />
              <Radio size={12} color={trafficSourceMeta.text} />
              <Text
                className="font-mono text-[10px] font-bold tracking-wider"
                style={{ color: trafficSourceMeta.text }}
              >
                {trafficSourceMeta.label}
              </Text>
            </Pressable>

            {authEnabled ? (
              authenticated ? (
                <Pressable
                  onPress={() => void signOut()}
                  accessibilityRole="button"
                  accessibilityLabel={`Signed in as ${userRole}. Tap to sign out.`}
                  style={SURFACE_NESTED_STYLE}
                  className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
                >
                  <ShieldCheck size={12} color="#E6C280" />
                  <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#F3D9A4" }}>
                    {userRole}
                  </Text>
                  <LogOut size={12} color="#B3B3B3" />
                </Pressable>
              ) : (
                <Pressable
                  onPress={openLoginModal}
                  accessibilityRole="button"
                  accessibilityLabel="Sign in as admin to unlock controls"
                  style={SURFACE_NESTED_STYLE}
                  className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
                >
                  <Lock size={12} color="#E6C280" />
                  <Text className="font-mono text-[10px] font-bold" style={{ color: "#F3D9A4" }}>
                    Admin Sign In
                  </Text>
                  <LogIn size={12} color="#FFFFFF" />
                </Pressable>
              )
            ) : null}

            {connectionStatus === "disconnected" ? (
              <Pressable
                onPress={() => {
                  void hydrateInitial();
                  connectWebSocket();
                }}
                accessibilityRole="button"
                accessibilityLabel="Reconnect telemetry WebSocket"
                style={{
                  borderColor: "#FFFFFF",
                  backgroundColor: "#FFFFFF",
                  borderRadius: 4,
                }}
                className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
              >
                <RefreshCw size={12} color="#050505" />
                <Text className="font-mono text-[10px] font-bold" style={{ color: "#050505" }}>
                  Reconnect
                </Text>
              </Pressable>
            ) : null}
          </View>
        </View>

        {/* Live Connection & Host Status Pill Strip */}
        <View
          className="flex-row flex-wrap items-center gap-2 px-4 py-2.5"
          style={{
            borderTopWidth: 1,
            borderTopColor: "rgba(255, 255, 255, 0.08)",
            backgroundColor: "rgba(8, 8, 8, 0.85)",
          }}
        >
          <Pressable
            onPress={() => setShowSystemDrawer((prev) => !prev)}
            accessibilityRole="button"
            className="flex-row items-center gap-1.5 border px-2.5 py-1"
            style={{
              borderRadius: 4,
              backgroundColor: hostStatus?.wifi_connected
                ? "rgba(255, 255, 255, 0.06)"
                : "rgba(18, 18, 18, 0.82)",
              borderColor: hostStatus?.wifi_connected
                ? "rgba(255, 255, 255, 0.20)"
                : "rgba(255, 255, 255, 0.09)",
            }}
          >
            <View
              style={{
                width: 6,
                height: 6,
                borderRadius: 999,
                backgroundColor: hostStatus?.wifi_connected ? "#E6C280" : "#525252",
              }}
            />
            <Wifi size={11} color={hostStatus?.wifi_connected ? "#FFFFFF" : "#737373"} />
            <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
              Wi-Fi:{" "}
              <Text
                style={{
                  color: hostStatus?.wifi_connected ? "#FFFFFF" : "#737373",
                  fontWeight: "700",
                }}
              >
                {hostStatus?.wifi_connected
                  ? `${hostStatus.wifi_ssid ?? "Connected"}${
                      hostStatus.wifi_band ? ` (${hostStatus.wifi_band})` : ""
                    }`
                  : "Disconnected"}
              </Text>
            </Text>
          </Pressable>

          <Pressable
            onPress={() => setShowSystemDrawer((prev) => !prev)}
            accessibilityRole="button"
            className="flex-row items-center gap-1.5 border px-2.5 py-1"
            style={{
              borderRadius: 4,
              backgroundColor: hostStatus?.ethernet_connected
                ? "rgba(255, 255, 255, 0.06)"
                : "rgba(18, 18, 18, 0.82)",
              borderColor: hostStatus?.ethernet_connected
                ? "rgba(255, 255, 255, 0.20)"
                : "rgba(255, 255, 255, 0.09)",
            }}
          >
            <View
              style={{
                width: 6,
                height: 6,
                borderRadius: 999,
                backgroundColor: hostStatus?.ethernet_connected ? "#E6C280" : "#525252",
              }}
            />
            <Network size={11} color={hostStatus?.ethernet_connected ? "#FFFFFF" : "#737373"} />
            <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
              Ethernet:{" "}
              <Text
                style={{
                  color: hostStatus?.ethernet_connected ? "#FFFFFF" : "#B3B3B3",
                  fontWeight: "700",
                }}
              >
                {hostStatus?.ethernet_state ?? "Checking..."}
              </Text>
            </Text>
          </Pressable>

          <View
            className="flex-row items-center gap-1.5 border px-2.5 py-1"
            style={{
              borderRadius: 4,
              backgroundColor: "rgba(18, 18, 18, 0.82)",
              borderColor: "rgba(255, 255, 255, 0.12)",
            }}
          >
            <Server size={11} color="#B3B3B3" />
            <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
              Server:{" "}
              <Text className="font-bold text-white">
                {hostStatus?.hostname ?? systemProfileQuery.data?.hostname ?? "local"} ({apiHostLabel})
              </Text>
            </Text>
          </View>

          <View
            className="flex-row items-center gap-1.5 border px-2.5 py-1"
            style={{
              borderRadius: 4,
              backgroundColor:
                hostStatus?.firewall_enabled === false
                  ? "rgba(230, 194, 128, 0.10)"
                  : "rgba(18, 18, 18, 0.82)",
              borderColor:
                hostStatus?.firewall_enabled === false
                  ? "rgba(230, 194, 128, 0.42)"
                  : "rgba(255, 255, 255, 0.12)",
            }}
          >
            <ShieldCheck
              size={11}
              color={hostStatus?.firewall_enabled === false ? "#E6C280" : "#FFFFFF"}
            />
            <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
              Firewall:{" "}
              <Text
                style={{
                  color:
                    hostStatus?.firewall_enabled === false ? "#F3D9A4" : "#FFFFFF",
                  fontWeight: "700",
                }}
              >
                {hostStatus?.firewall_enabled === true
                  ? `On (${hostStatus.firewall_label})`
                  : hostStatus?.firewall_enabled === false
                    ? `Off (${hostStatus.firewall_label})`
                    : "Checking..."}
              </Text>
            </Text>
          </View>
        </View>

        {/* Expandable Diagnostics Strip + NIC Switcher */}
        {showSystemDrawer ? (
          <View
            style={{
              borderTopWidth: 1,
              borderTopColor: "rgba(255, 255, 255, 0.12)",
              backgroundColor: "rgba(8, 8, 8, 0.92)",
            }}
          >
            <View className="flex-row flex-wrap items-center justify-between gap-2.5 px-4 py-3">
              <View className="flex-row flex-wrap items-center gap-2">
                <Cpu size={14} color="#E6C280" />
                <Text className="font-mono text-[11px] font-bold text-white">
                  Runtime Telemetry:
                </Text>
                <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
                  {healthQuery.data?.models_loaded ? "4 Models Armed" : "Checking Models"}
                </Text>
                <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                  · Engine: {(healthQuery.data?.mode ?? captureMode).toUpperCase()} · {alerts.length} alerts in buffer
                </Text>
              </View>
              <Pressable
                onPress={() => {
                  void hydrateInitial();
                  void healthQuery.refetch();
                  void systemProfileQuery.refetch();
                }}
                accessibilityRole="button"
                accessibilityLabel="Sync dashboard state with FastAPI backend"
                style={SURFACE_NESTED_STYLE}
                className="min-h-[30px] flex-row items-center gap-1.5 border px-2.5 py-1"
              >
                <RefreshCw size={11} color="#FFFFFF" />
                <Text className="font-mono text-[10px] font-bold text-white">
                  Sync Now
                </Text>
              </Pressable>
            </View>

            <CaptureNicSwitcherBar
              isFocused={isFocused}
              isReadOnly={authEnabled && userRole !== "admin"}
              onRequestAuth={openLoginModal}
              onSwitched={() => {
                void healthQuery.refetch();
                void hydrateInitial();
              }}
            />
          </View>
        ) : null}
      </View>

      {/* Error Alert Banner (restrained GlitchText slices mode) */}
      {lastError ? (
        <View
          style={{
            borderColor: "rgba(239, 68, 68, 0.52)",
            backgroundColor: "rgba(239, 68, 68, 0.12)",
            borderRadius: 4,
          }}
          className="flex-row items-center justify-between gap-2 border px-4 py-3"
        >
          <View className="flex-1 gap-0.5">
            <GlitchText
              mode="slices"
              trigger="always"
              speed={0.8}
              intensity={0.45}
              offset={5}
              fontSize={12}
              fontWeight={800}
              color="#FCA5A5"
              shadowColors={["#ef4444", "#A3A3A3"]}
              style={{ letterSpacing: "0.06em" }}
            >
              SYSTEM ERROR
            </GlitchText>
            <Text className="text-[12px] font-medium" style={{ color: "#FCA5A5" }}>
              {lastError}
            </Text>
          </View>
          <Pressable
            onPress={clearError}
            accessibilityRole="button"
            accessibilityLabel="Dismiss error message"
            className="min-h-[32px] min-w-[32px] items-center justify-center"
          >
            <X size={15} color="#FCA5A5" />
          </Pressable>
        </View>
      ) : null}

      {/* 4-Column Bento KPI Ribbon (with stark white inverted hero card) */}
      <SeverityCards
        stats={stats}
        activeFilter={severityFilter}
        replayKey={replayKey}
        onFilterSeverity={setSeverityFilter}
        onInspectFlagged={() => {
          if (alerts.length > 0) {
            setSelectedAlert(alerts[0]);
          }
        }}
      />

      {/* Asymmetric Command Bento: ThroughputChart (1.55fr) + LiveCaptureControls (1fr) */}
      <View className="flex-row flex-wrap items-stretch gap-3">
        <View style={{ flex: 1.55, minWidth: 320 }}>
          <ThroughputChart data={throughputHistory} stats={stats} />
        </View>
        <View style={{ flex: 1, minWidth: 290 }}>
          <LiveCaptureControls
            captureMode={captureMode}
            activeScenario={activeScenario}
            liveCaptureActive={Boolean(healthQuery.data?.live_capture_active)}
            fallbackReason={healthQuery.data?.fallback_reason ?? null}
            isPending={isCommandPending}
            alertCount={alerts.length}
            isReadOnly={authEnabled && userRole !== "admin"}
            allowLiveCapture={allowLiveCapture}
            onRequireAuth={openLoginModal}
            onChangeMode={setCaptureMode}
            onSimulate={(scenario) => void triggerSimulation(scenario)}
            demoSandbox={demoSandbox}
            onToggleDemoSandbox={toggleDemoSandbox}
            onPcapReplayed={() => void hydrateInitial()}
            onClearAlerts={() => void clearStoredAlerts()}
          />
        </View>
      </View>

      {/* Attack Family Breakdown & Top Flagged Hosts */}
      <AttackBreakdownCard
        alerts={alerts}
        stats={stats}
        replayKey={replayKey}
        onSelectAlert={setSelectedAlert}
      />

      {/* Live Alert Feed Header & Filter Bar */}
      <View className="mt-1 gap-3">
        <View className="soc-header-rule flex-row items-center justify-between">
          <Text className="font-display text-[16px] font-bold text-white">
            Live Intrusion Feed
          </Text>
          <Text
            className="font-mono text-[11px] font-semibold"
            style={{ color: "#8A8A8A", fontVariant: ["tabular-nums"] }}
          >
            Showing {filteredAlerts.length} of {alerts.length} recent
          </Text>
        </View>

        <View className="flex-row flex-wrap gap-2">
          {FILTER_OPTIONS.map((option) => {
            const isSelected = severityFilter === option;
            const visual = option === "ALL" ? null : SEVERITY_CONFIG[option];
            const Icon = visual?.icon;

            return (
              <Pressable
                key={option}
                onPress={() => setSeverityFilter(option)}
                accessibilityRole="button"
                accessibilityState={{ selected: isSelected }}
                accessibilityLabel={`Filter live alerts by ${option}`}
                className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
                style={{
                  borderRadius: 4,
                  backgroundColor: isSelected
                    ? visual?.bg ?? "#FFFFFF"
                    : SOC_COLORS.bgSurfaceGlass,
                  borderColor: isSelected
                    ? visual?.accent ?? "#FFFFFF"
                    : SOC_COLORS.borderSubtle,
                }}
              >
                {Icon ? (
                  <Icon
                    size={12}
                    color={isSelected ? visual?.text : "#8A8A8A"}
                  />
                ) : null}
                <Text
                  className="font-mono text-[11px] font-bold tracking-wide"
                  style={{
                    color: isSelected
                      ? visual?.text ?? "#050505"
                      : "#E5E5E5",
                  }}
                >
                  {option}
                </Text>
                <Text
                  className="font-mono text-[11px] font-semibold"
                  style={{
                    color: isSelected && option === "ALL" ? "#050505" : "#8A8A8A",
                    fontVariant: ["tabular-nums"],
                  }}
                >
                  ({filterCounts[option]})
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>
    </View>
  );

  const renderEmpty = () => (
    <Pressable
      onPress={() => {
        if (severityFilter !== "ALL") {
          setSeverityFilter("ALL");
        } else {
          void hydrateInitial();
        }
      }}
      accessibilityRole="button"
      accessibilityLabel="Refresh or reset live feed view"
      style={SURFACE_CARD_STYLE}
      className="soc-glass items-center justify-center border border-dashed px-6 py-10"
    >
      <ShieldCheck size={26} color="#E6C280" />
      <Text className="font-display mt-3 text-[15px] font-bold text-white">
        {severityFilter === "ALL"
          ? "No Intrusion Alerts Recorded Yet"
          : `No ${severityFilter} Alerts in Buffer`}
      </Text>
      <Text
        className="mt-1.5 max-w-[540px] text-center text-[12px] leading-5"
        style={{ color: "#8A8A8A" }}
      >
        {severityFilter === "ALL"
          ? "Listening for live network intrusions via Scapy capture, stateful signature rules, and ML/DL ensemble inference. Tap to resync."
          : `No ${severityFilter} alerts recorded in the live buffer. Tap to show all severities.`}
      </Text>
    </Pressable>
  );

  return (
    <SafeAreaView
      edges={["top"]}
      pointerEvents={isFocused ? "auto" : "none"}
      style={{
        flex: 1,
        backgroundColor: "transparent",
        display: isFocused ? "flex" : "none",
      }}
      className="flex-1"
    >
      <FlatList<AlertItem>
        data={filteredAlerts}
        keyExtractor={(item) => item.id}
        renderItem={({ item }) => (
          <AlertFeedItem alert={item} onPress={setSelectedAlert} />
        )}
        ListHeaderComponent={headerElement}
        ListEmptyComponent={renderEmpty}
        contentContainerStyle={{
          paddingHorizontal: 16,
          paddingTop: 14,
          paddingBottom: 96,
          maxWidth: 1280,
          width: "100%",
          alignSelf: "center",
        }}
        initialNumToRender={12}
        maxToRenderPerBatch={15}
        windowSize={7}
      />

      <AlertDetailSheet
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onAlertUpdated={(updated) => {
          setSelectedAlert(updated);
          void hydrateInitial();
        }}
      />
    </SafeAreaView>
  );
}
