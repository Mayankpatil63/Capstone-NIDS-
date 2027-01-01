import React, { useState } from "react";
import { Platform, Pressable, Text, View } from "react-native";
import { useQuery } from "@tanstack/react-query";
import {
  ChevronDown,
  ChevronUp,
  Cpu,
  FileUp,
  FlaskConical,
  Lock,
  PauseCircle,
  Play,
  Radio,
  Square,
  Trash2,
} from "lucide-react-native";
import {
  fetchSystemProfile,
  fetchWebhookConfig,
  getApiBaseUrl,
  uploadPcapReplay,
} from "@/lib/api";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { CaptureMode, SimulationScenario } from "@/types/nids";

const SIM_SCENARIOS: { id: SimulationScenario; label: string; tone: "white" | "brass" | "crimson" | "muted" }[] = [
  { id: "normal", label: "Normal", tone: "white" },
  { id: "syn_flood", label: "SYN Flood", tone: "crimson" },
  { id: "port_scan", label: "Port Scan", tone: "brass" },
  { id: "icmp_sweep", label: "ICMP Sweep", tone: "white" },
  { id: "sqli", label: "SQLi", tone: "crimson" },
  { id: "brute_force", label: "Brute Force", tone: "brass" },
  { id: "beaconing", label: "Beaconing", tone: "brass" },
  { id: "dns_tunnel", label: "DNS Tunnel", tone: "white" },
  { id: "mixed", label: "Mixed", tone: "white" },
  { id: "stop", label: "Stop", tone: "muted" },
];

const TONE_HEX = {
  white: "#FFFFFF",
  brass: "#E6C280",
  crimson: "#EF4444",
  muted: "#8A8A8A",
} as const;

interface LiveCaptureControlsProps {
  captureMode: CaptureMode;
  activeScenario?: SimulationScenario;
  liveCaptureActive?: boolean;
  fallbackReason?: string | null;
  isPending: boolean;
  alertCount: number;
  isReadOnly?: boolean;
  allowLiveCapture?: boolean;
  onRequireAuth?: () => void;
  onChangeMode: (mode: CaptureMode) => void;
  onSimulate?: (scenario: SimulationScenario) => void;
  demoSandbox?: boolean;
  onToggleDemoSandbox?: () => void;
  onPcapReplayed?: () => void;
  onClearAlerts: () => void;
}

export function LiveCaptureControls({
  captureMode,
  activeScenario = "stop",
  liveCaptureActive = false,
  fallbackReason = null,
  isPending,
  alertCount,
  isReadOnly = false,
  allowLiveCapture = true,
  onRequireAuth,
  onChangeMode,
  onSimulate,
  demoSandbox = false,
  onToggleDemoSandbox,
  onPcapReplayed,
  onClearAlerts,
}: LiveCaptureControlsProps) {
  const isLive = !demoSandbox && captureMode === "live" && liveCaptureActive;
  const hasDriverWarning = !demoSandbox && Boolean(fallbackReason) && !isLive;
  const [showSpecs, setShowSpecs] = useState(false);
  const [pcapPending, setPcapPending] = useState(false);
  const [pcapMessage, setPcapMessage] = useState<string | null>(null);

  const profileQuery = useQuery({
    queryKey: ["system-profile"],
    queryFn: fetchSystemProfile,
    refetchInterval: 15000,
    retry: 1,
  });

  const webhookQuery = useQuery({
    queryKey: ["webhook-config"],
    queryFn: fetchWebhookConfig,
    refetchInterval: 30000,
    retry: 1,
  });

  const assistantQuery = useQuery({
    queryKey: ["assistant-status"],
    queryFn: async (): Promise<{
      model_installed: boolean;
      model_size_mb: number;
      ready: boolean;
    }> => {
      const res = await fetch(`${getApiBaseUrl()}/api/assistant/status`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return (await res.json()) as {
        model_installed: boolean;
        model_size_mb: number;
        ready: boolean;
      };
    },
    refetchInterval: 30000,
    retry: 1,
  });

  const rawDriver = (profileQuery.data?.capture_driver ?? "").toLowerCase();
  const driverLabel = !profileQuery.data
    ? "Checking..."
    : rawDriver === "npcap"
      ? "Npcap"
      : rawDriver === "libpcap"
        ? "libpcap"
        : rawDriver === "protected"
          ? "Protected"
          : "Fallback";
  const driverColor = !profileQuery.data
    ? "#8A8A8A"
    : rawDriver === "npcap" || rawDriver === "libpcap"
      ? "#FFFFFF"
      : "#E6C280";

  const packData = assistantQuery.data;
  const packLabel = !packData
    ? assistantQuery.isError
      ? "Unavailable"
      : "Checking..."
    : packData.model_installed
      ? `Installed (${Math.round(packData.model_size_mb)} MB)`
      : "Missing";
  const packColor = !packData
    ? "#8A8A8A"
    : packData.model_installed
      ? "#FFFFFF"
      : "#FCA5A5";

  const webhookData = webhookQuery.data;
  const webhookActive = Boolean(webhookData?.configured && webhookData?.enabled);
  const webhookLabel = !webhookData
    ? webhookQuery.isError
      ? "Unavailable"
      : "Checking..."
    : webhookActive
      ? "Configured"
      : "Off";
  const webhookColor = webhookActive ? "#E6C280" : "#8A8A8A";

  const noiseFilterKnown = typeof profileQuery.data?.noise_filter_enabled === "boolean";
  const noiseFilterOn = Boolean(profileQuery.data?.noise_filter_enabled);
  const noiseFilterLabel = !noiseFilterKnown
    ? profileQuery.isError
      ? "Unavailable"
      : "Checking..."
    : noiseFilterOn
      ? "On"
      : "Off";
  const noiseFilterColor = !noiseFilterKnown
    ? "#8A8A8A"
    : noiseFilterOn
      ? "#FFFFFF"
      : "#E6C280";
  const liveDisabled = isPending || isReadOnly || !allowLiveCapture;
  const controlDisabled = isPending || isReadOnly;
  const simDisabled = isPending || (!demoSandbox && isReadOnly);

  const handlePickPcap = () => {
    if (isReadOnly) {
      onRequireAuth?.();
      return;
    }
    if (Platform.OS !== "web" || typeof document === "undefined") return;
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".pcap,.pcapng";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      setPcapPending(true);
      setPcapMessage(null);
      try {
        const res = await uploadPcapReplay(file);
        setPcapMessage(
          `Replayed ${res.filename}: ${res.packets_parsed} packets, ${res.alerts_generated} alert(s).`
        );
        onPcapReplayed?.();
      } catch (err) {
        setPcapMessage(
          err instanceof Error ? err.message : "PCAP replay failed."
        );
      } finally {
        setPcapPending(false);
      }
    };
    input.click();
  };

  return (
    <View
      style={SURFACE_CARD_STYLE}
      className="soc-glass h-full justify-between border p-4"
    >
      <View className="flex-row flex-wrap items-center justify-between gap-3">
        <Pressable
          onPress={() => setShowSpecs((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showSpecs }}
          accessibilityLabel="Toggle packet capture engine technical specs"
          className="flex-row flex-wrap items-center gap-2.5 border border-transparent py-1 pr-2"
        >
          <Text className="font-display text-[15px] font-bold text-white">
            Packet Capture Engine
          </Text>
          <View
            className="flex-row items-center gap-1.5 border px-2.5 py-1"
            style={{
              borderRadius: 4,
              backgroundColor: isLive
                ? "rgba(230, 194, 128, 0.14)"
                : hasDriverWarning
                  ? "rgba(230, 194, 128, 0.10)"
                  : "rgba(255, 255, 255, 0.06)",
              borderColor: isLive
                ? "rgba(230, 194, 128, 0.50)"
                : hasDriverWarning
                  ? "rgba(230, 194, 128, 0.40)"
                  : "rgba(255, 255, 255, 0.16)",
            }}
          >
            <View
              style={{
                width: 6,
                height: 6,
                borderRadius: 999,
                backgroundColor: isLive || hasDriverWarning ? "#E6C280" : "#8A8A8A",
              }}
            />
            <Text
              className="font-mono text-[10px] font-bold uppercase tracking-wider"
              style={{
                color: isLive || hasDriverWarning ? "#F3D9A4" : "#E5E5E5",
              }}
            >
              {isLive
                ? "Live NIC Active"
                : hasDriverWarning
                  ? "No Pcap Driver"
                  : "Capture Paused"}
            </Text>
          </View>
          <View
            style={SURFACE_NESTED_STYLE}
            className="flex-row items-center gap-1.5 border px-2.5 py-1"
          >
            <Cpu size={12} color="#B3B3B3" />
            <Text className="font-mono text-[10px] font-semibold" style={{ color: "#E5E5E5" }}>
              Specs
            </Text>
            {showSpecs ? (
              <ChevronUp size={12} color="#FFFFFF" />
            ) : (
              <ChevronDown size={12} color="#8A8A8A" />
            )}
          </View>
        </Pressable>

        <View
          className="w-full flex-row flex-wrap items-center gap-2"
          style={{ maxWidth: "100%", flexShrink: 1 }}
        >
          <View
            style={{ ...SURFACE_NESTED_STYLE, flexShrink: 1 }}
            className="flex-row border p-1"
            accessibilityRole="radiogroup"
            accessibilityLabel="Live packet capture state"
          >
            <Pressable
              onPress={() => onChangeMode("live")}
              disabled={liveDisabled}
              accessibilityRole="radio"
              accessibilityState={{ selected: isLive, disabled: liveDisabled }}
              accessibilityLabel="Enable live Scapy network packet capture"
              className="min-h-[32px] flex-row items-center gap-1.5 px-2.5 py-1"
              style={{
                opacity: liveDisabled ? 0.45 : 1,
                backgroundColor: isLive ? "#FFFFFF" : "transparent",
                borderRadius: 3,
              }}
            >
              <Radio size={13} color={isLive ? "#050505" : "#B3B3B3"} />
              <Text
                className="text-[12px] font-semibold"
                style={{ color: isLive ? "#050505" : "#B3B3B3" }}
              >
                {allowLiveCapture ? "Live Capture" : "Live Disabled"}
              </Text>
            </Pressable>

            <Pressable
              onPress={() => onChangeMode("idle")}
              disabled={controlDisabled}
              accessibilityRole="radio"
              accessibilityState={{ selected: !isLive, disabled: controlDisabled }}
              accessibilityLabel="Pause live packet capture"
              className="min-h-[32px] flex-row items-center gap-1.5 px-2.5 py-1"
              style={{
                opacity: controlDisabled ? 0.45 : 1,
                backgroundColor: !isLive ? "rgba(255, 255, 255, 0.14)" : "transparent",
                borderRadius: 3,
              }}
            >
              <PauseCircle size={13} color={!isLive ? "#FFFFFF" : "#B3B3B3"} />
              <Text
                className="text-[12px] font-semibold"
                style={{ color: !isLive ? "#FFFFFF" : "#B3B3B3" }}
              >
                Pause
              </Text>
            </Pressable>
          </View>

          {isReadOnly && onRequireAuth ? (
            <Pressable
              onPress={onRequireAuth}
              accessibilityRole="button"
              accessibilityLabel="Sign in as admin to modify capture settings"
              style={{
                borderColor: "rgba(230, 194, 128, 0.48)",
                backgroundColor: "rgba(230, 194, 128, 0.12)",
                borderRadius: 4,
              }}
              className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
            >
              <Lock size={12} color="#F3D9A4" />
              <Text className="text-[11px] font-bold" style={{ color: "#F3D9A4" }}>
                Admin Unlock
              </Text>
            </Pressable>
          ) : null}

          {Platform.OS === "web" && !isReadOnly ? (
            <Pressable
              onPress={handlePickPcap}
              disabled={pcapPending || isPending}
              accessibilityRole="button"
              accessibilityLabel="Upload and replay PCAP file"
              style={{
                ...SURFACE_NESTED_STYLE,
                opacity: pcapPending || isPending ? 0.55 : 1,
              }}
              className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
            >
              <FileUp size={12} color="#FFFFFF" />
              <Text className="text-[11px] font-semibold text-white">
                {pcapPending ? "Replaying..." : "Replay PCAP"}
              </Text>
            </Pressable>
          ) : null}

          {onToggleDemoSandbox ? (
            <Pressable
              onPress={onToggleDemoSandbox}
              accessibilityRole="button"
              accessibilityState={{ selected: demoSandbox }}
              accessibilityLabel="Toggle isolated demo sandbox mode"
              className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
              style={{
                borderRadius: 4,
                backgroundColor: demoSandbox
                  ? "rgba(230, 194, 128, 0.18)"
                  : "rgba(18, 18, 18, 0.82)",
                borderColor: demoSandbox ? "#E6C280" : SOC_COLORS.borderSubtle,
              }}
            >
              <FlaskConical size={12} color={demoSandbox ? "#F3D9A4" : "#B3B3B3"} />
              <Text
                className="text-[11px] font-semibold"
                style={{ color: demoSandbox ? "#F3D9A4" : "#E5E5E5" }}
              >
                {demoSandbox ? "Exit Sandbox" : "Demo Sandbox"}
              </Text>
            </Pressable>
          ) : null}

          {alertCount > 0 && (!isReadOnly || demoSandbox) ? (
            <Pressable
              onPress={onClearAlerts}
              disabled={!demoSandbox && controlDisabled}
              accessibilityRole="button"
              accessibilityLabel="Clear stored intrusion alerts"
              style={{
                borderColor: "rgba(239, 68, 68, 0.50)",
                backgroundColor: "rgba(239, 68, 68, 0.12)",
                borderRadius: 4,
                opacity: !demoSandbox && controlDisabled ? 0.55 : 1,
              }}
              className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
            >
              <Trash2 size={12} color="#FCA5A5" />
              <Text className="text-[11px] font-bold" style={{ color: "#FCA5A5" }}>
                Clear Alerts
              </Text>
            </Pressable>
          ) : null}
        </View>
      </View>

      <Text className="mt-3 text-[12px] leading-5" style={{ color: "#B3B3B3" }}>
        Inspects live IPv4 TCP, UDP, and ICMP traffic through Scapy AsyncSniffer, a
        10s sliding-window NSL-KDD flow extractor, stateful signature rules, and
        the trained RF, Isolation Forest, and 1D-CNN ensemble.
      </Text>

      {demoSandbox ? (
        <View
          style={{
            borderColor: "rgba(230, 194, 128, 0.48)",
            backgroundColor: "rgba(230, 194, 128, 0.10)",
            borderRadius: 4,
          }}
          className="mt-2.5 border px-3 py-2"
        >
          <Text className="text-[11px] font-semibold" style={{ color: "#F3D9A4" }}>
            DEMO SANDBOX ACTIVE — Synthetic bursts stay isolated from real NIC traffic and Alert History.
          </Text>
        </View>
      ) : null}

      {hasDriverWarning ? (
        <View
          style={{
            borderColor: "rgba(230, 194, 128, 0.42)",
            backgroundColor: "rgba(230, 194, 128, 0.08)",
            borderRadius: 4,
          }}
          className="mt-2.5 border px-3 py-2"
        >
          <Text className="text-[11px] font-medium" style={{ color: "#F3D9A4" }}>
            {fallbackReason} Simulator and Replay PCAP remain ready.
          </Text>
        </View>
      ) : null}

      {pcapMessage ? (
        <Text className="mt-2 font-mono text-[11px] font-semibold" style={{ color: "#E6C280" }}>
          {pcapMessage}
        </Text>
      ) : null}

      {onSimulate ? (
        <View
          className="mt-3 pt-3"
          style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
        >
          <View className="mb-2 flex-row items-center justify-between gap-2">
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 1.1 }}
            >
              Attack &amp; Traffic Simulator
            </Text>
            <Text
              className="font-mono text-[10px] font-bold"
              style={{ color: activeScenario === "stop" ? "#8A8A8A" : "#E6C280" }}
            >
              {activeScenario === "stop" ? "IDLE" : `ACTIVE: ${activeScenario.toUpperCase()}`}
            </Text>
          </View>
          <View className="flex-row flex-wrap gap-1.5">
            {SIM_SCENARIOS.map((item) => {
              const selected = activeScenario === item.id;
              const isStop = item.id === "stop";
              const accent = TONE_HEX[item.tone];
              return (
                <Pressable
                  key={item.id}
                  onPress={() => onSimulate(item.id)}
                  disabled={simDisabled}
                  accessibilityRole="button"
                  accessibilityLabel={`Run ${item.label} simulation scenario`}
                  className="min-h-[30px] flex-row items-center gap-1 border px-2.5 py-1"
                  style={{
                    borderRadius: 4,
                    opacity: simDisabled ? 0.45 : 1,
                    backgroundColor: selected
                      ? item.tone === "crimson"
                        ? "rgba(239, 68, 68, 0.18)"
                        : item.tone === "brass"
                          ? "rgba(230, 194, 128, 0.16)"
                          : "rgba(255, 255, 255, 0.16)"
                      : "rgba(18, 18, 18, 0.82)",
                    borderColor: selected ? accent : SOC_COLORS.borderSubtle,
                  }}
                >
                  {isStop ? (
                    <Square size={10} color={selected ? accent : "#8A8A8A"} />
                  ) : (
                    <Play size={10} color={selected ? accent : "#B3B3B3"} />
                  )}
                  <Text
                    className="font-mono text-[11px] font-semibold"
                    style={{
                      color: selected
                        ? item.tone === "crimson"
                          ? "#FCA5A5"
                          : item.tone === "brass"
                            ? "#F3D9A4"
                            : "#FFFFFF"
                        : "#E5E5E5",
                    }}
                  >
                    {item.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>
        </View>
      ) : null}

      {showSpecs ? (
        <View
          className="mt-3.5 flex-row flex-wrap gap-2.5 pt-3.5"
          style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
        >
          {[
            { label: "Filter", value: "BPF ip (TCP/UDP/ICMP)" },
            { label: "Queue Cap", value: "2,000 packet events" },
            { label: "Flow Window", value: "10.0s sliding deque" },
            { label: "Alert Buffer", value: `${alertCount} / 150 in UI` },
          ].map((item) => (
            <View
              key={item.label}
              style={SURFACE_NESTED_STYLE}
              className="min-w-[140px] flex-1 border px-3 py-2"
            >
              <Text
                className="font-mono text-[10px] font-bold uppercase"
                style={{ color: "#8A8A8A", letterSpacing: 1 }}
              >
                {item.label}
              </Text>
              <Text className="mt-1 font-mono text-[12px] font-bold text-white">
                {item.value}
              </Text>
            </View>
          ))}
        </View>
      ) : null}

      <View
        className="mt-3 flex-row flex-wrap gap-2 pt-3"
        style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
        accessibilityLabel="System readiness diagnostics"
      >
        {[
          { label: "Capture Driver", value: driverLabel, color: driverColor },
          { label: "Assistant Pack", value: packLabel, color: packColor },
          { label: "Active Webhook", value: webhookLabel, color: webhookColor },
          { label: "Alert Noise Filter", value: noiseFilterLabel, color: noiseFilterColor },
        ].map((item) => (
          <View
            key={item.label}
            style={SURFACE_NESTED_STYLE}
            className="min-w-[128px] flex-1 border px-2.5 py-2"
          >
            <Text
              className="font-mono text-[9.5px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 0.9 }}
            >
              {item.label}
            </Text>
            <Text
              className="mt-0.5 font-mono text-[11.5px] font-bold"
              style={{ color: item.color }}
              numberOfLines={1}
            >
              {item.value}
            </Text>
          </View>
        ))}
      </View>
    </View>
  );
}
