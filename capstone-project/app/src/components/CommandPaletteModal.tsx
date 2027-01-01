import React, { useMemo, useState } from "react";
import { Pressable, ScrollView, Text, TextInput, View } from "react-native";
import { useRouter } from "expo-router";
import {
  Activity,
  Database,
  Flame,
  HelpCircle,
  PauseCircle,
  Radio,
  Search,
  ShieldAlert,
  Workflow,
  X,
} from "lucide-react-native";
import { FluidSheet } from "@/components/FluidSheet";
import { useNidsStore } from "@/store/useNidsStore";
import { useUiStore } from "@/store/useUiStore";

interface PaletteAction {
  id: string;
  group: string;
  label: string;
  detail: string;
  accent?: "white" | "brass" | "crimson";
  icon: React.ComponentType<{ size?: number; color?: string }>;
  run: () => void;
}

export function CommandPaletteModal() {
  const router = useRouter();
  const visible = useUiStore((s) => s.commandPaletteOpen);
  const setOpen = useUiStore((s) => s.setCommandPaletteOpen);
  const setHelpModalOpen = useUiStore((s) => s.setHelpModalOpen);
  const showToast = useUiStore((s) => s.showToast);

  const setCaptureMode = useNidsStore((s) => s.setCaptureMode);
  const triggerSimulation = useNidsStore((s) => s.triggerSimulation);
  const toggleDemoSandbox = useNidsStore((s) => s.toggleDemoSandbox);
  const demoSandbox = useNidsStore((s) => s.demoSandbox);

  const [query, setQuery] = useState("");

  const actions = useMemo<PaletteAction[]>(() => {
    const close = () => {
      setOpen(false);
      setQuery("");
    };
    return [
      {
        id: "nav-live",
        group: "Navigation",
        label: "Live Monitor",
        detail: "Real-time traffic throughput, KPIs & live alert feed",
        icon: Activity,
        run: () => {
          close();
          router.push("/");
        },
      },
      {
        id: "nav-alerts",
        group: "Navigation",
        label: "Alert History",
        detail: "SQLite audit log, model benchmarks & NDR attack stories",
        icon: Database,
        run: () => {
          close();
          router.push("/alerts");
        },
      },
      {
        id: "nav-arch",
        group: "Navigation",
        label: "How It Works",
        detail: "5-stage pipeline visualizer, rules, allowlist & retraining",
        icon: Workflow,
        run: () => {
          close();
          router.push("/architecture");
        },
      },
      {
        id: "act-live",
        group: "Capture & Simulation",
        label: "Start Live NIC Capture",
        detail: "Switch packet capture engine to live Scapy sniffing",
        accent: "brass",
        icon: Radio,
        run: () => {
          close();
          void setCaptureMode("live");
          showToast("Live capture requested", "emerald");
        },
      },
      {
        id: "act-pause",
        group: "Capture & Simulation",
        label: "Pause Capture",
        detail: "Pause packet sniffing without clearing stored alerts",
        icon: PauseCircle,
        run: () => {
          close();
          void setCaptureMode("idle");
          showToast("Capture paused", "cyan");
        },
      },
      {
        id: "act-sandbox",
        group: "Capture & Simulation",
        label: demoSandbox ? "Exit Demo Sandbox" : "Enter Demo Sandbox",
        detail: "Run isolated synthetic bursts without polluting DB history",
        accent: "brass",
        icon: ShieldAlert,
        run: () => {
          close();
          toggleDemoSandbox();
          showToast(
            demoSandbox ? "Exited demo sandbox" : "Demo sandbox active",
            "amber"
          );
        },
      },
      {
        id: "sim-syn",
        group: "Capture & Simulation",
        label: "Simulate SYN Flood",
        detail: "Trigger CRITICAL DoS burst scenario",
        accent: "crimson",
        icon: Flame,
        run: () => {
          close();
          router.push("/");
          void triggerSimulation("syn_flood");
          showToast("SYN flood simulation started", "crimson");
        },
      },
      {
        id: "sim-scan",
        group: "Capture & Simulation",
        label: "Simulate Port Scan",
        detail: "Trigger HIGH Probe reconnaissance scenario",
        accent: "brass",
        icon: ShieldAlert,
        run: () => {
          close();
          router.push("/");
          void triggerSimulation("port_scan");
          showToast("Port scan simulation started", "amber");
        },
      },
      {
        id: "act-helper",
        group: "Support",
        label: "Ask Helper",
        detail: "Open quick guide to workflows, shortcuts & status modes",
        icon: HelpCircle,
        run: () => {
          close();
          setHelpModalOpen(true);
        },
      },
    ];
  }, [
    demoSandbox,
    router,
    setCaptureMode,
    setHelpModalOpen,
    setOpen,
    showToast,
    toggleDemoSandbox,
    triggerSimulation,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        a.detail.toLowerCase().includes(q) ||
        a.group.toLowerCase().includes(q)
    );
  }, [actions, query]);

  return (
    <FluidSheet
      visible={visible}
      onClose={() => {
        setOpen(false);
        setQuery("");
      }}
      ariaLabel="Command Palette"
      maxWidth={560}
      variant="centered"
    >
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          gap: 10,
          paddingHorizontal: 16,
          paddingVertical: 12,
          borderBottomWidth: 1,
          borderBottomColor: "rgba(255, 255, 255, 0.12)",
        }}
      >
        <Search size={16} color="#8A8A8A" />
        <TextInput
          value={query}
          onChangeText={setQuery}
          autoFocus={visible}
          placeholder="Type a command or jump to a view..."
          placeholderTextColor="#737373"
          style={{
            flex: 1,
            color: "#FFFFFF",
            fontSize: 14,
            paddingVertical: 4,
          }}
        />
        <Pressable
          onPress={() => {
            setOpen(false);
            setQuery("");
          }}
          accessibilityRole="button"
          accessibilityLabel="Close command palette"
          style={{
            width: 28,
            height: 28,
            borderRadius: 4,
            borderWidth: 1,
            borderColor: "rgba(255, 255, 255, 0.14)",
            alignItems: "center",
            justifyContent: "center",
          }}
        >
          <X size={14} color="#B3B3B3" />
        </Pressable>
      </View>

      <ScrollView
        style={{ maxHeight: 380 }}
        contentContainerStyle={{ padding: 10, gap: 4 }}
      >
        {filtered.length === 0 ? (
          <View style={{ padding: 28, alignItems: "center" }}>
            <Text className="text-xs" style={{ color: "#8A8A8A" }}>
              No matching commands found.
            </Text>
          </View>
        ) : (
          filtered.map((item) => {
            const Icon = item.icon;
            const iconColor =
              item.accent === "crimson"
                ? "#EF4444"
                : item.accent === "brass"
                  ? "#E6C280"
                  : "#FFFFFF";
            return (
              <Pressable
                key={item.id}
                onPress={item.run}
                accessibilityRole="button"
                style={{
                  flexDirection: "row",
                  alignItems: "center",
                  gap: 12,
                  paddingHorizontal: 12,
                  paddingVertical: 10,
                  borderRadius: 4,
                  borderWidth: 1,
                  borderColor: "rgba(255, 255, 255, 0.06)",
                  backgroundColor: "rgba(18, 18, 18, 0.72)",
                }}
              >
                <View
                  style={{
                    width: 30,
                    height: 30,
                    borderRadius: 4,
                    borderWidth: 1,
                    borderColor: "rgba(255, 255, 255, 0.12)",
                    backgroundColor: "#050505",
                    alignItems: "center",
                    justifyContent: "center",
                  }}
                >
                  <Icon size={15} color={iconColor} />
                </View>
                <View style={{ flex: 1 }}>
                  <Text
                    className="text-[13px] font-semibold"
                    style={{ color: "#FFFFFF" }}
                  >
                    {item.label}
                  </Text>
                  <Text className="text-[11px]" style={{ color: "#8A8A8A" }}>
                    {item.detail}
                  </Text>
                </View>
                <Text
                  className="font-mono text-[10px] uppercase"
                  style={{ color: "#737373" }}
                >
                  {item.group}
                </Text>
              </Pressable>
            );
          })
        )}
      </ScrollView>

      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: 16,
          paddingVertical: 9,
          borderTopWidth: 1,
          borderTopColor: "rgba(255, 255, 255, 0.08)",
          backgroundColor: "#050505",
        }}
      >
        <Text className="font-mono text-[10px]" style={{ color: "#737373" }}>
          Press ESC to dismiss · Ctrl+K / ⌘K anywhere
        </Text>
        <Text className="font-mono text-[10px]" style={{ color: "#E6C280" }}>
          NIDS SENTINEL.
        </Text>
      </View>
    </FluidSheet>
  );
}

export default CommandPaletteModal;
