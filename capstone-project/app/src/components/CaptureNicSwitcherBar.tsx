import React, { useEffect, useState } from "react";
import { Pressable, Text, View } from "react-native";
import { useQuery } from "@tanstack/react-query";
import { fetchSystemProfile, postCaptureMode } from "@/lib/api";
import { formatPercent } from "@/lib/format";
import { SOC_COLORS } from "@/lib/theme";

interface CaptureNicSwitcherBarProps {
  isFocused: boolean;
  isReadOnly: boolean;
  onRequestAuth: () => void;
  onSwitched?: () => void;
}

export function CaptureNicSwitcherBar({
  isFocused,
  isReadOnly,
  onRequestAuth,
  onSwitched,
}: CaptureNicSwitcherBarProps) {
  const [selectedInterface, setSelectedInterface] = useState<string>("");
  const [isSwitchingInterface, setIsSwitchingInterface] = useState(false);
  const [interfaceMessage, setInterfaceMessage] = useState<string | null>(null);

  const systemProfileQuery = useQuery({
    queryKey: ["system-profile"],
    queryFn: fetchSystemProfile,
    refetchInterval: 3000,
    enabled: isFocused,
  });

  const sysProfile = systemProfileQuery.data;
  const liveCounters = sysProfile?.live_counters;

  useEffect(() => {
    const activeIface = systemProfileQuery.data?.capture_interface;
    if (
      activeIface &&
      activeIface !== "protected" &&
      activeIface !== "auto/default" &&
      !selectedInterface
    ) {
      setSelectedInterface(activeIface.startsWith("auto/all") ? "all" : activeIface);
    }
  }, [selectedInterface, systemProfileQuery.data?.capture_interface]);

  const handleSwitchInterface = async () => {
    if (isReadOnly) {
      onRequestAuth();
      return;
    }
    const targetIface =
      selectedInterface.trim() || sysProfile?.available_interfaces?.[0]?.name;
    if (!targetIface) return;
    setIsSwitchingInterface(true);
    setInterfaceMessage(null);
    try {
      const res = await postCaptureMode("live", targetIface);
      setInterfaceMessage(
        res.fallback_reason
          ? `Fallback to ${res.mode}: ${res.fallback_reason}`
          : `Live capture switched to ${res.interface ?? targetIface}`
      );
      void systemProfileQuery.refetch();
      onSwitched?.();
    } catch (err) {
      setInterfaceMessage(
        err instanceof Error ? err.message : "Failed to switch capture interface."
      );
    } finally {
      setIsSwitchingInterface(false);
    }
  };

  return (
    <View
      className="gap-2.5 px-4 py-3"
      style={{
        borderTopWidth: 1,
        borderTopColor: "rgba(255, 255, 255, 0.10)",
        backgroundColor: "rgba(8, 8, 8, 0.90)",
      }}
    >
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row flex-wrap items-center gap-3">
          <Text className="font-mono text-[11px] font-bold text-white">
            NIC: {sysProfile?.capture_interface ?? "auto/default"}
          </Text>
          <Text className="font-mono text-[11px]" style={{ color: "#B3B3B3" }}>
            {liveCounters
              ? `${liveCounters.packets_per_sec.toFixed(1)} pkt/s · ${(
                  liveCounters.bytes_per_sec / 1024
                ).toFixed(1)} KB/s · ${liveCounters.active_flows} active flows`
              : "Polling live counters..."}
          </Text>
          {liveCounters ? (
            <Text className="font-mono text-[11px] font-semibold" style={{ color: "#E6C280" }}>
              Avg Conf: {formatPercent(liveCounters.avg_confidence)}
            </Text>
          ) : null}
        </View>

        {!isReadOnly && (sysProfile?.available_interfaces?.length ?? 0) > 0 ? (
          <Pressable
            onPress={() => void handleSwitchInterface()}
            disabled={isSwitchingInterface}
            accessibilityRole="button"
            accessibilityLabel="Switch live capture NIC interface"
            style={{
              borderColor: "#FFFFFF",
              backgroundColor: "#FFFFFF",
              borderRadius: 4,
              opacity: isSwitchingInterface ? 0.55 : 1,
            }}
            className="border px-3 py-1"
          >
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#050505" }}>
              {isSwitchingInterface ? "Switching..." : "Switch Live NIC"}
            </Text>
          </Pressable>
        ) : null}
      </View>

      {!isReadOnly && (sysProfile?.available_interfaces?.length ?? 0) > 0 ? (
        <View className="flex-row flex-wrap items-center gap-1.5">
          {sysProfile?.available_interfaces?.slice(0, 8).map((iface) => {
            const currentCap = sysProfile.capture_interface.startsWith("auto/all")
              ? "all"
              : sysProfile.capture_interface;
            const activeSelection = (selectedInterface || currentCap) === iface.name;
            return (
              <Pressable
                key={iface.name}
                onPress={() => setSelectedInterface(iface.name)}
                accessibilityRole="button"
                className="border px-2.5 py-1"
                style={{
                  borderRadius: 4,
                  backgroundColor: activeSelection
                    ? "rgba(255, 255, 255, 0.14)"
                    : SOC_COLORS.bgNested,
                  borderColor: activeSelection ? "#FFFFFF" : SOC_COLORS.borderSubtle,
                }}
              >
                <Text
                  className="font-mono text-[11px] font-semibold"
                  style={{ color: activeSelection ? "#FFFFFF" : "#B3B3B3" }}
                >
                  {iface.name === "all"
                    ? "All Active (Wi-Fi + Ethernet + Hotspot)"
                    : `${iface.name}${iface.ip ? ` (${iface.ip})` : ""}`}
                </Text>
              </Pressable>
            );
          })}
        </View>
      ) : null}

      {interfaceMessage ? (
        <Text className="font-mono text-[11px]" style={{ color: "#F3D9A4" }}>
          {interfaceMessage}
        </Text>
      ) : null}
    </View>
  );
}
