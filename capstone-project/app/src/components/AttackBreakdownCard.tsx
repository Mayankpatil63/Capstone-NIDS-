import React, { useMemo, useState } from "react";
import { Pressable, Text, View, useWindowDimensions } from "react-native";
import {
  ChevronRight,
  Flame,
  KeyRound,
  Radar,
  Scan,
  ShieldAlert,
  UserCog,
} from "lucide-react-native";
import type { ComponentType } from "react";
import { CountUpText } from "@/components/CountUpText";
import { getSeverityVisual } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { AlertItem, TrafficStat } from "@/types/nids";

interface AttackBreakdownCardProps {
  alerts: AlertItem[];
  stats: TrafficStat | null;
  onSelectAlert: (alert: AlertItem) => void;
  replayKey?: number;
}

interface FamilyVisual {
  label: string;
  color: string;
  barBg: string;
  icon: ComponentType<{ size?: number; color?: string }>;
}

const FAMILY_META: Record<string, FamilyVisual> = {
  DoS: {
    label: "DoS / Flood",
    color: "#FCA5A5",
    barBg: "#EF4444",
    icon: Flame,
  },
  Probe: {
    label: "Probe / Scan",
    color: "#F3D9A4",
    barBg: "#E6C280",
    icon: Scan,
  },
  R2L: {
    label: "R2L Intrusion",
    color: "#FFFFFF",
    barBg: "#FFFFFF",
    icon: KeyRound,
  },
  U2R: {
    label: "U2R Escalation",
    color: "#FCA5A5",
    barBg: "#EF4444",
    icon: UserCog,
  },
  Anomaly: {
    label: "Zero-Day Anomaly",
    color: "#E5E5E5",
    barBg: "#A3A3A3",
    icon: ShieldAlert,
  },
};

export function AttackBreakdownCard({
  alerts,
  stats,
  onSelectAlert,
  replayKey = 0,
}: AttackBreakdownCardProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 900;
  const [selectedFamily, setSelectedFamily] = useState<string | null>(null);

  const familyRows = useMemo(() => {
    const counts: Record<string, number> = {
      ...(stats?.family_counts ?? {}),
    };

    if (Object.keys(counts).length === 0 && alerts.length > 0) {
      for (const a of alerts) {
        const fam = a.attack_family || "Anomaly";
        if (fam !== "Normal") {
          counts[fam] = (counts[fam] ?? 0) + 1;
        }
      }
    }

    const entries = Object.entries(counts)
      .filter(([fam, cnt]) => fam !== "Normal" && cnt > 0)
      .sort((a, b) => b[1] - a[1]);

    const total = entries.reduce((acc, [, cnt]) => acc + cnt, 0);
    return entries.map(([family, count]) => ({
      family,
      count,
      pct: total > 0 ? Math.round((count / total) * 100) : 0,
      meta: FAMILY_META[family] ?? FAMILY_META.Anomaly,
    }));
  }, [alerts, stats?.family_counts]);

  const latestByFamily = useMemo(() => {
    const map = new Map<string, AlertItem>();
    for (const a of alerts) {
      const fam = a.attack_family || "Anomaly";
      if (!map.has(fam)) {
        map.set(fam, a);
      }
    }
    return map;
  }, [alerts]);

  const topSources = useMemo(() => {
    const byIp = new Map<
      string,
      {
        ip: string;
        count: number;
        latestAlert: AlertItem;
        topFamily: string;
      }
    >();

    for (const alert of alerts) {
      const existing = byIp.get(alert.src_ip);
      if (!existing) {
        byIp.set(alert.src_ip, {
          ip: alert.src_ip,
          count: 1,
          latestAlert: alert,
          topFamily: alert.attack_family,
        });
      } else {
        existing.count += 1;
      }
    }

    return Array.from(byIp.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
  }, [alerts]);

  const selectedFamilyAlert = selectedFamily
    ? latestByFamily.get(selectedFamily) ?? null
    : null;

  return (
    <View className={isWide ? "flex-row gap-3" : "gap-3"}>
      {/* Interactive Attack Family Breakdown */}
      <View
        style={SURFACE_CARD_STYLE}
        className={`soc-glass ${isWide ? "flex-1" : "w-full"} border p-4`}
      >
        <View className="mb-3 flex-row items-center justify-between">
          <View className="flex-row items-center gap-2">
            <ShieldAlert size={16} color="#FFFFFF" />
            <Text className="font-display text-[15px] font-bold text-white">
              Attack Family Breakdown
            </Text>
          </View>
          <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
            Tap family to inspect
          </Text>
        </View>

        {familyRows.length === 0 ? (
          <View
            style={SURFACE_NESTED_STYLE}
            className="border border-dashed px-4 py-6"
          >
            <Text className="text-center text-[12px] leading-5" style={{ color: "#8A8A8A" }}>
              No attack families detected yet. DoS, Probe, R2L, and U2R
              classifications will populate as live traffic is analyzed.
            </Text>
          </View>
        ) : (
          <View className="gap-2">
            {familyRows.map(({ family, count, pct, meta }) => {
              const Icon = meta.icon;
              const isSelected = selectedFamily === family;
              const matched = latestByFamily.get(family);
              return (
                <Pressable
                  key={family}
                  onPress={() =>
                    setSelectedFamily(isSelected ? null : family)
                  }
                  accessibilityRole="button"
                  accessibilityState={{ selected: isSelected }}
                  accessibilityLabel={`Inspect ${meta.label} family alerts (${count})`}
                  className="gap-2 border p-3"
                  style={{
                    borderRadius: 4,
                    backgroundColor: isSelected
                      ? SOC_COLORS.bgSurfaceHover
                      : SOC_COLORS.bgNested,
                    borderColor: isSelected ? meta.barBg : SOC_COLORS.borderSubtle,
                  }}
                >
                  <View className="flex-row items-center justify-between">
                    <View className="flex-row items-center gap-2">
                      <Icon size={14} color={meta.color} />
                      <Text
                        className="text-[12px] font-bold"
                        style={{ color: meta.color }}
                      >
                        {meta.label}
                      </Text>
                    </View>
                    <CountUpText
                      value={count}
                      format={(n) => `${Math.round(n)} (${pct}%)`}
                      durationMs={950}
                      delayMs={140}
                      replayKey={replayKey}
                      className="font-mono text-[12px] font-bold text-white"
                      style={{ fontVariant: ["tabular-nums"] }}
                    />
                  </View>
                  <View
                    className="h-1.5 w-full overflow-hidden"
                    style={{ backgroundColor: "rgba(255,255,255,0.08)", borderRadius: 2 }}
                  >
                    <View
                      className="h-full"
                      style={{
                        width: `${Math.max(6, pct)}%`,
                        backgroundColor: meta.barBg,
                      }}
                    />
                  </View>
                  {isSelected && matched ? (
                    <View
                      className="mt-1 flex-row items-center justify-between pt-2"
                      style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
                    >
                      <Text className="font-mono text-[11px]" style={{ color: "#E5E5E5" }}>
                        Latest: {matched.src_ip}:{matched.src_port} → :{matched.dst_port}
                      </Text>
                      <Pressable
                        onPress={() => onSelectAlert(matched)}
                        accessibilityRole="button"
                        accessibilityLabel={`Open latest ${meta.label} alert details`}
                        style={{
                          borderColor: "#FFFFFF",
                          backgroundColor: "#FFFFFF",
                          borderRadius: 4,
                        }}
                        className="min-h-[26px] flex-row items-center gap-1 border px-2.5 py-0.5"
                      >
                        <Text className="font-mono text-[10px] font-bold" style={{ color: "#050505" }}>
                          Inspect
                        </Text>
                        <ChevronRight size={12} color="#050505" />
                      </Pressable>
                    </View>
                  ) : null}
                </Pressable>
              );
            })}

            {selectedFamily && !selectedFamilyAlert ? (
              <Text className="text-[11px]" style={{ color: "#8A8A8A" }}>
                Historical counts recorded for {selectedFamily}; newer live frames will appear here.
              </Text>
            ) : null}
          </View>
        )}
      </View>

      {/* Top Flagged Source IPs */}
      <View
        style={SURFACE_CARD_STYLE}
        className={`soc-glass ${isWide ? "flex-1" : "w-full"} border p-4`}
      >
        <View className="mb-3 flex-row items-center justify-between">
          <View className="flex-row items-center gap-2">
            <Radar size={16} color="#E6C280" />
            <Text className="font-display text-[15px] font-bold text-white">
              Top Flagged Source IPs
            </Text>
          </View>
          <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
            Tap host to inspect
          </Text>
        </View>

        {topSources.length === 0 ? (
          <View
            style={SURFACE_NESTED_STYLE}
            className="border border-dashed px-4 py-6"
          >
            <Text className="text-center text-[12px] leading-5" style={{ color: "#8A8A8A" }}>
              No suspicious source hosts observed in the current buffer.
            </Text>
          </View>
        ) : (
          <View className="gap-2">
            {topSources.map((host) => {
              const sev = getSeverityVisual(host.latestAlert.severity);
              const SevIcon = sev.icon;
              return (
                <Pressable
                  key={host.ip}
                  onPress={() => onSelectAlert(host.latestAlert)}
                  accessibilityRole="button"
                  accessibilityLabel={`Inspect latest alert from ${host.ip}`}
                  style={SURFACE_NESTED_STYLE}
                  className="min-h-[42px] flex-row items-center justify-between border px-3.5 py-2"
                >
                  <View className="min-w-0 flex-1 flex-row items-center gap-2.5 pr-2">
                    <SevIcon size={14} color={sev.text} />
                    <Text
                      className="font-mono text-[12px] font-bold text-white"
                      numberOfLines={1}
                    >
                      {host.ip}
                    </Text>
                    <View
                      className="border px-2 py-0.5"
                      style={{
                        borderRadius: 4,
                        backgroundColor: sev.bg,
                        borderColor: sev.border,
                      }}
                    >
                      <Text
                        className="font-mono text-[10px] font-bold"
                        style={{ color: sev.text }}
                      >
                        {host.topFamily}
                      </Text>
                    </View>
                  </View>

                  <Text
                    className="font-mono text-[12px] font-bold"
                    style={{ color: "#E6C280", fontVariant: ["tabular-nums"] }}
                  >
                    {host.count} hits
                  </Text>
                </Pressable>
              );
            })}
          </View>
        )}
      </View>
    </View>
  );
}
