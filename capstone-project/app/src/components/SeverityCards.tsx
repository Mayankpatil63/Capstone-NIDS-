import React, { useEffect, useRef, useState } from "react";
import { Animated, Easing, Platform, Pressable, Text, View, useWindowDimensions } from "react-native";
import {
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronUp,
  Network,
  Radar,
  ShieldCheck,
  ShieldExclamationPoint,
} from "lucide-react-native";
import { CountUpText } from "@/components/CountUpText";
import { formatBytesPerSec, formatCompactNumber, formatPercent } from "@/lib/format";
import { SEVERITY_CONFIG, SEVERITY_ORDER } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE } from "@/lib/theme";
import type { Severity, TrafficStat } from "@/types/nids";

interface SeverityCardsProps {
  stats: TrafficStat | null;
  activeFilter?: "ALL" | Severity;
  onFilterSeverity?: (severity: "ALL" | Severity) => void;
  onInspectFlagged?: () => void;
  replayKey?: number;
}

/**
 * 4-column bento KPI ribbon.
 * Cell 1 (Traffic Checked) is rendered as the stark white inverted focal hero card
 * (.soc-hero-inverted) with #050505 ink. When activeThreats > 0, Cell 2 runs a
 * smooth 950ms breathing pulse scale (1 -> 1.5) and opacity animation.
 */
export function SeverityCards({
  stats,
  activeFilter = "ALL",
  onFilterSeverity,
  onInspectFlagged,
  replayKey = 0,
}: SeverityCardsProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 900;
  const [expandedCard, setExpandedCard] = useState<string | null>(null);

  const totalPackets = stats?.total_packets ?? 0;
  const activeThreats = stats?.active_threats ?? 0;
  const flaggedIps = stats?.flagged_ips ?? 0;
  const avgConfidence = stats?.avg_model_confidence ?? 0;
  const severityCounts: Record<Severity, number> = stats?.severity_counts ?? {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  const totalSeverityAlerts = SEVERITY_ORDER.reduce(
    (sum, s) => sum + (severityCounts[s] ?? 0),
    0
  );

  const hasThreats = activeThreats > 0;
  const pulseScale = useRef(new Animated.Value(1)).current;
  const pulseOpacity = useRef(new Animated.Value(0.9)).current;

  useEffect(() => {
    if (!hasThreats) {
      pulseScale.setValue(1);
      pulseOpacity.setValue(0.9);
      return;
    }

    const anim = Animated.loop(
      Animated.parallel([
        Animated.sequence([
          Animated.timing(pulseScale, {
            toValue: 1.5,
            duration: 950,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
          Animated.timing(pulseScale, {
            toValue: 1,
            duration: 950,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
        ]),
        Animated.sequence([
          Animated.timing(pulseOpacity, {
            toValue: 0.22,
            duration: 950,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
          Animated.timing(pulseOpacity, {
            toValue: 0.9,
            duration: 950,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
        ]),
      ])
    );
    anim.start();
    return () => anim.stop();
  }, [hasThreats, pulseOpacity, pulseScale]);

  const pulseStyle = {
    transform: [{ scale: pulseScale }],
    opacity: pulseOpacity,
  };

  const toggleCard = (id: string) => {
    setExpandedCard((prev) => (prev === id ? null : id));
  };

  const isCriticalFiltered = activeFilter === "CRITICAL";

  return (
    <View className="gap-3">
      {/* 4-column bento KPI row (4-col >= 900px, 2x2 grid on mobile) */}
      <View
        style={{
          flexDirection: "row",
          flexWrap: isWide ? "nowrap" : "wrap",
          gap: 12,
        }}
      >
        {/* Cell 1: Traffic Checked — Stark White Inverted Hero Card */}
        <Pressable
          onPress={() => toggleCard("packets")}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "packets" }}
          accessibilityLabel={`Traffic checked: ${totalPackets}. Tap to toggle rate breakdown.`}
          className={
            Platform.OS === "web"
              ? "soc-hero-inverted soc-interactive-card p-4"
              : "p-4"
          }
          style={{
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48.4%",
            backgroundColor: "#FFFFFF",
            borderWidth: 1,
            borderColor: "#FFFFFF",
            borderRadius: 4,
            justifyContent: "space-between",
            minHeight: 118,
          }}
        >
          <View className="flex-row items-center justify-between">
            <Text
              className="text-[11px] font-bold uppercase"
              style={{ color: "#050505", letterSpacing: 1.1, opacity: 0.72 }}
            >
              Traffic Checked
            </Text>
            <Network size={15} color="#050505" />
          </View>
          <CountUpText
            value={totalPackets}
            format={formatCompactNumber}
            durationMs={1250}
            delayMs={60}
            replayKey={replayKey}
            className="font-mono mt-2 text-[32px] font-bold leading-tight"
            style={{ color: "#050505", fontVariant: ["tabular-nums"] }}
          />
          <View className="mt-1.5 flex-row items-center justify-between">
            <CountUpText
              value={stats?.packets_per_sec ?? 0}
              format={(n) => `${Math.round(n)} pkt/s`}
              durationMs={950}
              delayMs={120}
              replayKey={replayKey}
              className="font-mono text-[11px] font-semibold"
              style={{ color: "#050505", opacity: 0.76 }}
            />
            {expandedCard === "packets" ? (
              <ChevronUp size={14} color="#050505" />
            ) : (
              <ChevronDown size={14} color="#050505" />
            )}
          </View>
          {expandedCard === "packets" ? (
            <View
              className="mt-2.5 pt-2"
              style={{ borderTopWidth: 1, borderTopColor: "rgba(5,5,5,0.14)" }}
            >
              <Text className="font-mono text-[11px] font-semibold" style={{ color: "#050505" }}>
                {formatBytesPerSec(stats?.bytes_per_sec ?? 0)}
              </Text>
              <Text className="mt-0.5 font-mono text-[10px]" style={{ color: "rgba(5,5,5,0.68)" }}>
                Mode: {(stats?.capture_mode ?? "idle").toUpperCase()}
              </Text>
            </View>
          ) : null}
        </Pressable>

        {/* Cell 2: Active Threats */}
        <Pressable
          onPress={() => {
            if (onFilterSeverity) {
              onFilterSeverity(isCriticalFiltered ? "ALL" : "CRITICAL");
            } else {
              toggleCard("threats");
            }
          }}
          accessibilityRole="button"
          accessibilityState={{ selected: isCriticalFiltered }}
          accessibilityLabel={`Active threats detected: ${activeThreats}. Tap to filter critical alerts.`}
          className={
            Platform.OS === "web"
              ? "soc-glass soc-interactive-card border p-4"
              : "border p-4"
          }
          style={{
            ...SURFACE_CARD_STYLE,
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48.4%",
            minHeight: 118,
            justifyContent: "space-between",
            borderColor: isCriticalFiltered
              ? "#EF4444"
              : hasThreats
                ? "rgba(239, 68, 68, 0.42)"
                : SOC_COLORS.borderSubtle,
            borderTopColor: hasThreats ? "#EF4444" : SOC_COLORS.borderSpecularTop,
          }}
        >
          <View className="flex-row items-center justify-between">
            <View className="flex-row items-center gap-2">
              <Text
                className="text-[11px] font-semibold uppercase"
                style={{ color: "#B3B3B3", letterSpacing: 1.1 }}
              >
                Active Threats
              </Text>
              <View className="relative h-2.5 w-2.5 items-center justify-center">
                {hasThreats ? (
                  <Animated.View
                    style={[
                      pulseStyle,
                      {
                        position: "absolute",
                        width: 10,
                        height: 10,
                        borderRadius: 5,
                        backgroundColor: "#EF4444",
                      },
                    ]}
                  />
                ) : null}
                <View
                  style={{
                    width: 7,
                    height: 7,
                    borderRadius: 999,
                    backgroundColor: hasThreats ? "#EF4444" : "#E6C280",
                  }}
                />
              </View>
            </View>
            {hasThreats ? (
              <ShieldExclamationPoint size={15} color="#FCA5A5" />
            ) : (
              <ShieldCheck size={15} color="#E6C280" />
            )}
          </View>
          <CountUpText
            value={activeThreats}
            format={formatCompactNumber}
            durationMs={1200}
            delayMs={140}
            replayKey={replayKey}
            className="font-mono mt-2 text-[32px] font-bold leading-tight"
            style={{
              color: hasThreats ? "#FCA5A5" : "#FFFFFF",
              fontVariant: ["tabular-nums"],
            }}
          />
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text
              className="font-mono text-[11px] font-semibold"
              style={{ color: hasThreats ? "#EF4444" : "#E6C280" }}
            >
              {hasThreats ? "ALERTING" : "NOMINAL"}
            </Text>
            <Text
              className="font-mono text-[10px] uppercase"
              style={{ color: "#8A8A8A" }}
            >
              {isCriticalFiltered ? "Filtered" : "Tap Filter"}
            </Text>
          </View>
        </Pressable>

        {/* Cell 3: Flagged Hosts */}
        <Pressable
          onPress={() => {
            if (onInspectFlagged && flaggedIps > 0) {
              onInspectFlagged();
            } else {
              toggleCard("flagged");
            }
          }}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "flagged" }}
          accessibilityLabel={`Flagged source IPs: ${flaggedIps}. Tap to inspect top host or details.`}
          className={
            Platform.OS === "web"
              ? "soc-glass soc-interactive-card border p-4"
              : "border p-4"
          }
          style={{
            ...SURFACE_CARD_STYLE,
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48.4%",
            minHeight: 118,
            justifyContent: "space-between",
          }}
        >
          <View className="flex-row items-center justify-between">
            <Text
              className="text-[11px] font-semibold uppercase"
              style={{ color: "#B3B3B3", letterSpacing: 1.1 }}
            >
              Flagged Hosts
            </Text>
            <Radar size={15} color="#E6C280" />
          </View>
          <CountUpText
            value={flaggedIps}
            format={formatCompactNumber}
            durationMs={1150}
            delayMs={220}
            replayKey={replayKey}
            className="font-mono mt-2 text-[32px] font-bold leading-tight"
            style={{ color: "#FFFFFF", fontVariant: ["tabular-nums"] }}
          />
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="text-[11px]" style={{ color: "#8A8A8A" }}>
              Distinct IPs
            </Text>
            <Text
              className="font-mono text-[10px] font-semibold uppercase"
              style={{ color: flaggedIps > 0 ? "#E6C280" : "#8A8A8A" }}
            >
              {flaggedIps > 0 ? "Inspect" : "Info"}
            </Text>
          </View>
          {expandedCard === "flagged" ? (
            <View
              className="mt-2.5 pt-2"
              style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
            >
              <Text className="text-[11px] leading-4" style={{ color: "#B3B3B3" }}>
                Unique offending IPs deduplicated over 2.5s cooldown windows.
              </Text>
            </View>
          ) : null}
        </Pressable>

        {/* Cell 4: Ensemble Confidence */}
        <Pressable
          onPress={() => toggleCard("confidence")}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "confidence" }}
          accessibilityLabel={`Average ML model confidence: ${formatPercent(avgConfidence)}. Tap for ensemble details.`}
          className={
            Platform.OS === "web"
              ? "soc-glass soc-interactive-card border p-4"
              : "border p-4"
          }
          style={{
            ...SURFACE_CARD_STYLE,
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48.4%",
            minHeight: 118,
            justifyContent: "space-between",
          }}
        >
          <View className="flex-row items-center justify-between">
            <Text
              className="text-[11px] font-semibold uppercase"
              style={{ color: "#B3B3B3", letterSpacing: 1.1 }}
            >
              Ensemble Score
            </Text>
            <BrainCircuit size={15} color="#FFFFFF" />
          </View>
          <CountUpText
            value={avgConfidence}
            format={formatPercent}
            durationMs={1300}
            delayMs={300}
            replayKey={replayKey}
            className="font-mono mt-2 text-[32px] font-bold leading-tight"
            style={{ color: "#FFFFFF", fontVariant: ["tabular-nums"] }}
          />
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="font-mono text-[11px]" style={{ color: "#E6C280" }}>
              RF + 1D-CNN
            </Text>
            {expandedCard === "confidence" ? (
              <ChevronUp size={14} color="#FFFFFF" />
            ) : (
              <ChevronDown size={14} color="#8A8A8A" />
            )}
          </View>
          {expandedCard === "confidence" ? (
            <View
              className="mt-2.5 pt-2"
              style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
            >
              <Text className="font-mono text-[11px]" style={{ color: "#E5E5E5" }}>
                0.4 × RF + 0.6 × 1D-CNN
              </Text>
              <Text className="mt-0.5 font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                IsoForest outlier gate active
              </Text>
            </View>
          ) : null}
        </Pressable>
      </View>

      {/* Proportional Severity Spectrum Bar + Interactive Filter Strip */}
      <View
        style={SURFACE_CARD_STYLE}
        className="soc-glass border px-4 py-3"
      >
        {totalSeverityAlerts > 0 ? (
          <View
            className="mb-2.5 h-1.5 w-full flex-row overflow-hidden"
            style={{ backgroundColor: "rgba(255,255,255,0.08)", borderRadius: 2 }}
          >
            {SEVERITY_ORDER.map((sev) => {
              const cnt = severityCounts[sev] ?? 0;
              if (cnt <= 0) return null;
              return (
                <View
                  key={sev}
                  style={{
                    flex: cnt,
                    backgroundColor: SEVERITY_CONFIG[sev].accent,
                  }}
                />
              );
            })}
          </View>
        ) : null}

        <View className="flex-row flex-wrap items-center gap-2">
          <Text
            className="mr-1 font-mono text-[10px] font-bold uppercase"
            style={{ color: "#8A8A8A", letterSpacing: 1.2 }}
          >
            Severity
          </Text>
          {SEVERITY_ORDER.map((sev) => {
            const visual = SEVERITY_CONFIG[sev];
            const Icon = visual.icon;
            const count = severityCounts[sev] ?? 0;
            const isSelected = activeFilter === sev;

            return (
              <Pressable
                key={sev}
                onPress={() => onFilterSeverity?.(isSelected ? "ALL" : sev)}
                accessibilityRole="button"
                accessibilityState={{ selected: isSelected }}
                accessibilityLabel={`Filter by ${visual.label} severity (${count} alerts)`}
                className="min-h-[32px] flex-row items-center gap-1.5 border px-3 py-1"
                style={{
                  borderRadius: 4,
                  backgroundColor: isSelected ? visual.bg : "rgba(18, 18, 18, 0.82)",
                  borderColor: isSelected ? visual.accent : SOC_COLORS.borderSubtle,
                }}
              >
                {isSelected ? (
                  <Check size={12} color={visual.text} />
                ) : (
                  <Icon size={12} color={visual.text} />
                )}
                <Text
                  className="font-mono text-[11px] font-bold tracking-wide"
                  style={{ color: visual.text }}
                >
                  {visual.label}
                </Text>
                <CountUpText
                  value={count}
                  format={(n) => String(Math.round(n))}
                  durationMs={950}
                  delayMs={260}
                  replayKey={replayKey}
                  className="font-mono text-[11px] font-bold"
                  style={{ color: "#FFFFFF", fontVariant: ["tabular-nums"] }}
                />
              </Pressable>
            );
          })}

          {activeFilter !== "ALL" && onFilterSeverity ? (
            <Pressable
              onPress={() => onFilterSeverity("ALL")}
              accessibilityRole="button"
              accessibilityLabel="Reset severity filter"
              style={{
                borderColor: "rgba(255, 255, 255, 0.28)",
                backgroundColor: "rgba(255, 255, 255, 0.08)",
                borderRadius: 4,
              }}
              className="ml-auto min-h-[32px] justify-center border px-3 py-1"
            >
              <Text className="font-mono text-[11px] font-bold text-white">
                Clear Filter
              </Text>
            </Pressable>
          ) : null}
        </View>
      </View>
    </View>
  );
}
