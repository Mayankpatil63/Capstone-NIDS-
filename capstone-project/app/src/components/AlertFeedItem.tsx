import React from "react";
import { Platform, Pressable, Text, View } from "react-native";
import { ChevronRight, Clock, Shield } from "lucide-react-native";
import { formatPercent, formatTimestamp } from "@/lib/format";
import { getSeverityVisual } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { AlertItem } from "@/types/nids";

interface AlertFeedItemProps {
  alert: AlertItem;
  onPress: (alert: AlertItem) => void;
}

export const AlertFeedItem = React.memo(function AlertFeedItem({
  alert,
  onPress,
}: AlertFeedItemProps) {
  const visual = getSeverityVisual(alert.severity);
  const SeverityIcon = visual.icon;
  const isRuleConfirmed =
    alert.detection_source === "rule_confirmed" || Boolean(alert.rule_triggered);

  return (
    <Pressable
      onPress={() => onPress(alert)}
      accessibilityRole="button"
      accessibilityLabel={`${visual.label} alert from ${alert.src_ip}:${alert.src_port} to ${alert.dst_ip}:${alert.dst_port}, ${alert.attack_family}, confidence ${formatPercent(alert.ml_confidence)}`}
      style={{
        ...SURFACE_CARD_STYLE,
        borderLeftWidth: 3,
        borderLeftColor: visual.accent,
      }}
      className={
        Platform.OS === "web"
          ? "soc-glass soc-interactive-card mb-2.5 min-h-[72px] border p-4"
          : "mb-2.5 min-h-[72px] border p-4"
      }
    >
      {/* Top Row: Severity Badge, Timestamp, Confidence */}
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2.5">
          <View
            className="flex-row items-center gap-1.5 border px-2 py-0.5"
            style={{
              borderRadius: 4,
              backgroundColor: visual.bg,
              borderColor: visual.border,
            }}
          >
            <SeverityIcon size={12} color={visual.text} />
            <Text
              className="font-mono text-[10px] font-bold tracking-wide"
              style={{ color: visual.text }}
            >
              {visual.label}
            </Text>
          </View>

          <View
            className="border px-2 py-0.5"
            style={{
              borderRadius: 4,
              backgroundColor: isRuleConfirmed
                ? "rgba(230, 194, 128, 0.14)"
                : "rgba(255, 255, 255, 0.05)",
              borderColor: isRuleConfirmed
                ? "rgba(230, 194, 128, 0.45)"
                : "rgba(255, 255, 255, 0.14)",
            }}
          >
            <Text
              className="font-mono text-[9px] font-bold uppercase"
              style={{
                color: isRuleConfirmed ? "#F3D9A4" : "#A3A3A3",
                letterSpacing: 0.6,
              }}
            >
              {isRuleConfirmed ? "RULE CONFIRMED" : "ML SUSPICION"}
            </Text>
          </View>

          <View className="flex-row items-center gap-1.5">
            <Clock size={12} color="#8A8A8A" />
            <Text
              className="font-mono text-[11px] font-medium"
              style={{ color: "#B3B3B3", fontVariant: ["tabular-nums"] }}
            >
              {formatTimestamp(alert.timestamp)}
            </Text>
          </View>
        </View>

        <View className="flex-row items-center gap-2">
          <View
            style={SURFACE_NESTED_STYLE}
            className="border px-2.5 py-0.5"
          >
            <Text
              className="font-mono text-[11px] font-bold text-white"
              style={{ fontVariant: ["tabular-nums"] }}
            >
              {formatPercent(alert.ml_confidence)}
            </Text>
          </View>
          <ChevronRight size={15} color="#8A8A8A" />
        </View>
      </View>

      {/* Middle Row: 5-tuple endpoint flow & protocol/service */}
      <View className="mt-2.5 flex-row flex-wrap items-center justify-between gap-2">
        <Text
          className="font-mono text-[13px] font-semibold text-white"
          style={{ fontVariant: ["tabular-nums"] }}
        >
          {alert.src_ip}:{alert.src_port}{" "}
          <Text style={{ color: "#E6C280" }}>→</Text> {alert.dst_ip}:
          {alert.dst_port}
        </Text>

        <View
          style={{
            borderColor: "rgba(255, 255, 255, 0.14)",
            backgroundColor: "rgba(255, 255, 255, 0.05)",
            borderRadius: 4,
          }}
          className="border px-2 py-0.5"
        >
          <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#E5E5E5" }}>
            {alert.protocol} / {alert.service || "unknown"}
          </Text>
        </View>
      </View>

      {/* Bottom Row: Attack family, ML prediction, rule triggered */}
      <View className="mt-2.5 flex-row flex-wrap items-center gap-1.5">
        <View
          style={{
            backgroundColor: SOC_COLORS.bgNested,
            borderColor: SOC_COLORS.borderSubtle,
            borderRadius: 4,
          }}
          className="border px-2 py-0.5"
        >
          <Text className="font-mono text-[10px] font-semibold" style={{ color: "#E5E5E5" }}>
            {alert.attack_family}
          </Text>
        </View>

        <View
          style={{
            backgroundColor: SOC_COLORS.bgNested,
            borderColor: SOC_COLORS.borderSubtle,
            borderRadius: 4,
          }}
          className="border px-2 py-0.5"
        >
          <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
            ML: {alert.ml_prediction}
          </Text>
        </View>

        {alert.rule_triggered ? (
          <View
            style={{
              borderColor: "rgba(230, 194, 128, 0.48)",
              backgroundColor: "rgba(230, 194, 128, 0.12)",
              borderRadius: 4,
            }}
            className="flex-row items-center gap-1 border px-2 py-0.5"
          >
            <Shield size={11} color="#F3D9A4" />
            <Text className="font-mono text-[10px] font-bold" style={{ color: "#F3D9A4" }}>
              {alert.rule_triggered}
            </Text>
          </View>
        ) : null}

        {alert.sensor_id ? (
          <View
            style={{
              borderColor: "rgba(255, 255, 255, 0.16)",
              backgroundColor: "rgba(255, 255, 255, 0.05)",
              borderRadius: 4,
            }}
            className="border px-2 py-0.5"
          >
            <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
              Sensor: {alert.sensor_id}
            </Text>
          </View>
        ) : null}

        {alert.mitre_technique_id ? (
          <View
            style={{
              borderColor: "rgba(230, 194, 128, 0.36)",
              backgroundColor: "rgba(230, 194, 128, 0.08)",
              borderRadius: 4,
            }}
            className="border px-2 py-0.5"
          >
            <Text className="font-mono text-[10px] font-bold" style={{ color: "#E6C280" }}>
              MITRE {alert.mitre_technique_id}
            </Text>
          </View>
        ) : null}

        {alert.process_name ? (
          <View
            style={{
              borderColor: "rgba(255, 255, 255, 0.18)",
              backgroundColor: "rgba(255, 255, 255, 0.06)",
              borderRadius: 4,
            }}
            className="border px-2 py-0.5"
          >
            <Text className="font-mono text-[10px] font-semibold text-white">
              {alert.process_name}
              {alert.process_pid ? ` (PID ${alert.process_pid})` : ""}
            </Text>
          </View>
        ) : null}

        {alert.reputation_label &&
        alert.reputation_label !== "unknown" &&
        alert.reputation_label !== "internal" ? (
          <View
            className="border px-2 py-0.5"
            style={{
              borderRadius: 4,
              backgroundColor:
                alert.reputation_label === "malicious"
                  ? "rgba(239, 68, 68, 0.14)"
                  : "rgba(230, 194, 128, 0.12)",
              borderColor:
                alert.reputation_label === "malicious"
                  ? "rgba(239, 68, 68, 0.48)"
                  : "rgba(230, 194, 128, 0.42)",
            }}
          >
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{
                color:
                  alert.reputation_label === "malicious" ? "#FCA5A5" : "#F3D9A4",
              }}
            >
              {alert.reputation_provider || alert.reputation_label}
            </Text>
          </View>
        ) : null}
      </View>
    </Pressable>
  );
});
