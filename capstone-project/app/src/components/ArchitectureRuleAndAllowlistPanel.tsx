import React, { useState } from "react";
import { Pressable, Text, TextInput, View, useWindowDimensions } from "react-native";
import { useQuery } from "@tanstack/react-query";
import { Plus, ShieldOff, Trash2 } from "lucide-react-native";
import { WebhookAlertPanel } from "@/components/WebhookAlertPanel";
import {
  createAllowlistRule,
  deleteAllowlistRule,
  exportCalibrationDataset,
  fetchAllowlistRules,
  fetchCalibrationSummary,
  fetchModelDrift,
  triggerModelRetrain,
} from "@/lib/api";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { AttackFamily } from "@/types/nids";

interface ArchitectureRuleAndAllowlistPanelProps {
  isFocused: boolean;
  isReadOnly: boolean;
  onRequestLogin: () => void;
}

const FAMILY_OPTIONS: (AttackFamily | "ANY")[] = [
  "ANY",
  "DoS",
  "Probe",
  "R2L",
  "U2R",
  "Anomaly",
];

export default function ArchitectureRuleAndAllowlistPanel({
  isFocused,
  isReadOnly,
  onRequestLogin,
}: ArchitectureRuleAndAllowlistPanelProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 920;

  const [srcIp, setSrcIp] = useState("");
  const [dstPort, setDstPort] = useState("");
  const [attackFamily, setAttackFamily] = useState<AttackFamily | "ANY">("ANY");
  const [reason, setReason] = useState("Trusted internal scanner");
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const allowlistQuery = useQuery({
    queryKey: ["allowlist-rules"],
    queryFn: fetchAllowlistRules,
    refetchInterval: 15000,
    enabled: isFocused,
  });

  const calibrationQuery = useQuery({
    queryKey: ["fp-calibration-summary"],
    queryFn: fetchCalibrationSummary,
    refetchInterval: 15000,
    enabled: isFocused,
  });

  const driftQuery = useQuery({
    queryKey: ["model-drift-report"],
    queryFn: fetchModelDrift,
    refetchInterval: 15000,
    enabled: isFocused,
  });

  const handleCalibrateModel = async () => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    setIsSubmitting(true);
    setStatusMessage(null);
    try {
      const exp = await exportCalibrationDataset();
      await triggerModelRetrain(exp.filename, true);
      setStatusMessage(
        `Exported ${exp.rows} FALSE_POSITIVE row(s) to ${exp.filename} and started Fast Retrain.`
      );
      void calibrationQuery.refetch();
    } catch (err) {
      setStatusMessage(
        err instanceof Error ? err.message : "Calibration export/retrain failed."
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleAddRule = async () => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    const cleanIp = srcIp.trim();
    if (!cleanIp) {
      setStatusMessage("Enter a valid IPv4/IPv6 source address.");
      return;
    }
    let parsedPort: number | null = null;
    if (dstPort.trim()) {
      const n = Number(dstPort.trim());
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setStatusMessage("Destination port must be between 1 and 65535.");
        return;
      }
      parsedPort = n;
    }

    setIsSubmitting(true);
    setStatusMessage(null);
    try {
      await createAllowlistRule({
        src_ip: cleanIp,
        dst_port: parsedPort,
        attack_family: attackFamily === "ANY" ? null : attackFamily,
        reason: reason.trim() || "Trusted endpoint",
      });
      setSrcIp("");
      setDstPort("");
      setStatusMessage(`Added allowlist suppression for ${cleanIp}.`);
      void allowlistQuery.refetch();
    } catch (err) {
      setStatusMessage(
        err instanceof Error ? err.message : "Failed to create allowlist rule."
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDeleteRule = async (id: string) => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    setStatusMessage(null);
    try {
      await deleteAllowlistRule(id);
      setStatusMessage("Removed allowlist suppression rule.");
      void allowlistQuery.refetch();
    } catch (err) {
      setStatusMessage(
        err instanceof Error ? err.message : "Failed to delete allowlist rule."
      );
    }
  };

  const items = allowlistQuery.data?.items ?? [];

  return (
    <View style={SURFACE_CARD_STYLE} className="soc-glass border p-4">
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2">
          <ShieldOff size={16} color="#E6C280" />
          <Text className="font-display text-[15px] font-bold text-white">
            Allowlist False-Positive Suppression Manager
          </Text>
        </View>
        <Text className="font-mono text-[11px] font-bold" style={{ color: "#B3B3B3" }}>
          {items.length} active {items.length === 1 ? "rule" : "rules"}
        </Text>
      </View>

      <Text className="mt-1.5 text-[12px] leading-5" style={{ color: "#B3B3B3" }}>
        Suppress benign scanners, monitoring probes, or trusted internal hosts without
        disabling detection globally. Matching flows skip alert persistence.
      </Text>

      <View style={SURFACE_NESTED_STYLE} className="mt-3 gap-1.5 border p-3">
        <View className="flex-row flex-wrap items-center justify-between gap-2">
          <Text className="font-mono text-[11px] font-bold text-white">
            Model Health &amp; Drift · {driftQuery.data?.sample_count ?? 0} live flow(s) sampled
          </Text>
          <Text
            className="font-mono text-[10px] font-bold uppercase"
            style={{
              color:
                driftQuery.data?.status === "retrain_recommended"
                  ? "#FCA5A5"
                  : driftQuery.data?.status === "drifting"
                    ? "#F3D9A4"
                    : "#E6C280",
            }}
          >
            {(driftQuery.data?.status ?? "fresh").replace("_", " ")} (PSI{" "}
            {(driftQuery.data?.overall_psi ?? 0).toFixed(3)})
          </Text>
        </View>
        {(driftQuery.data?.top_drifted_features ?? []).length > 0 ? (
          <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
            Top shifted:{" "}
            {(driftQuery.data?.top_drifted_features ?? [])
              .slice(0, 3)
              .map((f) => `${f.feature} (${f.psi.toFixed(2)})`)
              .join(" · ")}
          </Text>
        ) : (
          <Text className="text-[11px]" style={{ color: "#8A8A8A" }}>
            Sampling live traffic against training baseline; drift alerts appear after 10+ flows.
          </Text>
        )}
      </View>

      <View style={SURFACE_NESTED_STYLE} className="mt-3 gap-2 border p-3.5">
        <View className="flex-row flex-wrap items-center justify-between gap-2">
          <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
            FP Calibration · {calibrationQuery.data?.false_positive_total ?? 0} marked false positive(s)
          </Text>
          <Pressable
            onPress={() => void handleCalibrateModel()}
            disabled={isSubmitting || (calibrationQuery.data?.false_positive_total ?? 0) === 0}
            accessibilityRole="button"
            style={{
              borderColor: "rgba(255, 255, 255, 0.24)",
              backgroundColor: "rgba(255, 255, 255, 0.08)",
              borderRadius: 4,
              opacity:
                isSubmitting || (calibrationQuery.data?.false_positive_total ?? 0) === 0
                  ? 0.45
                  : 1,
            }}
            className="border px-2.5 py-1"
          >
            <Text className="font-mono text-[11px] font-bold text-white">
              Calibrate Model from False Positives
            </Text>
          </Pressable>
        </View>
        {(calibrationQuery.data?.suggested_allowlist ?? []).length > 0 ? (
          <View className="gap-1.5">
            {(calibrationQuery.data?.suggested_allowlist ?? []).slice(0, 4).map((sug) => (
              <View
                key={`${sug.src_ip}-${sug.attack_family}-${sug.dst_port}`}
                style={{
                  borderColor: "rgba(255,255,255,0.10)",
                  backgroundColor: "#050505",
                  borderRadius: 4,
                }}
                className="flex-row flex-wrap items-center justify-between gap-2 border px-2.5 py-1.5"
              >
                <Text className="font-mono text-[11px]" style={{ color: "#E5E5E5" }}>
                  {sug.src_ip} · {sug.attack_family} · Port {sug.dst_port} ({sug.fp_count} FPs)
                </Text>
                <Pressable
                  onPress={async () => {
                    if (isReadOnly) {
                      onRequestLogin();
                      return;
                    }
                    try {
                      await createAllowlistRule({
                        src_ip: sug.src_ip,
                        dst_port: sug.dst_port,
                        attack_family: sug.attack_family,
                        reason: sug.reason,
                      });
                      setStatusMessage(`Accepted suggestion: allowlisted ${sug.src_ip}.`);
                      void allowlistQuery.refetch();
                      void calibrationQuery.refetch();
                    } catch (err) {
                      setStatusMessage(
                        err instanceof Error ? err.message : "Failed to accept suggestion."
                      );
                    }
                  }}
                  accessibilityRole="button"
                  style={{
                    borderColor: "rgba(230, 194, 128, 0.50)",
                    backgroundColor: "rgba(230, 194, 128, 0.14)",
                    borderRadius: 4,
                  }}
                  className="border px-2 py-0.5"
                >
                  <Text className="font-mono text-[10px] font-bold" style={{ color: "#F3D9A4" }}>
                    + Allowlist Suggestion
                  </Text>
                </Pressable>
              </View>
            ))}
          </View>
        ) : null}
      </View>

      <View style={SURFACE_NESTED_STYLE} className="mt-3 gap-2.5 border p-3.5">
        <View className={isWide ? "flex-row items-center gap-2.5" : "gap-2.5"}>
          <TextInput
            value={srcIp}
            onChangeText={setSrcIp}
            placeholder="Source IP (e.g. 192.168.1.50)"
            placeholderTextColor="#737373"
            editable={!isReadOnly}
            style={{
              borderColor: "rgba(255,255,255,0.14)",
              backgroundColor: "#050505",
              borderRadius: 4,
            }}
            className="flex-1 border px-3 py-2 font-mono text-[12px] text-white"
          />
          <TextInput
            value={dstPort}
            onChangeText={setDstPort}
            placeholder="Dst Port (optional)"
            placeholderTextColor="#737373"
            keyboardType="numeric"
            editable={!isReadOnly}
            style={{
              borderColor: "rgba(255,255,255,0.14)",
              backgroundColor: "#050505",
              borderRadius: 4,
            }}
            className="w-40 border px-3 py-2 font-mono text-[12px] text-white"
          />
          <TextInput
            value={reason}
            onChangeText={setReason}
            placeholder="Suppression reason"
            placeholderTextColor="#737373"
            editable={!isReadOnly}
            style={{
              borderColor: "rgba(255,255,255,0.14)",
              backgroundColor: "#050505",
              borderRadius: 4,
            }}
            className="flex-[1.2] border px-3 py-2 text-[12px] text-white"
          />
        </View>

        <View className="flex-row flex-wrap items-center justify-between gap-2">
          <View className="flex-row flex-wrap items-center gap-1.5">
            <Text className="mr-1 font-mono text-[10px] font-bold uppercase" style={{ color: "#8A8A8A" }}>
              Family:
            </Text>
            {FAMILY_OPTIONS.map((fam) => {
              const selected = attackFamily === fam;
              return (
                <Pressable
                  key={fam}
                  onPress={() => setAttackFamily(fam)}
                  accessibilityRole="button"
                  className="border px-2 py-1"
                  style={{
                    borderRadius: 4,
                    backgroundColor: selected ? "#FFFFFF" : "#0C0C0C",
                    borderColor: selected ? "#FFFFFF" : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="font-mono text-[10px] font-bold"
                    style={{ color: selected ? "#050505" : "#B3B3B3" }}
                  >
                    {fam}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <Pressable
            onPress={() => void handleAddRule()}
            disabled={isSubmitting}
            accessibilityRole="button"
            accessibilityLabel="Add allowlist suppression rule"
            style={{
              borderColor: "rgba(230, 194, 128, 0.52)",
              backgroundColor: "rgba(230, 194, 128, 0.14)",
              borderRadius: 4,
              opacity: isSubmitting ? 0.55 : 1,
            }}
            className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1.5"
          >
            <Plus size={13} color="#F3D9A4" />
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#F3D9A4" }}>
              {isReadOnly ? "Admin Sign In to Add" : "Add Allowlist Rule"}
            </Text>
          </Pressable>
        </View>

        {statusMessage ? (
          <Text className="font-mono text-[11px]" style={{ color: "#E6C280" }}>
            {statusMessage}
          </Text>
        ) : null}
      </View>

      <View className="mt-3 gap-2">
        {items.length === 0 ? (
          <View style={SURFACE_NESTED_STYLE} className="border p-3">
            <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
              No allowlist rules configured. All non-deduplicated rule/ML hits are persisted.
            </Text>
          </View>
        ) : (
          items.map((rule) => (
            <View
              key={rule.id}
              style={SURFACE_NESTED_STYLE}
              className="flex-row flex-wrap items-center justify-between gap-2 border px-3.5 py-2.5"
            >
              <View className="flex-1 gap-0.5">
                <View className="flex-row flex-wrap items-center gap-2">
                  <Text className="font-mono text-[12px] font-bold text-white">
                    {rule.src_ip}
                  </Text>
                  <Text className="font-mono text-[10px]" style={{ color: "#E6C280" }}>
                    {rule.dst_port ? `Port ${rule.dst_port}` : "All Ports"} ·{" "}
                    {rule.attack_family ?? "All Families"}
                  </Text>
                </View>
                <Text className="text-[11px]" style={{ color: "#B3B3B3" }}>
                  {rule.reason}
                </Text>
              </View>

              <Pressable
                onPress={() => void handleDeleteRule(rule.id)}
                accessibilityRole="button"
                accessibilityLabel={`Delete allowlist rule for ${rule.src_ip}`}
                style={{
                  borderColor: "rgba(239, 68, 68, 0.50)",
                  backgroundColor: "rgba(239, 68, 68, 0.14)",
                  borderRadius: 4,
                }}
                className="flex-row items-center gap-1 border px-2.5 py-1.5"
              >
                <Trash2 size={12} color="#FCA5A5" />
                <Text className="font-mono text-[10px] font-bold" style={{ color: "#FCA5A5" }}>
                  Remove
                </Text>
              </Pressable>
            </View>
          ))
        )}
      </View>
      <WebhookAlertPanel
        isFocused={isFocused}
        isReadOnly={isReadOnly}
        onRequestLogin={onRequestLogin}
      />
    </View>
  );
}
