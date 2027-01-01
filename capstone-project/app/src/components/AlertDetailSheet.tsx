import React, { useEffect, useState } from "react";
import {
  Platform,
  Pressable,
  ScrollView,
  Text,
  View,
} from "react-native";
import {
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Cpu,
  Layers,
  Network,
  Shield,
  X,
} from "lucide-react-native";
import { FluidSheet } from "@/components/FluidSheet";
import {
  blockHost,
  createAllowlistRule,
  downloadAlertEvidencePcap,
  updateAlertStatus,
} from "@/lib/api";
import {
  formatDateTime,
  formatFeatureLabel,
  formatPercent,
} from "@/lib/format";
import { getSeverityVisual } from "@/lib/severity";
import { useNidsStore } from "@/store/useNidsStore";
import { useUiStore } from "@/store/useUiStore";
import type { AlertItem, AlertStatus } from "@/types/nids";

interface AlertDetailSheetProps {
  alert: AlertItem | null;
  onClose: () => void;
  onAlertUpdated?: (updated: AlertItem) => void;
}

export function AlertDetailSheet({
  alert,
  onClose,
  onAlertUpdated,
}: AlertDetailSheetProps) {
  const [copiedKey, setCopiedKey] = useState<"ip" | "json" | null>(null);
  const [featuresExpanded, setFeaturesExpanded] = useState(true);
  const [localStatus, setLocalStatus] = useState<string>("OPEN");
  const [triageMessage, setTriageMessage] = useState<string | null>(null);
  const [triagePending, setTriagePending] = useState(false);

  const authEnabled = useNidsStore((s) => s.authEnabled);
  const userRole = useNidsStore((s) => s.userRole);
  const openLoginModal = useNidsStore((s) => s.openLoginModal);
  const showToast = useUiStore((s) => s.showToast);
  const isReadOnly = authEnabled && userRole !== "admin";

  useEffect(() => {
    setCopiedKey(null);
    setLocalStatus(alert?.alert_status || "OPEN");
    setTriageMessage(null);
  }, [alert?.id, alert?.alert_status]);

  const handleCopy = async (kind: "ip" | "json", text: string) => {
    if (
      Platform.OS === "web" &&
      typeof navigator !== "undefined" &&
      navigator.clipboard?.writeText
    ) {
      try {
        await navigator.clipboard.writeText(text);
        setCopiedKey(kind);
        showToast(kind === "ip" ? `Copied ${text}` : "Copied alert JSON", "cyan");
        setTimeout(() => setCopiedKey(null), 1600);
      } catch {
        // Ignore clipboard errors in restricted contexts
      }
    }
  };

  if (!alert) return null;

  const visual = getSeverityVisual(alert.severity);
  const SeverityIcon = visual.icon;
  const featureEntries = Object.entries(alert.flow_features ?? {});

  const handleStatusChange = async (nextStatus: AlertStatus) => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    setTriagePending(true);
    setTriageMessage(null);
    try {
      const updated = await updateAlertStatus(alert.id, nextStatus);
      setLocalStatus(updated.alert_status || nextStatus);
      setTriageMessage(`Marked as ${nextStatus.replace("_", " ")}`);
      showToast(`Alert marked ${nextStatus.replace("_", " ")}`, "emerald");
      onAlertUpdated?.(updated);
    } catch (err) {
      setTriageMessage(
        err instanceof Error ? err.message : "Failed to update alert status."
      );
    } finally {
      setTriagePending(false);
    }
  };

  const handleAllowlistIp = async () => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    setTriagePending(true);
    setTriageMessage(null);
    try {
      await createAllowlistRule({
        src_ip: alert.src_ip,
        reason: `Analyst allowlisted from alert ${alert.id.slice(0, 8)}`,
      });
      setTriageMessage(`Allowlisted ${alert.src_ip} for future traffic.`);
      showToast(`Allowlisted ${alert.src_ip}`, "amber");
    } catch (err) {
      setTriageMessage(
        err instanceof Error ? err.message : "Failed to add allowlist rule."
      );
    } finally {
      setTriagePending(false);
    }
  };

  return (
    <FluidSheet
      visible={Boolean(alert)}
      onClose={onClose}
      ariaLabel="Alert packet and ML detection details"
      maxWidth={700}
      variant="centered"
    >
      {/* Header */}
      <View
        className="flex-row flex-wrap items-center justify-between gap-2 px-5 py-3.5"
        style={{
          borderBottomWidth: 1,
          borderBottomColor: "rgba(255, 255, 255, 0.12)",
          backgroundColor: "#0A0A0A",
        }}
      >
        <View className="flex-1 flex-row flex-wrap items-center gap-2 pr-3">
          <View
            className="flex-row items-center gap-1.5 border px-2.5 py-1"
            style={{
              borderRadius: 4,
              backgroundColor: visual.bg,
              borderColor: visual.border,
            }}
          >
            <SeverityIcon size={13} color={visual.text} />
            <Text className="font-mono text-[11px] font-bold" style={{ color: visual.text }}>
              {visual.label}
            </Text>
          </View>
          <View
            className="border px-2 py-1"
            style={{
              borderRadius: 4,
              backgroundColor:
                alert.detection_source === "rule_confirmed" || Boolean(alert.rule_triggered)
                  ? "rgba(230, 194, 128, 0.14)"
                  : "rgba(255, 255, 255, 0.06)",
              borderColor:
                alert.detection_source === "rule_confirmed" || Boolean(alert.rule_triggered)
                  ? "rgba(230, 194, 128, 0.45)"
                  : "rgba(255, 255, 255, 0.16)",
            }}
          >
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{
                color:
                  alert.detection_source === "rule_confirmed" || Boolean(alert.rule_triggered)
                    ? "#F3D9A4"
                    : "#A3A3A3",
              }}
            >
              {alert.detection_source === "rule_confirmed" || Boolean(alert.rule_triggered)
                ? "RULE CONFIRMED"
                : "ML SUSPICION"}
            </Text>
          </View>
          <Text className="font-display text-[16px] font-bold text-white">
            {alert.attack_family} Intrusion Detail
          </Text>
        </View>

        <View className="flex-row items-center gap-1.5">
          <Pressable
            onPress={() => void handleCopy("ip", alert.src_ip)}
            accessibilityRole="button"
            accessibilityLabel={`Copy source IP ${alert.src_ip}`}
            style={{
              borderColor: "rgba(255, 255, 255, 0.14)",
              backgroundColor: "#121212",
              borderRadius: 4,
            }}
            className="min-h-[32px] flex-row items-center gap-1 border px-2.5"
          >
            {copiedKey === "ip" ? (
              <Check size={12} color="#E6C280" />
            ) : (
              <Copy size={12} color="#FFFFFF" />
            )}
            <Text className="font-mono text-[10px] font-semibold text-white">
              {copiedKey === "ip" ? "Copied IP" : "Copy IP"}
            </Text>
          </Pressable>

          <Pressable
            onPress={() => void handleCopy("json", JSON.stringify(alert, null, 2))}
            accessibilityRole="button"
            accessibilityLabel="Copy alert payload JSON"
            style={{
              borderColor: "rgba(255, 255, 255, 0.14)",
              backgroundColor: "#121212",
              borderRadius: 4,
            }}
            className="min-h-[32px] flex-row items-center gap-1 border px-2.5"
          >
            {copiedKey === "json" ? (
              <Check size={12} color="#E6C280" />
            ) : (
              <Copy size={12} color="#B3B3B3" />
            )}
            <Text className="font-mono text-[10px] font-semibold" style={{ color: "#E5E5E5" }}>
              {copiedKey === "json" ? "Copied" : "JSON"}
            </Text>
          </Pressable>

          <Pressable
            onPress={onClose}
            accessibilityRole="button"
            accessibilityLabel="Close alert details"
            style={{
              borderColor: "rgba(255, 255, 255, 0.18)",
              backgroundColor: "#121212",
              borderRadius: 4,
            }}
            className="min-h-[32px] min-w-[32px] flex-row items-center justify-center border px-2"
          >
            <X size={14} color="#E5E5E5" />
          </Pressable>
        </View>
      </View>

      <ScrollView
        style={{ backgroundColor: "#0A0A0A" }}
        contentContainerStyle={{ padding: 18, paddingBottom: 28, gap: 14 }}
      >
        {/* Timestamp & Summary */}
        <View
          style={{
            borderColor: "rgba(255, 255, 255, 0.10)",
            backgroundColor: "rgba(18, 18, 18, 0.82)",
            borderRadius: 4,
          }}
          className="border p-3.5"
        >
          <View className="flex-row flex-wrap items-center justify-between gap-2">
            <View className="flex-row items-center gap-1.5">
              <Clock size={13} color="#8A8A8A" />
              <Text className="font-mono text-[11px]" style={{ color: "#B3B3B3" }}>
                {formatDateTime(alert.timestamp)}
              </Text>
            </View>
            <View className="flex-row flex-wrap items-center gap-1.5">
              <View
                style={{
                  borderColor: "rgba(255, 255, 255, 0.16)",
                  backgroundColor: "#050505",
                  borderRadius: 4,
                }}
                className="border px-2 py-0.5"
              >
                <Text className="font-mono text-[10px] font-bold uppercase text-white">
                  Status: {localStatus}
                </Text>
              </View>
              <View
                style={{
                  borderColor: "rgba(230, 194, 128, 0.36)",
                  backgroundColor: "rgba(230, 194, 128, 0.10)",
                  borderRadius: 4,
                }}
                className="border px-2 py-0.5"
              >
                <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#F3D9A4" }}>
                  {alert.source_mode}
                </Text>
              </View>
              {alert.sensor_id ? (
                <View
                  style={{
                    borderColor: "rgba(255, 255, 255, 0.16)",
                    backgroundColor: "#050505",
                    borderRadius: 4,
                  }}
                  className="border px-2 py-0.5"
                >
                  <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
                    Sensor: {alert.sensor_id}
                  </Text>
                </View>
              ) : null}
            </View>
          </View>

          <Text className="mt-2.5 text-[13px] leading-5 text-white">
            {alert.summary || "Suspicious network flow flagged by NIDS."}
          </Text>

          <View
            className="mt-3 flex-row flex-wrap items-center gap-2 pt-3"
            style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
          >
            {(
              [
                { status: "ACKNOWLEDGED", label: "Acknowledge", color: "#FFFFFF" },
                { status: "FALSE_POSITIVE", label: "False Positive", color: "#E6C280" },
                { status: "RESOLVED", label: "Resolve", color: "#E6C280" },
              ] as const
            ).map((item) => {
              const active = localStatus === item.status;
              return (
                <Pressable
                  key={item.status}
                  onPress={() => void handleStatusChange(item.status)}
                  disabled={triagePending}
                  accessibilityRole="button"
                  accessibilityLabel={`Mark alert as ${item.label}`}
                  className="border px-2.5 py-1.5"
                  style={{
                    borderRadius: 4,
                    opacity: triagePending ? 0.55 : 1,
                    borderColor: active ? item.color : "rgba(255, 255, 255, 0.14)",
                    backgroundColor: active
                      ? item.color === "#FFFFFF"
                        ? "#FFFFFF"
                        : "rgba(230, 194, 128, 0.18)"
                      : "#0C0C0C",
                  }}
                >
                  <Text
                    className="font-mono text-[11px] font-bold"
                    style={{
                      color: active
                        ? item.color === "#FFFFFF"
                          ? "#050505"
                          : "#F3D9A4"
                        : "#E5E5E5",
                    }}
                  >
                    {item.label}
                  </Text>
                </Pressable>
              );
            })}

            <Pressable
              onPress={() => void handleAllowlistIp()}
              disabled={triagePending}
              accessibilityRole="button"
              accessibilityLabel={`Allowlist source IP ${alert.src_ip}`}
              style={{
                borderColor: "rgba(255, 255, 255, 0.16)",
                backgroundColor: "#0C0C0C",
                borderRadius: 4,
                opacity: triagePending ? 0.55 : 1,
              }}
              className="border px-2.5 py-1.5"
            >
              <Text className="font-mono text-[11px] font-bold text-white">
                Allowlist {alert.src_ip}
              </Text>
            </Pressable>

            <Pressable
              onPress={async () => {
                if (isReadOnly) {
                  openLoginModal();
                  return;
                }
                setTriagePending(true);
                setTriageMessage(null);
                try {
                  const blk = await blockHost({
                    ip: alert.src_ip,
                    duration_minutes: 15,
                    reason: `Contained from ${alert.rule_triggered || alert.attack_family} alert`,
                  });
                  setTriageMessage(
                    `Host ${blk.ip} contained for 15m (${blk.mode.toUpperCase()} mode).`
                  );
                  showToast(`Contained ${blk.ip} (15m)`, "crimson");
                } catch (err) {
                  setTriageMessage(
                    err instanceof Error ? err.message : "Failed to contain host."
                  );
                } finally {
                  setTriagePending(false);
                }
              }}
              disabled={triagePending}
              accessibilityRole="button"
              accessibilityLabel={`Contain source host ${alert.src_ip} for 15 minutes`}
              style={{
                borderColor: "rgba(239, 68, 68, 0.55)",
                backgroundColor: "rgba(239, 68, 68, 0.16)",
                borderRadius: 4,
                opacity: triagePending ? 0.55 : 1,
              }}
              className="border px-2.5 py-1.5"
            >
              <Text className="font-mono text-[11px] font-bold" style={{ color: "#FCA5A5" }}>
                Contain Host (15m)
              </Text>
            </Pressable>

            <Pressable
              onPress={async () => {
                setTriagePending(true);
                setTriageMessage(null);
                try {
                  await downloadAlertEvidencePcap(alert.id);
                  setTriageMessage("Downloaded Wireshark evidence .pcap.");
                  showToast("Downloaded evidence .pcap", "cyan");
                } catch (err) {
                  setTriageMessage(
                    err instanceof Error ? err.message : "No buffered .pcap evidence available."
                  );
                } finally {
                  setTriagePending(false);
                }
              }}
              disabled={triagePending}
              accessibilityRole="button"
              accessibilityLabel="Download packet evidence pcap for Wireshark"
              style={{
                borderColor: "rgba(255, 255, 255, 0.22)",
                backgroundColor: "rgba(255, 255, 255, 0.08)",
                borderRadius: 4,
                opacity: triagePending ? 0.55 : 1,
              }}
              className="border px-2.5 py-1.5"
            >
              <Text className="font-mono text-[11px] font-bold text-white">
                Download Evidence (.pcap)
              </Text>
            </Pressable>
          </View>

          {(alert.mitre_tactic || alert.reputation_provider || alert.process_name) ? (
            <View className="mt-2.5 flex-row flex-wrap items-center gap-2">
              {alert.mitre_technique_id ? (
                <View
                  style={{
                    borderColor: "rgba(230, 194, 128, 0.42)",
                    backgroundColor: "rgba(230, 194, 128, 0.10)",
                    borderRadius: 4,
                  }}
                  className="border px-2 py-0.5"
                >
                  <Text className="font-mono text-[10px] font-bold" style={{ color: "#F3D9A4" }}>
                    {alert.mitre_tactic} · {alert.mitre_technique_id} ({alert.mitre_technique_name})
                  </Text>
                </View>
              ) : null}
              {alert.reputation_label && alert.reputation_label !== "unknown" ? (
                <View
                  style={{
                    borderColor:
                      alert.reputation_label === "malicious"
                        ? "rgba(239, 68, 68, 0.48)"
                        : "rgba(255, 255, 255, 0.20)",
                    backgroundColor:
                      alert.reputation_label === "malicious"
                        ? "rgba(239, 68, 68, 0.14)"
                        : "rgba(255, 255, 255, 0.06)",
                    borderRadius: 4,
                  }}
                  className="border px-2 py-0.5"
                >
                  <Text
                    className="font-mono text-[10px] font-bold"
                    style={{
                      color: alert.reputation_label === "malicious" ? "#FCA5A5" : "#E5E5E5",
                    }}
                  >
                    Rep: {alert.reputation_provider || alert.reputation_label}
                  </Text>
                </View>
              ) : null}
              {alert.process_name ? (
                <View
                  style={{
                    borderColor: "rgba(255, 255, 255, 0.20)",
                    backgroundColor: "#050505",
                    borderRadius: 4,
                  }}
                  className="border px-2 py-0.5"
                >
                  <Text className="font-mono text-[10px] font-bold text-white">
                    Process: {alert.process_name}
                    {alert.process_pid ? ` (PID ${alert.process_pid})` : ""}
                    {alert.process_exe ? ` · ${alert.process_exe}` : ""}
                  </Text>
                </View>
              ) : null}
            </View>
          ) : null}

          {triageMessage ? (
            <Text className="mt-2 font-mono text-[11px] font-semibold" style={{ color: "#E6C280" }}>
              {triageMessage}
            </Text>
          ) : null}
        </View>

        {/* Plain-English Explainability & Remediation */}
        {(alert.explanation_reasons?.length || alert.remediation_steps?.length) ? (
          <View
            style={{
              borderColor: "rgba(255, 255, 255, 0.10)",
              backgroundColor: "rgba(18, 18, 18, 0.82)",
              borderRadius: 4,
            }}
            className="gap-3 border p-3.5"
          >
            {alert.explanation_reasons && alert.explanation_reasons.length > 0 ? (
              <View className="gap-1.5">
                <Text
                  className="font-mono text-[10px] font-bold uppercase"
                  style={{ color: "#FFFFFF", letterSpacing: 1.1 }}
                >
                  Why This Was Flagged
                </Text>
                {alert.explanation_reasons.map((reason, idx) => (
                  <View
                    key={`reason-${idx}`}
                    style={{
                      borderColor: "rgba(255, 255, 255, 0.08)",
                      backgroundColor: "#0C0C0C",
                      borderRadius: 4,
                    }}
                    className="flex-row items-start gap-2 border px-3 py-2"
                  >
                    <Text className="text-xs font-bold" style={{ color: "#E6C280" }}>•</Text>
                    <Text className="flex-1 text-[12px] leading-5" style={{ color: "#E5E5E5" }}>
                      {reason}
                    </Text>
                  </View>
                ))}
              </View>
            ) : null}

            {alert.remediation_steps && alert.remediation_steps.length > 0 ? (
              <View className="gap-1.5">
                <Text
                  className="font-mono text-[10px] font-bold uppercase"
                  style={{ color: "#E6C280", letterSpacing: 1.1 }}
                >
                  Recommended Actions
                </Text>
                {alert.remediation_steps.map((step, idx) => (
                  <View
                    key={`rem-${idx}`}
                    style={{
                      borderColor: "rgba(255, 255, 255, 0.08)",
                      backgroundColor: "#0C0C0C",
                      borderRadius: 4,
                    }}
                    className="flex-row items-start gap-2 border px-3 py-2"
                  >
                    <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
                      {idx + 1}.
                    </Text>
                    <Text className="flex-1 text-[12px] leading-5" style={{ color: "#E5E5E5" }}>
                      {step}
                    </Text>
                  </View>
                ))}
              </View>
            ) : null}
          </View>
        ) : null}

        {/* 5-Tuple Endpoint Metadata */}
        <View
          style={{
            borderColor: "rgba(255, 255, 255, 0.10)",
            backgroundColor: "rgba(18, 18, 18, 0.82)",
            borderRadius: 4,
          }}
          className="border p-3.5"
        >
          <View className="mb-2.5 flex-row items-center gap-1.5">
            <Network size={14} color="#FFFFFF" />
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 1.1 }}
            >
              Network 5-Tuple
            </Text>
          </View>

          <View className="flex-row flex-wrap gap-2.5">
            {[
              { label: "Source Endpoint", val: `${alert.src_ip}:${alert.src_port}` },
              { label: "Destination Endpoint", val: `${alert.dst_ip}:${alert.dst_port}` },
              { label: "Protocol / Service", val: `${alert.protocol} / ${alert.service || "unknown"}` },
              { label: "Alert ID", val: alert.id },
            ].map((cell) => (
              <View
                key={cell.label}
                style={{
                  borderColor: "rgba(255, 255, 255, 0.09)",
                  backgroundColor: "#0C0C0C",
                  borderRadius: 4,
                }}
                className="min-w-[46%] flex-1 border p-2.5"
              >
                <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                  {cell.label}
                </Text>
                <Text
                  className="mt-0.5 font-mono text-[12px] font-semibold text-white"
                  numberOfLines={1}
                >
                  {cell.val}
                </Text>
              </View>
            ))}
          </View>
        </View>

        {/* Detection Engine Scores */}
        <View
          style={{
            borderColor: "rgba(255, 255, 255, 0.10)",
            backgroundColor: "rgba(18, 18, 18, 0.82)",
            borderRadius: 4,
          }}
          className="border p-3.5"
        >
          <View className="mb-3 flex-row items-center gap-1.5">
            <BrainCircuit size={14} color="#E6C280" />
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 1.1 }}
            >
              Hybrid Detection Engine Breakdown
            </Text>
          </View>

          <View className="gap-2.5">
            <View
              style={{
                borderColor: "rgba(255, 255, 255, 0.09)",
                backgroundColor: "#0C0C0C",
                borderRadius: 4,
              }}
              className="flex-row items-center justify-between border px-3 py-2.5"
            >
              <View className="flex-row items-center gap-2">
                <Shield size={14} color="#E6C280" />
                <Text className="text-[12px] font-semibold" style={{ color: "#E5E5E5" }}>
                  Signature Rule
                </Text>
              </View>
              <Text className="font-mono text-[12px] font-bold" style={{ color: "#F3D9A4" }}>
                {alert.rule_triggered ?? "None triggered"}
              </Text>
            </View>

            <View
              style={{
                borderColor: "rgba(255, 255, 255, 0.09)",
                backgroundColor: "#0C0C0C",
                borderRadius: 4,
              }}
              className="border p-3"
            >
              <View className="flex-row items-center justify-between">
                <View className="flex-row items-center gap-2">
                  <Cpu size={13} color="#FFFFFF" />
                  <Text className="text-[12px] font-semibold" style={{ color: "#E5E5E5" }}>
                    Random Forest ({alert.ml_prediction})
                  </Text>
                </View>
                <Text className="font-mono text-[12px] font-bold text-white">
                  {formatPercent(alert.ml_confidence)}
                </Text>
              </View>
              <View
                className="mt-2 h-1.5 overflow-hidden"
                style={{ backgroundColor: "rgba(255,255,255,0.10)", borderRadius: 2 }}
              >
                <View
                  className="h-full"
                  style={{
                    backgroundColor: "#FFFFFF",
                    width: `${Math.min(100, Math.max(4, alert.ml_confidence <= 1 ? alert.ml_confidence * 100 : alert.ml_confidence))}%`,
                  }}
                />
              </View>
            </View>

            <View
              style={{
                borderColor: "rgba(255, 255, 255, 0.09)",
                backgroundColor: "#0C0C0C",
                borderRadius: 4,
              }}
              className="border p-3"
            >
              <View className="flex-row items-center justify-between">
                <View className="flex-row items-center gap-2">
                  <Layers size={13} color="#E6C280" />
                  <Text className="text-[12px] font-semibold" style={{ color: "#E5E5E5" }}>
                    1D-CNN Sequence Confidence
                  </Text>
                </View>
                <Text className="font-mono text-[12px] font-bold" style={{ color: "#F3D9A4" }}>
                  {formatPercent(alert.cnn_confidence)}
                </Text>
              </View>
              <View
                className="mt-2 h-1.5 overflow-hidden"
                style={{ backgroundColor: "rgba(255,255,255,0.10)", borderRadius: 2 }}
              >
                <View
                  className="h-full"
                  style={{
                    backgroundColor: "#E6C280",
                    width: `${Math.min(100, Math.max(4, alert.cnn_confidence <= 1 ? alert.cnn_confidence * 100 : alert.cnn_confidence))}%`,
                  }}
                />
              </View>
            </View>

            <View
              style={{
                borderColor: "rgba(255, 255, 255, 0.09)",
                backgroundColor: "#0C0C0C",
                borderRadius: 4,
              }}
              className="flex-row items-center justify-between border px-3 py-2.5"
            >
              <Text className="text-[12px] font-semibold" style={{ color: "#E5E5E5" }}>
                Isolation Forest Anomaly Score
              </Text>
              <Text className="font-mono text-[12px] font-bold text-white">
                {Number(alert.anomaly_score ?? 0).toFixed(4)}
              </Text>
            </View>
          </View>
        </View>

        {/* Raw Flow Features */}
        <View
          style={{
            borderColor: "rgba(255, 255, 255, 0.10)",
            backgroundColor: "rgba(18, 18, 18, 0.82)",
            borderRadius: 4,
          }}
          className="border p-3.5"
        >
          <Pressable
            onPress={() => setFeaturesExpanded((prev) => !prev)}
            accessibilityRole="button"
            accessibilityState={{ expanded: featuresExpanded }}
            accessibilityLabel="Toggle extracted flow features"
            className="mb-1.5 flex-row items-center justify-between"
          >
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 1.1 }}
            >
              Extracted Flow Features ({featureEntries.length})
            </Text>
            {featuresExpanded ? (
              <ChevronUp size={14} color="#8A8A8A" />
            ) : (
              <ChevronDown size={14} color="#8A8A8A" />
            )}
          </Pressable>

          {!featuresExpanded ? null : featureEntries.length === 0 ? (
            <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
              No raw flow feature attributes attached to this alert.
            </Text>
          ) : (
            <View className="flex-row flex-wrap gap-2">
              {featureEntries.map(([key, value]) => (
                <View
                  key={key}
                  style={{
                    borderColor: "rgba(255, 255, 255, 0.08)",
                    backgroundColor: "#0C0C0C",
                    borderRadius: 4,
                  }}
                  className="min-w-[47%] flex-1 border px-2.5 py-2"
                >
                  <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                    {formatFeatureLabel(key)}
                  </Text>
                  <Text className="mt-0.5 font-mono text-[12px] font-semibold text-white">
                    {typeof value === "number" && !Number.isInteger(value)
                      ? value.toFixed(3)
                      : String(value)}
                  </Text>
                </View>
              ))}
            </View>
          )}
        </View>
      </ScrollView>
    </FluidSheet>
  );
}
