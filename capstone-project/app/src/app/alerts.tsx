import React, { useMemo, useState } from "react";
import {
  ActivityIndicator,
  FlatList,
  Linking,
  Platform,
  Pressable,
  Text,
  TextInput,
  View,
  useWindowDimensions,
} from "react-native";
import { useIsFocused } from "@react-navigation/native";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  BrainCircuit,
  ChartLine,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Download,
  Layers,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { AlertDetailSheet } from "@/components/AlertDetailSheet";
import { AlertFeedItem } from "@/components/AlertFeedItem";
import AlertsNdrViews from "@/components/AlertsNdrViews";
import { CountUpText, useTabFocusReplay } from "@/components/CountUpText";
import { FluidSegmentedControl } from "@/components/FluidSegmentedControl";
import GlitchText from "@/components/GlitchText";
import {
  deleteAllAlerts,
  downloadAlertsCsv,
  fetchModelMetrics,
  fetchRecentAlerts,
  getExportCsvUrl,
} from "@/lib/api";
import {
  formatCompactNumber,
  formatDateTime,
  formatPercent,
} from "@/lib/format";
import { SEVERITY_CONFIG, SEVERITY_ORDER } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import { useNidsStore } from "@/store/useNidsStore";
import { useUiStore } from "@/store/useUiStore";
import type { AlertItem, Severity } from "@/types/nids";

const FILTER_OPTIONS: ("ALL" | Severity)[] = ["ALL", ...SEVERITY_ORDER];
const PROTOCOL_OPTIONS = [
  { value: "ALL", label: "ALL" },
  { value: "TCP", label: "TCP" },
  { value: "UDP", label: "UDP" },
  { value: "ICMP", label: "ICMP" },
] as const;
const SORT_OPTIONS = [
  { value: "newest", label: "Newest" },
  { value: "confidence", label: "Confidence" },
  { value: "severity", label: "Severity" },
] as const;
type ProtocolFilter = "ALL" | "TCP" | "UDP" | "ICMP";
type SortMode = "newest" | "confidence" | "severity";
type BenchmarkKey = "rf_binary" | "rf_multi" | "cnn" | "isoforest";

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export default function AlertsHistoryScreen() {
  const isFocused = useIsFocused();
  const replayKey = useTabFocusReplay(isFocused);
  const { width } = useWindowDimensions();
  const isWide = width >= 900;

  const authEnabled = useNidsStore((s) => s.authEnabled);
  const userRole = useNidsStore((s) => s.userRole);
  const openLoginModal = useNidsStore((s) => s.openLoginModal);
  const showToast = useUiStore((s) => s.showToast);

  const [severityFilter, setSeverityFilter] = useState<"ALL" | Severity>("ALL");
  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>("ALL");
  const [sensorFilter, setSensorFilter] = useState<string>("ALL");
  const [sortMode, setSortMode] = useState<SortMode>("newest");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [selectedModel, setSelectedModel] = useState<BenchmarkKey | null>("cnn");
  const [showHeaderStats, setShowHeaderStats] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [ruleConfirmedOnly, setRuleConfirmedOnly] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);

  const alertsQuery = useQuery({
    queryKey: ["historical-alerts", severityFilter, sensorFilter],
    queryFn: () =>
      fetchRecentAlerts({
        limit: 200,
        severity: severityFilter,
        sensor_id: sensorFilter,
      }),
    refetchInterval: autoRefresh && isFocused ? 15000 : false,
  });

  const sensorOptions = useMemo(() => {
    const ids = new Set<string>(["local-sensor"]);
    for (const item of alertsQuery.data ?? []) {
      if (item.sensor_id) ids.add(item.sensor_id);
    }
    if (sensorFilter !== "ALL") ids.add(sensorFilter);
    return ["ALL", ...Array.from(ids).sort()];
  }, [alertsQuery.data, sensorFilter]);

  const metricsQuery = useQuery({
    queryKey: ["model-metrics"],
    queryFn: fetchModelMetrics,
    refetchInterval: autoRefresh && isFocused ? 30000 : false,
  });

  const filteredAlerts = useMemo(() => {
    const raw = alertsQuery.data ?? [];
    const q = searchQuery.trim().toLowerCase();

    const filtered = raw.filter((item) => {
      if (
        ruleConfirmedOnly &&
        item.detection_source !== "rule_confirmed" &&
        !item.rule_triggered
      ) {
        return false;
      }
      if (
        protocolFilter !== "ALL" &&
        item.protocol.toUpperCase() !== protocolFilter
      ) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        item.src_ip,
        item.dst_ip,
        String(item.src_port),
        String(item.dst_port),
        item.protocol,
        item.service,
        item.attack_family,
        item.ml_prediction,
        item.rule_triggered ?? "",
        item.sensor_id ?? "",
        item.summary,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });

    if (sortMode === "newest") {
      return filtered;
    }

    return [...filtered].sort((a, b) => {
      if (sortMode === "confidence") {
        return (b.ml_confidence ?? 0) - (a.ml_confidence ?? 0);
      }
      const rankDiff =
        (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (rankDiff !== 0) return rankDiff;
      return (b.ml_confidence ?? 0) - (a.ml_confidence ?? 0);
    });
  }, [alertsQuery.data, protocolFilter, ruleConfirmedOnly, searchQuery, sortMode]);

  const handleClearAlerts = async () => {
    if (authEnabled && userRole !== "admin") {
      openLoginModal();
      return;
    }
    if (!confirmClear) {
      setConfirmClear(true);
      setTimeout(() => setConfirmClear(false), 5000);
      return;
    }
    setClearing(true);
    try {
      const res = await deleteAllAlerts();
      setConfirmClear(false);
      showToast(`Cleared ${res.deleted} stored alerts`, "emerald");
      await alertsQuery.refetch();
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Clear alerts failed", "crimson");
    } finally {
      setClearing(false);
    }
  };

  const handleSearchChange = (text: string) => {
    const cleaned = text.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 128);
    setSearchQuery(cleaned);
  };

  const handleExportCsv = async () => {
    if (Platform.OS === "web") {
      try {
        await downloadAlertsCsv(severityFilter);
        showToast("Exported alerts CSV", "emerald");
      } catch {
        showToast("CSV export failed", "crimson");
      }
      return;
    }
    const url = getExportCsvUrl(severityFilter);
    if (/^https?:\/\//i.test(url)) {
      await Linking.openURL(url);
    }
  };

  const metrics = metricsQuery.data;

  const headerElement = (
    <View className="gap-4 pb-3 pt-2">
      {/* Clean Editorial Header (antislop-ui: zero heavy masthead box) */}
      <View
        className="flex-row flex-wrap items-end justify-between gap-3 pb-3.5"
        style={{ borderBottomWidth: 1, borderBottomColor: "rgba(255, 255, 255, 0.10)" }}
      >
        <View>
          <Text
            className="font-display text-[28px] font-bold tracking-tight text-white"
            style={{ letterSpacing: -0.9, lineHeight: 32 }}
          >
            Alert History<Text style={{ color: "#E6C280" }}>.</Text>
          </Text>
          <Text className="mt-1 text-[13px]" style={{ color: "#8A8A8A" }}>
            Search, triage, and export stored intrusion alerts from SQLite.
          </Text>
        </View>

        <View className="flex-row flex-wrap items-center gap-2">
          <Pressable
            onPress={() => setAutoRefresh((prev) => !prev)}
            accessibilityRole="button"
            accessibilityState={{ selected: autoRefresh }}
            accessibilityLabel={`Toggle automatic history refresh, currently ${autoRefresh ? "on" : "paused"}`}
            className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
            style={{
              borderRadius: 4,
              backgroundColor: autoRefresh ? "rgba(230, 194, 128, 0.12)" : "#101010",
              borderColor: autoRefresh ? "rgba(230, 194, 128, 0.45)" : "rgba(255, 255, 255, 0.14)",
            }}
          >
            <Activity size={13} color={autoRefresh ? "#E6C280" : "#8A8A8A"} />
            <Text
              className="font-mono text-[11px] font-semibold"
              style={{ color: autoRefresh ? "#F3D9A4" : "#B3B3B3" }}
            >
              {autoRefresh ? "Auto 15s" : "Paused"}
            </Text>
          </Pressable>

          <Pressable
            onPress={() => {
              void alertsQuery.refetch();
              void metricsQuery.refetch();
            }}
            accessibilityRole="button"
            accessibilityLabel="Refresh historical alerts and model metrics"
            style={{
              borderRadius: 4,
              borderColor: "rgba(255, 255, 255, 0.16)",
              backgroundColor: "#101010",
            }}
            className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
          >
            <RefreshCw size={12} color="#E5E5E5" />
            <Text className="font-mono text-[11px] font-semibold text-white">
              Refresh
            </Text>
          </Pressable>

          <Pressable
            onPress={() => void handleClearAlerts()}
            disabled={clearing}
            accessibilityRole="button"
            accessibilityLabel="Clear all stored alerts"
            style={{
              borderRadius: 4,
              borderColor: confirmClear
                ? "#EF4444"
                : "rgba(255, 255, 255, 0.16)",
              backgroundColor: confirmClear ? "rgba(239, 68, 68, 0.16)" : "#101010",
            }}
            className="min-h-[34px] flex-row items-center gap-1.5 border px-3 py-1"
          >
            <Trash2 size={12} color={confirmClear ? "#FCA5A5" : "#B3B3B3"} />
            <Text
              className="font-mono text-[11px] font-semibold"
              style={{ color: confirmClear ? "#FCA5A5" : "#E5E5E5" }}
            >
              {clearing ? "Clearing..." : confirmClear ? "Confirm Clear?" : "Clear Alerts"}
            </Text>
          </Pressable>

          <Pressable
            onPress={() => void handleExportCsv()}
            accessibilityRole="button"
            accessibilityLabel="Export alerts as CSV"
            style={{
              borderColor: "#FFFFFF",
              backgroundColor: "#FFFFFF",
              borderRadius: 4,
            }}
            className="min-h-[34px] flex-row items-center gap-1.5 border px-3.5 py-1"
          >
            <Download size={12} color="#050505" />
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#050505" }}>
              Export CSV
            </Text>
          </Pressable>
        </View>
      </View>

      {/* Compact 4-Stat Summary Strip (replaces bulky 4-model wall so alerts appear above the fold) */}
      <View className={isWide ? "flex-row gap-3" : "flex-row flex-wrap gap-2.5"}>
        <View
          style={{
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48%",
            backgroundColor: "#FFFFFF",
            borderColor: "#FFFFFF",
            borderRadius: 4,
          }}
          className="border px-4 py-3"
        >
          <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#404040", letterSpacing: 0.8 }}>
            Matching Alerts
          </Text>
          <CountUpText
            value={filteredAlerts.length}
            format={(n) => String(Math.round(n))}
            replayKey={replayKey}
            durationMs={950}
            className="font-mono mt-1 text-[26px] font-bold"
            style={{ color: "#050505", fontVariant: ["tabular-nums"] }}
          />
          <Text className="font-mono text-[10px]" style={{ color: "#525252" }}>
            of {(alertsQuery.data ?? []).length} loaded records
          </Text>
        </View>

        <View
          style={{
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48%",
            backgroundColor: "#0C0C0C",
            borderColor: "rgba(255, 255, 255, 0.12)",
            borderRadius: 4,
          }}
          className="border px-4 py-3"
        >
          <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#8A8A8A", letterSpacing: 0.8 }}>
            RF Binary Acc
          </Text>
          {metrics ? (
            <CountUpText
              value={metrics.binary_accuracy}
              format={formatPercent}
              replayKey={replayKey}
              durationMs={1050}
              className="font-mono mt-1 text-[26px] font-bold text-white"
              style={{ fontVariant: ["tabular-nums"] }}
            />
          ) : (
            <Text className="font-mono mt-1 text-[26px] font-bold text-white">—</Text>
          )}
          <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
            In-distribution validation
          </Text>
        </View>

        <View
          style={{
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48%",
            backgroundColor: "#0C0C0C",
            borderColor: "rgba(255, 255, 255, 0.12)",
            borderRadius: 4,
          }}
          className="border px-4 py-3"
        >
          <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#8A8A8A", letterSpacing: 0.8 }}>
            1D-CNN Holdout
          </Text>
          {metrics?.holdout_cnn_accuracy !== undefined ? (
            <CountUpText
              value={metrics.holdout_cnn_accuracy}
              format={formatPercent}
              replayKey={replayKey}
              durationMs={1150}
              className="font-mono mt-1 text-[26px] font-bold"
              style={{ color: "#E6C280", fontVariant: ["tabular-nums"] }}
            />
          ) : (
            <Text className="font-mono mt-1 text-[26px] font-bold" style={{ color: "#E6C280" }}>—</Text>
          )}
          <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
            {metrics?.holdout_cnn_auc !== undefined
              ? `AUC ${metrics.holdout_cnn_auc.toFixed(3)}`
              : "External unseen split"}
          </Text>
        </View>

        <View
          style={{
            flex: isWide ? 1 : undefined,
            width: isWide ? undefined : "48%",
            backgroundColor: "#0C0C0C",
            borderColor: "rgba(255, 255, 255, 0.12)",
            borderRadius: 4,
          }}
          className="border px-4 py-3"
        >
          <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#8A8A8A", letterSpacing: 0.8 }}>
            Train / Test Rows
          </Text>
          {metrics ? (
            <Text className="font-mono mt-1 text-[22px] font-bold text-white" style={{ fontVariant: ["tabular-nums"] }}>
              <CountUpText value={metrics.train_samples} format={formatCompactNumber} replayKey={replayKey} durationMs={1000} />
              <Text style={{ color: "#525252" }}> / </Text>
              <CountUpText value={metrics.test_samples} format={formatCompactNumber} replayKey={replayKey} durationMs={1000} />
            </Text>
          ) : (
            <Text className="font-mono mt-1 text-[22px] font-bold text-white">—</Text>
          )}
          <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
            {metrics?.dataset_source ?? "NSL-KDD"} · Full details in How It Works
          </Text>
        </View>
      </View>

      {/* Collapsible Detail Benchmark Toggle (keeps Alert History focused on triage) */}
      <View>
        <Pressable
          onPress={() => setShowHeaderStats((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showHeaderStats }}
          className="flex-row items-center gap-1.5 self-start py-0.5"
        >
          <BrainCircuit size={13} color="#E6C280" />
          <Text className="font-mono text-[11px] font-semibold" style={{ color: "#B3B3B3" }}>
            {showHeaderStats ? "Hide full model breakdown" : "Show full 4-model breakdown"}
          </Text>
          {showHeaderStats ? (
            <ChevronUp size={13} color="#E6C280" />
          ) : (
            <ChevronDown size={13} color="#8A8A8A" />
          )}
        </Pressable>

        {showHeaderStats ? (
          <View
            style={{ ...SURFACE_CARD_STYLE, borderRadius: 4 }}
            className="mt-2 overflow-hidden border"
          >
            {metricsQuery.isLoading ? (
              <View className="flex-row items-center gap-2 p-4">
                <ActivityIndicator size="small" color="#E6C280" />
                <Text className="text-[12px]" style={{ color: "#B3B3B3" }}>
                  Loading ML/DL evaluation metrics...
                </Text>
              </View>
            ) : metricsQuery.isError || !metrics ? (
              <View className="m-4 gap-1.5 border p-3.5" style={{ borderColor: "rgba(239,68,68,0.48)", backgroundColor: "#140B0B", borderRadius: 4 }}>
                <GlitchText mode="slices" trigger="always" speed={0.85} intensity={0.4} offset={4} fontSize={12} fontWeight={700} color="#FCA5A5" shadowColors={["#ef4444", "#A3A3A3"]}>
                  MODEL METRICS UNAVAILABLE
                </GlitchText>
                <Text className="text-[12px]" style={{ color: "#F3D9A4" }}>
                  Ensure the backend is running and trained artifacts exist.
                </Text>
              </View>
            ) : (
              <>
                <View className={isWide ? "flex-row" : "flex-row flex-wrap"}>
                  {[
                    { key: "rf_binary" as const, title: "RF Binary Acc", rawValue: metrics.binary_accuracy, fmt: formatPercent, sub: "Attack vs Normal", accent: "#FFFFFF", Icon: Cpu },
                    { key: "rf_multi" as const, title: "RF Multiclass", rawValue: metrics.multiclass_accuracy, fmt: formatPercent, sub: `Macro F1: ${formatPercent(metrics.multiclass_f1)}`, accent: "#E6C280", Icon: ChartLine },
                    { key: "cnn" as const, title: "1D-CNN Acc", rawValue: metrics.cnn_accuracy, fmt: formatPercent, sub: "PyTorch deep classifier", accent: "#FFFFFF", Icon: Layers },
                    { key: "isoforest" as const, title: "Isolation Forest", rawValue: metrics.isolation_forest_contamination, fmt: formatPercent, sub: "Zero-day anomaly rate", accent: "#E6C280", Icon: BrainCircuit },
              ].map((item, idx) => {
                const selected = selectedModel === item.key;
                const Icon = item.Icon;
                return (
                  <Pressable
                    key={item.key}
                    onPress={() =>
                      setSelectedModel((prev) => (prev === item.key ? null : item.key))
                    }
                    accessibilityRole="button"
                    accessibilityState={{ selected }}
                    style={{
                      width: isWide ? "25%" : "50%",
                      borderTopWidth: 2,
                      borderTopColor: selected ? item.accent : "transparent",
                      borderRightWidth: isWide ? (idx < 3 ? 1 : 0) : idx % 2 === 0 ? 1 : 0,
                      borderRightColor: SOC_COLORS.borderSubtle,
                      borderBottomWidth: isWide ? 0 : idx < 2 ? 1 : 0,
                      borderBottomColor: SOC_COLORS.borderSubtle,
                      backgroundColor: selected
                        ? item.accent === "#E6C280"
                          ? "rgba(230, 194, 128, 0.08)"
                          : "rgba(255, 255, 255, 0.06)"
                        : "transparent",
                    }}
                    className="p-4"
                  >
                    <View className="flex-row items-center justify-between">
                      <Text
                        className="font-mono text-[10px] font-bold uppercase"
                        style={{ color: "#8A8A8A", letterSpacing: 1.0 }}
                      >
                        {item.title}
                      </Text>
                      <Icon size={14} color={item.accent} />
                    </View>
                    <CountUpText
                      value={item.rawValue}
                      format={item.fmt}
                      durationMs={1150}
                      delayMs={80 + idx * 70}
                      replayKey={replayKey}
                      className="font-mono mt-2 text-[26px] font-bold"
                      style={{ color: item.accent, fontVariant: ["tabular-nums"] }}
                    />
                    <Text className="mt-1 text-[11px]" style={{ color: "#8A8A8A" }}>
                      {item.sub}
                    </Text>
                  </Pressable>
                );
              })}
            </View>

            <View
              className="px-4 py-3"
              style={{
                borderTopWidth: 1,
                borderTopColor: "rgba(255, 255, 255, 0.08)",
                backgroundColor: "rgba(8, 8, 8, 0.90)",
              }}
            >
              {selectedModel ? (
                <View className="mb-2">
                  {selectedModel === "rf_binary" ? (
                    <Text className="font-mono text-[11px] font-semibold text-white">
                      RF Binary · Val: {formatPercent(metrics.binary_accuracy)} · Holdout:{" "}
                      {metrics.holdout_binary_accuracy !== undefined
                        ? formatPercent(metrics.holdout_binary_accuracy)
                        : "N/A"}{" "}
                      · Fusion weight: 0.40
                    </Text>
                  ) : selectedModel === "rf_multi" ? (
                    <Text className="font-mono text-[11px] font-semibold" style={{ color: "#F3D9A4" }}>
                      RF Multiclass · Val: {formatPercent(metrics.multiclass_accuracy)} (F1{" "}
                      {formatPercent(metrics.multiclass_f1)}) · Holdout:{" "}
                      {metrics.holdout_multiclass_accuracy !== undefined
                        ? formatPercent(metrics.holdout_multiclass_accuracy)
                        : "N/A"}{" "}
                      · Classes: Normal, DoS, Probe, R2L, U2R
                    </Text>
                  ) : selectedModel === "cnn" ? (
                    <Text className="font-mono text-[11px] font-semibold text-white">
                      PyTorch 1D-CNN · Val: {formatPercent(metrics.cnn_accuracy)} · Holdout Acc:{" "}
                      {metrics.holdout_cnn_accuracy !== undefined
                        ? formatPercent(metrics.holdout_cnn_accuracy)
                        : "N/A"}{" "}
                      · Holdout AUC:{" "}
                      {metrics.holdout_cnn_auc !== undefined
                        ? formatPercent(metrics.holdout_cnn_auc)
                        : "N/A"}{" "}
                      · Fusion weight: 0.60
                    </Text>
                  ) : (
                    <Text className="font-mono text-[11px] font-semibold" style={{ color: "#F3D9A4" }}>
                      Isolation Forest · Contamination:{" "}
                      {formatPercent(metrics.isolation_forest_contamination)} · Outlier AUC:{" "}
                      {metrics.isolation_forest_auc !== undefined
                        ? formatPercent(metrics.isolation_forest_auc)
                        : "N/A"}{" "}
                      · Zero-day trigger: CNN &gt;= 0.65 &amp; Anom &gt;= 0.55
                    </Text>
                  )}
                </View>
              ) : null}

              <View className="flex-row flex-wrap gap-4">
                <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                  Features: <Text className="font-bold text-white">{metrics.feature_count}</Text>
                </Text>
                <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                  Train:{" "}
                  <CountUpText
                    value={metrics.train_samples}
                    format={formatCompactNumber}
                    durationMs={1050}
                    replayKey={replayKey}
                    className="font-bold text-white"
                  />
                </Text>
                <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                  Test:{" "}
                  <CountUpText
                    value={metrics.test_samples}
                    format={formatCompactNumber}
                    durationMs={1050}
                    replayKey={replayKey}
                    className="font-bold text-white"
                  />
                </Text>
                {metrics.false_positive_rate !== undefined ? (
                  <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                    Val FPR:{" "}
                    <CountUpText
                      value={metrics.false_positive_rate}
                      format={formatPercent}
                      durationMs={1050}
                      replayKey={replayKey}
                      className="font-bold"
                      style={{ color: "#E6C280" }}
                    />
                  </Text>
                ) : null}
                {metrics.precision !== undefined ? (
                  <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                    Precision:{" "}
                    <Text className="font-bold text-white">
                      {formatPercent(metrics.precision)}
                    </Text>
                  </Text>
                ) : null}
                {metrics.recall !== undefined ? (
                  <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                    Recall:{" "}
                    <Text className="font-bold text-white">
                      {formatPercent(metrics.recall)}
                    </Text>
                  </Text>
                ) : null}
                {metrics.holdout_false_positive_rate !== undefined ? (
                  <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                    Holdout FPR:{" "}
                    <Text className="font-bold" style={{ color: "#FCA5A5" }}>
                      {formatPercent(metrics.holdout_false_positive_rate)}
                    </Text>
                  </Text>
                ) : null}
                {metrics.dataset_source ? (
                  <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                    Dataset:{" "}
                    <Text className="font-bold" style={{ color: "#E6C280" }}>
                      {metrics.dataset_source}
                    </Text>
                  </Text>
                ) : null}
              </View>
            </View>
              </>
            )}
          </View>
        ) : null}
      </View>

      {/* Search, Severity, Protocol, Sensor & Sort Bar */}
      <View style={SURFACE_CARD_STYLE} className="soc-glass gap-3 border p-4">
        <View
          style={{
            backgroundColor: "#050505",
            borderColor: SOC_COLORS.borderStrong,
            borderRadius: 4,
          }}
          className="min-h-[42px] flex-row items-center gap-2.5 border px-3.5"
        >
          <Search size={15} color="#8A8A8A" />
          <TextInput
            value={searchQuery}
            onChangeText={handleSearchChange}
            maxLength={128}
            placeholder="Search by IP, port, service, rule, or attack family..."
            placeholderTextColor="#737373"
            accessibilityLabel="Search historical alerts"
            style={{ fontSize: 13 }}
            className="flex-1 py-2 text-white"
          />
          {searchQuery.length > 0 ? (
            <Pressable
              onPress={() => setSearchQuery("")}
              accessibilityRole="button"
              accessibilityLabel="Clear search query"
              className="min-h-[32px] min-w-[32px] items-center justify-center"
            >
              <X size={14} color="#B3B3B3" />
            </Pressable>
          ) : null}
        </View>

        <View className="flex-row flex-wrap items-center justify-between gap-2.5">
          <View className="flex-row flex-wrap gap-1.5">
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
                  accessibilityLabel={`Filter alert history by ${option}`}
                  className="min-h-[32px] flex-row items-center gap-1.5 border px-3 py-1"
                  style={{
                    borderRadius: 4,
                    backgroundColor: isSelected
                      ? visual?.bg ?? "#FFFFFF"
                      : SOC_COLORS.bgNested,
                    borderColor: isSelected
                      ? visual?.accent ?? "#FFFFFF"
                      : SOC_COLORS.borderSubtle,
                  }}
                >
                  {Icon ? (
                    <Icon size={12} color={isSelected ? visual?.text : "#8A8A8A"} />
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
                </Pressable>
              );
            })}
            <Pressable
              onPress={() => setRuleConfirmedOnly((prev) => !prev)}
              accessibilityRole="button"
              accessibilityState={{ selected: ruleConfirmedOnly }}
              accessibilityLabel="Toggle rule-confirmed alerts only"
              className="min-h-[32px] flex-row items-center gap-1.5 border px-3 py-1"
              style={{
                borderRadius: 4,
                backgroundColor: ruleConfirmedOnly
                  ? "rgba(230, 194, 128, 0.16)"
                  : SOC_COLORS.bgNested,
                borderColor: ruleConfirmedOnly
                  ? "rgba(230, 194, 128, 0.55)"
                  : SOC_COLORS.borderSubtle,
              }}
            >
              <ShieldCheck size={12} color={ruleConfirmedOnly ? "#F3D9A4" : "#8A8A8A"} />
              <Text
                className="font-mono text-[11px] font-bold"
                style={{ color: ruleConfirmedOnly ? "#F3D9A4" : "#E5E5E5" }}
              >
                Rule-Confirmed Only
              </Text>
            </Pressable>
          </View>

          <Text
            className="font-mono text-[11px] font-semibold"
            style={{ color: "#8A8A8A", fontVariant: ["tabular-nums"] }}
          >
            {filteredAlerts.length} matching records
          </Text>
        </View>

        {/* FluidSegmentedControl for Proto + Sort + Sensor chips */}
        <View
          className="flex-row flex-wrap items-center justify-between gap-3 pt-3"
          style={{ borderTopWidth: 1, borderTopColor: "rgba(255, 255, 255, 0.10)" }}
        >
          <View className="flex-row flex-wrap items-center gap-2">
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 1.0 }}
            >
              Proto
            </Text>
            <FluidSegmentedControl
              compact
              mono
              accessibilityLabel="Filter by protocol"
              value={protocolFilter}
              onChange={(v) => setProtocolFilter(v as ProtocolFilter)}
              options={PROTOCOL_OPTIONS}
            />
          </View>

          <View className="flex-row flex-wrap items-center gap-1.5">
            <Text
              className="mr-1 font-mono text-[10px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 1.0 }}
            >
              Sensor
            </Text>
            {sensorOptions.map((sid) => {
              const selected = sensorFilter === sid;
              return (
                <Pressable
                  key={sid}
                  onPress={() => setSensorFilter(sid)}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                  className="min-h-[30px] justify-center border px-2.5 py-1"
                  style={{
                    borderRadius: 4,
                    backgroundColor: selected ? "#FFFFFF" : SOC_COLORS.bgNested,
                    borderColor: selected ? "#FFFFFF" : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="font-mono text-[10px] font-bold"
                    style={{ color: selected ? "#050505" : "#B3B3B3" }}
                  >
                    {sid}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="flex-row flex-wrap items-center gap-2">
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{ color: "#8A8A8A", letterSpacing: 1.0 }}
            >
              Sort
            </Text>
            <FluidSegmentedControl
              compact
              accessibilityLabel="Sort historical alerts"
              value={sortMode}
              onChange={(v) => setSortMode(v as SortMode)}
              options={SORT_OPTIONS}
            />
          </View>
        </View>
      </View>

      {/* NDR Investigation & Containment Views (compact row right above alerts) */}
      <AlertsNdrViews
        isFocused={isFocused}
        isReadOnly={authEnabled && userRole !== "admin"}
        onSelectIpFilter={(ip) => handleSearchChange(ip)}
        onRequestLogin={openLoginModal}
      />
    </View>
  );

  const renderEmpty = () => {
    if (alertsQuery.isLoading) {
      return (
        <View
          style={SURFACE_CARD_STYLE}
          className="soc-glass items-center justify-center border py-12"
        >
          <ActivityIndicator size="small" color="#E6C280" />
          <Text className="mt-3 font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
            Fetching persisted alerts...
          </Text>
        </View>
      );
    }

    if (alertsQuery.isError) {
      return (
        <View
          style={{
            borderColor: "rgba(239, 68, 68, 0.48)",
            backgroundColor: "rgba(239, 68, 68, 0.08)",
            borderRadius: 4,
          }}
          className="items-center justify-center border px-6 py-10"
        >
          <GlitchText
            mode="slices"
            trigger="always"
            speed={0.8}
            intensity={0.45}
            offset={5}
            fontSize={13}
            fontWeight={700}
            color="#FCA5A5"
            shadowColors={["#ef4444", "#A3A3A3"]}
          >
            Failed to Load Alert History
          </GlitchText>
          <Text className="mt-1.5 text-center text-[12px]" style={{ color: "#B3B3B3" }}>
            {alertsQuery.error instanceof Error
              ? alertsQuery.error.message
              : "Backend API unreachable."}
          </Text>
        </View>
      );
    }

    return (
      <View
        style={SURFACE_CARD_STYLE}
        className="soc-glass items-center justify-center border border-dashed px-6 py-10"
      >
        <ShieldCheck size={24} color="#E6C280" />
        <Text className="font-display mt-3 text-[15px] font-bold text-white">
          No Matching Historical Alerts
        </Text>
        <Text className="mt-1 text-center text-[12px]" style={{ color: "#8A8A8A" }}>
          Adjust your search query or severity filter. Real-time detections from
          Live Monitor are stored here.
        </Text>
      </View>
    );
  };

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
        initialNumToRender={15}
        maxToRenderPerBatch={20}
        windowSize={7}
      />

      <AlertDetailSheet
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onAlertUpdated={(updated) => {
          setSelectedAlert(updated);
          void alertsQuery.refetch();
        }}
      />
    </SafeAreaView>
  );
}
