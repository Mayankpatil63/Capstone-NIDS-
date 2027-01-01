import React, { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Platform,
  Pressable,
  ScrollView,
  Text,
  TextInput,
  View,
  useWindowDimensions,
} from "react-native";
import { useIsFocused } from "@react-navigation/native";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import Svg, {
  Circle,
  Defs,
  G,
  Line,
  Path,
  Rect,
  LinearGradient as SvgLinearGradient,
  Stop,
  Text as SvgText,
} from "react-native-svg";
import {
  ArrowDown,
  BrainCircuit,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Cpu,
  Database,
  GitBranch,
  Layers,
  Network,
  Radio,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Workflow,
} from "lucide-react-native";
import type { ComponentType } from "react";
import { SafeAreaView } from "react-native-safe-area-context";
import ArchitectureLiveVisualizer from "@/components/ArchitectureLiveVisualizer";
import ArchitectureModelDiagnostics from "@/components/ArchitectureModelDiagnostics";
import ArchitectureRuleAndAllowlistPanel from "@/components/ArchitectureRuleAndAllowlistPanel";
import { CountUpText, useTabFocusReplay } from "@/components/CountUpText";
import { FluidSegmentedControl } from "@/components/FluidSegmentedControl";
import GlitchText from "@/components/GlitchText";
import { NidsSentinelLogo } from "@/components/NidsSentinelLogo";
import {
  fetchDetectionRules,
  fetchHealthStatus,
  fetchModelMetrics,
  fetchRetrainStatus,
  fetchSensors,
  fetchSystemProfile,
  triggerModelRetrain,
  updateRuleThresholds,
  uploadDatasetFile,
} from "@/lib/api";
import { formatCompactNumber, formatPercent } from "@/lib/format";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import { useNidsStore } from "@/store/useNidsStore";
import type { DetectionRuleSpec, RuleThresholdKey } from "@/types/nids";

interface StageSpec {
  id: string;
  step: string;
  title: string;
  subtitle: string;
  modulePath: string;
  accent: string;
  tintBg: string;
  border: string;
  icon: ComponentType<{ size?: number; color?: string }>;
  summary: string;
  inputs: string[];
  outputs: string[];
  mechanics: string[];
}

const PIPELINE_STAGES: StageSpec[] = [
  {
    id: "capture",
    step: "01",
    title: "Traffic Capture",
    subtitle: "Scapy AsyncSniffer",
    modulePath: "backend/capture/sniffer.py",
    accent: "#FFFFFF",
    tintBg: "rgba(255, 255, 255, 0.08)",
    border: "rgba(255, 255, 255, 0.30)",
    icon: Radio,
    summary:
      "Captures live IPv4 frames off the host network interface asynchronously without blocking FastAPI, normalizing TCP, UDP, and ICMP headers into structured PacketEvent records.",
    inputs: ["Raw IPv4 packets (filter='ip')", "TCP flags, ports, payload size"],
    outputs: ["Bounded Queue (max 2,000 events)", "Normalized PacketEvent stream"],
    mechanics: [
      "Background capture thread drained in up to 500-packet batches every 1.0s.",
      "Infers NSL-KDD service classes (http, ssh, ftp, dns, smtp, eco_i, private).",
      "Evicts oldest buffered event under burst overflow to protect host memory.",
    ],
  },
  {
    id: "features",
    step: "02",
    title: "Traffic Summary",
    subtitle: "10s Sliding Window",
    modulePath: "backend/capture/flow_extractor.py",
    accent: "#E5E5E5",
    tintBg: "rgba(255, 255, 255, 0.06)",
    border: "rgba(255, 255, 255, 0.24)",
    icon: SlidersHorizontal,
    summary:
      "Aggregates packets into bidirectional flow statistics and host-window connection rates, transforming 30 raw NSL-KDD attributes into a 45-dimensional Float32 feature tensor.",
    inputs: ["PacketEvent batch", "10.0s sliding deque (max 4,000 events)"],
    outputs: ["27 numeric + 3 categorical fields", "45-dim scaled + one-hot matrix"],
    mechanics: [
      "Maps raw TCP flags into NSL-KDD states (SF, S0, REJ, RSTO, SH, OTH).",
      "Computes count, srv_count, serror_rate, rerror_rate, same_srv_rate, and dst_host_* rates.",
      "Transforms rows through the persisted sklearn ColumnTransformer identically to training.",
    ],
  },
  {
    id: "detection",
    step: "03",
    title: "Security & AI Check",
    subtitle: "Dual Detection Core",
    modulePath: "backend/detection/rules.py + ml_engine.py",
    accent: "#E6C280",
    tintBg: "rgba(230, 194, 128, 0.12)",
    border: "rgba(230, 194, 128, 0.45)",
    icon: BrainCircuit,
    summary:
      "Inspects traffic in parallel across deterministic stateful rules and a 4-model ML/DL ensemble so both known flood/scan signatures and novel zero-day anomalies are caught.",
    inputs: ["PacketEvent (Rule Engine)", "45-dim Float32 tensor (ML Engine)"],
    outputs: ["RuleHit (SYN_FLOOD / PORT_SCAN / ICMP_SWEEP)", "RF Binary, RF Multiclass, 1D-CNN, IsoForest"],
    mechanics: [
      "Fuses Random Forest Binary + PyTorch NidsDeep1DCNN (0.4 * RF + 0.6 * CNN).",
      "Random Forest Multiclass classifies Normal, DoS, Probe, R2L, and U2R families.",
      "Isolation Forest normalizes outlier scores via 1 / (1 + exp(8 * decision_score)).",
    ],
  },
  {
    id: "correlator",
    step: "04",
    title: "Risk Grader",
    subtitle: "Fusion & Deduplication",
    modulePath: "backend/detection/correlator.py",
    accent: "#F3D9A4",
    tintBg: "rgba(230, 194, 128, 0.10)",
    border: "rgba(230, 194, 128, 0.38)",
    icon: ShieldAlert,
    summary:
      "Unifies rule hits and ML probability gates into severity-graded alerts while filtering burst duplicates via a per-source 2.5s cooldown cache.",
    inputs: ["RuleHit | None", "ML/DL score bundle + flow_features"],
    outputs: ["Unified SOC AlertItem (UUID + UTC ISO)", "CRITICAL | HIGH | MEDIUM | LOW"],
    mechanics: [
      "Deterministic rules take priority; ML triggers on Multiclass >= 0.50, Binary >= 0.55, or (CNN >= 0.65 & Anomaly >= 0.55).",
      "Escalates DoS/U2R >= 0.90 to CRITICAL; R2L or >= 0.80 to HIGH; Probe or Anomaly >= 0.65 to MEDIUM.",
      "Deduplicates repeated triggers per (src_ip, attack_family, rule_triggered) within 2.5s.",
    ],
  },
  {
    id: "streaming",
    step: "05",
    title: "Final Action",
    subtitle: "SQLite + WebSockets",
    modulePath: "backend/storage/database.py + api/routes.py",
    accent: "#FFFFFF",
    tintBg: "rgba(255, 255, 255, 0.08)",
    border: "rgba(255, 255, 255, 0.28)",
    icon: Database,
    summary:
      "Commits alerts and 1-second traffic counters asynchronously to SQLite while streaming live events over WebSocket into the dashboard's 150ms batched Zustand store.",
    inputs: ["Correlated AlertItem[]", "1.0s pkt/s & bytes/s counters"],
    outputs: ["SQLite (alerts, traffic_stats)", "WS /ws/alerts + REST /api/* + CSV"],
    mechanics: [
      "Async SQLAlchemy + aiosqlite persists forensic history without stalling inference.",
      "Broadcasts initial snapshot plus live incremental alert & stats frames over WebSocket.",
      "Frontend batches updates in 150ms windows for smooth chart rendering.",
    ],
  },
];

const RULE_COLOR_MAP: Record<string, string> = {
  SYN_FLOOD: "#FCA5A5",
  SQLI_SIGNATURE: "#FCA5A5",
  BRUTE_FORCE: "#F3D9A4",
  PORT_SCAN: "#F3D9A4",
  ICMP_SWEEP: "#FFFFFF",
  C2_BEACONING: "#E6C280",
  DNS_DGA_TUNNEL: "#E5E5E5",
};

const DEFAULT_RULES: DetectionRuleSpec[] = [
  {
    rule: "SYN_FLOOD",
    severity: "CRITICAL",
    family: "DoS",
    window_sec: 5,
    threshold: 50,
    threshold_key: "syn_flood_threshold",
    description: "> 50 unacked SYNs (S0/SH) per src or target; decremented by matching ACK/SF",
    hits: 0,
  },
  {
    rule: "SQLI_SIGNATURE",
    severity: "CRITICAL",
    family: "R2L",
    window_sec: 0,
    threshold: null,
    threshold_key: null,
    description: "Payload regex match for UNION SELECT, OR '1'='1, DROP TABLE, SLEEP(), or --",
    hits: 0,
  },
  {
    rule: "BRUTE_FORCE",
    severity: "HIGH",
    family: "R2L",
    window_sec: 15,
    threshold: 8,
    threshold_key: "brute_force_threshold",
    description: "> 8 auth-port retries/HTTP 401/403 in 15s (or >= 5 failed logins)",
    hits: 0,
  },
  {
    rule: "PORT_SCAN",
    severity: "HIGH",
    family: "Probe",
    window_sec: 10,
    threshold: 15,
    threshold_key: "port_scan_threshold",
    description: "> 15 distinct destination ports contacted from a single source IP",
    hits: 0,
  },
  {
    rule: "ICMP_SWEEP",
    severity: "MEDIUM",
    family: "Probe",
    window_sec: 10,
    threshold: 12,
    threshold_key: "icmp_sweep_threshold",
    description: "> 12 distinct destination IPs probed via ICMP from a single source IP",
    hits: 0,
  },
  {
    rule: "C2_BEACONING",
    severity: "HIGH",
    family: "R2L",
    window_sec: 60,
    threshold: 6,
    threshold_key: null,
    description: ">= 6 periodic outbound flows (low jitter CV <= 0.12) within 60s (encrypted C2 / TLS metadata)",
    hits: 0,
  },
  {
    rule: "DNS_DGA_TUNNEL",
    severity: "HIGH",
    family: "R2L",
    window_sec: 30,
    threshold: 12,
    threshold_key: null,
    description: "High-entropy DNS label (>= 3.8 bits, len >= 18), oversized label (>= 50), or >= 12 unique subdomains",
    hits: 0,
  },
];

function TopologyDiagram({
  selectedId,
  onSelect,
}: {
  selectedId: string;
  onSelect: (id: string) => void;
}) {
  const isSel = (id: string) => selectedId === id;

  return (
    <View
      className="overflow-hidden border p-2"
      style={{
        backgroundColor: "#050505",
        borderColor: "rgba(255, 255, 255, 0.10)",
        borderRadius: 4,
      }}
    >
      <Svg viewBox="0 0 920 220" width="100%" height={185}>
        <Defs>
          <SvgLinearGradient id="pipeMono" x1="0%" y1="0%" x2="100%" y2="0%">
            <Stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.45" />
            <Stop offset="50%" stopColor="#FFFFFF" stopOpacity="0.82" />
            <Stop offset="100%" stopColor="#E6C280" stopOpacity="0.85" />
          </SvgLinearGradient>
          <SvgLinearGradient id="pipeBrass" x1="0%" y1="0%" x2="100%" y2="0%">
            <Stop offset="0%" stopColor="#A3A3A3" stopOpacity="0.5" />
            <Stop offset="100%" stopColor="#E6C280" stopOpacity="0.92" />
          </SvgLinearGradient>
        </Defs>

        {[120, 280, 460, 640, 800].map((gx) => (
          <Line
            key={gx}
            x1={gx}
            y1={16}
            x2={gx}
            y2={204}
            stroke="rgba(255,255,255,0.06)"
            strokeWidth={1}
            strokeDasharray="3 5"
          />
        ))}

        <Path d="M 180 110 L 230 110" stroke="url(#pipeMono)" strokeWidth={2.4} fill="none" />
        <Path d="M 380 110 C 415 110, 415 56, 445 56" stroke="url(#pipeBrass)" strokeWidth={2.2} fill="none" />
        <Path d="M 380 110 C 415 110, 415 164, 445 164" stroke="url(#pipeMono)" strokeWidth={2.2} fill="none" />
        <Path d="M 605 56 C 632 56, 632 110, 655 110" stroke="url(#pipeBrass)" strokeWidth={2.2} fill="none" />
        <Path d="M 605 164 C 632 164, 632 110, 655 110" stroke="url(#pipeMono)" strokeWidth={2.2} fill="none" />
        <Path d="M 785 110 L 820 110" stroke="url(#pipeBrass)" strokeWidth={2.4} fill="none" />

        <Circle cx={205} cy={110} r={3.5} fill="#FFFFFF" />
        <Circle cx={414} cy={83} r={3.2} fill="#E6C280" />
        <Circle cx={414} cy={137} r={3.2} fill="#FFFFFF" />
        <Circle cx={630} cy={83} r={3.2} fill="#E6C280" />
        <Circle cx={630} cy={137} r={3.2} fill="#FFFFFF" />
        <Circle cx={802} cy={110} r={3.5} fill="#E6C280" />

        <G onPress={() => onSelect("capture")}>
          <Rect
            x={16} y={74} width={164} height={72} rx={4}
            fill={isSel("capture") ? "#161616" : "#0C0C0C"}
            stroke={isSel("capture") ? "#FFFFFF" : "rgba(255,255,255,0.18)"}
            strokeWidth={isSel("capture") ? 1.8 : 1.1}
          />
          <SvgText x={30} y={98} fill="#8A8A8A" fontSize={10} fontWeight="bold">01 · PACKET INGEST</SvgText>
          <SvgText x={30} y={118} fill="#FFFFFF" fontSize={13} fontWeight="bold">Scapy AsyncSniffer</SvgText>
          <SvgText x={30} y={135} fill="#B3B3B3" fontSize={10}>IPv4 TCP / UDP / ICMP</SvgText>
        </G>

        <G onPress={() => onSelect("features")}>
          <Rect
            x={230} y={74} width={150} height={72} rx={4}
            fill={isSel("features") ? "#161616" : "#0C0C0C"}
            stroke={isSel("features") ? "#FFFFFF" : "rgba(255,255,255,0.18)"}
            strokeWidth={isSel("features") ? 1.8 : 1.1}
          />
          <SvgText x={244} y={98} fill="#8A8A8A" fontSize={10} fontWeight="bold">02 · FEATURE ENGINE</SvgText>
          <SvgText x={244} y={118} fill="#FFFFFF" fontSize={13} fontWeight="bold">10s Flow Window</SvgText>
          <SvgText x={244} y={135} fill="#B3B3B3" fontSize={10}>45-dim NSL-KDD Vector</SvgText>
        </G>

        <G onPress={() => onSelect("detection")}>
          <Rect
            x={445} y={22} width={160} height={68} rx={4}
            fill={isSel("detection") ? "#161616" : "#0C0C0C"}
            stroke={isSel("detection") ? "#E6C280" : "rgba(230,194,128,0.34)"}
            strokeWidth={isSel("detection") ? 1.8 : 1.1}
          />
          <SvgText x={459} y={44} fill="#E6C280" fontSize={10} fontWeight="bold">03A · SIGNATURE RULES</SvgText>
          <SvgText x={459} y={63} fill="#FFFFFF" fontSize={12.5} fontWeight="bold">SYN · PortScan · ICMP</SvgText>
          <SvgText x={459} y={79} fill="#B3B3B3" fontSize={10}>Stateful Sliding Deques</SvgText>
        </G>

        <G onPress={() => onSelect("detection")}>
          <Rect
            x={445} y={130} width={160} height={68} rx={4}
            fill={isSel("detection") ? "#161616" : "#0C0C0C"}
            stroke={isSel("detection") ? "#E6C280" : "rgba(255,255,255,0.18)"}
            strokeWidth={isSel("detection") ? 1.8 : 1.1}
          />
          <SvgText x={459} y={152} fill="#E6C280" fontSize={10} fontWeight="bold">03B · ML / DL CORE</SvgText>
          <SvgText x={459} y={171} fill="#FFFFFF" fontSize={12.5} fontWeight="bold">RF + 1D-CNN + IsoForest</SvgText>
          <SvgText x={459} y={187} fill="#B3B3B3" fontSize={10}>0.4 RF + 0.6 CNN + Zero-Day</SvgText>
        </G>

        <G onPress={() => onSelect("correlator")}>
          <Rect
            x={655} y={74} width={130} height={72} rx={4}
            fill={isSel("correlator") ? "#161616" : "#0C0C0C"}
            stroke={isSel("correlator") ? "#E6C280" : "rgba(255,255,255,0.18)"}
            strokeWidth={isSel("correlator") ? 1.8 : 1.1}
          />
          <SvgText x={667} y={98} fill="#E6C280" fontSize={10} fontWeight="bold">04 · FUSION</SvgText>
          <SvgText x={667} y={118} fill="#FFFFFF" fontSize={13} fontWeight="bold">Correlator</SvgText>
          <SvgText x={667} y={135} fill="#B3B3B3" fontSize={10}>2.5s Cooldown Dedup</SvgText>
        </G>

        <G onPress={() => onSelect("streaming")}>
          <Rect
            x={820} y={74} width={88} height={72} rx={4}
            fill={isSel("streaming") ? "#161616" : "#0C0C0C"}
            stroke={isSel("streaming") ? "#FFFFFF" : "rgba(255,255,255,0.18)"}
            strokeWidth={isSel("streaming") ? 1.8 : 1.1}
          />
          <SvgText x={830} y={98} fill="#8A8A8A" fontSize={10} fontWeight="bold">05 · SOC</SvgText>
          <SvgText x={830} y={118} fill="#FFFFFF" fontSize={12.5} fontWeight="bold">SQLite</SvgText>
          <SvgText x={830} y={135} fill="#B3B3B3" fontSize={10}>+ WS Live</SvgText>
        </G>
      </Svg>
    </View>
  );
}

function UtilizationBar({
  label,
  value,
  max,
  color,
  unit = "",
}: {
  label: string;
  value: number;
  max: number;
  color: string;
  unit?: string;
}) {
  const safeMax = Math.max(1, max);
  const ratio = Math.min(1, Math.max(0, value / safeMax));
  const pct = Math.round(ratio * 100);
  return (
    <View className="mt-2 gap-1">
      <View className="flex-row items-center justify-between">
        <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
          {label}
        </Text>
        <Text className="font-mono text-[10px] font-bold" style={{ color }}>
          {formatCompactNumber(value)} / {formatCompactNumber(safeMax)}
          {unit ? ` ${unit}` : ""} ({pct}%)
        </Text>
      </View>
      <View
        className="h-1.5 w-full overflow-hidden"
        style={{ backgroundColor: "rgba(255,255,255,0.08)", borderRadius: 2 }}
      >
        <View
          className="h-full"
          style={{ width: `${Math.max(pct, value > 0 ? 4 : 0)}%`, backgroundColor: color }}
        />
      </View>
    </View>
  );
}

export default function ArchitectureScreen() {
  const isFocused = useIsFocused();
  const replayKey = useTabFocusReplay(isFocused);
  const queryClient = useQueryClient();
  const { width } = useWindowDimensions();
  const isWide = width >= 920;
  const [selectedId, setSelectedId] = useState<string>("capture");
  const [archView, setArchView] = useState<"pipeline" | "models" | "controls">("pipeline");
  const [selectedRule, setSelectedRule] = useState<string | null>("SYN_FLOOD");
  const [selectedSafeguard, setSelectedSafeguard] = useState<string | null>(null);
  const [dualTrackTab, setDualTrackTab] = useState<"rules" | "neural" | "fusion">("fusion");
  const [showHeaderInspector, setShowHeaderInspector] = useState(false);
  const [uploadedDataset, setUploadedDataset] = useState<{
    filename: string;
    rows: number;
  } | null>(null);
  const [fastRetrainMode, setFastRetrainMode] = useState(true);
  const [retrainMessage, setRetrainMessage] = useState<string | null>(null);
  const [isRetrainSubmitting, setIsRetrainSubmitting] = useState(false);
  const [thresholdDrafts, setThresholdDrafts] = useState<Record<string, string>>({});
  const [ruleTuningMessage, setRuleTuningMessage] = useState<string | null>(null);

  const authEnabled = useNidsStore((s) => s.authEnabled);
  const userRole = useNidsStore((s) => s.userRole);
  const openLoginModal = useNidsStore((s) => s.openLoginModal);
  const isReadOnly = authEnabled && userRole !== "admin";

  const healthQuery = useQuery({
    queryKey: ["system-health"],
    queryFn: fetchHealthStatus,
    refetchInterval: 10000,
    enabled: isFocused,
  });

  const systemProfileQuery = useQuery({
    queryKey: ["system-profile"],
    queryFn: fetchSystemProfile,
    refetchInterval: 3000,
    enabled: isFocused,
  });

  const metricsQuery = useQuery({
    queryKey: ["model-metrics"],
    queryFn: fetchModelMetrics,
    staleTime: 30000,
    enabled: isFocused,
  });

  const rulesQuery = useQuery({
    queryKey: ["detection-rules"],
    queryFn: fetchDetectionRules,
    refetchInterval: 5000,
    enabled: isFocused,
  });

  const sensorsQuery = useQuery({
    queryKey: ["sensor-fleet"],
    queryFn: fetchSensors,
    refetchInterval: 5000,
    enabled: isFocused,
  });

  const retrainStatusQuery = useQuery({
    queryKey: ["model-retrain-status"],
    queryFn: fetchRetrainStatus,
    enabled: isFocused,
    refetchInterval: (q) => (q.state.data?.state === "running" ? 1000 : 15000),
  });

  const retrainState = retrainStatusQuery.data;

  useEffect(() => {
    if (retrainState?.state === "completed") {
      void metricsQuery.refetch();
      void healthQuery.refetch();
      void queryClient.invalidateQueries({ queryKey: ["training-history"] });
    }
  }, [healthQuery, metricsQuery, queryClient, retrainState?.completed_at, retrainState?.state]);

  const handlePickAndUploadCsv = () => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    if (Platform.OS !== "web" || typeof document === "undefined") return;
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".csv,.txt";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      setIsRetrainSubmitting(true);
      setRetrainMessage(null);
      try {
        const res = await uploadDatasetFile(file);
        setUploadedDataset({ filename: res.filename, rows: res.rows });
        setRetrainMessage(`Uploaded ${res.filename} (${res.rows} rows). Ready to retrain.`);
      } catch (err) {
        setRetrainMessage(err instanceof Error ? err.message : "Dataset upload failed.");
      } finally {
        setIsRetrainSubmitting(false);
      }
    };
    input.click();
  };

  const handleStartRetrain = async () => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    setIsRetrainSubmitting(true);
    setRetrainMessage(null);
    try {
      await triggerModelRetrain(uploadedDataset?.filename ?? null, fastRetrainMode);
      setRetrainMessage(
        fastRetrainMode
          ? "Fast retrain started (6 CNN epochs / 25k stratified cap). Hot-reload runs on completion."
          : "Full retrain started (up to 14 CNN epochs / full dataset). Hot-reload runs on completion."
      );
      void retrainStatusQuery.refetch();
    } catch (err) {
      setRetrainMessage(err instanceof Error ? err.message : "Failed to start model retraining.");
    } finally {
      setIsRetrainSubmitting(false);
    }
  };

  const activeStage =
    PIPELINE_STAGES.find((stage) => stage.id === selectedId) ?? PIPELINE_STAGES[0];
  const health = healthQuery.data;
  const sysProfile = systemProfileQuery.data;
  const liveCounters = sysProfile?.live_counters;
  const pipelineCaps = sysProfile?.pipeline_caps;
  const metrics = metricsQuery.data;
  const activeRules = rulesQuery.data?.items?.length ? rulesQuery.data.items : DEFAULT_RULES;
  const sensors = sensorsQuery.data?.items ?? [];
  const hasSystemIssue = healthQuery.isError || metricsQuery.isError;

  const handleSaveRuleThreshold = async (ruleName: string, key: RuleThresholdKey) => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    const raw = (thresholdDrafts[ruleName] ?? "").trim();
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 1) {
      setRuleTuningMessage("Threshold must be a positive integer >= 1.");
      return;
    }
    setRuleTuningMessage(null);
    try {
      await updateRuleThresholds({ [key]: parsed });
      setRuleTuningMessage(`Updated ${ruleName} threshold to ${parsed}.`);
      void rulesQuery.refetch();
    } catch (err) {
      setRuleTuningMessage(err instanceof Error ? err.message : "Failed to update rule threshold.");
    }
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
      <ScrollView
        style={{ flex: 1, backgroundColor: "transparent" }}
        contentContainerStyle={{
          paddingHorizontal: 16,
          paddingTop: 14,
          paddingBottom: 96,
          maxWidth: 1280,
          width: "100%",
          alignSelf: "center",
          gap: 14,
        }}
      >
        {/* Clean Editorial Header + Sub-View Switcher (antislop-ui: zero scroll-wall) */}
        <View
          className="gap-3.5 pb-3.5 pt-2"
          style={{ borderBottomWidth: 1, borderBottomColor: "rgba(255, 255, 255, 0.10)" }}
        >
          <View className="flex-row flex-wrap items-end justify-between gap-3">
            <View>
              <Text
                className="font-display text-[28px] font-bold tracking-tight text-white"
                style={{ letterSpacing: -0.9, lineHeight: 32 }}
              >
                How It Works<Text style={{ color: "#E6C280" }}>.</Text>
              </Text>
              <Text className="mt-1 text-[13px]" style={{ color: "#8A8A8A" }}>
                Inspect the 5-stage detection pipeline, model benchmarks, rules, and alert webhooks.
              </Text>
            </View>

            <View className="flex-row flex-wrap items-center gap-2">
              {hasSystemIssue ? (
                <Pressable
                  onPress={() => {
                    void healthQuery.refetch();
                    void metricsQuery.refetch();
                  }}
                  accessibilityRole="button"
                  style={{
                    borderColor: "rgba(239, 68, 68, 0.55)",
                    backgroundColor: "#140B0B",
                    borderRadius: 4,
                  }}
                  className="flex-row items-center gap-2 border px-3 py-1.5"
                >
                  <GlitchText
                    mode="slices"
                    trigger="always"
                    speed={0.85}
                    intensity={0.45}
                    offset={4}
                    fontSize={11}
                    fontWeight={700}
                    color="#FCA5A5"
                    shadowColors={["#ef4444", "#A3A3A3"]}
                  >
                    API TELEMETRY ISSUE
                  </GlitchText>
                </Pressable>
              ) : (
                <Pressable
                  onPress={() => setShowHeaderInspector((prev) => !prev)}
                  accessibilityRole="button"
                  style={{
                    borderColor: "rgba(230, 194, 128, 0.45)",
                    backgroundColor: "rgba(230, 194, 128, 0.10)",
                    borderRadius: 4,
                  }}
                  className="min-h-[32px] flex-row items-center gap-1.5 border px-3 py-1"
                >
                  <ShieldCheck size={13} color="#E6C280" />
                  <Text className="font-mono text-[10px] font-bold" style={{ color: "#F3D9A4" }}>
                    {health?.models_loaded ? "AI MODELS READY" : "ENGINE CHECK"}
                  </Text>
                </Pressable>
              )}
            </View>
          </View>

          <View className="flex-row flex-wrap items-center justify-between gap-2">
            <FluidSegmentedControl
              options={[
                { value: "pipeline", label: "Pipeline" },
                { value: "models", label: "Models & Data" },
                { value: "controls", label: "Controls & Webhooks" },
              ]}
              value={archView}
              onChange={(val) => setArchView(val as "pipeline" | "models" | "controls")}
              accessibilityLabel="How It Works section"
            />
            {metrics ? (
              <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
                {metrics.dataset_source ?? "NSL-KDD"} · {metrics.feature_count} features ·{" "}
                <CountUpText value={metrics.train_samples} format={formatCompactNumber} replayKey={replayKey} durationMs={950} style={{ color: "#FFFFFF", fontWeight: "700" }} /> train rows
              </Text>
            ) : null}
          </View>

          {showHeaderInspector ? (
            <View
              className="flex-row flex-wrap items-center justify-between gap-2 border px-3.5 py-2"
              style={{
                borderRadius: 4,
                borderColor: "rgba(255,255,255,0.12)",
                backgroundColor: "#0C0C0C",
              }}
            >
              <Text className="font-mono text-[11px]" style={{ color: "#E5E5E5" }}>
                Capture: {(health?.mode ?? "idle").toUpperCase()} · NIC:{" "}
                {sysProfile?.capture_interface ?? "auto/default"} · Models:{" "}
                {health?.models_loaded ? "RF + 1D-CNN + IsoForest Ready" : "Checking"}
              </Text>
              <Pressable
                onPress={() => {
                  void healthQuery.refetch();
                  void metricsQuery.refetch();
                  void systemProfileQuery.refetch();
                }}
                accessibilityRole="button"
                style={SURFACE_NESTED_STYLE}
                className="border px-2.5 py-1"
              >
                <Text className="font-mono text-[10px] font-bold" style={{ color: "#E6C280" }}>
                  Refresh
                </Text>
              </Pressable>
            </View>
          ) : null}
        </View>

        {archView === "pipeline" ? (
          <View style={{ gap: 14 }}>
        {/* Live 5-Stage Pipeline Visualizer (retains semantic cyan/amber/red verdicts inside canvas) */}
        <ArchitectureLiveVisualizer
          isActive={isFocused}
          isReadOnly={isReadOnly}
          onRequestLogin={openLoginModal}
        />

        {/* Interactive Pipeline Topology + 5 Stage Selector */}
        <View style={SURFACE_CARD_STYLE} className="soc-glass border p-4">
          <View className="mb-3 flex-row flex-wrap items-center justify-between gap-2">
            <View className="flex-row items-center gap-2">
              <GitBranch size={15} color="#E6C280" />
              <Text className="font-display text-[15px] font-bold text-white">
                End-to-End Signal Topology
              </Text>
            </View>
            <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
              1.0s async loop · 10.0s window · 150ms UI batching
            </Text>
          </View>

          <TopologyDiagram selectedId={activeStage.id} onSelect={setSelectedId} />

          <View className={`mt-3.5 ${isWide ? "flex-row items-stretch gap-2" : "gap-2"}`}>
            {PIPELINE_STAGES.map((stage, idx) => {
              const selected = stage.id === activeStage.id;
              const Icon = stage.icon;
              const stageMetric = !liveCounters
                ? null
                : stage.id === "capture"
                  ? `Q ${liveCounters.scapy_queue_len}/${pipelineCaps?.scapy_queue_max ?? 2000}`
                  : stage.id === "features"
                    ? `${liveCounters.flow_window_len}/${pipelineCaps?.flow_deque_max ?? 4000} ev`
                    : stage.id === "detection"
                      ? `${liveCounters.rule_tracked_events} tracked`
                      : stage.id === "correlator"
                        ? `${liveCounters.dedup_cache_len} dedup`
                        : `${formatCompactNumber(liveCounters.total_alerts)} alerts`;
              return (
                <React.Fragment key={stage.id}>
                  <Pressable
                    onPress={() => setSelectedId(stage.id)}
                    accessibilityRole="button"
                    accessibilityState={{ selected }}
                    accessibilityLabel={`Inspect architecture stage ${stage.step}: ${stage.title}`}
                    className="border p-3"
                    style={{
                      flex: isWide ? 1 : undefined,
                      borderRadius: 4,
                      backgroundColor: selected ? stage.tintBg : SOC_COLORS.bgNested,
                      borderColor: selected ? stage.accent : SOC_COLORS.borderSubtle,
                    }}
                  >
                    <View className="flex-row items-center justify-between">
                      <Text
                        className="font-mono text-[10px] font-bold tracking-wider"
                        style={{ color: stage.accent }}
                      >
                        {stage.step}
                      </Text>
                      <Icon size={14} color={stage.accent} />
                    </View>
                    <Text className="font-display mt-2 text-[14px] font-bold text-white">
                      {stage.title}
                    </Text>
                    <Text className="mt-0.5 text-[11px]" style={{ color: "#8A8A8A" }}>
                      {stage.subtitle}
                    </Text>
                    {stageMetric ? (
                      <Text
                        className="mt-2 font-mono text-[10px] font-bold"
                        style={{ color: stage.accent }}
                      >
                        {stageMetric}
                      </Text>
                    ) : null}
                  </Pressable>

                  {idx < PIPELINE_STAGES.length - 1 ? (
                    <View className="items-center justify-center">
                      {isWide ? (
                        <ChevronRight size={14} color="#525252" />
                      ) : (
                        <ArrowDown size={13} color="#525252" />
                      )}
                    </View>
                  ) : null}
                </React.Fragment>
              );
            })}
          </View>

          {/* Selected Stage Inspector */}
          <View
            className="mt-4 border p-4"
            style={{
              borderRadius: 4,
              backgroundColor: "#0A0A0A",
              borderColor: activeStage.border,
            }}
          >
            <View className="flex-row flex-wrap items-center justify-between gap-2">
              <View className="flex-row items-center gap-2">
                <activeStage.icon size={16} color={activeStage.accent} />
                <Text className="font-display text-[15px] font-bold text-white">
                  {activeStage.step} · {activeStage.title}
                </Text>
              </View>
              <View
                className="border px-2.5 py-1"
                style={{
                  borderRadius: 4,
                  backgroundColor: activeStage.tintBg,
                  borderColor: activeStage.border,
                }}
              >
                <Text className="font-mono text-[10px] font-bold" style={{ color: activeStage.accent }}>
                  {activeStage.modulePath}
                </Text>
              </View>
            </View>

            <Text className="mt-2.5 text-[12px] leading-5" style={{ color: "#E5E5E5" }}>
              {activeStage.summary}
            </Text>

            <View className={`mt-3.5 gap-3 ${isWide ? "flex-row" : ""}`}>
              <View style={SURFACE_NESTED_STYLE} className="flex-1 border p-3.5">
                <Text
                  className="font-mono text-[10px] font-bold uppercase"
                  style={{ color: "#8A8A8A", letterSpacing: 1.0 }}
                >
                  Inputs &amp; Outputs
                </Text>
                {activeStage.inputs.map((inp) => (
                  <Text key={inp} className="mt-2 font-mono text-[11px] text-white">
                    IN · {inp}
                  </Text>
                ))}
                {activeStage.outputs.map((out) => (
                  <Text key={out} className="mt-1.5 font-mono text-[11px]" style={{ color: "#E6C280" }}>
                    OUT · {out}
                  </Text>
                ))}
              </View>

              <View style={SURFACE_NESTED_STYLE} className="flex-[1.5] border p-3.5">
                <Text
                  className="font-mono text-[10px] font-bold uppercase"
                  style={{ color: "#8A8A8A", letterSpacing: 1.0 }}
                >
                  Internal Mechanics
                </Text>
                {activeStage.mechanics.map((item) => (
                  <Text key={item} className="mt-2 text-[12px] leading-5" style={{ color: "#E5E5E5" }}>
                    • {item}
                  </Text>
                ))}
              </View>
            </View>
          </View>
        </View>

        {/* Dual-Track Detection Engine Blueprint + Ensemble Gate */}
        <View className={isWide ? "flex-row gap-3.5" : "gap-3.5"}>
          <View
            className="soc-glass border p-4"
            style={{
              flex: isWide ? 1 : undefined,
              ...SURFACE_CARD_STYLE,
            }}
          >
            <View className="flex-row items-center justify-between gap-2">
              <View className="flex-row items-center gap-2">
                <Layers size={16} color="#FFFFFF" />
                <Text className="font-display text-[15px] font-bold text-white">
                  Dual-Track Detection Core
                </Text>
              </View>
              <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                SYNC PIPELINE
              </Text>
            </View>

            <View className="mt-3">
              <FluidSegmentedControl
                compact
                accessibilityLabel="Dual-track view"
                value={dualTrackTab}
                onChange={(v) => setDualTrackTab(v as "rules" | "neural" | "fusion")}
                options={[
                  { value: "rules", label: "Signature", tone: "brass" },
                  { value: "neural", label: "Neural", tone: "default" },
                  { value: "fusion", label: "Fusion Gate", tone: "default" },
                ]}
              />
            </View>

            <View style={SURFACE_NESTED_STYLE} className="mt-3 border p-3.5">
              <Text className="font-display text-[14px] font-bold text-white">
                {dualTrackTab === "rules"
                  ? "Track A · Deterministic Signature Deques"
                  : dualTrackTab === "neural"
                    ? "Track B · RF + PyTorch 1D-CNN + IsoForest"
                    : "Converged Signature + Neural Correlator"}
              </Text>
              <Text className="mt-1.5 text-[12px] leading-5" style={{ color: "#B3B3B3" }}>
                {dualTrackTab === "rules"
                  ? "Lock-free O(1) sliding time windows evaluate SYN floods (5s), port sweeps (10s), ICMP host scans (10s), and payload patterns with sub-millisecond latency."
                  : dualTrackTab === "neural"
                    ? "Scores 45-dimensional NSL-KDD tensors in parallel across Random Forest multiclass classifiers, 1D-CNN sequence filters, and Isolation Forest novelty estimators."
                    : "Every flow executes Track A deterministic rules alongside Track B neural scoring before passing a 2.5s cooldown dedup gate into the SQLite & WebSocket store."}
              </Text>
            </View>

            <View className="mt-3 flex-row flex-wrap gap-2">
              <View style={SURFACE_NESTED_STYLE} className="min-w-[120px] flex-1 border p-3">
                <Text className="font-mono text-[9px] font-bold uppercase" style={{ color: "#8A8A8A" }}>
                  Window Horizon
                </Text>
                <Text className="mt-1 font-mono text-[12px] font-bold text-white">
                  5s SYN · 10s Flow
                </Text>
              </View>
              <View style={SURFACE_NESTED_STYLE} className="min-w-[120px] flex-1 border p-3">
                <Text className="font-mono text-[9px] font-bold uppercase" style={{ color: "#8A8A8A" }}>
                  Alert Cooldown
                </Text>
                <Text className="mt-1 font-mono text-[12px] font-bold" style={{ color: "#E6C280" }}>
                  2.5s Dedup Gate
                </Text>
              </View>
              <View style={SURFACE_NESTED_STYLE} className="min-w-[120px] flex-1 border p-3">
                <Text className="font-mono text-[9px] font-bold uppercase" style={{ color: "#8A8A8A" }}>
                  Holdout AUC
                </Text>
                <Text className="mt-1 font-mono text-[12px] font-bold text-white">
                  {metrics?.holdout_cnn_auc ? formatPercent(metrics.holdout_cnn_auc) : "Active"}
                </Text>
              </View>
            </View>
          </View>

          <View
            style={{
              flex: isWide ? 1.15 : undefined,
              ...SURFACE_CARD_STYLE,
            }}
            className="soc-glass border p-4"
          >
            <View className="flex-row items-center justify-between">
              <View className="flex-row items-center gap-2">
                <BrainCircuit size={16} color="#E6C280" />
                <Text className="font-display text-[15px] font-bold text-white">
                  ML / DL Ensemble Decision Gate
                </Text>
              </View>
              {metricsQuery.isLoading ? (
                <ActivityIndicator size="small" color="#E6C280" />
              ) : null}
            </View>

            <Pressable
              onPress={() => setSelectedId("correlator")}
              accessibilityRole="button"
              accessibilityLabel="Inspect correlator decision gate stage"
              style={SURFACE_NESTED_STYLE}
              className="mt-3 gap-2 border p-3.5"
            >
              <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
                Weighted Binary Score = 0.4 × RF_Binary + 0.6 × 1D-CNN
              </Text>
              <Text className="text-[12px] leading-5" style={{ color: "#E5E5E5" }}>
                • Attack fires on Multiclass != Normal (&ge; 0.50), Weighted Binary &ge; 0.55, or (CNN &ge; 0.65 &amp; Anomaly &ge; 0.55).
              </Text>
              <Text className="text-[12px] leading-5" style={{ color: "#B3B3B3" }}>
                • Isolation Forest maps outlier score via 1 / (1 + exp(8 × decision_score)).
              </Text>
            </Pressable>

            {metrics ? (
              <View className="mt-3 flex-row flex-wrap gap-2">
                <Pressable
                  onPress={() => setSelectedId("features")}
                  accessibilityRole="button"
                  style={SURFACE_NESTED_STYLE}
                  className="min-w-[130px] flex-1 border p-3"
                >
                  <Text className="font-mono text-[9px] font-bold uppercase" style={{ color: "#8A8A8A" }}>
                    Dataset
                  </Text>
                  <Text className="mt-1 font-mono text-[12px] font-bold text-white">
                    {metrics.dataset_source ?? "NSL-KDD"}
                  </Text>
                  <Text className="mt-0.5 font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                    <CountUpText value={metrics.train_samples} format={formatCompactNumber} replayKey={replayKey} durationMs={1050} /> train rows
                  </Text>
                </Pressable>
                <Pressable
                  onPress={() => setSelectedId("detection")}
                  accessibilityRole="button"
                  style={SURFACE_NESTED_STYLE}
                  className="min-w-[130px] flex-1 border p-3"
                >
                  <Text className="font-mono text-[9px] font-bold uppercase" style={{ color: "#8A8A8A" }}>
                    RF + 1D-CNN Val
                  </Text>
                  <Text className="mt-1 font-mono text-[12px] font-bold" style={{ color: "#E6C280" }}>
                    <CountUpText value={metrics.binary_accuracy} format={formatPercent} replayKey={replayKey} durationMs={1100} /> / <CountUpText value={metrics.cnn_accuracy} format={formatPercent} replayKey={replayKey} durationMs={1150} />
                  </Text>
                  <Text className="mt-0.5 font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                    IsoForest AUC:{" "}
                    {metrics.isolation_forest_auc
                      ? <CountUpText value={metrics.isolation_forest_auc} format={formatPercent} replayKey={replayKey} durationMs={1050} />
                      : "N/A"}
                  </Text>
                </Pressable>
              </View>
            ) : null}

            {/* Interactive Stateful Rule Matrix */}
            <View className="mt-3.5 gap-2">
              <View className="flex-row items-center justify-between">
                <View className="flex-row items-center gap-2">
                  <Network size={14} color="#E6C280" />
                  <Text className="font-display text-[13px] font-bold text-white">
                    Stateful Signature Thresholds
                  </Text>
                </View>
                <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                  Tap rule to expand
                </Text>
              </View>
              {activeRules.map((item) => {
                const isOpen = selectedRule === item.rule;
                const ruleColor = RULE_COLOR_MAP[item.rule] ?? "#FFFFFF";
                const windowLabel = item.window_sec > 0 ? `${item.window_sec}s` : "Per-pkt";
                return (
                  <Pressable
                    key={item.rule}
                    onPress={() => setSelectedRule(isOpen ? null : item.rule)}
                    accessibilityRole="button"
                    accessibilityState={{ expanded: isOpen }}
                    className="border px-3.5 py-2.5"
                    style={{
                      borderRadius: 4,
                      backgroundColor: isOpen
                        ? SOC_COLORS.bgSurfaceHover
                        : SOC_COLORS.bgNested,
                      borderColor: isOpen ? ruleColor : SOC_COLORS.borderSubtle,
                    }}
                  >
                    <View className="flex-row items-center justify-between gap-2">
                      <Text
                        className="font-mono text-[11px] font-bold tracking-wide"
                        style={{ color: ruleColor }}
                      >
                        {item.rule} · {item.severity}
                      </Text>
                      <View className="flex-row items-center gap-2">
                        <Text className="font-mono text-[10px] font-bold" style={{ color: "#E6C280" }}>
                          {item.hits} hits
                        </Text>
                        <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                          {item.family} ({windowLabel})
                        </Text>
                      </View>
                    </View>
                    <Text className="mt-1 text-[11px] leading-5" style={{ color: "#B3B3B3" }}>
                      {item.description}
                    </Text>
                    {isOpen ? (
                      <View
                        className="mt-2 gap-2 pt-2"
                        style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
                      >
                        <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                          backend/detection/rules.py · Deduplicated per (src_ip, family, rule) over 2.5s cooldown.
                        </Text>
                        {item.threshold_key && item.threshold !== null ? (
                          <View className="flex-row flex-wrap items-center gap-2">
                            <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
                              Threshold:
                            </Text>
                            <TextInput
                              value={thresholdDrafts[item.rule] ?? String(item.threshold)}
                              onChangeText={(txt) =>
                                setThresholdDrafts((prev) => ({ ...prev, [item.rule]: txt }))
                              }
                              keyboardType="numeric"
                              editable={!isReadOnly}
                              style={{
                                borderColor: "rgba(255,255,255,0.16)",
                                backgroundColor: "#050505",
                                borderRadius: 4,
                              }}
                              className="w-20 border px-2.5 py-1 font-mono text-[11px] text-white"
                            />
                            <Pressable
                              onPress={() =>
                                void handleSaveRuleThreshold(item.rule, item.threshold_key!)
                              }
                              accessibilityRole="button"
                              style={{
                                borderColor: "#FFFFFF",
                                backgroundColor: "#FFFFFF",
                                borderRadius: 4,
                              }}
                              className="border px-2.5 py-1"
                            >
                              <Text className="font-mono text-[10px] font-bold" style={{ color: "#050505" }}>
                                {isReadOnly ? "Admin Sign In" : "Apply"}
                              </Text>
                            </Pressable>
                          </View>
                        ) : null}
                      </View>
                    ) : null}
                  </Pressable>
                );
              })}
              {ruleTuningMessage ? (
                <Text className="font-mono text-[11px]" style={{ color: "#E6C280" }}>
                  {ruleTuningMessage}
                </Text>
              ) : null}
            </View>
          </View>
        </View>
          </View>
        ) : null}

        {archView === "models" ? (
          <View style={{ gap: 14 }}>
        <ArchitectureModelDiagnostics metrics={metrics} isFocused={isFocused} />

        {/* Dataset Upload & Hot-Reload Retraining */}
        <View style={SURFACE_CARD_STYLE} className="soc-glass border p-4">
          <View className="flex-row flex-wrap items-center justify-between gap-2.5">
            <View className="flex-row items-center gap-2">
              <Database size={16} color="#E6C280" />
              <Text className="font-display text-[15px] font-bold text-white">
                Dataset Upload &amp; Hot-Reload Retraining
              </Text>
            </View>
            <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#E6C280" }}>
              Status: {retrainState?.state ?? "idle"}
              {retrainState?.stage ? ` · ${retrainState.stage}` : ""}
              {retrainState?.elapsed_sec ? ` (${retrainState.elapsed_sec.toFixed(1)}s)` : ""}
              {retrainState?.state === "running" && retrainState?.eta_sec != null
                ? ` · ETA ~${Math.round(retrainState.eta_sec)}s`
                : ""}
            </Text>
          </View>

          <Text className="mt-1.5 text-[12px] leading-5" style={{ color: "#B3B3B3" }}>
            Upload a validated CSV/TXT flow dataset (NSL-KDD, UNSW-NB15, or CIC-style aliases)
            and retrain the Random Forest, Isolation Forest, and 1D-CNN ensemble with zero-downtime
            hot-reload.
          </Text>

          {retrainState?.state === "running" ? (
            <View style={SURFACE_NESTED_STYLE} className="mt-3 border p-3">
              <View className="flex-row flex-wrap items-center justify-between gap-2">
                <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
                  {retrainState.stage ?? "Running"} ({Math.round(retrainState.progress_pct ?? 0)}%)
                </Text>
                <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
                  Elapsed {retrainState.elapsed_sec.toFixed(1)}s
                  {retrainState.eta_sec != null
                    ? ` · ETA ~${Math.max(1, Math.round(retrainState.eta_sec))}s`
                    : " · Estimating ETA..."}
                </Text>
              </View>
              <View
                className="mt-2 h-1.5 w-full overflow-hidden"
                style={{ backgroundColor: "rgba(255,255,255,0.10)", borderRadius: 2 }}
              >
                <View
                  className="h-full"
                  style={{
                    backgroundColor: "#E6C280",
                    width: `${Math.min(100, Math.max(4, retrainState.progress_pct ?? 4))}%`,
                  }}
                />
              </View>
            </View>
          ) : null}

          <View className="mt-3 flex-row flex-wrap items-center gap-2">
            {[
              { fast: true, label: "Fast Retrain (6 ep / 25k sample)" },
              { fast: false, label: "Full Retrain (14 ep / full set)" },
            ].map((opt) => {
              const selected = fastRetrainMode === opt.fast;
              return (
                <Pressable
                  key={String(opt.fast)}
                  onPress={() => setFastRetrainMode(opt.fast)}
                  disabled={isRetrainSubmitting || retrainState?.state === "running"}
                  accessibilityRole="button"
                  className="border px-2.5 py-1.5"
                  style={{
                    borderRadius: 4,
                    backgroundColor: selected
                      ? "rgba(230, 194, 128, 0.14)"
                      : SOC_COLORS.bgNested,
                    borderColor: selected ? "#E6C280" : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="font-mono text-[10px] font-bold"
                    style={{ color: selected ? "#F3D9A4" : "#B3B3B3" }}
                  >
                    {opt.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="mt-3 flex-row flex-wrap items-center gap-2.5">
            {Platform.OS === "web" ? (
              <Pressable
                onPress={handlePickAndUploadCsv}
                disabled={isRetrainSubmitting || retrainState?.state === "running"}
                accessibilityRole="button"
                accessibilityLabel="Upload custom CSV dataset"
                style={SURFACE_NESTED_STYLE}
                className="min-h-[36px] flex-row items-center gap-2 border px-3.5 py-1.5"
              >
                <Text className="font-mono text-[11px] font-bold text-white">
                  {uploadedDataset
                    ? `Uploaded: ${uploadedDataset.filename} (${uploadedDataset.rows} rows)`
                    : "Upload CSV / TXT Dataset"}
                </Text>
              </Pressable>
            ) : null}

            <Pressable
              onPress={() => void handleStartRetrain()}
              disabled={isRetrainSubmitting || retrainState?.state === "running"}
              accessibilityRole="button"
              accessibilityLabel="Retrain and hot-reload detection models"
              style={{
                borderColor: "#FFFFFF",
                backgroundColor: "#FFFFFF",
                borderRadius: 4,
                opacity:
                  isRetrainSubmitting || retrainState?.state === "running" ? 0.5 : 1,
              }}
              className="min-h-[36px] flex-row items-center gap-2 border px-3.5 py-1.5"
            >
              <Text className="font-mono text-[11px] font-bold" style={{ color: "#050505" }}>
                {retrainState?.state === "running"
                  ? "Retraining & Reloading..."
                  : isReadOnly
                    ? "Admin Sign In to Retrain"
                    : "Retrain & Hot-Reload Models"}
              </Text>
            </Pressable>
          </View>

          {retrainMessage || retrainState?.error ? (
            <Text
              className="mt-2.5 font-mono text-[11px]"
              style={{ color: retrainState?.error ? "#FCA5A5" : "#E6C280" }}
            >
              {retrainState?.error || retrainMessage}
            </Text>
          ) : null}
        </View>
          </View>
        ) : null}

        {archView === "controls" ? (
          <View style={{ gap: 14 }}>
        <ArchitectureRuleAndAllowlistPanel
          isFocused={isFocused}
          isReadOnly={isReadOnly}
          onRequestLogin={openLoginModal}
        />

        {/* Runtime Safeguards & Transport */}
        <View style={SURFACE_CARD_STYLE} className="soc-glass border p-4">
          <View className="flex-row items-center justify-between gap-2">
            <View className="flex-row items-center gap-2">
              <Layers size={16} color="#FFFFFF" />
              <Text className="font-display text-[15px] font-bold text-white">
                Runtime Safeguards &amp; API Transport
              </Text>
            </View>
            <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
              Tap card to inspect specs
            </Text>
          </View>
          <View className={`mt-3 gap-3 ${isWide ? "flex-row" : ""}`}>
            {[
              {
                id: "memory",
                title: "Bounded Memory State",
                color: "#FFFFFF",
                summary: `Hard caps protect RAM: Scapy queue (${pipelineCaps?.scapy_queue_max ?? 2000}), flow window (${pipelineCaps?.flow_deque_max ?? 4000} / ${pipelineCaps?.flow_window_sec ?? 10}s), and cooldown dedup (${pipelineCaps?.dedup_cooldown_sec ?? 2.5}s).`,
                detail:
                  "Prevents unbounded RAM growth during high-rate packet bursts or synthetic stress tests.",
                bars: liveCounters
                  ? [
                      {
                        label: "Scapy Packet Queue",
                        value: liveCounters.scapy_queue_len,
                        max: pipelineCaps?.scapy_queue_max ?? 2000,
                      },
                      {
                        label: "Flow Sliding Window",
                        value: liveCounters.flow_window_len,
                        max: pipelineCaps?.flow_deque_max ?? 4000,
                      },
                    ]
                  : [],
              },
              {
                id: "sqlite",
                title: "SQLite + Async Persistence",
                color: "#E6C280",
                summary: liveCounters
                  ? `${formatCompactNumber(liveCounters.total_packets)} packets scored · ${formatCompactNumber(liveCounters.total_alerts)} persisted alerts · ${liveCounters.active_flows} active flows in window.`
                  : "Alerts and 1s telemetry snapshots persist via SQLAlchemy + aiosqlite into nids_sentinel.db without blocking live packet scoring.",
                detail:
                  "Parameterized SQLAlchemy ORM queries + escaped LIKE wildcards block SQL injection on alert lookups.",
                bars: liveCounters
                  ? [
                      {
                        label: "Rule Tracked Events",
                        value: liveCounters.rule_tracked_events,
                        max: 2048,
                      },
                      {
                        label: "Active Dedup Keys",
                        value: liveCounters.dedup_cache_len,
                        max: 512,
                      },
                    ]
                  : [],
              },
              {
                id: "transport",
                title: "REST + WebSocket Transport",
                color: "#FFFFFF",
                summary: liveCounters
                  ? `Mode: ${(sysProfile?.capture_mode ?? "idle").toUpperCase()} · ${liveCounters.packets_per_sec.toFixed(1)} pkt/s · Avg Confidence ${formatPercent(liveCounters.avg_confidence)}.`
                  : "/ws/alerts pushes real-time detections; REST serves /api/alerts, /api/stats, /api/metrics, /api/capture/mode, and /api/export/csv.",
                detail:
                  "Origin-restricted CORS, strict Pydantic validation, and bounded WS frames protect all API endpoints.",
                bars: [],
              },
            ].map((card) => {
              const isOpen = selectedSafeguard === card.id;
              return (
                <Pressable
                  key={card.id}
                  onPress={() => setSelectedSafeguard(isOpen ? null : card.id)}
                  accessibilityRole="button"
                  accessibilityState={{ expanded: isOpen }}
                  className="flex-1 border p-3.5"
                  style={{
                    borderRadius: 4,
                    backgroundColor: isOpen
                      ? SOC_COLORS.bgSurfaceHover
                      : SOC_COLORS.bgNested,
                    borderColor: isOpen ? card.color : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text className="font-display text-[13px] font-bold" style={{ color: card.color }}>
                    {card.title}
                  </Text>
                  <Text className="mt-1.5 text-[12px] leading-5" style={{ color: "#B3B3B3" }}>
                    {card.summary}
                  </Text>
                  {card.bars.map((bar) => (
                    <UtilizationBar
                      key={bar.label}
                      label={bar.label}
                      value={bar.value}
                      max={bar.max}
                      color={card.color}
                    />
                  ))}
                  {isOpen ? (
                    <Text
                      className="mt-2.5 pt-2 font-mono text-[10px] text-white"
                      style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
                    >
                      {card.detail}
                    </Text>
                  ) : null}
                </Pressable>
              );
            })}
          </View>
        </View>

        {/* Centralized Sensor Fleet Health Panel */}
        <View style={SURFACE_CARD_STYLE} className="soc-glass border p-4">
          <View className="flex-row flex-wrap items-center justify-between gap-2">
            <View className="flex-row items-center gap-2">
              <Radio size={15} color="#E6C280" />
              <Text className="font-display text-[15px] font-bold text-white">
                Centralized Sensor Fleet Overview
              </Text>
            </View>
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
              {sensors.length} active {sensors.length === 1 ? "sensor" : "sensors"}
            </Text>
          </View>

          <View className="mt-3 gap-2">
            {sensors.length === 0 ? (
              <View style={SURFACE_NESTED_STYLE} className="border p-3">
                <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
                  Loading sensor fleet telemetry...
                </Text>
              </View>
            ) : (
              sensors.map((sensor) => {
                const online = sensor.status === "online";
                return (
                  <View
                    key={sensor.sensor_id}
                    style={SURFACE_NESTED_STYLE}
                    className="flex-row flex-wrap items-center justify-between gap-3 border px-3.5 py-2.5"
                  >
                    <View className="flex-row items-center gap-2.5">
                      <View
                        style={{
                          width: 7,
                          height: 7,
                          borderRadius: 999,
                          backgroundColor: online ? "#E6C280" : "#EF4444",
                        }}
                      />
                      <View>
                        <Text className="font-mono text-[11px] font-bold text-white">
                          {sensor.sensor_id} · {sensor.status.toUpperCase()}
                        </Text>
                        <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                          NIC: {sensor.capture_interface} · Mode: {sensor.capture_mode.toUpperCase()}
                        </Text>
                      </View>
                    </View>

                    <View className="flex-row flex-wrap items-center gap-3">
                      <Text className="font-mono text-[11px] font-bold text-white">
                        {formatCompactNumber(sensor.packets_ingested)} pkts
                      </Text>
                      <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
                        {formatCompactNumber(sensor.alerts_generated)} alerts
                      </Text>
                      <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                        Seen: {sensor.last_seen.slice(11, 19)} UTC
                      </Text>
                    </View>
                  </View>
                );
              })
            )}
          </View>
        </View>
          </View>
        ) : null}
      </ScrollView>
    </SafeAreaView>
  );
}
