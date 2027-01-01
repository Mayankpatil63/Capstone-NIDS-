import React from "react";
import { Image, Platform, Pressable, ScrollView, Text, View } from "react-native";
import { LinearGradient } from "expo-linear-gradient";
import {
  AlertTriangle,
  RefreshCw,
  ShieldAlert,
  ShieldOff,
  Wrench,
} from "lucide-react-native";
import GlitchText from "@/components/GlitchText";
import { getApiBaseUrl } from "@/lib/api";

export type SystemSiteStatus =
  | "offline"
  | "maintenance"
  | "degraded"
  | "critical_error";

interface SystemStatusScreenProps {
  status: SystemSiteStatus;
  detailMessage?: string | null;
  errorStack?: string | null;
  isPreview?: boolean;
  onRetry?: () => void;
  onAcknowledgeDegraded?: () => void;
  onExitPreview?: () => void;
}

const STATUS_ASSETS: Record<SystemSiteStatus, number> = {
  offline: require("../assets/images/status_offline.jpg"),
  maintenance: require("../assets/images/status_maintenance.jpg"),
  degraded: require("../assets/images/status_degraded.jpg"),
  critical_error: require("../assets/images/status_critical_error.jpg"),
};

const STATUS_META: Record<
  SystemSiteStatus,
  {
    code: string;
    title: string;
    subtitle: string;
    accent: string;
    bgBadge: string;
    borderBadge: string;
    useGlitch: boolean;
    Icon: React.ComponentType<{ size?: number; color?: string }>;
  }
> = {
  offline: {
    code: "HTTP 503 · CORE UNREACHABLE",
    title: "SYSTEM OFFLINE",
    subtitle:
      "The NIDS Sentinel detection engine and telemetry WebSocket are currently unreachable. Polling automatically for recovery.",
    accent: "#FCA5A5",
    bgBadge: "rgba(239, 68, 68, 0.14)",
    borderBadge: "rgba(239, 68, 68, 0.48)",
    useGlitch: true,
    Icon: ShieldOff,
  },
  maintenance: {
    code: "MAINTENANCE WINDOW · SAFEGUARDS ARMED",
    title: "SYSTEM UNDER MAINTENANCE",
    subtitle:
      "NIDS Sentinel is temporarily offline for model calibration, rule indexing, or storage maintenance. Telemetry ingestion resumes automatically once complete.",
    accent: "#F3D9A4",
    bgBadge: "rgba(230, 194, 128, 0.14)",
    borderBadge: "rgba(230, 194, 128, 0.48)",
    useGlitch: false,
    Icon: Wrench,
  },
  degraded: {
    code: "PARTIAL SUBSYSTEM DEGRADATION",
    title: "DETECTION CORE DEGRADED",
    subtitle:
      "One or more ML/DL ensemble artifacts or live capture providers reported a degraded state. Signature fallback and audit views remain inspectable.",
    accent: "#F3D9A4",
    bgBadge: "rgba(230, 194, 128, 0.12)",
    borderBadge: "rgba(230, 194, 128, 0.42)",
    useGlitch: false,
    Icon: AlertTriangle,
  },
  critical_error: {
    code: "FATAL RUNTIME EXCEPTION",
    title: "CRITICAL SYSTEM FAILURE",
    subtitle:
      "An unrecoverable runtime fault halted the NIDS command interface. Telemetry state has been isolated to preserve forensic integrity.",
    accent: "#FCA5A5",
    bgBadge: "rgba(239, 68, 68, 0.18)",
    borderBadge: "rgba(239, 68, 68, 0.62)",
    useGlitch: true,
    Icon: ShieldAlert,
  },
};

export function SystemStatusScreen({
  status,
  detailMessage,
  errorStack,
  isPreview = false,
  onRetry,
  onAcknowledgeDegraded,
  onExitPreview,
}: SystemStatusScreenProps) {
  const meta = STATUS_META[status];
  const Icon = meta.Icon;

  return (
    <View
      style={{
        position: Platform.OS === "web" ? ("fixed" as unknown as "absolute") : "absolute",
        top: 0,
        right: 0,
        bottom: 0,
        left: 0,
        zIndex: 9999,
        backgroundColor: "#050505",
      }}
    >
      {/* Full-viewport unique 3D status artwork */}
      <Image
        source={STATUS_ASSETS[status]}
        resizeMode="cover"
        style={{
          position: "absolute",
          top: 0,
          right: 0,
          bottom: 0,
          left: 0,
          width: "100%",
          height: "100%",
          opacity: 0.68,
        }}
        accessibilityLabel={`${meta.title} full-screen status visual`}
      />

      <LinearGradient
        colors={[
          "rgba(5, 5, 5, 0.55)",
          "rgba(5, 5, 5, 0.72)",
          "rgba(5, 5, 5, 0.96)",
        ]}
        locations={[0, 0.48, 1]}
        style={{
          flex: 1,
          justifyContent: "center",
          alignItems: "center",
          padding: 24,
        }}
      >
        <View
          style={{
            maxWidth: 680,
            width: "100%",
            backgroundColor: "rgba(10, 10, 10, 0.92)",
            borderColor: meta.borderBadge,
            borderTopColor: "rgba(255, 255, 255, 0.34)",
            borderRadius: 4,
          }}
          className="soc-glass border p-7"
        >
          {/* Status Code Badge */}
          <View className="flex-row flex-wrap items-center justify-between gap-2">
            <View
              style={{
                backgroundColor: meta.bgBadge,
                borderColor: meta.borderBadge,
                borderRadius: 4,
              }}
              className="flex-row items-center gap-2 border px-3 py-1.5"
            >
              <Icon size={14} color={meta.accent} />
              <Text
                className="font-mono text-[11px] font-bold tracking-widest"
                style={{ color: meta.accent }}
              >
                {meta.code}
              </Text>
            </View>

            {isPreview ? (
              <View
                style={{
                  borderColor: "rgba(255, 255, 255, 0.24)",
                  backgroundColor: "rgba(255, 255, 255, 0.08)",
                  borderRadius: 4,
                }}
                className="border px-3 py-1"
              >
                <Text className="font-mono text-[11px] font-bold text-white">
                  STATUS PREVIEW
                </Text>
              </View>
            ) : null}
          </View>

          {/* Primary Headline */}
          <View className="mt-5">
            {meta.useGlitch ? (
              <GlitchText
                mode="slices"
                trigger="always"
                speed={0.8}
                intensity={0.5}
                offset={6}
                fontSize={30}
                fontWeight={700}
                color={meta.accent}
                shadowColors={["#ef4444", "#A3A3A3"]}
              >
                {meta.title}
              </GlitchText>
            ) : (
              <Text
                className="font-display text-[30px] font-bold tracking-tight"
                style={{ color: "#FFFFFF" }}
              >
                {meta.title}
              </Text>
            )}
          </View>

          <Text className="mt-3 text-[14px] leading-6" style={{ color: "#E5E5E5" }}>
            {meta.subtitle}
          </Text>

          {detailMessage ? (
            <View
              style={{
                borderColor: "rgba(255, 255, 255, 0.12)",
                backgroundColor: "#050505",
                borderRadius: 4,
              }}
              className="mt-4 border p-3.5"
            >
              <Text className="font-mono text-[10px] font-bold uppercase tracking-widest" style={{ color: "#8A8A8A" }}>
                Diagnostic Detail
              </Text>
              <Text className="mt-1 font-mono text-[12px]" style={{ color: "#FFFFFF" }}>
                {detailMessage}
              </Text>
            </View>
          ) : null}

          {errorStack ? (
            <ScrollView
              style={{
                maxHeight: 150,
                borderColor: "rgba(255, 255, 255, 0.12)",
                backgroundColor: "#050505",
                borderRadius: 4,
              }}
              className="mt-3 border p-3"
            >
              <Text className="font-mono text-[11px]" style={{ color: "#B3B3B3" }}>
                {errorStack}
              </Text>
            </ScrollView>
          ) : null}

          {/* Action Bar */}
          <View className="mt-6 flex-row flex-wrap items-center gap-3">
            {onRetry ? (
              <Pressable
                onPress={onRetry}
                accessibilityRole="button"
                accessibilityLabel="Retry system health connection"
                style={{
                  backgroundColor: "#FFFFFF",
                  borderColor: "#FFFFFF",
                  borderRadius: 4,
                }}
                className="min-h-[40px] flex-row items-center gap-2 border px-4 py-2"
              >
                <RefreshCw size={14} color="#050505" />
                <Text className="text-[12px] font-bold" style={{ color: "#050505" }}>
                  Reconnect &amp; Verify
                </Text>
              </Pressable>
            ) : null}

            {status === "degraded" && onAcknowledgeDegraded ? (
              <Pressable
                onPress={onAcknowledgeDegraded}
                accessibilityRole="button"
                accessibilityLabel="Acknowledge degraded state and inspect UI"
                style={{
                  borderColor: "rgba(255, 255, 255, 0.24)",
                  backgroundColor: "rgba(18, 18, 18, 0.90)",
                  borderRadius: 4,
                }}
                className="min-h-[40px] flex-row items-center gap-2 border px-4 py-2"
              >
                <Text className="text-[12px] font-semibold" style={{ color: "#FFFFFF" }}>
                  Continue in Degraded Mode
                </Text>
              </Pressable>
            ) : null}

            {isPreview && onExitPreview ? (
              <Pressable
                onPress={onExitPreview}
                accessibilityRole="button"
                accessibilityLabel="Exit status screen preview"
                style={{
                  borderColor: "rgba(230, 194, 128, 0.55)",
                  backgroundColor: "rgba(230, 194, 128, 0.14)",
                  borderRadius: 4,
                }}
                className="ml-auto min-h-[40px] flex-row items-center gap-2 border px-4 py-2"
              >
                <Text className="text-[12px] font-bold" style={{ color: "#F3D9A4" }}>
                  Exit Preview
                </Text>
              </Pressable>
            ) : null}
          </View>
          <Text className="mt-4 font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
            API ENDPOINT: {getApiBaseUrl()}
          </Text>
        </View>
      </LinearGradient>
    </View>
  );
}
