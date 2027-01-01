import React, { useState } from "react";
import { Linking, Pressable, Text, View } from "react-native";
import { useQuery } from "@tanstack/react-query";
import { FileText, Laptop, ShieldAlert, ShieldBan, ShieldCheck, Users } from "lucide-react-native";
import ConnectDeviceModal from "@/components/ConnectDeviceModal";
import {
  fetchAuditLogs,
  fetchBlockedHosts,
  fetchHostProfiles,
  fetchIncidents,
  fetchLatestSelftest,
  getPostureReportUrl,
  runPurpleTeamSelftest,
  unblockHost,
} from "@/lib/api";
import { getSeverityVisual } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";

interface AlertsNdrViewsProps {
  isFocused: boolean;
  isReadOnly: boolean;
  onSelectIpFilter: (ip: string) => void;
  onRequestLogin: () => void;
}

export default function AlertsNdrViews({
  isFocused,
  isReadOnly,
  onSelectIpFilter,
  onRequestLogin,
}: AlertsNdrViewsProps) {
  const [activeTab, setActiveTab] = useState<"none" | "incidents" | "hosts" | "blocks" | "selftest">("none");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [selftestPending, setSelftestPending] = useState(false);
  const [showConnectModal, setShowConnectModal] = useState(false);

  const incidentsQuery = useQuery({
    queryKey: ["ndr-incidents"],
    queryFn: () => fetchIncidents(30),
    refetchInterval: 10000,
    enabled: isFocused && activeTab === "incidents",
  });

  const hostsQuery = useQuery({
    queryKey: ["ndr-hosts"],
    queryFn: () => fetchHostProfiles(40),
    refetchInterval: 10000,
    enabled: isFocused && activeTab === "hosts",
  });

  const blocksQuery = useQuery({
    queryKey: ["ndr-blocks"],
    queryFn: fetchBlockedHosts,
    refetchInterval: 10000,
    enabled: isFocused,
  });

  const selftestQuery = useQuery({
    queryKey: ["ndr-selftest"],
    queryFn: fetchLatestSelftest,
    enabled: isFocused && activeTab === "selftest",
  });

  const auditQuery = useQuery({
    queryKey: ["ndr-audit-logs"],
    queryFn: () => fetchAuditLogs(15),
    refetchInterval: 15000,
    enabled: isFocused && activeTab === "selftest" && !isReadOnly,
  });

  const blockCount = blocksQuery.data?.total ?? 0;

  return (
    <View style={SURFACE_CARD_STYLE} className="soc-glass gap-3 border p-4">
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <Text className="font-display text-[14px] font-bold text-white">
          NDR Investigation &amp; Containment Views
        </Text>
        <View className="flex-row flex-wrap items-center gap-2">
          {(
            [
              { id: "incidents", label: "Attack Stories (MITRE)", icon: ShieldAlert, tone: "brass" },
              { id: "hosts", label: "Host Risk Profiles", icon: Users, tone: "white" },
              { id: "blocks", label: `Containment (${blockCount})`, icon: ShieldBan, tone: "crimson" },
              { id: "selftest", label: "Coverage & Audit", icon: ShieldCheck, tone: "brass" },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            const accent =
              tab.tone === "crimson" ? "#FCA5A5" : tab.tone === "brass" ? "#F3D9A4" : "#FFFFFF";
            const borderCol =
              tab.tone === "crimson"
                ? "rgba(239, 68, 68, 0.55)"
                : tab.tone === "brass"
                  ? "rgba(230, 194, 128, 0.55)"
                  : "#FFFFFF";
            const bgCol =
              tab.tone === "crimson"
                ? "rgba(239, 68, 68, 0.14)"
                : tab.tone === "brass"
                  ? "rgba(230, 194, 128, 0.14)"
                  : "rgba(255, 255, 255, 0.12)";
            return (
              <Pressable
                key={tab.id}
                onPress={() => setActiveTab(selected ? "none" : tab.id)}
                accessibilityRole="button"
                accessibilityState={{ selected }}
                className="flex-row items-center gap-1.5 border px-3 py-1.5"
                style={{
                  borderRadius: 4,
                  backgroundColor: selected ? bgCol : SOC_COLORS.bgNested,
                  borderColor: selected ? borderCol : SOC_COLORS.borderSubtle,
                }}
              >
                <Icon size={12} color={selected ? accent : "#B3B3B3"} />
                <Text
                  className="font-mono text-[11px] font-semibold"
                  style={{ color: selected ? accent : "#E5E5E5" }}
                >
                  {tab.label}
                </Text>
              </Pressable>
            );
          })}
          <Pressable
            onPress={() => setShowConnectModal(true)}
            accessibilityRole="button"
            style={{
              borderColor: "#FFFFFF",
              backgroundColor: "#FFFFFF",
              borderRadius: 4,
            }}
            className="flex-row items-center gap-1.5 border px-3 py-1.5"
          >
            <Laptop size={12} color="#050505" />
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#050505" }}>
              Connect Device
            </Text>
          </Pressable>
        </View>
      </View>

      {statusMsg ? (
        <Text className="font-mono text-[11px]" style={{ color: "#E6C280" }}>
          {statusMsg}
        </Text>
      ) : null}

      {activeTab === "incidents" ? (
        <View
          className="gap-2.5 pt-3"
          style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
        >
          {(incidentsQuery.data?.items ?? []).length === 0 ? (
            <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
              No correlated incidents yet. Trigger a multi-stage sequence (e.g. Port Scan → Brute Force → SQLi) to view attack stories.
            </Text>
          ) : (
            (incidentsQuery.data?.items ?? []).slice(0, 12).map((inc) => {
              const vis = getSeverityVisual(inc.severity);
              return (
                <Pressable
                  key={inc.incident_id}
                  onPress={() => onSelectIpFilter(inc.src_ip)}
                  accessibilityRole="button"
                  style={SURFACE_NESTED_STYLE}
                  className="gap-2 border p-3"
                >
                  <View className="flex-row flex-wrap items-center justify-between gap-2">
                    <Text className="font-mono text-[12px] font-bold text-white">
                      {inc.src_ip} · {inc.alert_count} alerts · {inc.stage_count} stage(s)
                    </Text>
                    <Text className="font-mono text-[10px] font-bold" style={{ color: vis.text }}>
                      {inc.is_multi_stage ? "MULTI-STAGE · " : ""}
                      {inc.severity}
                    </Text>
                  </View>
                  <Text className="text-[12px]" style={{ color: "#B3B3B3" }}>
                    {inc.narrative_summary}
                  </Text>
                  {inc.plain_english_brief ? (
                    <View
                      style={{
                        borderColor: "rgba(255,255,255,0.14)",
                        backgroundColor: "rgba(255,255,255,0.05)",
                        borderRadius: 4,
                      }}
                      className="border px-2.5 py-1.5"
                    >
                      <Text className="text-[11px] leading-4" style={{ color: "#E5E5E5" }}>
                        {inc.plain_english_brief}
                      </Text>
                    </View>
                  ) : null}
                  <View className="flex-row flex-wrap gap-1.5">
                    {inc.stages.map((st, idx) => (
                      <View
                        key={`${inc.incident_id}-${idx}`}
                        style={{
                          borderColor: "rgba(230, 194, 128, 0.40)",
                          backgroundColor: "rgba(230, 194, 128, 0.10)",
                          borderRadius: 4,
                        }}
                        className="border px-2 py-0.5"
                      >
                        <Text className="font-mono text-[10px] font-bold" style={{ color: "#F3D9A4" }}>
                          {idx + 1}. {st.label}
                          {st.mitre_technique_id ? ` (${st.mitre_technique_id})` : ""}
                        </Text>
                      </View>
                    ))}
                  </View>
                </Pressable>
              );
            })
          )}
        </View>
      ) : null}

      {activeTab === "hosts" ? (
        <View
          className="gap-2 pt-3"
          style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
        >
          {(hostsQuery.data?.items ?? []).length === 0 ? (
            <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
              No host risk profiles calculated yet.
            </Text>
          ) : (
            (hostsQuery.data?.items ?? []).slice(0, 15).map((host) => {
              const scoreColor =
                host.risk_score >= 70
                  ? "#FCA5A5"
                  : host.risk_score >= 35
                    ? "#F3D9A4"
                    : "#FFFFFF";
              return (
                <Pressable
                  key={host.ip}
                  onPress={() => onSelectIpFilter(host.ip)}
                  accessibilityRole="button"
                  style={SURFACE_NESTED_STYLE}
                  className="flex-row flex-wrap items-center justify-between gap-2 border px-3.5 py-2.5"
                >
                  <View className="gap-0.5">
                    <View className="flex-row flex-wrap items-center gap-2">
                      <Text className="font-mono text-[12px] font-bold text-white">
                        {host.ip}
                      </Text>
                      <Text className="font-mono text-[10px] font-semibold" style={{ color: "#E6C280" }}>
                        {host.inferred_role}
                      </Text>
                      {host.is_blocked ? (
                        <Text className="font-mono text-[10px] font-bold" style={{ color: "#FCA5A5" }}>
                          CONTAINED
                        </Text>
                      ) : null}
                    </View>
                    <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                      {host.alert_count} alerts · {host.distinct_families.join(", ")}
                    </Text>
                  </View>
                  <View className="items-end">
                    <Text className="font-mono text-[12px] font-bold" style={{ color: scoreColor }}>
                      Risk {host.risk_score}/100
                    </Text>
                    <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                      Tap to filter alerts
                    </Text>
                  </View>
                </Pressable>
              );
            })
          )}
        </View>
      ) : null}

      {activeTab === "blocks" ? (
        <View
          className="gap-2 pt-3"
          style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
        >
          {(blocksQuery.data?.items ?? []).length === 0 ? (
            <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
              No hosts currently contained. Open any alert and click "Contain Host (15m)".
            </Text>
          ) : (
            (blocksQuery.data?.items ?? []).map((blk) => (
              <View
                key={blk.ip}
                style={SURFACE_NESTED_STYLE}
                className="flex-row flex-wrap items-center justify-between gap-2 border px-3.5 py-2.5"
              >
                <View className="gap-0.5">
                  <Text className="font-mono text-[12px] font-bold" style={{ color: "#FCA5A5" }}>
                    {blk.ip} · {blk.mode.toUpperCase()} ({blk.duration_minutes}m)
                  </Text>
                  <Text className="text-[11px]" style={{ color: "#B3B3B3" }}>
                    {blk.reason} · Expires {blk.expires_at.slice(11, 19)} UTC
                  </Text>
                </View>
                <Pressable
                  onPress={async () => {
                    if (isReadOnly) {
                      onRequestLogin();
                      return;
                    }
                    try {
                      await unblockHost(blk.ip);
                      setStatusMsg(`Unblocked host ${blk.ip}.`);
                      void blocksQuery.refetch();
                    } catch (err) {
                      setStatusMsg(
                        err instanceof Error ? err.message : "Failed to unblock host."
                      );
                    }
                  }}
                  accessibilityRole="button"
                  style={{
                    borderColor: "rgba(255, 255, 255, 0.24)",
                    backgroundColor: "rgba(255, 255, 255, 0.08)",
                    borderRadius: 4,
                  }}
                  className="border px-2.5 py-1"
                >
                  <Text className="font-mono text-[11px] font-bold text-white">
                    Unblock
                  </Text>
                </Pressable>
              </View>
            ))
          )}
        </View>
      ) : null}

      {activeTab === "selftest" ? (
        <View
          className="gap-3 pt-3"
          style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
        >
          <View className="flex-row flex-wrap items-center justify-between gap-2">
            <Text className="font-mono text-[12px] font-bold" style={{ color: "#E6C280" }}>
              Purple-Team Coverage:{" "}
              {selftestQuery.data?.score_pct !== null && selftestQuery.data?.score_pct !== undefined
                ? `${selftestQuery.data.passed}/${selftestQuery.data.total} (${selftestQuery.data.score_pct}%)`
                : "Not run yet"}
            </Text>
            <View className="flex-row flex-wrap items-center gap-2">
              <Pressable
                onPress={async () => {
                  if (isReadOnly) {
                    onRequestLogin();
                    return;
                  }
                  setSelftestPending(true);
                  setStatusMsg(null);
                  try {
                    const rep = await runPurpleTeamSelftest();
                    setStatusMsg(
                      `Purple-Team self-test complete: ${rep.passed}/${rep.total} (${rep.score_pct}%) detected.`
                    );
                    void selftestQuery.refetch();
                    void auditQuery.refetch();
                  } catch (err) {
                    setStatusMsg(
                      err instanceof Error ? err.message : "Self-test execution failed."
                    );
                  } finally {
                    setSelftestPending(false);
                  }
                }}
                disabled={selftestPending}
                accessibilityRole="button"
                style={{
                  borderColor: "rgba(230, 194, 128, 0.52)",
                  backgroundColor: "rgba(230, 194, 128, 0.14)",
                  borderRadius: 4,
                  opacity: selftestPending ? 0.55 : 1,
                }}
                className="border px-2.5 py-1"
              >
                <Text className="font-mono text-[11px] font-bold" style={{ color: "#F3D9A4" }}>
                  {selftestPending ? "Running..." : "Run Self-Test"}
                </Text>
              </Pressable>
              <Pressable
                onPress={() => void Linking.openURL(getPostureReportUrl())}
                accessibilityRole="button"
                style={SURFACE_NESTED_STYLE}
                className="flex-row items-center gap-1 border px-2.5 py-1"
              >
                <FileText size={11} color="#FFFFFF" />
                <Text className="font-mono text-[11px] font-semibold text-white">
                  Posture Report (.html)
                </Text>
              </Pressable>
            </View>
          </View>

          <View className="flex-row flex-wrap gap-1.5">
            {(selftestQuery.data?.mitre_coverage ?? []).map((cov) => {
              const color =
                cov.state === "verified"
                  ? "#F3D9A4"
                  : cov.state === "seen_live"
                    ? "#FFFFFF"
                    : "#8A8A8A";
              return (
                <View
                  key={cov.rule}
                  className="border px-2 py-1"
                  style={{
                    borderRadius: 4,
                    borderColor:
                      cov.state === "verified"
                        ? "rgba(230, 194, 128, 0.48)"
                        : "rgba(255, 255, 255, 0.14)",
                    backgroundColor: "rgba(18, 18, 18, 0.82)",
                  }}
                >
                  <Text className="font-mono text-[10px] font-bold" style={{ color }}>
                    {cov.mitre_technique_id} · {cov.rule} · {cov.state.toUpperCase()}
                  </Text>
                </View>
              );
            })}
          </View>

          {!isReadOnly ? (
            <View
              className="gap-1.5 pt-2.5"
              style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.08)" }}
            >
              <Text className="font-mono text-[10px] font-bold uppercase" style={{ color: "#B3B3B3", letterSpacing: 1 }}>
                Recent Admin Audit Trail
              </Text>
              {(auditQuery.data?.items ?? []).length === 0 ? (
                <Text className="text-[11px]" style={{ color: "#8A8A8A" }}>
                  No audit records yet.
                </Text>
              ) : (
                (auditQuery.data?.items ?? []).slice(0, 6).map((entry) => (
                  <Text key={entry.id} className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                    {entry.timestamp.slice(11, 19)} UTC · {entry.actor} ({entry.role}) ·{" "}
                    <Text className="text-white">{entry.action}</Text> → {entry.target}
                  </Text>
                ))
              )}
            </View>
          ) : null}
        </View>
      ) : null}
      <ConnectDeviceModal
        visible={showConnectModal}
        isReadOnly={isReadOnly}
        onClose={() => setShowConnectModal(false)}
        onRequestLogin={() => {
          setShowConnectModal(false);
          onRequestLogin();
        }}
      />
    </View>
  );
}
