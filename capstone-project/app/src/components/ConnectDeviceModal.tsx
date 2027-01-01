import React, { useState } from "react";
import { Linking, Platform, Pressable, ScrollView, Text, TextInput, View } from "react-native";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, Download, Laptop, Trash2, X } from "lucide-react-native";
import { FluidSheet } from "@/components/FluidSheet";
import {
  fetchSensorKeys,
  fetchSystemProfile,
  getApiBaseUrl,
  registerSensorKey,
  revokeSensorKey,
} from "@/lib/api";
import { SOC_COLORS, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { SensorKeyCreated } from "@/types/nids";

interface ConnectDeviceModalProps {
  visible: boolean;
  isReadOnly: boolean;
  onClose: () => void;
  onRequestLogin: () => void;
}

const SENSOR_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$/;

export default function ConnectDeviceModal({
  visible,
  isReadOnly,
  onClose,
  onRequestLogin,
}: ConnectDeviceModalProps) {
  const [sensorId, setSensorId] = useState("my-laptop");
  const [osTab, setOsTab] = useState<"windows" | "unix">("windows");
  const [serverTarget, setServerTarget] = useState<"lan" | "local">("lan");
  const [created, setCreated] = useState<SensorKeyCreated | null>(null);
  const [pending, setPending] = useState(false);
  const [copied, setCopied] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const keysQuery = useQuery({
    queryKey: ["sensor-keys"],
    queryFn: fetchSensorKeys,
    enabled: visible && !isReadOnly,
  });

  const profileQuery = useQuery({
    queryKey: ["system-profile"],
    queryFn: fetchSystemProfile,
    enabled: visible,
    staleTime: 30000,
  });

  const rawApiUrl = getApiBaseUrl();
  const detectedLanIp = profileQuery.data?.local_ip;
  const hasLanIp = Boolean(
    detectedLanIp && detectedLanIp !== "0.0.0.0" && detectedLanIp !== "127.0.0.1"
  );
  const isLocalOrigin = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?/i.test(rawApiUrl);
  const portMatch = rawApiUrl.match(/:(\d+)(?:\/|$)/);
  const apiPort = portMatch ? portMatch[1] : "8005";
  const lanApiUrl = hasLanIp ? `http://${detectedLanIp}:${apiPort}` : rawApiUrl;
  const apiUrl =
    isLocalOrigin && serverTarget === "lan" && hasLanIp ? lanApiUrl : rawApiUrl;
  const activeId = created?.sensor_id || sensorId.trim() || "my-laptop";
  const activeKey = created?.api_key || "<YOUR_SENSOR_KEY>";
  const cmdText =
    osTab === "windows"
      ? `.\\nids-sensor.exe --server ${apiUrl} --sensor-id ${activeId} --api-key ${activeKey}`
      : `sudo python3 -m backend.capture.sensor_agent --server ${apiUrl} --sensor-id ${activeId} --api-key ${activeKey}`;

  const handleCopy = async (text: string) => {
    try {
      if (Platform.OS === "web" && typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 1800);
      }
    } catch {
      setStatusMsg("Copy failed — select and copy the command manually.");
    }
  };

  const handleGenerate = async () => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    const clean = sensorId.trim();
    if (!SENSOR_ID_RE.test(clean)) {
      setStatusMsg("Use only letters, digits, '.', '_', and '-' for device ID.");
      return;
    }
    setPending(true);
    setStatusMsg(null);
    try {
      const res = await registerSensorKey(clean);
      setCreated(res);
      setStatusMsg(`Generated scoped key for '${res.sensor_id}'. Save it now — shown once.`);
      void keysQuery.refetch();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to register sensor key.");
    } finally {
      setPending(false);
    }
  };

  return (
    <FluidSheet
      visible={visible}
      onClose={onClose}
      ariaLabel="Connect My Device"
      maxWidth={680}
      variant="centered"
    >
      <View
        className="flex-row items-center justify-between px-5 py-3.5"
        style={{
          borderBottomWidth: 1,
          borderBottomColor: "rgba(255, 255, 255, 0.12)",
        }}
      >
        <View className="flex-row items-center gap-2">
          <Laptop size={17} color="#E6C280" />
          <Text className="font-display text-[16px] font-bold text-white">
            Connect My Device
          </Text>
        </View>
        <Pressable
          onPress={onClose}
          accessibilityRole="button"
          style={SURFACE_NESTED_STYLE}
          className="border p-1.5"
        >
          <X size={14} color="#B3B3B3" />
        </Pressable>
      </View>

      <ScrollView
        style={{ backgroundColor: "#0A0A0A" }}
        contentContainerStyle={{ padding: 18, gap: 14, paddingBottom: 24 }}
      >
        <Text className="text-[12px] leading-5" style={{ color: "#B3B3B3" }}>
          Download the standalone sensor (no Python or Git required), generate a scoped{" "}
          <Text className="font-mono text-white">X-Sensor-Key</Text>, and run the command
          below to stream real live traffic from your device.
        </Text>

        <View className="flex-row flex-wrap items-center gap-2">
          <Pressable
            onPress={() => void Linking.openURL("/nids-sensor.exe")}
            accessibilityRole="button"
            style={{
              borderColor: "#FFFFFF",
              backgroundColor: "#FFFFFF",
              borderRadius: 4,
            }}
            className="flex-row items-center gap-1.5 border px-3.5 py-2"
          >
            <Download size={13} color="#050505" />
            <Text className="text-[12px] font-bold" style={{ color: "#050505" }}>
              Download Windows Sensor (.exe · 12.4 MB)
            </Text>
          </Pressable>
          <Pressable
            onPress={() => void Linking.openURL("https://npcap.com/#download")}
            accessibilityRole="button"
            style={SURFACE_NESTED_STYLE}
            className="border px-3 py-2"
          >
            <Text className="text-[12px] font-semibold" style={{ color: "#E5E5E5" }}>
              1. Install Npcap (Windows)
            </Text>
          </Pressable>
        </View>

        <View className="flex-row flex-wrap items-center gap-2">
          <TextInput
            value={sensorId}
            onChangeText={setSensorId}
            placeholder="Device ID (e.g. my-laptop)"
            placeholderTextColor="#737373"
            style={SURFACE_NESTED_STYLE}
            className="min-w-[200px] flex-1 border px-3 py-2 font-mono text-[12px] text-white"
          />
          <Pressable
            onPress={() => void handleGenerate()}
            disabled={pending}
            accessibilityRole="button"
            style={{
              borderColor: "rgba(230, 194, 128, 0.52)",
              backgroundColor: "rgba(230, 194, 128, 0.14)",
              borderRadius: 4,
              opacity: pending ? 0.55 : 1,
            }}
            className="border px-3.5 py-2"
          >
            <Text className="text-[12px] font-bold" style={{ color: "#F3D9A4" }}>
              {pending ? "Generating..." : "Generate Sensor Key"}
            </Text>
          </Pressable>
        </View>

        {statusMsg ? (
          <Text className="font-mono text-[11px]" style={{ color: "#E6C280" }}>
            {statusMsg}
          </Text>
        ) : null}

        <View style={SURFACE_NESTED_STYLE} className="gap-2 border p-3">
          <View className="flex-row items-center justify-between gap-2">
            <View className="flex-row gap-2">
              {(["windows", "unix"] as const).map((tab) => {
                const active = osTab === tab;
                return (
                  <Pressable
                    key={tab}
                    onPress={() => setOsTab(tab)}
                    className="border px-2.5 py-1"
                    style={{
                      borderRadius: 4,
                      borderColor: active ? "#FFFFFF" : SOC_COLORS.borderSubtle,
                      backgroundColor: active ? "#FFFFFF" : "#0C0C0C",
                    }}
                  >
                    <Text
                      className="font-mono text-[11px] font-bold"
                      style={{ color: active ? "#050505" : "#8A8A8A" }}
                    >
                      {tab === "windows" ? "Windows PowerShell" : "Linux / macOS"}
                    </Text>
                  </Pressable>
                );
              })}
            </View>
            <Pressable
              onPress={() => void handleCopy(cmdText)}
              style={{
                borderColor: "rgba(255, 255, 255, 0.16)",
                backgroundColor: "#0C0C0C",
                borderRadius: 4,
              }}
              className="flex-row items-center gap-1 border px-2.5 py-1"
            >
              {copied ? <Check size={12} color="#E6C280" /> : <Copy size={12} color="#B3B3B3" />}
              <Text className="font-mono text-[11px] font-bold text-white">
                {copied ? "Copied" : "Copy"}
              </Text>
            </Pressable>
          </View>
          {isLocalOrigin && hasLanIp ? (
            <View className="flex-row flex-wrap items-center gap-1.5 pt-1">
              <Text className="mr-1 font-mono text-[10px] uppercase" style={{ color: "#8A8A8A" }}>
                Target
              </Text>
              {(
                [
                  { id: "lan", label: `LAN Devices (${detectedLanIp})` },
                  { id: "local", label: "This PC (127.0.0.1)" },
                ] as const
              ).map((opt) => {
                const active = serverTarget === opt.id;
                return (
                  <Pressable
                    key={opt.id}
                    onPress={() => setServerTarget(opt.id)}
                    accessibilityRole="button"
                    accessibilityState={{ selected: active }}
                    className="border px-2.5 py-1"
                    style={{
                      borderRadius: 4,
                      borderColor: active ? "rgba(230, 194, 128, 0.52)" : SOC_COLORS.borderSubtle,
                      backgroundColor: active ? "rgba(230, 194, 128, 0.12)" : "#0C0C0C",
                    }}
                  >
                    <Text
                      className="font-mono text-[10px] font-bold"
                      style={{ color: active ? "#F3D9A4" : "#8A8A8A" }}
                    >
                      {opt.label}
                    </Text>
                  </Pressable>
                );
              })}
            </View>
          ) : null}
          <Text className="font-mono text-[11px] leading-5" style={{ color: "#E5E5E5" }}>
            {cmdText}
          </Text>
          <Text className="font-mono text-[10px] leading-4" style={{ color: "#8A8A8A" }}>
            {osTab === "windows"
              ? `Windows: Run PowerShell as Administrator. For a second laptop on Wi-Fi, allow inbound TCP port ${apiPort} in Windows Firewall.`
              : "Linux non-root tip: sudo setcap cap_net_raw,cap_net_admin=eip $(which python3) (Debian/Ubuntu: sudo apt install -y libpcap-dev). macOS: run with sudo."}
          </Text>
          {profileQuery.data?.capture_hint ? (
            <Text className="font-mono text-[10px]" style={{ color: profileQuery.data.capture_ready ? "#E6C280" : "#FCA5A5" }}>
              Host ({profileQuery.data.os_name}): {profileQuery.data.capture_hint}
            </Text>
          ) : null}
        </View>

        <View className="gap-2">
          <Text className="font-mono text-[11px] font-bold" style={{ color: "#B3B3B3" }}>
            Registered Device Keys ({keysQuery.data?.total ?? 0})
          </Text>
          {(keysQuery.data?.items ?? []).length === 0 ? (
            <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
              {isReadOnly
                ? "Sign in to register and manage your own device keys."
                : "No device keys registered yet."}
            </Text>
          ) : (
            (keysQuery.data?.items ?? []).map((item) => (
              <View
                key={item.id}
                style={SURFACE_NESTED_STYLE}
                className="flex-row flex-wrap items-center justify-between gap-2 border px-3 py-2"
              >
                <View className="gap-0.5">
                  <Text className="font-mono text-[12px] font-bold text-white">
                    {item.sensor_id} · {item.key_prefix}…
                  </Text>
                  <Text className="font-mono text-[10px]" style={{ color: "#8A8A8A" }}>
                    {item.revoked ? "REVOKED" : "ACTIVE"}
                    {item.last_used_at ? ` · Last used ${item.last_used_at.slice(11, 19)} UTC` : ""}
                  </Text>
                </View>
                {!item.revoked ? (
                  <Pressable
                    onPress={async () => {
                      try {
                        await revokeSensorKey(item.sensor_id);
                        setStatusMsg(`Revoked key for '${item.sensor_id}'.`);
                        if (created?.sensor_id === item.sensor_id) setCreated(null);
                        void keysQuery.refetch();
                      } catch (err) {
                        setStatusMsg(err instanceof Error ? err.message : "Revoke failed.");
                      }
                    }}
                    style={{
                      borderColor: "rgba(239, 68, 68, 0.50)",
                      backgroundColor: "rgba(239, 68, 68, 0.14)",
                      borderRadius: 4,
                    }}
                    className="flex-row items-center gap-1 border px-2.5 py-1"
                  >
                    <Trash2 size={11} color="#FCA5A5" />
                    <Text className="font-mono text-[10px] font-bold" style={{ color: "#FCA5A5" }}>
                      Revoke
                    </Text>
                  </Pressable>
                ) : null}
              </View>
            ))
          )}
        </View>
      </ScrollView>
    </FluidSheet>
  );
}
