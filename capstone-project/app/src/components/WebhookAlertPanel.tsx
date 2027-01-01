import React, { useEffect, useState } from "react";
import { Pressable, Text, TextInput, View } from "react-native";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Check, Send } from "lucide-react-native";
import { fetchWebhookConfig, sendWebhookTest, updateWebhookConfig } from "@/lib/api";
import { SURFACE_CARD_STYLE } from "@/lib/theme";
import type { Severity, WebhookFormat } from "@/types/nids";

interface WebhookAlertPanelProps {
  isFocused: boolean;
  isReadOnly: boolean;
  onRequestLogin: () => void;
}

const FORMAT_OPTIONS: readonly { id: WebhookFormat; label: string }[] = [
  { id: "discord", label: "Discord" },
  { id: "slack", label: "Slack" },
  { id: "generic", label: "JSON" },
  { id: "telegram", label: "Telegram" },
];

const SEVERITY_OPTIONS: readonly Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

/**
 * Obsidian Alert Webhooks configuration card (follows antislop-ui restraint).
 * Lets operators route real alerts to Discord, Slack, Telegram, or JSON webhook
 * endpoints, save securely (masked on read), and send a live test alert.
 */
export function WebhookAlertPanel({
  isFocused,
  isReadOnly,
  onRequestLogin,
}: WebhookAlertPanelProps) {
  const queryClient = useQueryClient();
  const [urlInput, setUrlInput] = useState("");
  const [format, setFormat] = useState<WebhookFormat>("discord");
  const [minSeverity, setMinSeverity] = useState<Severity>("HIGH");
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: "ok" | "err"; text: string } | null>(null);

  const configQuery = useQuery({
    queryKey: ["webhook-config"],
    queryFn: fetchWebhookConfig,
    enabled: isFocused,
  });

  useEffect(() => {
    const data = configQuery.data;
    if (!data) return;
    setFormat(data.format);
    setMinSeverity(data.min_severity);
    setEnabled(data.enabled);
  }, [configQuery.data]);

  const handleSave = async () => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    setSaving(true);
    setFeedback(null);
    try {
      const payload: {
        url?: string;
        format: WebhookFormat;
        min_severity: Severity;
        enabled: boolean;
      } = {
        format,
        min_severity: minSeverity,
        enabled,
      };
      if (urlInput.trim()) {
        payload.url = urlInput.trim();
      }
      const saved = await updateWebhookConfig(payload);
      setUrlInput("");
      await queryClient.invalidateQueries({ queryKey: ["webhook-config"] });
      setFeedback({
        tone: "ok",
        text: saved.configured
          ? `Saved ${saved.format.toUpperCase()} webhook (${saved.masked_url}) · min ${saved.min_severity}.`
          : "Webhook cleared and disabled.",
      });
    } catch (err) {
      setFeedback({
        tone: "err",
        text: err instanceof Error ? err.message : "Failed to save webhook config.",
      });
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    setTesting(true);
    setFeedback(null);
    try {
      const res = await sendWebhookTest();
      setFeedback({
        tone: res.status === "sent" ? "ok" : "err",
        text:
          res.status === "sent"
            ? `Test alert delivered (HTTP ${res.http_status} · ${res.latency_ms}ms · ${res.format.toUpperCase()}).`
            : `Endpoint returned HTTP ${res.http_status} (${res.latency_ms}ms).`,
      });
    } catch (err) {
      setFeedback({
        tone: "err",
        text: err instanceof Error ? err.message : "Test webhook delivery failed.",
      });
    } finally {
      setTesting(false);
    }
  };

  const cfg = configQuery.data;

  return (
    <View style={SURFACE_CARD_STYLE} className="soc-glass border p-4" >
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2">
          <Bell size={15} color="#E6C280" />
          <Text className="font-display text-[15px] font-bold text-white">
            Alert Webhooks
          </Text>
        </View>
        <Text
          className="font-mono text-[10px] font-bold uppercase"
          style={{
            color: cfg?.enabled ? "#E6C280" : "#8A8A8A",
            letterSpacing: 0.9,
          }}
        >
          {cfg?.enabled ? `ACTIVE · ${cfg.format.toUpperCase()}` : "NOT CONFIGURED"}
        </Text>
      </View>

      <Text className="mt-1.5 text-[12px]" style={{ color: "#B3B3B3" }}>
        Route live intrusion alerts directly to Discord, Slack, Telegram, or any HTTPS JSON endpoint.
        {cfg?.masked_url ? ` Saved: ${cfg.masked_url}` : ""}
      </Text>

      <View className="mt-3 gap-2.5">
        <TextInput
          value={urlInput}
          onChangeText={setUrlInput}
          placeholder={
            cfg?.configured
              ? "Paste new webhook URL to replace saved endpoint..."
              : "https://discord.com/api/webhooks/... or https://hooks.slack.com/..."
          }
          placeholderTextColor="#737373"
          autoCapitalize="none"
          autoCorrect={false}
          style={{
            height: 38,
            paddingHorizontal: 12,
            borderRadius: 4,
            borderWidth: 1,
            borderColor: "rgba(255, 255, 255, 0.16)",
            backgroundColor: "#050505",
            color: "#FFFFFF",
            fontSize: 12,
            fontFamily: "JetBrains Mono",
          }}
        />

        <View className="flex-row flex-wrap items-center justify-between gap-3">
          <View className="flex-row flex-wrap items-center gap-1.5">
            <Text className="mr-1 font-mono text-[10px] uppercase" style={{ color: "#8A8A8A" }}>
              Format
            </Text>
            {FORMAT_OPTIONS.map((opt) => {
              const active = format === opt.id;
              return (
                <Pressable
                  key={opt.id}
                  onPress={() => setFormat(opt.id)}
                  accessibilityRole="button"
                  accessibilityState={{ selected: active }}
                  style={{
                    borderRadius: 4,
                    borderWidth: 1,
                    borderColor: active ? "#FFFFFF" : "rgba(255,255,255,0.14)",
                    backgroundColor: active ? "#FFFFFF" : "#121212",
                    paddingHorizontal: 9,
                    paddingVertical: 5,
                  }}
                >
                  <Text
                    className="font-mono text-[10px] font-bold"
                    style={{ color: active ? "#050505" : "#B3B3B3" }}
                  >
                    {opt.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="flex-row flex-wrap items-center gap-1.5">
            <Text className="mr-1 font-mono text-[10px] uppercase" style={{ color: "#8A8A8A" }}>
              Min Sev
            </Text>
            {SEVERITY_OPTIONS.map((sev) => {
              const active = minSeverity === sev;
              const activeColor = sev === "CRITICAL" ? "#EF4444" : "#E6C280";
              return (
                <Pressable
                  key={sev}
                  onPress={() => setMinSeverity(sev)}
                  accessibilityRole="button"
                  accessibilityState={{ selected: active }}
                  style={{
                    borderRadius: 4,
                    borderWidth: 1,
                    borderColor: active ? activeColor : "rgba(255,255,255,0.14)",
                    backgroundColor: active
                      ? sev === "CRITICAL"
                        ? "rgba(239,68,68,0.14)"
                        : "rgba(230,194,128,0.14)"
                      : "#121212",
                    paddingHorizontal: 8,
                    paddingVertical: 5,
                  }}
                >
                  <Text
                    className="font-mono text-[10px] font-bold"
                    style={{
                      color: active
                        ? sev === "CRITICAL"
                          ? "#FCA5A5"
                          : "#F3D9A4"
                        : "#B3B3B3",
                    }}
                  >
                    {sev}
                  </Text>
                </Pressable>
              );
            })}
          </View>
        </View>

        <View className="flex-row flex-wrap items-center gap-2 pt-1">
          <Pressable
            onPress={() => setEnabled((prev) => !prev)}
            accessibilityRole="button"
            accessibilityState={{ selected: enabled }}
            style={{
              borderRadius: 4,
              borderWidth: 1,
              borderColor: enabled ? "rgba(230,194,128,0.48)" : "rgba(255,255,255,0.16)",
              backgroundColor: enabled ? "rgba(230,194,128,0.10)" : "#121212",
              paddingHorizontal: 11,
              height: 34,
              flexDirection: "row",
              alignItems: "center",
              gap: 6,
            }}
          >
            <Check size={12} color={enabled ? "#E6C280" : "#525252"} />
            <Text
              className="font-mono text-[11px] font-semibold"
              style={{ color: enabled ? "#F3D9A4" : "#8A8A8A" }}
            >
              {enabled ? "Enabled" : "Paused"}
            </Text>
          </Pressable>

          <Pressable
            onPress={() => void handleSave()}
            disabled={saving}
            accessibilityRole="button"
            style={{
              borderRadius: 4,
              backgroundColor: "#FFFFFF",
              paddingHorizontal: 14,
              height: 34,
              justifyContent: "center",
              opacity: saving ? 0.6 : 1,
            }}
          >
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#050505" }}>
              {saving ? "Saving..." : "Save Webhook"}
            </Text>
          </Pressable>

          <Pressable
            onPress={() => void handleTest()}
            disabled={testing || !cfg?.configured}
            accessibilityRole="button"
            style={{
              borderRadius: 4,
              borderWidth: 1,
              borderColor: "rgba(255,255,255,0.22)",
              backgroundColor: "#141414",
              paddingHorizontal: 12,
              height: 34,
              flexDirection: "row",
              alignItems: "center",
              gap: 6,
              opacity: testing || !cfg?.configured ? 0.48 : 1,
            }}
          >
            <Send size={12} color="#E6C280" />
            <Text className="font-mono text-[11px] font-semibold text-white">
              {testing ? "Sending..." : "Send Test Alert"}
            </Text>
          </Pressable>
        </View>

        {feedback ? (
          <Text
            className="font-mono text-[11px]"
            style={{ color: feedback.tone === "ok" ? "#F3D9A4" : "#FCA5A5" }}
          >
            {feedback.text}
          </Text>
        ) : null}
      </View>
    </View>
  );
}

export default WebhookAlertPanel;
