import React, { useCallback, useEffect, useRef, useState } from "react";
import { Linking, Platform, Pressable, Text, TextInput, View } from "react-native";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Download,
  RotateCcw,
  Send,
  Upload,
  Wifi,
  WifiOff,
  X,
} from "lucide-react-native";
import { AiConversation } from "@/components/ai/AiConversation";
import { AiOrbFace, type OrbPose } from "@/components/ai/AiOrbFace";
import { AiResponse, type AiResponseCitation } from "@/components/ai/AiResponse";
import { FluidSheet } from "@/components/FluidSheet";
import { getApiBaseUrl } from "@/lib/api";
import { useUiStore } from "@/store/useUiStore";

const LANDING_PAGE_URL = "http://localhost:5173/#download-ai-pack";

interface AssistantStatus {
  internet_online: boolean;
  llama_cpp_installed: boolean;
  chromadb_installed: boolean;
  model_installed: boolean;
  model_filename: string;
  model_size_mb: number;
  models_dir: string;
  docs_indexed: number;
  ready: boolean;
}

interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  citations?: AiResponseCitation[];
  tone?: "default" | "blocked" | "brass";
  isStreaming?: boolean;
  progress?: number;
  stage?: string;
}

interface StreamEvent {
  type: "progress" | "delta" | "done";
  progress?: number;
  stage?: string;
  delta?: string;
  status?: string;
  answer?: string;
  citations?: AiResponseCitation[];
}

const QUICK_PROMPTS = [
  "Hi!",
  "What do my latest alerts mean?",
  "Where do I export alerts to CSV?",
  "How do I run Demo Sandbox?",
] as const;

const WELCOME_MSG: ChatMessage = {
  id: "welcome",
  role: "assistant",
  text: "Hi. I help you navigate NIDS Sentinel and explain your current network logs. Ask where a feature is or what your latest alerts mean.",
  tone: "default",
  progress: 100,
};

/**
 * Compact Obsidian answer-progress loader (10% -> 15% -> 100%).
 * Follows antislop-ui restraint: 2px hairline bar, zero glow, real state only.
 */
function AnswerProgressBar({ progress, stage }: { progress: number; stage?: string }) {
  const pct = Math.max(0, Math.min(100, progress));
  const done = pct >= 100;
  return (
    <View style={{ gap: 4, marginBottom: 4 }}>
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
        }}
      >
        <Text
          className="font-mono text-[9px] font-semibold"
          style={{ color: done ? "#E6C280" : "#8A8A8A", letterSpacing: 0.6 }}
        >
          {done ? "COMPLETE" : (stage || "Preparing answer...").toUpperCase()}
        </Text>
        <Text
          className="font-mono text-[10px] font-bold"
          style={{ color: done ? "#E6C280" : "#FFFFFF", fontVariant: ["tabular-nums"] }}
        >
          {pct}%
        </Text>
      </View>
      <View
        style={{
          height: 2,
          width: "100%",
          backgroundColor: "rgba(255, 255, 255, 0.12)",
          overflow: "hidden",
        }}
      >
        <View
          style={{
            height: 2,
            width: `${pct}%`,
            backgroundColor: done ? "#E6C280" : "#FFFFFF",
            ...(Platform.OS === "web"
              ? ({ transition: "width 220ms cubic-bezier(0.22, 1, 0.36, 1)" } as Record<string, unknown>)
              : null),
          }}
        />
      </View>
    </View>
  );
}

export function HelpAssistantModal() {
  const visible = useUiStore((s) => s.helpModalOpen);
  const setOpen = useUiStore((s) => s.setHelpModalOpen);
  const setCommandPaletteOpen = useUiStore((s) => s.setCommandPaletteOpen);
  const showToast = useUiStore((s) => s.showToast);
  const queryClient = useQueryClient();

  const [messages, setMessages] = useState<ChatMessage[]>([WELCOME_MSG]);
  const [draft, setDraft] = useState("");
  const [pose, setPose] = useState<OrbPose>("idle");
  const [sending, setSending] = useState(false);
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const statusQuery = useQuery({
    queryKey: ["assistant-status"],
    queryFn: async (): Promise<AssistantStatus> => {
      const res = await fetch(`${getApiBaseUrl()}/api/assistant/status`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return (await res.json()) as AssistantStatus;
    },
    enabled: visible,
    refetchInterval: visible ? 15000 : false,
    retry: 1,
  });

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!visible || sending) return;
    if (statusQuery.data?.internet_online === false) {
      setPose("blocked");
    } else if (statusQuery.data && !statusQuery.data.model_installed) {
      setPose("paused");
    } else if (draft.trim().length > 0) {
      setPose("listening");
    } else {
      setPose("idle");
    }
  }, [draft, sending, statusQuery.data, visible]);

  const finishMessage = useCallback(
    (
      botId: string,
      answer: string,
      citations: AiResponseCitation[],
      statusCode: string
    ) => {
      const tone: "default" | "blocked" | "brass" =
        statusCode === "offline" || statusCode === "missing_pack"
          ? "blocked"
          : statusCode === "out_of_scope"
            ? "brass"
            : "default";

      setMessages((prev) =>
        prev.map((m) =>
          m.id === botId
            ? {
                ...m,
                text: answer,
                citations,
                tone,
                isStreaming: false,
                progress: 100,
                stage: "Complete",
              }
            : m
        )
      );

      setPose(
        statusCode === "offline" || statusCode === "missing_pack"
          ? "blocked"
          : statusCode === "greeting" || statusCode === "ok"
            ? "done"
            : "idle"
      );
      if (statusCode === "greeting" || statusCode === "ok") {
        setTimeout(() => {
          setPose((curr) => (curr === "done" ? "idle" : curr));
        }, 1600);
      }
    },
    []
  );

  const sendQuestion = useCallback(
    async (rawText: string) => {
      const question = rawText.trim();
      if (!question || sending) return;

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      const userId = `u-${Date.now()}`;
      const botId = `a-${Date.now() + 1}`;
      setDraft("");
      setSending(true);
      setPose("thinking");

      setMessages((prev) => [
        ...prev,
        { id: userId, role: "user", text: question },
        {
          id: botId,
          role: "assistant",
          text: "",
          isStreaming: true,
          progress: 10,
          stage: "Checking connection...",
        },
      ]);

      try {
        const res = await fetch(`${getApiBaseUrl()}/api/assistant/ask-stream`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ question }),
          signal: controller.signal,
        });

        if (!res.ok || !res.body) {
          throw new Error(`HTTP ${res.status}`);
        }

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let accumulated = "";
        let finished = false;

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";

          for (const frame of frames) {
            const line = frame.trim();
            if (!line.startsWith("data:")) continue;
            const rawJson = line.slice(5).trim();
            if (!rawJson) continue;
            const evt = JSON.parse(rawJson) as StreamEvent;

            if (evt.type === "progress") {
              setMessages((prev) =>
                prev.map((m) =>
                  m.id === botId
                    ? {
                        ...m,
                        progress: evt.progress ?? m.progress ?? 10,
                        stage: evt.stage ?? m.stage,
                      }
                    : m
                )
              );
            } else if (evt.type === "delta" && evt.delta) {
              accumulated += evt.delta;
              setPose("speaking");
              setMessages((prev) =>
                prev.map((m) =>
                  m.id === botId
                    ? {
                        ...m,
                        text: accumulated,
                        progress: evt.progress ?? 15,
                        stage: "Writing answer...",
                        isStreaming: true,
                      }
                    : m
                )
              );
            } else if (evt.type === "done") {
              finished = true;
              finishMessage(
                botId,
                evt.answer || accumulated || "No answer returned.",
                evt.citations ?? [],
                evt.status ?? "ok"
              );
            }
          }
        }

        if (!finished) {
          finishMessage(
            botId,
            accumulated || "No answer returned.",
            [],
            "ok"
          );
        }
      } catch (err) {
        if ((err as { name?: string })?.name === "AbortError") return;
        finishMessage(
          botId,
          "Cannot reach the local NIDS Sentinel backend. Check that the server is running and you are connected to the internet.",
          [],
          "offline"
        );
      } finally {
        setSending(false);
        void statusQuery.refetch();
      }
    },
    [finishMessage, sending, statusQuery]
  );

  const handleUploadPack = useCallback(
    async (file: File) => {
      if (!file.name.toLowerCase().endsWith(".gguf")) {
        showToast("Please select a .gguf model pack file.", "crimson");
        return;
      }
      setUploading(true);
      try {
        const form = new FormData();
        form.append("file", file);
        const res = await fetch(`${getApiBaseUrl()}/api/assistant/upload-pack`, {
          method: "POST",
          body: form,
        });
        if (!res.ok) {
          const err = (await res.json().catch(() => ({}))) as { detail?: string };
          throw new Error(err.detail || `Upload failed (HTTP ${res.status})`);
        }
        showToast("AI Helper Pack installed.", "emerald");
        await queryClient.invalidateQueries({ queryKey: ["assistant-status"] });
      } catch (err) {
        showToast(
          err instanceof Error ? err.message : "Failed to import model pack.",
          "crimson"
        );
      } finally {
        setUploading(false);
      }
    },
    [queryClient, showToast]
  );

  const status = statusQuery.data;
  const isOffline = status?.internet_online === false;
  const packMissing = Boolean(status && !status.model_installed);
  const lastMsg = messages[messages.length - 1];
  const contentKey = `${messages.length}-${lastMsg?.text.length ?? 0}-${lastMsg?.progress ?? 0}`;

  return (
    <FluidSheet
      visible={visible}
      onClose={() => setOpen(false)}
      ariaLabel="NIDS Sentinel AI Helper"
      maxWidth={560}
      variant="centered"
    >
      {/* Solid matte header with small Obsidian SmoothUI AI Orb Face */}
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: 18,
          paddingVertical: 13,
          borderBottomWidth: 1,
          borderBottomColor: "rgba(255, 255, 255, 0.12)",
          backgroundColor: "#0A0A0A",
        }}
      >
        <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
          <AiOrbFace
            pose={pose}
            size={36}
            gaze={true}
            showCue={pose === "speaking" || pose === "blocked" || pose === "done"}
            statusDotColor={
              isOffline ? "#EF4444" : status?.ready ? "#E6C280" : undefined
            }
          />
          <View>
            <Text
              className="font-display text-[15px] font-bold"
              style={{ color: "#FFFFFF" }}
            >
              Sentinel Helper<Text style={{ color: "#E6C280" }}>.</Text>
            </Text>
            <View style={{ flexDirection: "row", alignItems: "center", gap: 8, marginTop: 2 }}>
              <View style={{ flexDirection: "row", alignItems: "center", gap: 4 }}>
                {isOffline ? (
                  <WifiOff size={10} color="#FCA5A5" />
                ) : (
                  <Wifi size={10} color={status ? "#E6C280" : "#8A8A8A"} />
                )}
                <Text
                  className="font-mono text-[9px] font-bold uppercase"
                  style={{
                    color: isOffline ? "#FCA5A5" : status ? "#F3D9A4" : "#8A8A8A",
                    letterSpacing: 0.7,
                  }}
                >
                  {isOffline ? "OFFLINE" : status ? "ONLINE" : "CHECKING"}
                </Text>
              </View>
              <Text className="font-mono text-[9px]" style={{ color: "#404040" }}>
                /
              </Text>
              <Text
                className="font-mono text-[9px] font-bold uppercase"
                style={{
                  color: packMissing ? "#FCA5A5" : status?.ready ? "#B3B3B3" : "#737373",
                  letterSpacing: 0.7,
                }}
              >
                {packMissing
                  ? "PACK MISSING"
                  : status?.ready
                    ? "SMOLLM2-360M"
                    : "CHECKING"}
              </Text>
            </View>
          </View>
        </View>

        <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
          <Pressable
            onPress={() => {
              abortRef.current?.abort();
              setSending(false);
              setMessages([WELCOME_MSG]);
              setPose("idle");
            }}
            accessibilityRole="button"
            accessibilityLabel="Clear conversation"
            style={{
              width: 30,
              height: 30,
              borderRadius: 4,
              borderWidth: 1,
              borderColor: "rgba(255, 255, 255, 0.14)",
              alignItems: "center",
              justifyContent: "center",
            }}
          >
            <RotateCcw size={13} color="#B3B3B3" />
          </Pressable>
          <Pressable
            onPress={() => setOpen(false)}
            accessibilityRole="button"
            accessibilityLabel="Close helper"
            style={{
              width: 30,
              height: 30,
              borderRadius: 4,
              borderWidth: 1,
              borderColor: "rgba(255, 255, 255, 0.16)",
              alignItems: "center",
              justifyContent: "center",
            }}
          >
            <X size={14} color="#B3B3B3" />
          </Pressable>
        </View>
      </View>

      {/* Optional Add-On Pack Missing Banner */}
      {packMissing ? (
        <View
          style={{
            marginHorizontal: 16,
            marginTop: 12,
            padding: 12,
            borderRadius: 4,
            borderWidth: 1,
            borderColor: "rgba(230, 194, 128, 0.42)",
            backgroundColor: "#12100C",
            gap: 8,
          }}
        >
          <Text className="text-[12px] font-bold" style={{ color: "#F3D9A4" }}>
            AI Helper Pack Not Installed (~270 MB)
          </Text>
          <Text className="text-[11px] leading-4" style={{ color: "#B3B3B3" }}>
            Download the optional SmolLM2-360M-Instruct (.gguf) file from the NIDS Sentinel
            web page, then import it below to enable the helper.
          </Text>
          <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
            <Pressable
              onPress={() => void Linking.openURL(LANDING_PAGE_URL)}
              accessibilityRole="button"
              style={{
                flexDirection: "row",
                alignItems: "center",
                gap: 6,
                paddingHorizontal: 10,
                paddingVertical: 6,
                borderRadius: 4,
                backgroundColor: "#FFFFFF",
              }}
            >
              <Download size={12} color="#050505" />
              <Text className="font-mono text-[11px] font-bold" style={{ color: "#050505" }}>
                Download Pack
              </Text>
            </Pressable>

            {Platform.OS === "web" ? (
              <>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".gguf"
                  style={{ display: "none" }}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handleUploadPack(f);
                    e.target.value = "";
                  }}
                />
                <Pressable
                  onPress={() => fileInputRef.current?.click()}
                  disabled={uploading}
                  accessibilityRole="button"
                  style={{
                    flexDirection: "row",
                    alignItems: "center",
                    gap: 6,
                    paddingHorizontal: 10,
                    paddingVertical: 6,
                    borderRadius: 4,
                    borderWidth: 1,
                    borderColor: "rgba(255, 255, 255, 0.22)",
                    backgroundColor: "#141414",
                  }}
                >
                  <Upload size={12} color="#E6C280" />
                  <Text className="font-mono text-[11px] font-semibold" style={{ color: "#E5E5E5" }}>
                    {uploading ? "Importing..." : "Import .gguf"}
                  </Text>
                </Pressable>
              </>
            ) : null}
          </View>
        </View>
      ) : null}

      {/* Internet-Required Notice */}
      {isOffline ? (
        <View
          style={{
            marginHorizontal: 16,
            marginTop: 12,
            paddingHorizontal: 12,
            paddingVertical: 9,
            borderRadius: 4,
            borderWidth: 1,
            borderColor: "rgba(239, 68, 68, 0.48)",
            backgroundColor: "#160B0B",
            flexDirection: "row",
            alignItems: "center",
            gap: 8,
          }}
        >
          <WifiOff size={13} color="#FCA5A5" />
          <Text className="text-[11px]" style={{ color: "#FCA5A5", flex: 1 }}>
            No internet connection detected. Connect to the internet to ask the helper.
          </Text>
        </View>
      ) : null}

      {/* SmoothUI ai-conversation transcript */}
      <AiConversation contentKey={contentKey} maxHeight={340}>
        {messages.map((msg) => {
          const isUser = msg.role === "user";
          const showLoader =
            !isUser &&
            msg.id !== "welcome" &&
            typeof msg.progress === "number" &&
            (msg.isStreaming || msg.progress < 100);

          return (
            <View
              key={msg.id}
              style={{
                alignSelf: isUser ? "flex-end" : "flex-start",
                maxWidth: isUser ? "84%" : "92%",
                minWidth: showLoader ? 220 : undefined,
                paddingHorizontal: 12,
                paddingVertical: 9,
                borderRadius: 4,
                borderWidth: 1,
                borderColor: isUser
                  ? "#FFFFFF"
                  : msg.tone === "blocked"
                    ? "rgba(239, 68, 68, 0.42)"
                    : "rgba(255, 255, 255, 0.12)",
                backgroundColor: isUser
                  ? "#FFFFFF"
                  : msg.tone === "blocked"
                    ? "#140B0B"
                    : "#121212",
                gap: 6,
              }}
            >
              {isUser ? (
                <Text
                  className="text-[13px] font-medium"
                  style={{ color: "#050505", lineHeight: 19 }}
                >
                  {msg.text}
                </Text>
              ) : (
                <>
                  {showLoader ? (
                    <AnswerProgressBar
                      progress={msg.progress ?? 10}
                      stage={msg.stage}
                    />
                  ) : null}
                  {msg.text || msg.isStreaming ? (
                    <AiResponse
                      text={msg.text}
                      citations={msg.citations}
                      isStreaming={msg.isStreaming}
                      tone={msg.tone}
                    />
                  ) : null}
                  {msg.citations && msg.citations.length > 0 && !msg.isStreaming ? (
                    <View
                      style={{
                        flexDirection: "row",
                        flexWrap: "wrap",
                        gap: 6,
                        paddingTop: 5,
                        borderTopWidth: 1,
                        borderTopColor: "rgba(255,255,255,0.08)",
                      }}
                    >
                      {msg.citations.map((c) => (
                        <Text
                          key={c.id}
                          className="font-mono text-[10px]"
                          style={{ color: "#8A8A8A" }}
                        >
                          [{c.index}] {c.title}
                        </Text>
                      ))}
                    </View>
                  ) : null}
                </>
              )}
            </View>
          );
        })}
      </AiConversation>

      {/* Quick Prompts */}
      <View
        style={{
          flexDirection: "row",
          flexWrap: "wrap",
          gap: 6,
          paddingHorizontal: 16,
          paddingBottom: 10,
        }}
      >
        {QUICK_PROMPTS.map((q) => (
          <Pressable
            key={q}
            onPress={() => void sendQuestion(q)}
            disabled={sending}
            accessibilityRole="button"
            style={{
              paddingHorizontal: 9,
              paddingVertical: 5,
              borderRadius: 4,
              borderWidth: 1,
              borderColor: "rgba(255, 255, 255, 0.14)",
              backgroundColor: "#111111",
            }}
          >
            <Text className="font-mono text-[10px]" style={{ color: "#B3B3B3" }}>
              {q}
            </Text>
          </Pressable>
        ))}
      </View>

      {/* Input Bar */}
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          gap: 8,
          paddingHorizontal: 16,
          paddingVertical: 12,
          borderTopWidth: 1,
          borderTopColor: "rgba(255, 255, 255, 0.12)",
          backgroundColor: "#0A0A0A",
        }}
      >
        <TextInput
          value={draft}
          onChangeText={setDraft}
          onSubmitEditing={() => void sendQuestion(draft)}
          placeholder="Say hi, ask where a feature is, or check logs..."
          placeholderTextColor="#737373"
          editable={!sending}
          style={{
            flex: 1,
            height: 38,
            paddingHorizontal: 12,
            borderRadius: 4,
            borderWidth: 1,
            borderColor: "rgba(255, 255, 255, 0.16)",
            backgroundColor: "#050505",
            color: "#FFFFFF",
            fontSize: 13,
            fontFamily: "Inter",
          }}
        />
        <Pressable
          onPress={() => void sendQuestion(draft)}
          disabled={sending || draft.trim().length === 0}
          accessibilityRole="button"
          accessibilityLabel="Send question"
          style={{
            width: 38,
            height: 38,
            borderRadius: 4,
            backgroundColor:
              sending || draft.trim().length === 0
                ? "rgba(255, 255, 255, 0.12)"
                : "#FFFFFF",
            alignItems: "center",
            justifyContent: "center",
          }}
        >
          <Send
            size={14}
            color={sending || draft.trim().length === 0 ? "#8A8A8A" : "#050505"}
          />
        </Pressable>
      </View>

      {/* Footer shortcut */}
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: 16,
          paddingBottom: 10,
          backgroundColor: "#0A0A0A",
        }}
      >
        <Text className="font-mono text-[9px]" style={{ color: "#737373" }}>
          NIDS NAVIGATION &amp; LOGS ONLY · INTERNET REQUIRED
        </Text>
        <Pressable
          onPress={() => {
            setOpen(false);
            setCommandPaletteOpen(true);
          }}
          accessibilityRole="button"
        >
          <Text className="font-mono text-[9px] font-bold" style={{ color: "#E6C280" }}>
            Open ⌘K Palette
          </Text>
        </Pressable>
      </View>
    </FluidSheet>
  );
}

export default HelpAssistantModal;
