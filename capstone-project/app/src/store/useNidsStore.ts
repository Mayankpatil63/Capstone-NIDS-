import { create } from "zustand";
import {
  deleteAllAlerts,
  fetchAuthSession,
  fetchTrafficStatsBundle,
  getWsAlertsUrl,
  loginWithCredentials,
  postCaptureMode,
  postSimulationScenario,
  setAuthToken,
} from "@/lib/api";
import { formatShortTime } from "@/lib/format";
import type {
  AlertItem,
  CaptureMode,
  ConnectionStatus,
  Severity,
  SimulationScenario,
  ThroughputPoint,
  TrafficStat,
  UserRole,
  WsIncomingMessage,
} from "@/types/nids";

import type { SystemSiteStatus } from "@/components/SystemStatusScreen";

const MAX_LIVE_ALERTS = 150;
const MAX_THROUGHPUT_POINTS = 30;
const FLUSH_INTERVAL_MS = 150;
const INITIAL_RECONNECT_MS = 1000;
const MAX_RECONNECT_MS = 10000;

interface NidsState {
  connectionStatus: ConnectionStatus;
  alerts: AlertItem[];
  stats: TrafficStat | null;
  throughputHistory: ThroughputPoint[];
  severityFilter: "ALL" | Severity;
  selectedAlert: AlertItem | null;
  activeScenario: SimulationScenario;
  captureMode: CaptureMode;
  demoSandbox: boolean;
  isCommandPending: boolean;
  lastError: string | null;
  previewStatusMode: SystemSiteStatus | null;

  authLoaded: boolean;
  authEnabled: boolean;
  allowPublicViewer: boolean;
  allowLiveCapture: boolean;
  authenticated: boolean;
  username: string;
  userRole: UserRole;
  showLoginModal: boolean;
  authError: string | null;
  isAuthPending: boolean;

  setSeverityFilter: (filter: "ALL" | Severity) => void;
  setSelectedAlert: (alert: AlertItem | null) => void;
  clearError: () => void;
  setPreviewStatusMode: (mode: SystemSiteStatus | null) => void;
  openLoginModal: () => void;
  closeLoginModal: () => void;
  loadAuthSession: () => Promise<void>;
  signIn: (username: string, password: string) => Promise<boolean>;
  signOut: () => Promise<void>;
  hydrateInitial: () => Promise<void>;
  connectWebSocket: () => void;
  disconnectWebSocket: () => void;
  setCaptureMode: (mode: CaptureMode) => Promise<void>;
  triggerSimulation: (scenario: SimulationScenario) => Promise<void>;
  toggleDemoSandbox: () => void;
  clearStoredAlerts: () => Promise<void>;
}

// Module-level socket & buffering state to keep Zustand updates batched (~150ms)
let socket: WebSocket | null = null;
let shouldReconnect = false;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let reconnectDelayMs = INITIAL_RECONNECT_MS;
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let demoIntervalTimer: ReturnType<typeof setInterval> | null = null;
let pendingAlerts: AlertItem[] = [];
let pendingStats: TrafficStat | null = null;

function stopDemoTimer(): void {
  if (demoIntervalTimer !== null) {
    clearInterval(demoIntervalTimer);
    demoIntervalTimer = null;
  }
}

function buildSandboxBurst(scenario: SimulationScenario): {
  alerts: AlertItem[];
  pps: number;
  bps: number;
  packetDelta: number;
} {
  const nowIso = new Date().toISOString();
  const rnd = (min: number, max: number) =>
    Math.floor(min + Math.random() * (max - min + 1));
  const id = (tag: string) => `sandbox-${tag}-${Date.now()}-${rnd(100, 999)}`;

  if (scenario === "stop") {
    return { alerts: [], pps: 0, bps: 0, packetDelta: 0 };
  }
  if (scenario === "normal") {
    return {
      alerts: [],
      pps: rnd(18, 42),
      bps: rnd(12000, 38000),
      packetDelta: rnd(20, 45),
    };
  }
  const makeAlert = (
    tag: string,
    opts: {
      src_ip: string;
      dst_ip: string;
      dst_port: number;
      protocol: string;
      service: string;
      severity: Severity;
      attack_family: string;
      rule_triggered: string | null;
      ml_prediction: string;
      ml_confidence: number;
      anomaly_score: number;
      summary: string;
      reasons: string[];
      steps: string[];
    }
  ): AlertItem => ({
    id: id(tag),
    timestamp: nowIso,
    src_ip: opts.src_ip,
    dst_ip: opts.dst_ip,
    src_port: rnd(32000, 62000),
    dst_port: opts.dst_port,
    protocol: opts.protocol,
    service: opts.service,
    severity: opts.severity,
    attack_family: opts.attack_family,
    rule_triggered: opts.rule_triggered,
    ml_prediction: opts.ml_prediction,
    ml_confidence: opts.ml_confidence,
    anomaly_score: opts.anomaly_score,
    cnn_confidence: Math.min(0.99, opts.ml_confidence + 0.02),
    source_mode: "simulator",
    sensor_id: "demo-sandbox",
    alert_status: "OPEN",
    summary: opts.summary,
    explanation_reasons: opts.reasons,
    remediation_steps: opts.steps,
    flow_features: { count: rnd(12, 240), serror_rate: scenario === "syn_flood" ? 1.0 : 0.25 },
  });

  if (scenario === "syn_flood") {
    return {
      alerts: [
        makeAlert("syn", {
          src_ip: "198.51.100.42",
          dst_ip: "10.0.1.10",
          dst_port: 80,
          protocol: "TCP",
          service: "http",
          severity: "CRITICAL",
          attack_family: "DoS",
          rule_triggered: "SYN_FLOOD",
          ml_prediction: "DoS",
          ml_confidence: 0.96,
          anomaly_score: 0.93,
          summary: "[SANDBOX] SYN flood burst: 185 unacked SYNs targeting 10.0.1.10:80",
          reasons: ["100% of sampled TCP flows stayed in half-open S0 state."],
          steps: ["Rate-limit SYN packets from 198.51.100.42 and enable SYN cookies."],
        }),
      ],
      pps: rnd(160, 260),
      bps: rnd(65000, 140000),
      packetDelta: rnd(160, 250),
    };
  }
  if (scenario === "port_scan") {
    return {
      alerts: [
        makeAlert("scan", {
          src_ip: "203.0.113.77",
          dst_ip: "10.0.1.15",
          dst_port: rnd(20, 8080),
          protocol: "TCP",
          service: "private",
          severity: "HIGH",
          attack_family: "Probe",
          rule_triggered: "PORT_SCAN",
          ml_prediction: "Probe",
          ml_confidence: 0.89,
          anomaly_score: 0.78,
          summary: "[SANDBOX] Port scan detected: 22 distinct destination ports in 10s",
          reasons: ["Single source probed 22 sequential destination ports."],
          steps: ["Temporarily block 203.0.113.77 and audit exposed service ports."],
        }),
      ],
      pps: rnd(70, 130),
      bps: rnd(28000, 60000),
      packetDelta: rnd(65, 110),
    };
  }
  if (scenario === "icmp_sweep") {
    return {
      alerts: [
        makeAlert("icmp", {
          src_ip: "203.0.113.90",
          dst_ip: `10.0.1.${rnd(2, 40)}`,
          dst_port: 0,
          protocol: "ICMP",
          service: "eco_i",
          severity: "MEDIUM",
          attack_family: "Probe",
          rule_triggered: "ICMP_SWEEP",
          ml_prediction: "Probe",
          ml_confidence: 0.79,
          anomaly_score: 0.64,
          summary: "[SANDBOX] ICMP host sweep probing 18 distinct internal hosts",
          reasons: ["High fan-out of ICMP echo requests from one source IP."],
          steps: ["Restrict ICMP echo probes at subnet perimeter firewall."],
        }),
      ],
      pps: rnd(45, 90),
      bps: rnd(14000, 32000),
      packetDelta: rnd(40, 80),
    };
  }
  if (scenario === "sqli") {
    return {
      alerts: [
        makeAlert("sqli", {
          src_ip: "198.51.100.64",
          dst_ip: "10.0.1.10",
          dst_port: 443,
          protocol: "TCP",
          service: "http",
          severity: "CRITICAL",
          attack_family: "R2L",
          rule_triggered: "SQLI_SIGNATURE",
          ml_prediction: "R2L",
          ml_confidence: 0.94,
          anomaly_score: 0.91,
          summary: "[SANDBOX] SQL injection pattern matched (UNION SELECT) on HTTP API",
          reasons: ["Payload preview matched SQLi signature regex."],
          steps: ["Block offending IP and verify parameterized SQL queries."],
        }),
      ],
      pps: rnd(30, 60),
      bps: rnd(24000, 55000),
      packetDelta: rnd(30, 55),
    };
  }
  if (scenario === "brute_force") {
    return {
      alerts: [
        makeAlert("bf", {
          src_ip: "203.0.113.55",
          dst_ip: "10.0.1.22",
          dst_port: 22,
          protocol: "TCP",
          service: "ssh",
          severity: "HIGH",
          attack_family: "R2L",
          rule_triggered: "BRUTE_FORCE",
          ml_prediction: "R2L",
          ml_confidence: 0.91,
          anomaly_score: 0.84,
          summary: "[SANDBOX] SSH brute-force burst: 14 rejected login attempts in 15s",
          reasons: ["Repeated auth-port TCP RST/REJ bursts from 203.0.113.55."],
          steps: ["Enable Fail2Ban / key-only SSH auth and rate-limit port 22."],
        }),
      ],
      pps: rnd(45, 85),
      bps: rnd(18000, 42000),
      packetDelta: rnd(45, 80),
    };
  }
  if (scenario === "beaconing") {
    return {
      alerts: [
        makeAlert("beacon", {
          src_ip: "10.0.2.44",
          dst_ip: "198.51.100.111",
          dst_port: 443,
          protocol: "TCP",
          service: "http",
          severity: "HIGH",
          attack_family: "R2L",
          rule_triggered: "C2_BEACONING",
          ml_prediction: "R2L",
          ml_confidence: 0.88,
          anomaly_score: 0.81,
          summary: "[SANDBOX] Periodic C2 beaconing suspected -> 198.51.100.111:443 (SNI telemetry-sync.example.test)",
          reasons: [
            "8 outbound HTTPS connections spaced every 2.0s (jitter CV = 0.015).",
            "Encrypted TLS metadata extracted (SNI=telemetry-sync.example.test).",
          ],
          steps: ["Inspect destination SNI/JA3 fingerprint and contain source host temporarily."],
        }),
      ],
      pps: rnd(12, 24),
      bps: rnd(6000, 18000),
      packetDelta: rnd(8, 16),
    };
  }
  if (scenario === "dns_tunnel") {
    return {
      alerts: [
        makeAlert("dnst", {
          src_ip: "10.0.2.61",
          dst_ip: "8.8.8.8",
          dst_port: 53,
          protocol: "UDP",
          service: "domain_u",
          severity: "HIGH",
          attack_family: "R2L",
          rule_triggered: "DNS_DGA_TUNNEL",
          ml_prediction: "R2L",
          ml_confidence: 0.86,
          anomaly_score: 0.79,
          summary: "[SANDBOX] Suspicious DNS DGA/tunnel query: x9k01m8q4v7z1p5w3r6t0ab.tunnel-c2.example",
          reasons: ["High Shannon entropy DNS label (4.12 bits/char) with rapid unique subdomain queries."],
          steps: ["Quarantine domain in DNS resolver/RPZ and inspect originating process."],
        }),
      ],
      pps: rnd(18, 36),
      bps: rnd(4000, 12000),
      packetDelta: rnd(14, 24),
    };
  }
  // mixed
  const pool: SimulationScenario[] = ["syn_flood", "port_scan", "sqli", "brute_force", "beaconing", "dns_tunnel", "icmp_sweep"];
  return buildSandboxBurst(pool[rnd(0, pool.length - 1)]);
}

// Per-browser-session KPI baseline (resets to 0 on every page reload without wiping DB history)
let sessionBasePackets: number | null = null;
let sessionTotalAlerts = 0;
let sessionFlaggedIps = new Set<string>();
let sessionSeverityCounts: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 0,
  MEDIUM: 0,
  LOW: 0,
};
let sessionFamilyCounts: Record<string, number> = {};
let sessionConfidenceSum = 0;
let sessionConfidenceCount = 0;
let sessionAlertIds = new Set<string>();

function resetSessionCounters(basePackets: number | null = null): void {
  sessionBasePackets = basePackets;
  sessionTotalAlerts = 0;
  sessionFlaggedIps = new Set<string>();
  sessionSeverityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  sessionFamilyCounts = {};
  sessionConfidenceSum = 0;
  sessionConfidenceCount = 0;
  sessionAlertIds = new Set<string>();
}

function recordSessionAlerts(incoming: AlertItem[]): void {
  for (const item of incoming) {
    if (!item || !item.id || sessionAlertIds.has(item.id)) continue;
    sessionAlertIds.add(item.id);
    sessionTotalAlerts += 1;
    if (item.src_ip) {
      sessionFlaggedIps.add(item.src_ip);
    }
    if (item.severity in sessionSeverityCounts) {
      sessionSeverityCounts[item.severity] += 1;
    }
    const fam = String(item.attack_family || "Anomaly");
    sessionFamilyCounts[fam] = (sessionFamilyCounts[fam] ?? 0) + 1;
    const conf = Number(item.ml_confidence ?? 0);
    if (Number.isFinite(conf) && conf > 0) {
      sessionConfidenceSum += conf;
      sessionConfidenceCount += 1;
    }
  }
}

function buildZeroSessionStat(raw?: TrafficStat | null): TrafficStat {
  return {
    timestamp: raw?.timestamp ?? new Date().toISOString(),
    packets_per_sec: 0,
    bytes_per_sec: 0,
    total_packets: 0,
    active_threats: 0,
    flagged_ips: 0,
    avg_model_confidence: 0,
    capture_mode: raw?.capture_mode ?? "live",
    simulation_scenario: raw?.simulation_scenario ?? "stop",
    severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
    family_counts: {},
  };
}

function toSessionStat(raw: TrafficStat): TrafficStat {
  const rawPackets = Math.max(0, Number(raw.total_packets ?? 0));
  if (sessionBasePackets === null || rawPackets < sessionBasePackets) {
    sessionBasePackets = rawPackets;
  }
  const deltaPackets = Math.max(0, rawPackets - sessionBasePackets);
  return {
    ...raw,
    total_packets: deltaPackets,
    active_threats: sessionTotalAlerts,
    flagged_ips: sessionFlaggedIps.size,
    avg_model_confidence:
      sessionConfidenceCount > 0
        ? sessionConfidenceSum / sessionConfidenceCount
        : 0,
    severity_counts: { ...sessionSeverityCounts },
    family_counts: { ...sessionFamilyCounts },
  };
}

function mergeAlerts(incoming: AlertItem[], existing: AlertItem[]): AlertItem[] {
  if (incoming.length === 0) return existing;
  const seen = new Set<string>();
  const merged: AlertItem[] = [];

  for (const item of incoming) {
    if (item && item.id && !seen.has(item.id)) {
      seen.add(item.id);
      merged.push(item);
    }
  }
  for (const item of existing) {
    if (item && item.id && !seen.has(item.id)) {
      seen.add(item.id);
      merged.push(item);
    }
  }

  return merged.slice(0, MAX_LIVE_ALERTS);
}

function toThroughputPoint(stat: TrafficStat): ThroughputPoint {
  return {
    label: formatShortTime(stat.timestamp),
    value: Math.max(0, Math.round(stat.packets_per_sec ?? 0)),
    threats: Math.max(0, Math.round(stat.active_threats ?? 0)),
  };
}

function appendThroughputPoint(
  history: ThroughputPoint[],
  stat: TrafficStat
): ThroughputPoint[] {
  const nextPoint = toThroughputPoint(stat);
  const next = [...history, nextPoint];
  return next.slice(-MAX_THROUGHPUT_POINTS);
}

function normalizeCaptureMode(mode?: string): CaptureMode {
  if (mode === "live") return "live";
  if (mode === "simulator") return "simulator";
  return "idle";
}

function normalizeScenario(scenario?: string): SimulationScenario {
  switch (scenario) {
    case "normal":
    case "syn_flood":
    case "port_scan":
    case "icmp_sweep":
    case "sqli":
    case "brute_force":
    case "beaconing":
    case "mixed":
    case "stop":
      return scenario;
    default:
      return "stop";
  }
}

function clearTimers(): void {
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (flushTimer !== null) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
}

export const useNidsStore = create<NidsState>((set, get) => {
  const flushBufferedUpdates = () => {
    flushTimer = null;
    const alertsToFlush = pendingAlerts;
    const statsToFlush = pendingStats;
    pendingAlerts = [];
    pendingStats = null;

    if (alertsToFlush.length === 0 && !statsToFlush) {
      return;
    }

    set((state) => {
      if (alertsToFlush.length > 0) {
        recordSessionAlerts(alertsToFlush);
      }
      const nextAlerts =
        alertsToFlush.length > 0
          ? mergeAlerts([...alertsToFlush].reverse(), state.alerts)
          : state.alerts;

      if (!statsToFlush) {
        if (alertsToFlush.length === 0 || !state.stats) {
          return { alerts: nextAlerts };
        }
        return {
          alerts: nextAlerts,
          stats: {
            ...state.stats,
            active_threats: sessionTotalAlerts,
            flagged_ips: sessionFlaggedIps.size,
            avg_model_confidence:
              sessionConfidenceCount > 0
                ? sessionConfidenceSum / sessionConfidenceCount
                : 0,
            severity_counts: { ...sessionSeverityCounts },
            family_counts: { ...sessionFamilyCounts },
          },
        };
      }

      const sessionStat = toSessionStat(statsToFlush);
      return {
        alerts: nextAlerts,
        stats: sessionStat,
        throughputHistory: appendThroughputPoint(
          state.throughputHistory,
          sessionStat
        ),
        captureMode: normalizeCaptureMode(sessionStat.capture_mode),
        activeScenario: normalizeScenario(sessionStat.simulation_scenario),
      };
    });
  };

  const scheduleFlush = () => {
    if (flushTimer === null) {
      flushTimer = setTimeout(flushBufferedUpdates, FLUSH_INTERVAL_MS);
    }
  };

  const scheduleReconnect = () => {
    if (!shouldReconnect || reconnectTimer !== null) return;
    const delay = reconnectDelayMs;
    reconnectDelayMs = Math.min(
      Math.round(reconnectDelayMs * 1.5),
      MAX_RECONNECT_MS
    );

    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (shouldReconnect) {
        get().connectWebSocket();
      }
    }, delay);
  };

  return {
    connectionStatus: "disconnected",
    alerts: [],
    stats: buildZeroSessionStat(),
    throughputHistory: [],
    severityFilter: "ALL",
    selectedAlert: null,
    activeScenario: "stop",
    captureMode: "live",
    demoSandbox: false,
    isCommandPending: false,
    lastError: null,
    previewStatusMode: null,

    authLoaded: false,
    authEnabled: false,
    allowPublicViewer: false,
    allowLiveCapture: true,
    authenticated: false,
    username: "local-admin",
    userRole: "admin",
    showLoginModal: false,
    authError: null,
    isAuthPending: false,

    setSeverityFilter: (filter) => set({ severityFilter: filter }),
    setSelectedAlert: (alert) => set({ selectedAlert: alert }),
    clearError: () => set({ lastError: null }),
    setPreviewStatusMode: (mode) => set({ previewStatusMode: mode }),
    openLoginModal: () => set({ showLoginModal: true, authError: null }),
    closeLoginModal: () => set({ showLoginModal: false, authError: null }),

    loadAuthSession: async () => {
      try {
        const session = await fetchAuthSession();
        if (session.auth_enabled && !session.authenticated) {
          setAuthToken(null);
        }
        set({
          authLoaded: true,
          authEnabled: session.auth_enabled,
          allowPublicViewer: session.allow_public_viewer,
          allowLiveCapture: session.allow_live_capture,
          authenticated: session.authenticated,
          username: session.username,
          userRole: session.role,
        });
      } catch {
        set({ authLoaded: true });
      }
    },

    signIn: async (username, password) => {
      set({ isAuthPending: true, authError: null });
      try {
        const res = await loginWithCredentials(username, password);
        set({
          authLoaded: true,
          authEnabled: res.auth_enabled,
          authenticated: true,
          username: res.username,
          userRole: res.role,
          showLoginModal: false,
          isAuthPending: false,
          authError: null,
        });
        get().disconnectWebSocket();
        await get().loadAuthSession();
        await get().hydrateInitial();
        get().connectWebSocket();
        return true;
      } catch (err) {
        set({
          isAuthPending: false,
          authError:
            err instanceof Error ? err.message : "Authentication failed.",
        });
        return false;
      }
    },

    signOut: async () => {
      setAuthToken(null);
      get().disconnectWebSocket();
      set({
        authenticated: false,
        username: "guest",
        userRole: "viewer",
        authError: null,
      });
      await get().loadAuthSession();
      const s = get();
      if (!s.authEnabled || s.allowPublicViewer) {
        await get().hydrateInitial();
        get().connectWebSocket();
      } else {
        resetSessionCounters(null);
        set({ alerts: [], stats: buildZeroSessionStat(), throughputHistory: [] });
      }
    },

    hydrateInitial: async () => {
      const state = get();
      if (state.demoSandbox) return;
      if (state.authEnabled && !state.allowPublicViewer && !state.authenticated) {
        return;
      }
      const [statsResult] = await Promise.allSettled([
        fetchTrafficStatsBundle(),
      ]);

      set((prev) => {
        const updates: Partial<NidsState> = {};

        if (statsResult.status === "fulfilled" && statsResult.value.current) {
          const { current: stat } = statsResult.value;
          if (sessionBasePackets === null) {
            sessionBasePackets = Math.max(0, Number(stat.total_packets ?? 0));
          }
          updates.stats = toSessionStat(stat);
          updates.captureMode = normalizeCaptureMode(stat.capture_mode);
          updates.activeScenario = normalizeScenario(stat.simulation_scenario);
          if (prev.throughputHistory.length === 0) {
            updates.throughputHistory = [toThroughputPoint(buildZeroSessionStat(stat))];
          }
        }

        return updates;
      });
    },

    connectWebSocket: () => {
      const currentState = get();
      if (
        currentState.authEnabled &&
        !currentState.allowPublicViewer &&
        !currentState.authenticated
      ) {
        return;
      }
      shouldReconnect = true;

      if (
        socket &&
        (socket.readyState === WebSocket.OPEN ||
          socket.readyState === WebSocket.CONNECTING)
      ) {
        return;
      }

      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }

      set({ connectionStatus: "connecting" });

      try {
        const ws = new WebSocket(getWsAlertsUrl());
        socket = ws;

        ws.onopen = () => {
          if (socket !== ws) return;
          reconnectDelayMs = INITIAL_RECONNECT_MS;
          set({ connectionStatus: "connected", lastError: null });
        };

        ws.onmessage = (event) => {
          if (socket !== ws || typeof event.data !== "string") return;
          let parsed: WsIncomingMessage;
          try {
            parsed = JSON.parse(event.data) as WsIncomingMessage;
          } catch {
            return;
          }

          if (get().demoSandbox) {
            return;
          }

          if (parsed.type === "snapshot") {
            const snapshotStats =
              parsed.stats ?? parsed.data?.stats ?? null;

            pendingAlerts = [];
            pendingStats = null;

            set((state) => {
              if (snapshotStats && sessionBasePackets === null) {
                sessionBasePackets = Math.max(0, Number(snapshotStats.total_packets ?? 0));
              }
              const sessionStat = snapshotStats ? toSessionStat(snapshotStats) : state.stats;
              const historyPoints =
                state.throughputHistory.length === 0 && sessionStat
                  ? [toThroughputPoint(buildZeroSessionStat(sessionStat))]
                  : state.throughputHistory;

              return {
                stats: sessionStat,
                throughputHistory: historyPoints,
                captureMode: snapshotStats
                  ? normalizeCaptureMode(snapshotStats.capture_mode)
                  : state.captureMode,
                activeScenario: snapshotStats
                  ? normalizeScenario(snapshotStats.simulation_scenario)
                  : state.activeScenario,
              };
            });
            return;
          }

          if (parsed.type === "alert") {
            const alert = parsed.data ?? parsed.alert;
            if (alert) {
              pendingAlerts.push(alert);
              scheduleFlush();
            }
            return;
          }

          if (parsed.type === "stats") {
            const stat = parsed.data ?? parsed.stats;
            if (stat) {
              pendingStats = stat;
              scheduleFlush();
            }
          }
        };

        ws.onerror = () => {
          if (socket !== ws) return;
          set({ connectionStatus: "disconnected" });
        };

        ws.onclose = () => {
          if (socket === ws) {
            socket = null;
          }
          set({ connectionStatus: "disconnected" });
          scheduleReconnect();
        };
      } catch (err) {
        socket = null;
        set({
          connectionStatus: "disconnected",
          lastError:
            err instanceof Error
              ? err.message
              : "Failed to open telemetry WebSocket",
        });
        scheduleReconnect();
      }
    },

    disconnectWebSocket: () => {
      shouldReconnect = false;
      clearTimers();
      pendingAlerts = [];
      pendingStats = null;

      if (socket) {
        const activeSocket = socket;
        socket = null;
        try {
          activeSocket.close();
        } catch {
          // Ignore close errors during teardown
        }
      }

      set({ connectionStatus: "disconnected" });
    },

    setCaptureMode: async (mode) => {
      set({ isCommandPending: true, lastError: null });
      try {
        const res = await postCaptureMode(mode);
        set((state) => ({
          captureMode: normalizeCaptureMode(res.mode ?? mode),
          stats: res.stats ? toSessionStat(res.stats) : state.stats,
          isCommandPending: false,
          lastError: res.fallback_reason ? res.fallback_reason : null,
        }));
      } catch (err) {
        set({
          isCommandPending: false,
          lastError:
            err instanceof Error
              ? err.message
              : `Failed to switch capture mode to ${mode}`,
        });
      }
    },

    triggerSimulation: async (scenario) => {
      if (get().demoSandbox) {
        const burst = buildSandboxBurst(scenario);
        if (burst.alerts.length > 0) {
          recordSessionAlerts(burst.alerts);
        }
        set((state) => {
          const prevPackets = state.stats?.total_packets ?? 0;
          const nextStat: TrafficStat = {
            timestamp: new Date().toISOString(),
            packets_per_sec: burst.pps,
            bytes_per_sec: burst.bps,
            total_packets: prevPackets + burst.packetDelta,
            active_threats: sessionTotalAlerts,
            flagged_ips: sessionFlaggedIps.size,
            avg_model_confidence:
              sessionConfidenceCount > 0
                ? sessionConfidenceSum / sessionConfidenceCount
                : 0,
            capture_mode: "simulator",
            simulation_scenario: scenario,
            severity_counts: { ...sessionSeverityCounts },
            family_counts: { ...sessionFamilyCounts },
          };
          return {
            activeScenario: scenario,
            captureMode: "simulator",
            alerts:
              burst.alerts.length > 0
                ? mergeAlerts(burst.alerts, state.alerts)
                : state.alerts,
            stats: nextStat,
            throughputHistory: appendThroughputPoint(state.throughputHistory, nextStat),
            lastError: null,
          };
        });
        return;
      }
      set({ isCommandPending: true, lastError: null });
      try {
        const res = await postSimulationScenario(scenario);
        set((state) => ({
          activeScenario: normalizeScenario(res.scenario ?? scenario),
          captureMode:
            scenario === "stop" ? state.captureMode : "simulator",
          stats: res.stats ? toSessionStat(res.stats) : state.stats,
          isCommandPending: false,
        }));
      } catch (err) {
        set({
          isCommandPending: false,
          lastError:
            err instanceof Error
              ? err.message
              : `Failed to start simulation scenario ${scenario}`,
        });
      }
    },

    toggleDemoSandbox: () => {
      const next = !get().demoSandbox;
      stopDemoTimer();
      pendingAlerts = [];
      pendingStats = null;
      resetSessionCounters(null);

      if (next) {
        set({
          demoSandbox: true,
          alerts: [],
          selectedAlert: null,
          throughputHistory: [],
          activeScenario: "normal",
          captureMode: "simulator",
          stats: buildZeroSessionStat({
            timestamp: new Date().toISOString(),
            packets_per_sec: 0,
            bytes_per_sec: 0,
            total_packets: 0,
            active_threats: 0,
            flagged_ips: 0,
            avg_model_confidence: 0,
            capture_mode: "simulator",
            simulation_scenario: "normal",
            severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
            family_counts: {},
          }),
          lastError: null,
        });
        void get().triggerSimulation("normal");
        demoIntervalTimer = setInterval(() => {
          const s = get();
          if (!s.demoSandbox) {
            stopDemoTimer();
            return;
          }
          if (s.activeScenario !== "stop") {
            void s.triggerSimulation(s.activeScenario);
          }
        }, 1600);
      } else {
        set({
          demoSandbox: false,
          alerts: [],
          selectedAlert: null,
          throughputHistory: [],
          activeScenario: "stop",
          captureMode: "live",
          stats: buildZeroSessionStat(),
          lastError: null,
        });
        void get().hydrateInitial();
      }
    },

    clearStoredAlerts: async () => {
      if (get().demoSandbox) {
        resetSessionCounters(null);
        set((state) => ({
          alerts: [],
          selectedAlert: null,
          throughputHistory: [],
          stats: buildZeroSessionStat(state.stats),
        }));
        return;
      }
      set({ isCommandPending: true, lastError: null });
      try {
        await deleteAllAlerts();
        resetSessionCounters(null);
        set((state) => ({
          alerts: [],
          selectedAlert: null,
          throughputHistory: [],
          isCommandPending: false,
          stats: buildZeroSessionStat(state.stats),
        }));
      } catch (err) {
        set({
          isCommandPending: false,
          lastError:
            err instanceof Error
              ? err.message
              : "Failed to clear stored alerts",
        });
      }
    },
  };
});
