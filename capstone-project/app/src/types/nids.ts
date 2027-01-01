export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type AlertStatus = "OPEN" | "ACKNOWLEDGED" | "FALSE_POSITIVE" | "RESOLVED";

export interface AllowlistRule {
  id: string;
  src_ip: string;
  dst_port: number | null;
  attack_family: string | null;
  reason: string;
  created_at: string;
}

export type RuleThresholdKey =
  | "syn_flood_threshold"
  | "brute_force_threshold"
  | "port_scan_threshold"
  | "icmp_sweep_threshold";

export interface DetectionRuleSpec {
  rule: string;
  severity: Severity | string;
  family: string;
  window_sec: number;
  threshold: number | null;
  threshold_key: RuleThresholdKey | null;
  description: string;
  hits: number;
}

export interface SensorStatusSummary {
  sensor_id: string;
  last_seen: string;
  capture_interface: string;
  capture_mode: string;
  packets_ingested: number;
  alerts_generated: number;
  status: "online" | "stale";
}

export type AttackFamily =
  | "Normal"
  | "DoS"
  | "Probe"
  | "R2L"
  | "U2R"
  | "Anomaly";

export type SimulationScenario =
  | "normal"
  | "syn_flood"
  | "port_scan"
  | "icmp_sweep"
  | "sqli"
  | "brute_force"
  | "beaconing"
  | "dns_tunnel"
  | "mixed"
  | "stop";

export type CaptureMode = "live" | "idle" | "simulator";

export type UserRole = "admin" | "viewer";

export interface AuthSession {
  auth_enabled: boolean;
  allow_public_viewer: boolean;
  allow_live_capture: boolean;
  authenticated: boolean;
  username: string;
  role: UserRole;
}

export interface LoginResponse {
  auth_enabled: boolean;
  access_token: string | null;
  token_type: string;
  expires_in: number;
  username: string;
  role: UserRole;
}

export interface RetrainStatus {
  state: "idle" | "running" | "completed" | "failed";
  filename: string | null;
  fast_mode?: boolean;
  stage?: string | null;
  progress_pct?: number;
  current_epoch?: number | null;
  total_epochs?: number | null;
  started_at: string | null;
  completed_at: string | null;
  elapsed_sec: number;
  eta_sec?: number | null;
  error: string | null;
  metrics: ModelMetrics | null;
}

export interface HealthStatus {
  status: string;
  mode: string;
  scenario: string;
  models_loaded: boolean;
  live_capture_active?: boolean;
  fallback_reason: string | null;
  auth_enabled?: boolean;
  allow_public_viewer?: boolean;
  allow_live_capture?: boolean;
}

export type ConnectionStatus = "connecting" | "connected" | "disconnected";

export interface AlertItem {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  service: string;
  severity: Severity;
  attack_family: AttackFamily | string;
  rule_triggered: string | null;
  detection_source?: "rule_confirmed" | "ml_suspicion" | "anomaly_only" | string;
  ml_prediction: string;
  ml_confidence: number;
  anomaly_score: number;
  cnn_confidence: number;
  source_mode: CaptureMode | string;
  sensor_id?: string;
  alert_status?: AlertStatus | string;
  reputation_label?: string;
  reputation_provider?: string;
  mitre_tactic?: string;
  mitre_technique_id?: string;
  mitre_technique_name?: string;
  process_pid?: number | null;
  process_name?: string | null;
  process_exe?: string | null;
  summary: string;
  explanation_reasons?: string[];
  remediation_steps?: string[];
  flow_features: Record<string, string | number>;
}

export interface TrafficStat {
  timestamp: string;
  packets_per_sec: number;
  bytes_per_sec: number;
  total_packets: number;
  active_threats: number;
  flagged_ips: number;
  avg_model_confidence: number;
  capture_mode: CaptureMode | string;
  simulation_scenario: SimulationScenario | string;
  severity_counts: Record<Severity, number>;
  family_counts: Record<string, number>;
}

export interface ModelMetrics {
  binary_accuracy: number;
  multiclass_accuracy: number;
  multiclass_f1: number;
  cnn_accuracy: number;
  isolation_forest_contamination: number;
  isolation_forest_auc?: number;
  feature_count: number;
  train_samples: number;
  test_samples: number;
  external_test_samples?: number;
  dataset_source?: string;
  training_duration_sec?: number;
  holdout_binary_accuracy?: number;
  holdout_multiclass_accuracy?: number;
  holdout_cnn_accuracy?: number;
  holdout_cnn_f1?: number;
  holdout_cnn_auc?: number;
  false_positive_rate?: number;
  precision?: number;
  recall?: number;
  holdout_false_positive_rate?: number;
  holdout_precision?: number;
  holdout_recall?: number;
  confusion_matrix?: {
    labels: string[];
    matrix: number[][];
  };
  trained_at: string;
}

export type DatasetCategory = "network" | "host" | "multi_modal";

export interface DatasetEntry {
  name: string;
  category: DatasetCategory;
  attacks: string;
  description: string;
  links: string[];
  status: "ready_to_train" | "no_direct_link" | "trained";
}

export interface DatasetCatalogResponse {
  source: string;
  pulled_at: string;
  total: number;
  active_metrics: ModelMetrics;
  items: DatasetEntry[];
}

export interface DatasetBenchmarkEntry {
  id: string;
  dataset_name: string;
  schema: string;
  model_family?: string;
  split_type?: string;
  trained_at?: string | null;
  train_samples?: number | null;
  test_samples?: number | null;
  binary_accuracy?: number | null;
  multiclass_accuracy?: number | null;
  multiclass_f1?: number | null;
  roc_auc?: number | null;
  false_positive_rate?: number | null;
  is_live_model?: boolean;
  source_files?: string[];
}

export interface DatasetBenchmarksResponse {
  items: DatasetBenchmarkEntry[];
  total: number;
  modern_count: number;
  benchmarks_dir: string;
}

export type WebhookFormat = "slack" | "discord" | "telegram" | "generic";

export interface WebhookConfigPublic {
  configured: boolean;
  enabled: boolean;
  masked_url: string;
  format: WebhookFormat;
  min_severity: Severity;
}

export interface WebhookTestResult {
  status: string;
  http_status: number;
  latency_ms: number;
  format: string;
}

export interface TrainingHistoryEntry {
  round: number;
  epoch: number;
  elapsed_sec: number;
  lr: number;
  train_loss: number;
  val_acc: number;
  val_f1: number;
  val_auc: number;
  improved: boolean;
}

export interface ThroughputPoint {
  label: string;
  value: number;
  threats: number;
}

export interface WsSnapshotMessage {
  type: "snapshot";
  alerts?: AlertItem[];
  stats?: TrafficStat | null;
  history?: TrafficStat[];
  data?: {
    alerts?: AlertItem[];
    stats?: TrafficStat | null;
    history?: TrafficStat[];
  };
}

export interface WsAlertMessage {
  type: "alert";
  data?: AlertItem;
  alert?: AlertItem;
}

export interface WsStatsMessage {
  type: "stats";
  data?: TrafficStat;
  stats?: TrafficStat;
}

export type WsIncomingMessage =
  | WsSnapshotMessage
  | WsAlertMessage
  | WsStatsMessage;

export interface CaptureInterfaceInfo {
  name: string;
  description: string;
  ip: string | null;
}

export interface HostNetworkStatus {
  wifi_connected: boolean;
  wifi_ssid: string | null;
  wifi_band: string | null;
  ethernet_connected: boolean;
  ethernet_state: string;
  hostname: string;
  api_port: number;
  firewall_enabled: boolean | null;
  firewall_label: string;
}

export interface SystemProfile {
  hostname: string;
  os_name: string;
  os_release: string;
  architecture: string;
  cpu_cores: number;
  python_version: string;
  local_ip: string;
  capture_driver?: string;
  capture_ready?: boolean;
  capture_hint?: string;
  noise_filter_enabled?: boolean;
  ml_only_min_confidence?: number;
  capture_interface: string;
  available_interfaces?: CaptureInterfaceInfo[];
  capture_mode: string;
  models_loaded: boolean;
  host_status?: HostNetworkStatus;
  pipeline_caps: {
    scapy_queue_max: number;
    flow_window_sec: number;
    flow_deque_max: number;
    dedup_cooldown_sec: number;
  };
  live_counters: {
    total_packets: number;
    total_alerts: number;
    packets_per_sec: number;
    bytes_per_sec: number;
    flow_window_len: number;
    active_flows: number;
    scapy_queue_len: number;
    dedup_cache_len: number;
    rule_tracked_events: number;
    avg_confidence: number;
  };
}

export interface IncidentStage {
  label: string;
  attack_family: string;
  severity: Severity | string;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
  timestamp: string;
  dst_ip: string;
  dst_port: number;
}

export interface IncidentItem {
  incident_id: string;
  src_ip: string;
  severity: Severity | string;
  alert_count: number;
  stage_count: number;
  is_multi_stage: boolean;
  targets: string[];
  mitre_tactics: string[];
  stages: IncidentStage[];
  first_seen: string;
  last_seen: string;
  narrative_summary: string;
  plain_english_brief?: string;
}

export interface BlockedHostRule {
  ip: string;
  mode: string;
  duration_minutes: number;
  reason: string;
  created_at: string;
  expires_at: string;
}

export interface HostProfile {
  ip: string;
  inferred_role: string;
  risk_score: number;
  alert_count: number;
  distinct_families: string[];
  first_seen: string;
  last_seen: string;
  is_blocked: boolean;
  reputation_label: string;
}

export interface CalibrationSuggestion {
  src_ip: string;
  attack_family: string;
  dst_port: number;
  fp_count: number;
  reason: string;
}

export interface CalibrationSummary {
  status_counts: Record<string, number>;
  false_positive_total: number;
  suggested_allowlist: CalibrationSuggestion[];
}

export interface ModelDriftFeature {
  feature: string;
  psi: number;
  raw_psi: number;
  baseline_mean: number;
  live_mean: number;
  z_shift: number;
}

export interface ModelDriftReport {
  status: "fresh" | "drifting" | "retrain_recommended";
  overall_psi: number;
  sample_count: number;
  baseline_loaded: boolean;
  top_drifted_features: ModelDriftFeature[];
}

export interface SelftestScenarioResult {
  scenario: string;
  expected_rule: string;
  expected_mitre_id: string;
  mitre_tactic: string;
  detected: boolean;
  latency_ms: number;
  alert_count: number;
  severity: string;
}

export interface MitreCoverageItem {
  rule: string;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
  state: "verified" | "seen_live" | "untested";
}

export interface SelftestReport {
  score_pct: number | null;
  passed: number;
  total: number;
  run_at: string | null;
  results: SelftestScenarioResult[];
  mitre_coverage: MitreCoverageItem[];
}

export interface AuditLogItem {
  id: string;
  timestamp: string;
  actor: string;
  role: string;
  action: string;
  target: string;
  details: Record<string, unknown>;
}

export interface SensorKeySummary {
  id: string;
  sensor_id: string;
  owner_id: string;
  key_prefix: string;
  revoked: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface SensorKeyCreated extends SensorKeySummary {
  api_key: string;
}
