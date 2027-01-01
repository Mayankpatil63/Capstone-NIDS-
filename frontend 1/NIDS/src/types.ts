export type UnknownRecord = Record<string, unknown>;

export interface AlertItem extends UnknownRecord {
  id: string | number;
  timestamp?: string;
  created_at?: string;
  severity?: string;
  attack_family?: string;
  alert_status?: string;
  src_ip?: string;
  dst_ip?: string;
  source_ip?: string;
  destination_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string;
  service?: string;
  status?: string;
  rule_triggered?: string | null;
  summary?: string;
  explanation?: string;
  explanation_reasons?: string[];
  remediation?: string;
  remediation_steps?: string[];
  rule_score?: number;
  ml_score?: number;
  ml_confidence?: number;
  confidence?: number;
  sensor_id?: string;
}

export interface Snapshot extends UnknownRecord {
  timestamp?: string;
  time?: string;
  packets_per_sec?: number;
  packet_rate?: number;
  bytes_per_sec?: number;
  byte_rate?: number;
  total_packets?: number;
  packets_total?: number;
  total_bytes?: number;
  alerts?: number;
  active_threats?: number;
  threat_count?: number;
  critical_count?: number;
  high_count?: number;
  medium_count?: number;
  low_count?: number;
  model_confidence?: number;
  avg_model_confidence?: number;
  capture_mode?: string;
  simulation_scenario?: string;
}

export interface ApiEnvelope<T> {
  items: T[];
  total?: number;
}

export interface Health extends UnknownRecord {
  status?: string;
  mode?: string;
  scenario?: string;
  model_ready?: boolean;
  models_loaded?: boolean;
  capture_ready?: boolean;
  live_capture_active?: boolean;
  fallback_reason?: string;
}

export interface SessionInfo extends UnknownRecord {
  auth_enabled?: boolean;
  public_viewer_allowed?: boolean;
  allow_public_viewer?: boolean;
  live_capture_allowed?: boolean;
  allow_live_capture?: boolean;
  authenticated?: boolean;
  username?: string;
  role?: string;
}
