const API_BASE = (import.meta.env.VITE_API_URL || 'http://localhost:8005').replace(/\/$/, '');
const DASHBOARD_URL = (import.meta.env.VITE_DASHBOARD_URL || 'http://localhost:8081').replace(/\/$/, '');
const TOKEN_KEY = 'nids-sentinel-token';

export const getSaasApiBase = () => API_BASE;
export const getDashboardUrl = () => DASHBOARD_URL;
export const getStoredToken = () => {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
};
export const setStoredToken = (token: string | null) => {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // Ignore storage errors in restricted contexts
  }
};

export interface BundleArtifact {
  id: string;
  platform: string;
  filename: string;
  url: string;
  size_bytes: number;
  size_mb: number;
  sha256: string;
  native_binary: boolean;
  package_kind?: string;
  requirement: string;
}

export interface BundleManifest {
  generated_at: string;
  version: string;
  artifacts: BundleArtifact[];
  ai_helper_pack: {
    filename: string;
    available: boolean;
    size_bytes: number;
    size_mb: number;
    sha256: string;
    api_download_path: string;
  };
}

export interface LiveMetrics {
  binary_accuracy: number;
  multiclass_accuracy: number;
  multiclass_f1: number;
  cnn_accuracy: number;
  false_positive_rate: number;
  precision: number;
  recall: number;
  train_samples: number;
  test_samples: number;
  external_test_samples: number;
  dataset_source: string;
  isolation_forest_auc: number;
  holdout_binary_accuracy: number;
  holdout_false_positive_rate: number;
  holdout_precision: number;
  holdout_recall: number;
  holdout_multiclass_accuracy: number;
  holdout_cnn_accuracy: number;
  holdout_cnn_f1: number;
  holdout_cnn_auc: number;
  confusion_matrix?: {
    labels: string[];
    matrix: number[][];
  };
}

export interface LiveHealth {
  status: string;
  mode: string;
  models_loaded: boolean;
  live_capture_active?: boolean;
  auth_enabled?: boolean;
  allow_public_viewer?: boolean;
}

export interface AssistantPackStatus {
  internet_online: boolean;
  model_installed: boolean;
  model_filename: string;
  model_size_mb: number;
  docs_indexed: number;
  ready: boolean;
}

export interface AuthSession {
  auth_enabled: boolean;
  authenticated: boolean;
  username: string;
  role: string;
  owner_id?: string;
}

export interface AuthResult {
  auth_enabled: boolean;
  access_token: string | null;
  token_type: string;
  expires_in: number;
  username: string;
  role: string;
  owner_id?: string;
}

/** Exact snapshot from capstone-project/backend/ml/artifacts/model_metrics.json */
export const SAVED_ARTIFACT_METRICS: LiveMetrics = {
  binary_accuracy: 0.999,
  multiclass_accuracy: 0.9988,
  multiclass_f1: 0.9988,
  cnn_accuracy: 0.9987,
  false_positive_rate: 0.0005,
  precision: 0.9994,
  recall: 0.9984,
  train_samples: 103297,
  test_samples: 22676,
  external_test_samples: 22544,
  dataset_source: 'NSL-KDD',
  isolation_forest_auc: 0.8903,
  holdout_binary_accuracy: 0.7567,
  holdout_false_positive_rate: 0.0301,
  holdout_precision: 0.9682,
  holdout_recall: 0.6921,
  holdout_multiclass_accuracy: 0.7366,
  holdout_cnn_accuracy: 0.8118,
  holdout_cnn_f1: 0.8072,
  holdout_cnn_auc: 0.9573,
  confusion_matrix: {
    labels: ['Normal', 'DoS', 'Probe', 'R2L', 'U2R'],
    matrix: [
      [12116, 2, 1, 1, 2],
      [1, 8266, 0, 0, 0],
      [9, 0, 2089, 0, 0],
      [10, 0, 0, 169, 0],
      [2, 0, 0, 0, 8],
    ],
  },
};

async function apiJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) headers.set('Authorization', `Bearer ${token}`);

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  const text = await res.text().catch(() => '');
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = null;
  }
  if (!res.ok) {
    const detail =
      parsed && typeof parsed === 'object' && 'detail' in parsed && typeof (parsed as { detail?: unknown }).detail === 'string'
        ? (parsed as { detail: string }).detail
        : `Request failed (${res.status})`;
    throw new Error(detail);
  }
  return parsed as T;
}

export async function fetchManifest(): Promise<BundleManifest | null> {
  try {
    const res = await fetch('/downloads/manifest.json', { cache: 'no-store' });
    if (!res.ok) return null;
    return (await res.json()) as BundleManifest;
  } catch {
    return null;
  }
}

export async function fetchLiveHealth(): Promise<LiveHealth | null> {
  try {
    return await apiJson<LiveHealth>('/api/health');
  } catch {
    return null;
  }
}

export async function fetchLiveMetrics(): Promise<LiveMetrics | null> {
  try {
    return await apiJson<LiveMetrics>('/api/metrics');
  } catch {
    return null;
  }
}

export async function fetchAssistantPackStatus(): Promise<AssistantPackStatus | null> {
  try {
    return await apiJson<AssistantPackStatus>('/api/assistant/status');
  } catch {
    return null;
  }
}

export async function fetchSession(): Promise<AuthSession | null> {
  try {
    return await apiJson<AuthSession>('/api/auth/me');
  } catch {
    return null;
  }
}

export async function loginAccount(username: string, password: string): Promise<AuthResult> {
  const result = await apiJson<AuthResult>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });
  if (result.access_token) setStoredToken(result.access_token);
  return result;
}

export async function registerAccount(username: string, password: string): Promise<AuthResult> {
  const result = await apiJson<AuthResult>('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });
  if (result.access_token) setStoredToken(result.access_token);
  return result;
}

export function getAiPackDownloadUrl(): string {
  return `${API_BASE}/api/assistant/download-pack`;
}

export function getPostureReportUrl(): string {
  return `${API_BASE}/api/reports/posture.html`;
}
