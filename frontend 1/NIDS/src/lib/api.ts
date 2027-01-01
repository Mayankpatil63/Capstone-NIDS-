import type { AlertItem, ApiEnvelope, Health, SessionInfo, Snapshot, UnknownRecord } from '../types';

const API_ORIGIN = (import.meta.env.VITE_API_URL || 'http://localhost:8005').replace(/\/$/, '');
const TOKEN_KEY = 'nids-sentinel-token';

export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const setToken = (token: string | null) => token ? localStorage.setItem(TOKEN_KEY, token) : localStorage.removeItem(TOKEN_KEY);
export const getApiOrigin = () => API_ORIGIN;

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!(init.body instanceof FormData) && init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const token = getToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch(`${API_ORIGIN}${path}`, { ...init, headers });
  const type = response.headers.get('content-type') || '';
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    if (type.includes('application/json')) {
      const detail = await response.json().catch(() => null) as { detail?: unknown } | null;
      if (detail?.detail) message = typeof detail.detail === 'string' ? detail.detail : JSON.stringify(detail.detail);
    } else {
      message = (await response.text().catch(() => '')) || message;
    }
    throw new Error(message);
  }
  if (response.status === 204) return undefined as T;
  if (type.includes('text/csv')) return response.text() as Promise<T>;
  return response.json() as Promise<T>;
}

const json = (value: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(value) });

export const api = {
  health: () => request<Health>('/api/health'),
  session: () => request<SessionInfo>('/api/auth/me'),
  login: (username: string, password: string) => request<{ access_token: string | null; auth_enabled?: boolean; username?: string; role?: string }>('/api/auth/login', json({ username, password })),
  alerts: (query = '') => request<ApiEnvelope<AlertItem>>(`/api/alerts?limit=100${query}`),
  updateAlert: (id: string | number, status: string) => request<AlertItem>(`/api/alerts/${encodeURIComponent(String(id))}/status`, { method: 'PATCH', body: JSON.stringify({ status }) }),
  stats: () => request<{ current?: Snapshot; history?: Snapshot[] }>('/api/stats'),
  metrics: () => request<UnknownRecord>('/api/metrics'),
  sensors: () => request<ApiEnvelope<UnknownRecord>>('/api/sensors'),
  rules: () => request<ApiEnvelope<UnknownRecord>>('/api/rules'),
  updateThresholds: (values: UnknownRecord) => request<UnknownRecord>('/api/rules/thresholds', { method: 'PATCH', body: JSON.stringify(values) }),
  allowlist: () => request<ApiEnvelope<UnknownRecord>>('/api/allowlist'),
  addAllowlist: (value: UnknownRecord) => request<UnknownRecord>('/api/allowlist', json(value)),
  deleteAllowlist: (id: string | number) => request<UnknownRecord>(`/api/allowlist/${encodeURIComponent(String(id))}`, { method: 'DELETE' }),
  simulate: (scenario: string, rate = 1) => request<UnknownRecord>('/api/simulate', json({ scenario, rate })),
  capture: (mode: string, interfaceName?: string) => request<UnknownRecord>('/api/capture/mode', json({ mode, interface: interfaceName || undefined })),
  retrain: (fast_mode = true) => request<UnknownRecord>('/api/models/retrain', json({ fast_mode })),
  retrainStatus: () => request<UnknownRecord>('/api/models/retrain/status'),
  datasets: () => request<UnknownRecord>('/api/datasets'),
  trainingHistory: () => request<ApiEnvelope<UnknownRecord>>('/api/training/history?limit=40'),
};

export function alertsSocketUrl(): string {
  const protocol = API_ORIGIN.startsWith('https:') ? 'wss:' : 'ws:';
  const host = API_ORIGIN.replace(/^https?:/, '');
  const token = getToken();
  return `${protocol}${host}/ws/alerts${token ? `?token=${encodeURIComponent(token)}` : ''}`;
}
