import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import {
  Activity, AlertOctagon, AlertTriangle, ArrowUpRight, ArrowUpRightFromSquare,
  Bell, BrainCircuit, Check, CheckCircle2, ChevronDown, ChevronRight, CircleHelp,
  Clock3, Download, Eye, FileBarChart2, Filter, Fingerprint, Gauge,
  Globe2, HardDrive, LayoutDashboard, LoaderCircle, LockKeyhole, LogOut, Menu, Moon, MoreHorizontal,
  Network, Plus, Radio, RefreshCw, Search, Server, Settings, Shield, ShieldAlert, ShieldCheck,
  Sun, Trash2, Wifi, X, Zap,
} from 'lucide-react';
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { alertsSocketUrl, api, getApiOrigin, getToken, setToken } from './lib/api';
import type { AlertItem, Health, SessionInfo, Snapshot, UnknownRecord } from './types';

type Page = 'overview' | 'monitor' | 'alerts' | 'analytics' | 'intelligence' | 'ip-control' | 'reports' | 'settings';
type Theme = 'light' | 'dark';
type ThresholdKey = 'port_scan_threshold' | 'syn_flood_threshold' | 'icmp_sweep_threshold' | 'brute_force_threshold';
type ThresholdState = Record<ThresholdKey, number | ''>;

const navigation: { id: Page; label: string; icon: typeof LayoutDashboard; group: string }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, group: 'WORKSPACE' },
  { id: 'monitor', label: 'Live monitoring', icon: Radio, group: 'WORKSPACE' },
  { id: 'alerts', label: 'Threat inbox', icon: ShieldAlert, group: 'WORKSPACE' },
  { id: 'analytics', label: 'Traffic analytics', icon: Activity, group: 'INSIGHTS' },
  { id: 'intelligence', label: 'AI intelligence', icon: BrainCircuit, group: 'INSIGHTS' },
  { id: 'ip-control', label: 'IP controls', icon: Fingerprint, group: 'MANAGEMENT' },
  { id: 'reports', label: 'Reports', icon: FileBarChart2, group: 'MANAGEMENT' },
  { id: 'settings', label: 'Settings', icon: Settings, group: 'MANAGEMENT' },
];

const scenarios = [
  { id: 'mixed', label: 'Mixed activity' }, { id: 'syn_flood', label: 'SYN flood' },
  { id: 'port_scan', label: 'Port scan' }, { id: 'icmp_sweep', label: 'ICMP sweep' },
  { id: 'brute_force', label: 'Brute force' }, { id: 'sqli', label: 'SQL injection' },
];

function asNumber(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() && Number.isFinite(Number(value))) return Number(value);
  return undefined;
}
function readNumber(record: UnknownRecord | Snapshot | undefined, keys: string[]): number | undefined {
  if (!record) return undefined;
  const aliases: Record<string, string[]> = {
    accuracy: ['multiclass_accuracy', 'binary_accuracy'],
    f1_score: ['multiclass_f1'],
    sample_count: ['test_samples'],
    dataset_name: ['dataset_source'],
    threat_count: ['active_threats'],
    model_confidence: ['avg_model_confidence'],
    mode: ['capture_mode'],
  };
  for (const key of keys) {
    const value = asNumber(record[key]);
    if (value !== undefined) return value;
    for (const alias of aliases[key] || []) {
      const aliasValue = asNumber(record[alias]);
      if (aliasValue !== undefined) return aliasValue;
    }
  }
  return undefined;
}
function readString(record: UnknownRecord | undefined, keys: string[], fallback = '—'): string {
  if (!record) return fallback;
  for (const key of keys) if (typeof record[key] === 'string' && record[key]) return record[key] as string;
  return fallback;
}
function formatNumber(value?: number, fraction = 0): string {
  return value === undefined ? '—' : new Intl.NumberFormat('en-US', { maximumFractionDigits: fraction }).format(value);
}
function relativeTime(value?: string): string {
  if (!value) return 'Time unavailable';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return date.toLocaleDateString();
}
function alertTime(item: AlertItem): string | undefined { return item.timestamp || item.created_at; }
function alertStatus(item: AlertItem): string { return (item.alert_status || item.status || 'OPEN').toUpperCase(); }
function alertIp(item: AlertItem, source = true): string {
  return source ? item.src_ip || item.source_ip || 'Unknown source' : item.dst_ip || item.destination_ip || 'Unknown destination';
}
function labelize(value?: string): string {
  return (value || 'Unclassified').replace(/_/g, ' ').toLowerCase().replace(/\b\w/g, (char: string) => char.toUpperCase());
}
function severityClass(value?: string): string {
  const severity = (value || '').toLowerCase();
  return severity.includes('critical') ? 'critical' : severity.includes('high') ? 'high' : severity.includes('medium') ? 'medium' : 'low';
}
function getItems<T>(value?: { items?: T[] }): T[] { return Array.isArray(value?.items) ? value.items : []; }
function normalizeAlert(item: AlertItem): AlertItem {
  return { ...item, status: item.status || item.alert_status || 'OPEN', explanation: item.explanation || item.explanation_reasons?.join(' · '), remediation: item.remediation || item.remediation_steps?.join(' · '), ml_score: item.ml_score ?? item.ml_confidence };
}
function normalizeHealth(value: Health): Health {
  return { ...value, model_ready: value.model_ready ?? value.models_loaded, capture_ready: value.capture_ready ?? value.live_capture_active };
}
function normalizeSession(value: SessionInfo): SessionInfo {
  return { ...value, public_viewer_allowed: value.public_viewer_allowed ?? value.allow_public_viewer, live_capture_allowed: value.live_capture_allowed ?? value.allow_live_capture };
}
function normalizeMetrics(value: UnknownRecord): UnknownRecord {
  return { ...value, accuracy: value.accuracy ?? value.multiclass_accuracy ?? value.binary_accuracy, f1_score: value.f1_score ?? value.multiclass_f1, sample_count: value.sample_count ?? value.test_samples, dataset_name: value.dataset_name ?? value.dataset_source };
}
function normalizeRules(items: UnknownRecord[]): UnknownRecord[] {
  const thresholds: UnknownRecord = {};
  items.forEach((item) => {
    if (typeof item.threshold_key === 'string' && asNumber(item.threshold) !== undefined) thresholds[item.threshold_key] = item.threshold;
  });
  return [thresholds];
}

export default function App() {
  const [page, setPage] = useState<Page>('overview');
  const [theme, setTheme] = useState<Theme>((localStorage.getItem('nids-sentinel-theme') as Theme) || 'dark');
  const [signedIn, setSignedIn] = useState(false);
  const [loginRequired, setLoginRequired] = useState(true);
  const [loginName, setLoginName] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginError, setLoginError] = useState('');
  const [health, setHealth] = useState<Health | null>(null);
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [stats, setStats] = useState<{ current?: Snapshot; history?: Snapshot[] }>({});
  const [metrics, setMetrics] = useState<UnknownRecord>({});
  const [sensors, setSensors] = useState<UnknownRecord[]>([]);
  const [allowlist, setAllowlist] = useState<UnknownRecord[]>([]);
  const [rules, setRules] = useState<UnknownRecord[]>([]);
  const [datasets, setDatasets] = useState<UnknownRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [apiError, setApiError] = useState('');
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [socketOnline, setSocketOnline] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notice, setNotice] = useState('');

  const applyTheme = (next: Theme) => {
    setTheme(next);
    localStorage.setItem('nids-sentinel-theme', next);
  };

  const refreshData = useCallback(async (quiet = false) => {
    if (quiet) setRefreshing(true);
    const results = await Promise.allSettled([
      api.health(), api.stats(), api.alerts(), api.metrics(), api.sensors(), api.allowlist(), api.rules(), api.datasets(),
    ]);
    let success = false;
    if (results[0].status === 'fulfilled') { setHealth(normalizeHealth(results[0].value)); success = true; }
    if (results[1].status === 'fulfilled') { setStats(results[1].value); success = true; }
    if (results[2].status === 'fulfilled') { setAlerts(getItems(results[2].value).map(normalizeAlert)); success = true; }
    if (results[3].status === 'fulfilled') { setMetrics(normalizeMetrics(results[3].value)); success = true; }
    if (results[4].status === 'fulfilled') { setSensors(getItems(results[4].value)); success = true; }
    if (results[5].status === 'fulfilled') { setAllowlist(getItems(results[5].value)); success = true; }
    if (results[6].status === 'fulfilled') { setRules(normalizeRules(getItems(results[6].value))); success = true; }
    if (results[7].status === 'fulfilled') {
      const result = results[7].value as UnknownRecord;
      setDatasets(Array.isArray(result.items) ? result.items as UnknownRecord[] : []);
      success = true;
    }
    const failed = results.find((result) => result.status === 'rejected');
    if (failed?.status === 'rejected') setApiError(failed.reason instanceof Error ? failed.reason.message : 'Some backend data could not be loaded.');
    else if (success) setApiError('');
    if (success) setLastUpdated(new Date());
    setLoading(false);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    let active = true;
    Promise.all([api.health(), api.session()]).then(([currentHealth, currentSession]) => {
      if (!active) return;
      setHealth(normalizeHealth(currentHealth));
      setSession(normalizeSession(currentSession));
      const token = getToken();
      const authEnabled = currentSession.auth_enabled === true;
      const normalizedSession = normalizeSession(currentSession);
      const canViewPublic = normalizedSession.public_viewer_allowed === true;
      if (!authEnabled || normalizedSession.authenticated || (canViewPublic && !token)) {
        setSignedIn(true);
        setLoginRequired(false);
      } else {
        setLoginRequired(true);
      }
    }).catch((error: unknown) => {
      if (!active) return;
      setApiError(error instanceof Error ? error.message : 'Backend is not reachable.');
      setLoading(false);
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!signedIn) return;
    void refreshData();
    const interval = window.setInterval(() => void refreshData(true), 12000);
    return () => window.clearInterval(interval);
  }, [signedIn, refreshData]);

  useEffect(() => {
    if (!signedIn) return;
    let socket: WebSocket | null = null;
    let retryTimer: number | undefined;
    let stopped = false;
    const connect = () => {
      if (stopped) return;
      try {
        socket = new WebSocket(alertsSocketUrl());
        socket.onopen = () => setSocketOnline(true);
        socket.onmessage = (event) => {
          try {
            const message = JSON.parse(event.data) as UnknownRecord;
            const data = (message.data && typeof message.data === 'object' ? message.data : {}) as UnknownRecord;
            if (message.type === 'snapshot' && Array.isArray(message.alerts)) setAlerts((message.alerts as AlertItem[]).map(normalizeAlert));
            if (message.type === 'snapshot' && Array.isArray(data.alerts)) setAlerts((data.alerts as AlertItem[]).map(normalizeAlert));
            const statsPayload = message.stats ?? data.stats ?? (message.type === 'stats' ? message.data : undefined);
            if ((message.type === 'snapshot' || message.type === 'stats') && statsPayload && typeof statsPayload === 'object') {
              const incoming = statsPayload as Snapshot | { current?: Snapshot; history?: Snapshot[] };
              if ('current' in incoming || 'history' in incoming) setStats((previous) => ({ ...previous, ...incoming }));
              else setStats((previous) => ({ ...previous, current: incoming as Snapshot }));
            }
            const alertPayload = message.alert ?? data.alert ?? (message.type === 'alert' ? message.data : undefined);
            if (message.type === 'alert' && alertPayload && typeof alertPayload === 'object') {
              const next = normalizeAlert(alertPayload as AlertItem);
              setAlerts((items) => [next, ...items.filter((item) => item.id !== next.id)].slice(0, 100));
            }
          } catch { /* Polling remains available when a WebSocket message is malformed. */ }
        };
        socket.onclose = () => {
          setSocketOnline(false);
          if (!stopped) retryTimer = window.setTimeout(connect, 8000);
        };
        socket.onerror = () => socket?.close();
      } catch { setSocketOnline(false); }
    };
    connect();
    return () => { stopped = true; if (retryTimer) window.clearTimeout(retryTimer); socket?.close(); };
  }, [signedIn]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(''), 3800);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const handleLogin = async (event: FormEvent) => {
    event.preventDefault();
    setLoginBusy(true);
    setLoginError('');
    try {
      const result = await api.login(loginName, loginPassword);
      setToken(result.access_token);
      const currentSession = await api.session().catch(() => ({ auth_enabled: result.auth_enabled, username: result.username, role: result.role }));
      setSession(normalizeSession(currentSession));
      setSignedIn(true);
      setLoginRequired(false);
      setApiError('');
    } catch (error) {
      setLoginError(error instanceof Error ? error.message : 'Could not sign in. Please try again.');
    } finally { setLoginBusy(false); }
  };

  const signOut = () => {
    setToken(null);
    setSignedIn(false);
    setLoginRequired(true);
    setSession(null);
  };

  const navTo = (id: Page) => { setPage(id); setMobileOpen(false); };

  if (!signedIn && loginRequired) {
    return <LoginScreen theme={theme} onTheme={() => applyTheme(theme === 'dark' ? 'light' : 'dark')} name={loginName} setName={setLoginName} password={loginPassword} setPassword={setLoginPassword} onSubmit={handleLogin} busy={loginBusy} error={loginError} apiError={apiError} />;
  }

  const title = navigation.find((item) => item.id === page)?.label || 'Overview';
  const openAlerts = alerts.filter((alert) => !['RESOLVED', 'FALSE_POSITIVE'].includes(alertStatus(alert)));
  const current = stats.current;
  const mode = readString(health as UnknownRecord | null || undefined, ['mode'], readString(current as UnknownRecord | undefined, ['capture_mode', 'mode'], 'idle'));
  const onAction = async (label: string, action: () => Promise<unknown>, refresh = true) => {
    try {
      await action();
      setNotice(label);
      if (refresh) await refreshData(true);
    } catch (error) { setApiError(error instanceof Error ? error.message : 'The action could not be completed.'); }
  };

  return (
    <div className={`app-shell theme-${theme}`}>
      {mobileOpen && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />}
      <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
        <div className="brand-lockup">
          <div className="brand-mark"><ShieldCheck size={22} strokeWidth={2.2} /></div>
          <div><div className="brand-name">sentinel<span>.</span></div><div className="brand-caption">NETWORK DEFENSE</div></div>
          <button className="icon-button sidebar-close" onClick={() => setMobileOpen(false)} aria-label="Close menu"><X size={18} /></button>
        </div>
        <div className="workspace-switcher"><div className="workspace-avatar">N</div><div className="workspace-copy"><strong>Northstar network</strong><span>Personal workspace</span></div><ChevronDown size={15} /></div>
        <div className="nav-stack">
          {['WORKSPACE', 'INSIGHTS', 'MANAGEMENT'].map((group) => <div className="nav-group" key={group}>
            <div className="nav-heading">{group}</div>
            {navigation.filter((item) => item.group === group).map(({ id, label, icon: Icon }) => <button key={id} className={`nav-item ${page === id ? 'active' : ''}`} onClick={() => navTo(id)}><Icon size={18} strokeWidth={1.8} /><span>{label}</span>{id === 'alerts' && openAlerts.length > 0 && <span className="nav-count">{openAlerts.length > 99 ? '99+' : openAlerts.length}</span>}</button>)}
          </div>)}
        </div>
        <div className="sidebar-bottom">
          <div className="plan-card"><div className="plan-card-icon"><Zap size={16} /></div><div><strong>Detection is active</strong><span>Your network is being watched.</span></div><span className={`pulse-dot ${health ? 'online' : ''}`} /></div>
          <button className="profile-row" onClick={() => navTo('settings')}><div className="profile-avatar">{(session?.username || 'A').slice(0, 1).toUpperCase()}</div><div className="profile-copy"><strong>{session?.username || 'Local operator'}</strong><span>{session?.role || 'Security analyst'}</span></div><MoreHorizontal size={18} /></button>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left"><button className="icon-button mobile-menu" onClick={() => setMobileOpen(true)} aria-label="Open menu"><Menu size={19} /></button><div className="breadcrumbs"><span>Sentinel</span><ChevronRight size={14} /><strong>{title}</strong></div></div>
          <div className="topbar-actions"><div className="connection-pill"><span className={`connection-dot ${health ? 'connected' : ''}`} />{socketOnline ? 'Live connection' : health ? 'Connected' : 'Connecting'}</div><button className="icon-button theme-button" onClick={() => applyTheme(theme === 'dark' ? 'light' : 'dark')} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>{theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</button><button className="icon-button notification-button" aria-label="Notifications" onClick={() => navTo('alerts')}><Bell size={18} />{openAlerts.length > 0 && <i />}</button><div className="topbar-divider" /><button className="avatar-small" onClick={() => navTo('settings')}>{(session?.username || 'A').slice(0, 1).toUpperCase()}</button></div>
        </header>
        <div className="page-content">
          {apiError && <div className="api-banner"><div><AlertTriangle size={16} /><span><strong>Some backend data is unavailable.</strong> {apiError}</span></div><button onClick={() => { setApiError(''); void refreshData(true); }}>Try again <RefreshCw size={14} /></button></div>}
          {page === 'overview' && <OverviewPage alerts={alerts} current={current} history={stats.history || []} health={health} mode={mode} metrics={metrics} sensors={sensors} lastUpdated={lastUpdated} loading={loading} go={navTo} />}
          {page === 'monitor' && <MonitorPage health={health} mode={mode} current={current} history={stats.history || []} sensors={sensors} onAction={onAction} />}
          {page === 'alerts' && <AlertsPage alerts={alerts} onUpdate={(id, status) => onAction(`Alert marked ${labelize(status).toLowerCase()}.`, () => api.updateAlert(id, status))} />}
          {page === 'analytics' && <AnalyticsPage alerts={alerts} history={stats.history || []} current={current} metrics={metrics} />}
          {page === 'intelligence' && <IntelligencePage alerts={alerts} metrics={metrics} datasets={datasets} onAction={onAction} />}
          {page === 'ip-control' && <IpControlPage allowlist={allowlist} alerts={alerts} onAdd={(value) => onAction('Detection exception added.', () => api.addAllowlist(value))} onDelete={(id) => onAction('Detection exception removed.', () => api.deleteAllowlist(id))} />}
          {page === 'reports' && <ReportsPage alerts={alerts} history={stats.history || []} onError={setApiError} />}
          {page === 'settings' && <SettingsPage theme={theme} onTheme={() => applyTheme(theme === 'dark' ? 'light' : 'dark')} health={health} session={session} rules={rules} onSave={(values) => onAction('Detection thresholds saved.', () => api.updateThresholds(values))} onSignOut={signOut} />}
        </div>
        <footer className="page-footer"><span>Made for calmer, clearer security operations.</span><span><span className="footer-dot" /> {socketOnline ? 'Streaming from backend' : 'Auto-refreshing every 12 seconds'} <span className="footer-separator">·</span> {lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : 'Waiting for data'}</span></footer>
      </main>
      {notice && <div className="toast"><CheckCircle2 size={17} />{notice}<button onClick={() => setNotice('')} aria-label="Dismiss"><X size={15} /></button></div>}
      {refreshing && <div className="refresh-indicator"><LoaderCircle size={13} /> Syncing</div>}
    </div>
  );
}

function LoginScreen(props: { theme: Theme; onTheme: () => void; name: string; setName: (v: string) => void; password: string; setPassword: (v: string) => void; onSubmit: (e: FormEvent) => void; busy: boolean; error: string; apiError: string }) {
  const { theme, onTheme, name, setName, password, setPassword, onSubmit, busy, error, apiError } = props;
  return <div className={`login-screen theme-${theme}`}>
    <div className="login-visual"><div className="login-visual-top"><div className="brand-mark"><ShieldCheck size={22} /></div><span>sentinel<span className="brand-period">.</span></span><span className="login-visual-label">NETWORK DEFENSE, MADE CLEAR</span></div>
      <div className="login-grid-art"><div className="orbit orbit-one" /><div className="orbit orbit-two" /><div className="orbit orbit-three" /><div className="radar-core"><Shield size={37} /><span /></div><div className="radar-node node-a"><Activity size={15} /></div><div className="radar-node node-b"><Network size={15} /></div><div className="radar-node node-c"><LockKeyhole size={15} /></div><div className="radar-sweep" /><div className="art-line art-line-one" /><div className="art-line art-line-two" /><div className="art-line art-line-three" /></div>
      <div className="login-pitch"><span className="eyebrow"><span className="pulse-dot online" /> YOUR NETWORK, IN THE CLEAR</span><h1>Security that sees<br />the <em>whole picture.</em></h1><p>Find the signal in the noise. Sentinel brings your network activity, intelligent detection and response into one thoughtful workspace.</p><div className="login-proof"><div className="proof-icon"><Eye size={17} /></div><span>See what matters.<br /><strong>Act with confidence.</strong></span><div className="proof-rule" /><span className="proof-note">Always on.<br />Never in your way.</span></div></div>
      <div className="login-visual-footer"><span>BEHAVIOUR · INTELLIGENCE · RESPONSE</span><span>© 2025 NIDS SENTINEL</span></div>
    </div>
    <div className="login-panel"><button className="login-theme" onClick={onTheme}>{theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}<span>{theme === 'dark' ? 'Light mode' : 'Dark mode'}</span></button><div className="login-form-wrap"><div className="login-mobile-brand"><div className="brand-mark"><ShieldCheck size={19} /></div><strong>sentinel<span>.</span></strong></div><div className="login-welcome"><div className="login-icon"><LockKeyhole size={20} /></div><span className="eyebrow">WELCOME BACK</span><h2>Your watch begins here.</h2><p>Sign in to your security workspace.</p></div><form className="login-form" onSubmit={onSubmit}><label htmlFor="username">Username</label><div className="input-wrap"><span className="input-icon"><Fingerprint size={17} /></span><input id="username" autoComplete="username" placeholder="Your username" value={name} onChange={(e) => setName(e.target.value)} required /></div><div className="label-row"><label htmlFor="password">Password</label><button type="button" className="text-button" title="Ask your system administrator to reset your credentials.">Need help?</button></div><div className="input-wrap"><span className="input-icon"><LockKeyhole size={17} /></span><input id="password" type="password" autoComplete="current-password" placeholder="Enter your password" value={password} onChange={(e) => setPassword(e.target.value)} required /></div>{(error || apiError) && <div className="login-error"><AlertTriangle size={15} />{error || `Backend connection: ${apiError}`}</div>}<button className="primary-button login-submit" disabled={busy}>{busy ? <LoaderCircle size={17} className="spin" /> : <>Enter your workspace <ArrowUpRight size={16} /></>}</button></form><div className="login-security"><ShieldCheck size={16} /><span>Your session is secured with your organization's access policy.</span></div><div className="login-help">Having trouble? Check that the Sentinel API is running and configured for this app.</div></div><div className="login-panel-footer"><span>Protected by NIDS Sentinel</span><span><CircleHelp size={14} /> Help center</span></div></div>
  </div>;
}

function PageHeading({ eyebrow, title, description, actions }: { eyebrow?: string; title: string; description?: string; actions?: ReactNode }) {
  return <div className="page-heading"><div>{eyebrow && <div className="eyebrow">{eyebrow}</div>}<h1>{title}</h1>{description && <p>{description}</p>}</div>{actions && <div className="heading-actions">{actions}</div>}</div>;
}

function MetricCard({ label, value, suffix, note, icon: Icon, tone = 'blue', trend }: { label: string; value: string; suffix?: string; note?: string; icon: typeof Activity; tone?: string; trend?: string }) {
  return <div className="metric-card"><div className="metric-top"><span>{label}</span><span className={`metric-icon ${tone}`}><Icon size={17} /></span></div><div className="metric-value">{value}{suffix && <small>{suffix}</small>}</div><div className="metric-bottom">{trend ? <span className="trend-up"><ArrowUpRight size={13} />{trend}</span> : <span className="metric-note">{note || 'No change to report'}</span>}</div></div>;
}

function OverviewPage({ alerts, current, history, health, mode, metrics, sensors, lastUpdated, loading, go }: { alerts: AlertItem[]; current?: Snapshot; history: Snapshot[]; health: Health | null; mode: string; metrics: UnknownRecord; sensors: UnknownRecord[]; lastUpdated: Date | null; loading: boolean; go: (page: Page) => void }) {
  const packetRate = readNumber(current, ['packets_per_sec', 'packet_rate', 'pps']);
  const byteRate = readNumber(current, ['bytes_per_sec', 'byte_rate', 'bps']);
  const totalPackets = readNumber(current, ['total_packets', 'packets_total']);
  const activeThreats = alerts.filter((item) => !['RESOLVED', 'FALSE_POSITIVE'].includes(alertStatus(item))).length;
  const chartData = useMemo(() => history.map((item, index) => ({ time: item.timestamp || item.time || String(index), packets: readNumber(item, ['packets_per_sec', 'packet_rate', 'pps']) ?? 0, threats: readNumber(item, ['active_threats', 'threat_count', 'alerts']) ?? 0 })), [history]);
  const threatCounts = useMemo(() => {
    const groups = new Map<string, number>();
    alerts.forEach((item) => groups.set(labelize(item.attack_family), (groups.get(labelize(item.attack_family)) || 0) + 1));
    return [...groups.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
  }, [alerts]);
  const confidence = readNumber(metrics, ['multiclass_accuracy', 'binary_accuracy', 'accuracy', 'model_confidence']);
  return <>
    <PageHeading eyebrow={`${new Date().toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' }).toUpperCase()} · SECURITY OVERVIEW`} title="Good to have you here." description="A clear view of what's happening across your network right now." actions={<><span className="updated-label"><span className="pulse-dot online" /> {lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : 'Connecting to Sentinel'}</span><button className="outline-button" onClick={() => go('monitor')}><Radio size={15} /> Open live monitor</button></>} />
    <section className="welcome-banner"><div className="welcome-copy"><div className="welcome-status"><span className="status-indicator"><span /></span><span>YOUR NETWORK IS {mode.toUpperCase() === 'IDLE' ? 'ON WATCH' : 'BEING WATCHED'}</span><span className="welcome-status-divider" />{labelize(mode)} mode</div><h2>Stay a step ahead.<br /><span>We'll keep an eye on things.</span></h2><p>Sentinel is watching your traffic, looking for patterns that don't belong.</p><button className="banner-link" onClick={() => go('monitor')}>See what's happening <ArrowUpRight size={15} /></button></div><div className="banner-illustration"><div className="banner-glow" /><div className="banner-orbit orbit-a" /><div className="banner-orbit orbit-b" /><div className="banner-orbit orbit-c" /><div className="banner-center"><ShieldCheck size={29} /></div><span className="banner-chip chip-a"><Activity size={13} />Traffic flowing</span><span className="banner-chip chip-b"><span className="pulse-dot online" />Detection active</span><span className="banner-spark spark-a" /><span className="banner-spark spark-b" /><span className="banner-spark spark-c" /></div><div className="banner-foot"><span><span className="pulse-dot online" /> Monitoring status <strong>{labelize(health?.status || 'unknown')}</strong></span><span>Last check {lastUpdated ? relativeTime(lastUpdated.toISOString()) : 'just now'} <ArrowUpRightFromSquare size={13} /></span></div></section>
    <div className="section-label-row"><div><span className="section-kicker">AT A GLANCE</span><span className="section-subtitle">Live signals from your network</span></div><button className="quiet-link" onClick={() => go('analytics')}>View analytics <ArrowUpRight size={14} /></button></div>
    <div className="metric-grid"><MetricCard label="Packets per second" value={formatNumber(packetRate)} suffix="pps" note="Current traffic rate" icon={Activity} tone="blue" /><MetricCard label="Traffic volume" value={byteRate === undefined ? '—' : byteRate > 999999 ? `${(byteRate / 1000000).toFixed(1)} MB` : `${formatNumber(byteRate / 1000, 1)} KB`} suffix="/ sec" note="Current bandwidth" icon={Wifi} tone="violet" /><MetricCard label="Open detections" value={formatNumber(activeThreats)} note={activeThreats ? 'Review your threat inbox' : 'No open detections'} icon={ShieldAlert} tone={activeThreats ? 'amber' : 'green'} /><MetricCard label="Packets observed" value={formatNumber(totalPackets)} note={sensors.length ? `${sensors.length} sensor${sensors.length === 1 ? '' : 's'} reporting` : 'Cumulative capture total'} icon={Globe2} tone="mint" /></div>
    <div className="overview-grid"><section className="surface chart-card"><div className="surface-heading"><div><span className="section-kicker">NETWORK ACTIVITY</span><h3>Traffic over time</h3><p>A living picture of your packet flow</p></div><button className="select-chip" onClick={() => go('analytics')}>Last 24 hours <ChevronDown size={13} /></button></div><div className="chart-legend"><span><i className="legend-blue" />Packets per second</span><span><i className="legend-violet" />Threat signals</span></div><div className="main-chart">{chartData.length >= 2 ? <ResponsiveContainer width="100%" height="100%"><AreaChart data={chartData} margin={{ top: 8, right: 5, bottom: 0, left: -18 }}><defs><linearGradient id="packets-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#58c6ff" stopOpacity={0.25} /><stop offset="90%" stopColor="#58c6ff" stopOpacity={0.01} /></linearGradient></defs><CartesianGrid strokeDasharray="3 5" vertical={false} stroke="var(--chart-grid)" /><XAxis dataKey="time" tickFormatter={(v) => { const d = new Date(v); return Number.isNaN(d.getTime()) ? String(v).slice(-5) : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }} tick={{ fill: 'var(--muted-2)', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={36} /><YAxis tick={{ fill: 'var(--muted-2)', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: 'var(--tooltip-bg)', border: '1px solid var(--border)', borderRadius: 12, color: 'var(--text)' }} labelStyle={{ color: 'var(--muted)' }} /><Area type="monotone" dataKey="packets" name="Packets / sec" stroke="#58c6ff" strokeWidth={2.4} fill="url(#packets-fill)" activeDot={{ r: 4, strokeWidth: 0 }} /><Area type="monotone" dataKey="threats" name="Threat signals" stroke="#9b88ff" strokeWidth={1.8} fill="transparent" activeDot={{ r: 3, strokeWidth: 0 }} /></AreaChart></ResponsiveContainer> : <EmptyChart icon={Activity} title={loading ? 'Gathering network activity' : 'Traffic history will appear here'} text={loading ? 'Connecting to your sensors and collecting the latest snapshot.' : 'Once the backend has recorded a few snapshots, your traffic trend will take shape.'} />}</div><div className="chart-x-label"><span>Updates arrive from your active sensors</span><button onClick={() => go('monitor')}>View live feed <ArrowUpRight size={13} /></button></div></section>
    <section className="surface detections-card"><div className="surface-heading"><div><span className="section-kicker">THREAT PICTURE</span><h3>What we're seeing</h3><p>Classifications from recent detections</p></div><span className="small-icon-badge"><BrainCircuit size={17} /></span></div>{threatCounts.length ? <div className="threat-bars">{threatCounts.map(([name, count], index) => <div className="threat-bar-row" key={name}><div><span>{name}</span><strong>{count}</strong></div><div className="bar-track"><span style={{ width: `${Math.max(7, Math.min(100, count / Math.max(...threatCounts.map((row) => row[1])) * 100))}%`, animationDelay: `${index * 90}ms` }} /></div></div>)}</div> : <div className="small-empty"><div className="empty-icon soft-green"><ShieldCheck size={19} /></div><strong>Quiet waters.</strong><p>No classified detections yet. When something needs a closer look, it will show up here.</p></div>}<div className="detection-footer"><div className="model-state"><span className="pulse-dot online" /><span>Detection engine</span><strong>{health?.models_loaded === false ? 'Model unavailable' : health?.models_loaded === true ? 'Model ready' : 'Status not reported'}</strong></div>{confidence !== undefined && <span className="confidence-tag">{confidence <= 1 ? `${(confidence * 100).toFixed(0)}%` : `${confidence.toFixed(0)}%`} model score</span>}</div></section></div>
    <div className="bottom-grid"><section className="surface recent-card"><div className="surface-heading compact"><div><span className="section-kicker">RECENT ACTIVITY</span><h3>Things worth a look</h3></div><button className="quiet-link" onClick={() => go('alerts')}>All detections <ArrowUpRight size={14} /></button></div>{alerts.length ? <div className="activity-list">{alerts.slice(0, 4).map((item) => <AlertRow key={item.id} item={item} compact onClick={() => go('alerts')} />)}</div> : <div className="inline-empty"><CheckCircle2 size={16} />Nothing needs your attention at the moment.</div>}</section><section className="surface sensor-card"><div className="surface-heading compact"><div><span className="section-kicker">YOUR SENSORS</span><h3>Coverage at a glance</h3></div><Server size={17} className="muted-icon" /></div>{sensors.length ? sensors.slice(0, 3).map((sensor, i) => <SensorRow key={String(sensor.id ?? sensor.sensor_id ?? i)} sensor={sensor} />) : <div className="sensor-placeholder"><div className="sensor-rings"><Network size={19} /></div><strong>No sensors reporting yet</strong><span>Connect a sensor to start seeing coverage here.</span><button className="quiet-link" onClick={() => go('monitor')}>Explore live monitoring <ArrowUpRight size={13} /></button></div>}<div className="sensor-summary"><span><span className={`pulse-dot ${sensors.length ? 'online' : ''}`} />{sensors.length ? `${sensors.length} connected` : 'Waiting for connection'}</span><button className="quiet-link" onClick={() => go('settings')}>Manage sensors <ArrowUpRight size={13} /></button></div></section></div>
  </>;
}

function EmptyChart({ icon: Icon, title, text }: { icon: typeof Activity; title: string; text: string }) {
  return <div className="empty-chart"><div className="empty-chart-icon"><Icon size={20} /></div><strong>{title}</strong><p>{text}</p></div>;
}

function AlertRow({ item, compact = false, onClick }: { item: AlertItem; compact?: boolean; onClick?: () => void }) {
  const status = alertStatus(item);
  return <button className={`alert-row ${compact ? 'compact-row' : ''}`} onClick={onClick}><span className={`severity-icon ${severityClass(item.severity)}`}><AlertOctagon size={15} /></span><span className="alert-row-main"><strong>{item.summary || `${labelize(item.attack_family)} detected`}</strong><span>{alertIp(item)} <span className="muted-separator">·</span> {labelize(item.attack_family)}{item.dst_port ? ` · Port ${item.dst_port}` : ''}</span></span><span className={`severity-pill ${severityClass(item.severity)}`}>{labelize(item.severity)}</span><span className="alert-row-time">{relativeTime(alertTime(item))}</span>{!compact && <span className={`status-pill ${status.toLowerCase().replace('_', '-')}`}>{labelize(status)}</span>}<ChevronRight size={15} className="row-chevron" /></button>;
}

function SensorRow({ sensor, dense = false }: { sensor: UnknownRecord; dense?: boolean }) {
  const status = readString(sensor, ['status', 'state'], 'unknown').toLowerCase();
  return <div className={`sensor-row ${dense ? 'dense' : ''}`}><span className={`sensor-icon ${status === 'online' || status === 'active' || status === 'healthy' ? 'sensor-online' : ''}`}><Server size={16} /></span><span className="sensor-row-copy"><strong>{readString(sensor, ['name', 'sensor_id', 'id'], 'Network sensor')}</strong><span>{readString(sensor, ['interface', 'address', 'host'], 'Network interface')}</span></span><span className={`sensor-state ${status === 'online' || status === 'active' || status === 'healthy' ? 'is-online' : ''}`}><i />{labelize(status)}</span></div>;
}

function MonitorPage({ health, mode, current, history, sensors, onAction }: { health: Health | null; mode: string; current?: Snapshot; history: Snapshot[]; sensors: UnknownRecord[]; onAction: (label: string, action: () => Promise<unknown>) => void }) {
  const [scenario, setScenario] = useState('mixed');
  const [rate, setRate] = useState(1);
  const [busy, setBusy] = useState(false);
  const [interfaceName, setInterfaceName] = useState('');
  const isCapturing = ['live', 'simulator'].includes(mode.toLowerCase());
  const data = history.map((item, i) => ({ time: item.timestamp || item.time || String(i), packets: readNumber(item, ['packets_per_sec', 'packet_rate', 'pps']) ?? 0 }));
  const run = async (label: string, action: () => Promise<unknown>) => { setBusy(true); await onAction(label, action); setBusy(false); };
  return <><PageHeading eyebrow="LIVE OPERATIONS" title="The network, as it happens." description="Follow traffic as it moves. Try a controlled scenario or change the capture mode." actions={<span className={`live-state ${isCapturing ? 'is-live' : ''}`}><span className="pulse-dot" />{isCapturing ? `Capturing · ${labelize(mode)}` : 'Capture idle'}</span>} />
    <section className="monitor-hero"><div className="monitor-hero-copy"><span className="eyebrow"><span className={`pulse-dot ${isCapturing ? 'online' : ''}`} /> CAPTURE CONTROL</span><h2>{isCapturing ? 'Every packet has a story.' : 'Ready when you are.'}</h2><p>{isCapturing ? `Sentinel is collecting ${labelize(mode).toLowerCase()} traffic. New patterns flow into your threat inbox as they're found.` : 'Start a simulator or request live capture from a configured interface.'}</p><div className="monitor-actions"><button className="primary-button" disabled={busy} onClick={() => void run(isCapturing ? 'Capture paused.' : 'Live capture requested.', () => api.capture(isCapturing ? 'idle' : 'live', interfaceName || undefined))}>{busy ? <LoaderCircle size={16} className="spin" /> : isCapturing ? <><HardDrive size={16} /> Stop capture</> : <><Radio size={16} /> Start live capture</>}</button><div className="interface-input"><Network size={15} /><input value={interfaceName} onChange={(e) => setInterfaceName(e.target.value)} placeholder="Interface (optional)" aria-label="Network interface" /></div></div>{health?.fallback_reason && <div className="capture-note"><CircleHelp size={14} />{String(health.fallback_reason)}</div>}</div><div className="monitor-art"><div className="monitor-grid" /><div className="monitor-radar"><div className="radar-ring ring-1" /><div className="radar-ring ring-2" /><div className="radar-ring ring-3" /><div className="radar-crosshair" /><div className="radar-blip blip-1" /><div className="radar-blip blip-2" /><div className="radar-blip blip-3" /><div className="radar-center"><ShieldCheck size={24} /></div></div><div className="monitor-art-label"><span className={`pulse-dot ${isCapturing ? 'online' : ''}`} />{isCapturing ? 'TRAFFIC IN MOTION' : 'SENSORS ON STANDBY'}</div></div></section>
    <div className="metric-grid monitor-metrics"><MetricCard label="Packets / second" value={formatNumber(readNumber(current, ['packets_per_sec', 'packet_rate', 'pps']))} icon={Activity} tone="blue" note="Current capture rate" /><MetricCard label="Bytes / second" value={formatNumber(readNumber(current, ['bytes_per_sec', 'byte_rate', 'bps']))} icon={Wifi} tone="violet" note="Current bandwidth" /><MetricCard label="Threat signals" value={formatNumber(readNumber(current, ['active_threats', 'threat_count', 'alerts']))} icon={ShieldAlert} tone="amber" note="In current snapshot" /><MetricCard label="Capture mode" value={labelize(mode)} icon={Gauge} tone="mint" note={health?.live_capture_active === false ? 'Live capture inactive' : 'Backend reported'} /></div>
    <div className="monitor-grid-lower"><section className="surface simulator-card"><div className="surface-heading"><div><span className="section-kicker">SAFE TESTING</span><h3>Run a traffic scenario</h3><p>Uses the backend simulator. Test detections without live traffic.</p></div><span className="small-icon-badge amber-badge"><Zap size={16} /></span></div><label className="field-label" htmlFor="scenario">Scenario</label><select id="scenario" className="select-field" value={scenario} onChange={(e) => setScenario(e.target.value)}>{scenarios.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}</select><div className="simulator-controls"><label className="field-label" htmlFor="rate">Intensity <strong>{rate.toFixed(1)}×</strong></label><input id="rate" className="range-field" type="range" min="0.1" max="10" step="0.1" value={rate} onChange={(e) => setRate(Number(e.target.value))} /></div><button className="primary-button full-button" disabled={busy} onClick={() => void run('Scenario started on the backend.', () => api.simulate(scenario, rate))}><Zap size={16} /> Start scenario</button><button className="text-button stop-scenario" disabled={busy} onClick={() => void run('Simulator stopped.', () => api.simulate('stop'))}>Stop running scenario</button></section><section className="surface live-chart-card"><div className="surface-heading"><div><span className="section-kicker">REAL-TIME TELEMETRY</span><h3>Traffic pulse</h3><p>Recent measurements from your capture pipeline</p></div><span className={`chart-live-tag ${isCapturing ? 'active' : ''}`}><span className="pulse-dot" />{isCapturing ? 'LIVE' : 'WAITING'}</span></div><div className="monitor-chart">{data.length >= 2 ? <ResponsiveContainer width="100%" height="100%"><AreaChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}><defs><linearGradient id="monitor-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#60caff" stopOpacity={0.27} /><stop offset="100%" stopColor="#60caff" stopOpacity={0.01} /></linearGradient></defs><CartesianGrid strokeDasharray="3 5" vertical={false} stroke="var(--chart-grid)" /><XAxis dataKey="time" hide /><YAxis tick={{ fill: 'var(--muted-2)', fontSize: 10 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: 'var(--tooltip-bg)', border: '1px solid var(--border)', borderRadius: 12 }} /><Area type="monotone" dataKey="packets" name="Packets / sec" stroke="#58c6ff" strokeWidth={2.2} fill="url(#monitor-fill)" isAnimationActive /></AreaChart></ResponsiveContainer> : <EmptyChart icon={Radio} title="Waiting on sensor data" text="Traffic will appear here once a capture or simulator is running." />}</div><div className="chart-x-label"><span>Source: NIDS Sentinel capture pipeline</span><span>{sensors.length} sensor{sensors.length === 1 ? '' : 's'} configured</span></div></section></div>
  </>;
}

function AlertsPage({ alerts, onUpdate }: { alerts: AlertItem[]; onUpdate: (id: string | number, status: string) => void }) {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('all');
  const [selected, setSelected] = useState<AlertItem | null>(null);
  const [exportError, setExportError] = useState('');
  const [filtered, setFiltered] = useState(alerts);
  useEffect(() => {
    const lowerCaseSearch = search.toLowerCase();
    setFiltered(alerts.filter((item) => {
      const text = `${item.summary || ''} ${item.attack_family || ''} ${alertIp(item)} ${alertIp(item, false)} ${item.sensor_id || ''}`.toLowerCase();
      return text.includes(lowerCaseSearch) && (severity === 'all' || (item.severity || '').toLowerCase() === severity);
    }));
  }, [search, severity, alerts]);
  const exportCsv = async () => {
    setExportError('');
    try {
      const query = new URLSearchParams();
      if (severity !== 'all') query.set('severity', severity);
      if (search) query.set('search', search);
      const token = getToken();
      const response = await fetch(`${getApiOrigin()}/api/export/csv${query.size ? `?${query}` : ''}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
      if (!response.ok) throw new Error(`Report export failed (${response.status}).`);
      const url = URL.createObjectURL(await response.blob());
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = 'nids-alerts.csv';
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (error) { setExportError(error instanceof Error ? error.message : 'Could not export the alert report.'); }
  };
  return <><PageHeading eyebrow="THREAT INBOX" title="Every signal, in one place." description="Triage detections with context from your rules and models." actions={<span className="inbox-count"><span className="pulse-dot online" />{alerts.length} records loaded</span>} />
    <div className="alert-summary-grid"><div className="alert-summary-card"><span className="summary-marker critical-marker" /><div><span>Critical</span><strong>{alerts.filter((item) => (item.severity || '').toLowerCase() === 'critical').length}</strong></div></div><div className="alert-summary-card"><span className="summary-marker high-marker" /><div><span>High priority</span><strong>{alerts.filter((item) => (item.severity || '').toLowerCase() === 'high').length}</strong></div></div><div className="alert-summary-card"><span className="summary-marker open-marker" /><div><span>Needs review</span><strong>{alerts.filter((i) => ['OPEN', 'ACKNOWLEDGED'].includes((i.status || 'OPEN').toUpperCase())).length}</strong></div></div><div className="alert-summary-card"><span className="summary-marker resolved-marker" /><div><span>Resolved</span><strong>{alerts.filter((i) => ['RESOLVED', 'FALSE_POSITIVE'].includes((i.status || '').toUpperCase())).length}</strong></div></div></div>
    <section className="surface inbox-surface"><div className="inbox-toolbar"><div className="search-field"><Search size={16} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search IPs, detections, sensors…" /><kbd>⌘ K</kbd></div><div className="filter-wrap"><Filter size={15} /><select aria-label="Filter by severity" value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="all">All severity</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select><ChevronDown size={14} /></div><button className="outline-button export-short" onClick={() => void exportCsv()}><Download size={15} /> Export</button>{exportError && <span className="export-error">{exportError}</span>}</div>{filtered.length ? <div className="inbox-list">{filtered.map((item) => <div key={item.id} className={`inbox-alert ${selected?.id === item.id ? 'selected' : ''}`}><button className="inbox-alert-select" onClick={() => setSelected(selected?.id === item.id ? null : item)}><AlertRow item={item} /></button>{selected?.id === item.id && <div className="alert-detail"><div className="detail-grid"><div><span className="detail-label">SOURCE</span><strong>{alertIp(item)}</strong></div><div><span className="detail-label">DESTINATION</span><strong>{alertIp(item, false)}</strong></div><div><span className="detail-label">PROTOCOL / SERVICE</span><strong>{[item.protocol, item.service].filter(Boolean).join(' · ') || 'Not provided'}</strong></div><div><span className="detail-label">DETECTOR</span><strong>{item.sensor_id || 'Sentinel analysis'}</strong></div></div>{(item.explanation || item.summary) && <div className="detail-explanation"><BrainCircuit size={15} /><p>{item.explanation || item.summary}</p></div>}{item.remediation && <div className="detail-remediation"><ShieldCheck size={15} /><p><strong>Suggested next step</strong>{item.remediation}</p></div>}<div className="detail-actions">{(item.status || 'OPEN').toUpperCase() !== 'ACKNOWLEDGED' && <button className="outline-button small-button" onClick={() => onUpdate(item.id, 'ACKNOWLEDGED')}><Check size={14} /> Acknowledge</button>}<button className="quiet-button" onClick={() => onUpdate(item.id, 'FALSE_POSITIVE')}>Mark as false positive</button><button className="quiet-button" onClick={() => onUpdate(item.id, 'RESOLVED')}>Resolve</button></div></div>}</div>)}</div> : <div className="large-empty"><div className="empty-icon soft-blue"><ShieldCheck size={21} /></div><h3>{alerts.length ? 'Nothing matches those filters.' : 'No threat signals to triage.'}</h3><p>{alerts.length ? 'Try a different search or severity.' : 'When Sentinel finds a pattern that needs your attention, it will be collected here.'}</p></div>}<div className="inbox-footer"><span>Showing {filtered.length} of {alerts.length} records</span><span>Live updates are {getToken() ? 'connected when supported' : 'available from the API'}</span></div></section>
  </>;
}

function AnalyticsPage({ alerts, history, current, metrics }: { alerts: AlertItem[]; history: Snapshot[]; current?: Snapshot; metrics: UnknownRecord }) {
  const chartData = history.map((item, i) => ({ time: item.timestamp || item.time || String(i), packets: readNumber(item, ['packets_per_sec', 'packet_rate', 'pps']) ?? 0, bytes: readNumber(item, ['bytes_per_sec', 'byte_rate', 'bps']) ?? 0, threats: readNumber(item, ['threat_count', 'alerts']) ?? 0 }));
  const groups = new Map<string, number>();
  alerts.forEach((item) => groups.set(labelize(item.attack_family), (groups.get(labelize(item.attack_family)) || 0) + 1));
  const maxGroup = Math.max(1, ...groups.values());
  return <><PageHeading eyebrow="TRAFFIC ANALYTICS" title="Patterns, without the guesswork." description="Explore what the backend has measured across your traffic and detections." actions={<span className="updated-label"><span className="pulse-dot online" /> Data from connected sensors</span>} />
    <div className="metric-grid analytics-metrics"><MetricCard label="Packets / second" value={formatNumber(readNumber(current, ['packets_per_sec', 'packet_rate', 'pps']))} icon={Activity} tone="blue" note="Latest snapshot" /><MetricCard label="Bytes / second" value={formatNumber(readNumber(current, ['bytes_per_sec', 'byte_rate', 'bps']))} icon={Wifi} tone="violet" note="Latest snapshot" /><MetricCard label="Total detections" value={formatNumber(alerts.length)} icon={ShieldAlert} tone="amber" note="Loaded from alert history" /><MetricCard label="Model F1 score" value={readNumber(metrics, ['f1_score', 'f1']) === undefined ? '—' : `${(readNumber(metrics, ['f1_score', 'f1'])! * (readNumber(metrics, ['f1_score', 'f1'])! <= 1 ? 100 : 1)).toFixed(1)}%`} icon={BrainCircuit} tone="mint" note="Backend evaluation metric" /></div>
    <section className="surface analytics-chart-card"><div className="surface-heading"><div><span className="section-kicker">OBSERVED TRAFFIC</span><h3>Network throughput</h3><p>Historical snapshots received from the detection service</p></div><div className="chart-legend"><span><i className="legend-blue" />Packets / sec</span><span><i className="legend-violet" />Threats</span></div></div><div className="analytics-chart">{chartData.length >= 2 ? <ResponsiveContainer width="100%" height="100%"><AreaChart data={chartData} margin={{ top: 12, right: 12, bottom: 0, left: -16 }}><defs><linearGradient id="analytics-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#58c6ff" stopOpacity={0.23} /><stop offset="100%" stopColor="#58c6ff" stopOpacity={0} /></linearGradient></defs><CartesianGrid strokeDasharray="3 5" vertical={false} stroke="var(--chart-grid)" /><XAxis dataKey="time" tickFormatter={(v) => { const d = new Date(v); return Number.isNaN(d.getTime()) ? String(v).slice(-5) : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }} tick={{ fill: 'var(--muted-2)', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={42} /><YAxis tick={{ fill: 'var(--muted-2)', fontSize: 11 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: 'var(--tooltip-bg)', border: '1px solid var(--border)', borderRadius: 12 }} /><Area type="monotone" dataKey="packets" name="Packets / sec" stroke="#58c6ff" strokeWidth={2.3} fill="url(#analytics-fill)" /><Area type="monotone" dataKey="threats" name="Threats" stroke="#a08cff" strokeWidth={1.8} fill="transparent" /></AreaChart></ResponsiveContainer> : <EmptyChart icon={Activity} title="Not enough history to draw a trend" text="This chart uses actual snapshots from /api/stats. It will fill in as the backend collects data." />}</div><div className="chart-x-label"><span>{history.length} recorded snapshots</span><span>Automatically refreshed every 12 seconds</span></div></section>
    <div className="analytics-lower"><section className="surface breakdown-card"><div className="surface-heading compact"><div><span className="section-kicker">CLASSIFICATION MIX</span><h3>Detection families</h3><p>Based on loaded alert records</p></div><BrainCircuit size={18} className="muted-icon" /></div>{groups.size ? <div className="family-list">{[...groups.entries()].sort((a, b) => b[1] - a[1]).map(([family, count], i) => <div className="family-row" key={family}><div className="family-icon" data-tone={i % 4}><ShieldAlert size={15} /></div><div className="family-details"><div><strong>{family}</strong><span>{count} {count === 1 ? 'detection' : 'detections'}</span></div><div className="bar-track"><span style={{ width: `${count / maxGroup * 100}%` }} /></div></div><b>{Math.round(count / alerts.length * 100)}%</b></div>)}</div> : <div className="small-empty"><div className="empty-icon soft-blue"><BrainCircuit size={19} /></div><strong>Classification will build over time.</strong><p>No alerts are available yet to show a family breakdown.</p></div>}</section><section className="surface model-stats-card"><div className="surface-heading compact"><div><span className="section-kicker">MODEL PERFORMANCE</span><h3>How the model is doing</h3></div><span className="small-icon-badge"><Gauge size={16} /></span></div><ScoreRow label="Accuracy" value={readNumber(metrics, ['accuracy'])} /><ScoreRow label="Precision" value={readNumber(metrics, ['precision'])} /><ScoreRow label="Recall" value={readNumber(metrics, ['recall'])} /><ScoreRow label="F1 score" value={readNumber(metrics, ['f1_score', 'f1'])} /><div className="model-source-note"><CircleHelp size={14} />Scores are reported by the backend model evaluation.</div></section></div>
  </>;
}

function ScoreRow({ label, value }: { label: string; value?: number }) {
  const pct = value === undefined ? undefined : Math.max(0, Math.min(100, value <= 1 ? value * 100 : value));
  return <div className="score-row"><div><span>{label}</span><strong>{pct === undefined ? '—' : `${pct.toFixed(1)}%`}</strong></div><div className="score-track"><span style={{ width: `${pct ?? 0}%` }} /></div></div>;
}

function IntelligencePage({ alerts, metrics, datasets, onAction }: { alerts: AlertItem[]; metrics: UnknownRecord; datasets: UnknownRecord[]; onAction: (label: string, action: () => Promise<unknown>) => void }) {
  const [busy, setBusy] = useState(false);
  const topAlerts = alerts.filter((item) => item.explanation || item.remediation || item.ml_score !== undefined).slice(0, 4);
  const accuracy = readNumber(metrics, ['accuracy']);
  const f1 = readNumber(metrics, ['f1_score', 'f1']);
  const handleRetrain = async () => { setBusy(true); await onAction('Retraining request sent to the backend.', () => api.retrain(true)); setBusy(false); };
  return <><PageHeading eyebrow="AI INTELLIGENCE" title="More context. Better calls." description="See the model signals behind detections, and the guidance returned by your backend." actions={<button className="primary-button" disabled={busy} onClick={() => void handleRetrain()}>{busy ? <LoaderCircle size={16} className="spin" /> : <><RefreshCw size={15} /> Request model retraining</>}</button>} />
    <section className="intelligence-banner"><div className="intel-glow" /><div className="intel-orbit intel-orbit-one" /><div className="intel-orbit intel-orbit-two" /><div className="intel-emblem"><BrainCircuit size={27} /></div><div className="intel-copy"><span className="eyebrow">THE MODEL, AT A GLANCE</span><h2>Human judgment, with more context.</h2><p>Machine-learning scores and rule signals come together on the backend. Sentinel brings that context to the surface—without asking you to take a black box on faith.</p></div><div className="intel-stat"><span>Accuracy</span><strong>{accuracy === undefined ? '—' : `${(accuracy <= 1 ? accuracy * 100 : accuracy).toFixed(1)}%`}</strong><small>reported by model</small></div><div className="intel-stat"><span>F1 score</span><strong>{f1 === undefined ? '—' : `${(f1 <= 1 ? f1 * 100 : f1).toFixed(1)}%`}</strong><small>reported by model</small></div></section>
    <div className="intelligence-grid"><section className="surface explain-card"><div className="surface-heading"><div><span className="section-kicker">WHY IT WAS FLAGGED</span><h3>Model-backed detections</h3><p>Explanations and guidance from actual alert records</p></div><span className="small-icon-badge"><BrainCircuit size={17} /></span></div>{topAlerts.length ? <div className="explain-list">{topAlerts.map((item) => <div className="explain-item" key={item.id}><div className={`severity-icon ${severityClass(item.severity)}`}><AlertOctagon size={15} /></div><div className="explain-body"><div className="explain-title"><strong>{item.summary || `${labelize(item.attack_family)} detected`}</strong><span className={`severity-pill ${severityClass(item.severity)}`}>{labelize(item.severity)}</span></div><p>{item.explanation || 'The backend flagged this flow for review. No additional explanation was provided.'}</p>{item.remediation && <div className="explain-remediation"><ShieldCheck size={14} /><span>{item.remediation}</span></div>}<div className="explain-meta"><span>{alertIp(item)}</span>{item.ml_score !== undefined && <span>ML score {Math.round(Number(item.ml_score) * (Number(item.ml_score) <= 1 ? 100 : 1))}%</span>}<span>{relativeTime(alertTime(item))}</span></div></div></div>)}</div> : <div className="large-empty"><div className="empty-icon soft-violet"><BrainCircuit size={20} /></div><h3>No model explanations yet.</h3><p>When the backend returns AI context for an alert, it will be shown here alongside its evidence.</p></div>}</section>
      <section className="surface model-card"><div className="surface-heading"><div><span className="section-kicker">MODEL STATUS</span><h3>Learning & evaluation</h3></div><span className="small-icon-badge"><Gauge size={16} /></span></div><div className="model-kpis"><div><span>Features</span><strong>{formatNumber(readNumber(metrics, ['feature_count', 'features']))}</strong></div><div><span>Evaluation samples</span><strong>{formatNumber(readNumber(metrics, ['sample_count', 'samples', 'test_samples']))}</strong></div></div><div className="model-facts"><div><span>Active model</span><strong>{readString(metrics, ['model_name', 'model', 'algorithm'], 'Not reported')}</strong></div><div><span>Training dataset</span><strong>{readString(metrics, ['dataset', 'dataset_name', 'source'], 'Not reported')}</strong></div><div><span>Last trained</span><strong>{readString(metrics, ['trained_at', 'training_date'], 'Not reported')}</strong></div></div><button className="outline-button full-button" onClick={() => void handleRetrain()} disabled={busy}><RefreshCw size={15} /> Start retraining</button><p className="helper-note">Retraining is performed by your existing backend. Progress can be checked in the model API.</p></section></div>
    <section className="surface dataset-surface"><div className="surface-heading compact"><div><span className="section-kicker">DATA CATALOG</span><h3>Datasets connected to the model</h3></div><span className="data-count">{datasets.length} listed</span></div>{datasets.length ? <div className="dataset-grid">{datasets.slice(0, 4).map((dataset, i) => <div className="dataset-card" key={String(dataset.id || dataset.name || i)}><div className="dataset-icon"><HardDrive size={16} /></div><div><strong>{readString(dataset, ['name', 'dataset_name'], 'Dataset')}</strong><span>{readString(dataset, ['category', 'status', 'source'], 'Catalog entry')}</span></div><ArrowUpRightFromSquare size={14} className="muted-icon" /></div>)}</div> : <div className="inline-empty"><CircleHelp size={15} />No dataset catalog entries were returned by the backend.</div>}</section>
  </>;
}

function IpControlPage({ allowlist, alerts, onAdd, onDelete }: { allowlist: UnknownRecord[]; alerts: AlertItem[]; onAdd: (value: UnknownRecord) => Promise<unknown>; onDelete: (id: string | number) => Promise<unknown> }) {
  const [srcIp, setSrcIp] = useState('');
  const [dstPort, setDstPort] = useState('');
  const [family, setFamily] = useState('');
  const [reason, setReason] = useState('');
  const [showForm, setShowForm] = useState(false);
  const [search, setSearch] = useState('');
  const filtered = allowlist.filter((item) => JSON.stringify(item).toLowerCase().includes(search.toLowerCase()));
  const submit = (event: FormEvent) => { event.preventDefault(); onAdd({ src_ip: srcIp, dst_port: dstPort ? Number(dstPort) : undefined, attack_family: family || undefined, reason: reason || undefined }); setSrcIp(''); setDstPort(''); setFamily(''); setReason(''); setShowForm(false); };
  const renderKey = (item: UnknownRecord, i: number): string | number => {
    const key = item.id ?? item.rule_id;
    return typeof key === 'string' || typeof key === 'number' ? key : i;
  };
  return <><PageHeading eyebrow="IP & EXCEPTION CONTROLS" title="Make room for the trusted." description="Manage allowlist exceptions recognized by the detection engine." actions={<button className="primary-button" onClick={() => setShowForm(!showForm)}><Plus size={16} /> Add exception</button>} />
    <div className="scope-notice"><div className="scope-notice-icon"><CircleHelp size={17} /></div><div><strong>What these controls do</strong><p>The current backend exposes an <b>allowlist</b> used to suppress matching detections. It does not provide a firewall or network-level IP blocking endpoint, so adding an exception here will not block traffic.</p></div></div>
    {showForm && <section className="surface exception-form-card"><div className="surface-heading compact"><div><span className="section-kicker">NEW ALLOWLIST RULE</span><h3>Add a trusted exception</h3></div><button className="icon-button" onClick={() => setShowForm(false)} aria-label="Close"><X size={17} /></button></div><form className="exception-form" onSubmit={submit}><label>Source IP<input required value={srcIp} onChange={(e) => setSrcIp(e.target.value)} placeholder="e.g. 192.168.1.10" /></label><label>Destination port <span className="optional-label">optional</span><input type="number" min="1" max="65535" value={dstPort} onChange={(e) => setDstPort(e.target.value)} placeholder="Any port" /></label><label>Attack family <span className="optional-label">optional</span><select value={family} onChange={(e) => setFamily(e.target.value)}><option value="">—</option><option value="Normal">Normal</option><option value="DoS">DoS</option><option value="Probe">Probe</option><option value="R2L">R2L</option><option value="U2R">U2R</option><option value="Anomaly">Anomaly</option></select></label><label>Reason <span className="optional-label">optional</span><input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why is this trusted?" /></label><button className="primary-button" type="submit"><Plus size={15} /> Save exception</button></form></section>}
    <div className="ip-stats-row"><div className="surface ip-stat"><div className="ip-stat-icon blue-icon"><ShieldCheck size={17} /></div><div><span>Allowlist exceptions</span><strong>{allowlist.length}</strong></div><span className="ip-stat-caption">From detection backend</span></div><div className="surface ip-stat"><div className="ip-stat-icon amber-icon"><ShieldAlert size={17} /></div><div><span>Unique source IPs in alerts</span><strong>{new Set(alerts.map((i) => alertIp(i))).size}</strong></div><span className="ip-stat-caption">Observed, not blocked</span></div></div>
    <section className="surface allowlist-surface"><div className="inbox-toolbar"><div><span className="section-kicker">DETECTION EXCEPTIONS</span><h3>Allowlist</h3></div><div className="search-field small-search"><Search size={15} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search rules…" /></div></div>{filtered.length ? <div className="allowlist-table"><div className="allowlist-head"><span>SOURCE IP</span><span>PORT / FAMILY</span><span>REASON</span><span>CREATED</span><span /></div>{filtered.map((item, i) => <div className="allowlist-row" key={String(renderKey(item, i))}><div><span className="ip-address-icon"><Globe2 size={15} /></span><strong>{readString(item, ['src_ip', 'source_ip', 'ip'], '—')}</strong></div><span>{readString(item, ['dst_port'], 'Any port')}<small>{readString(item, ['attack_family'], 'Any family')}</small></span><span className="reason-cell">{readString(item, ['reason'], 'No reason provided')}</span><span>{relativeTime(readString(item, ['created_at', 'timestamp'], ''))}</span><button className="icon-button delete-rule" title="Remove allowlist rule" onClick={() => onDelete(renderKey(item, i))}><Trash2 size={15} /></button></div>)}</div> : <div className="large-empty"><div className="empty-icon soft-green"><ShieldCheck size={20} /></div><h3>{allowlist.length ? 'No exceptions match.' : 'Your allowlist is clear.'}</h3><p>{allowlist.length ? 'Try another search.' : 'No detection exceptions were returned. Add a rule only when you trust the traffic source.'}</p></div>}<div className="inbox-footer"><span>{filtered.length} exception{filtered.length === 1 ? '' : 's'}</span><span>Managed by the NIDS Sentinel allowlist API</span></div></section>
  </>;
}

function ReportsPage({ alerts, history, onError }: { alerts: AlertItem[]; history: Snapshot[]; onError: (message: string) => void }) {
  const [busy, setBusy] = useState(false);
  const downloadCsv = async () => {
    setBusy(true);
    try {
      const response = await fetch(`${getApiOrigin()}/api/export/csv`, { headers: getToken() ? { Authorization: `Bearer ${getToken()}` } : {} });
      if (!response.ok) throw new Error(`Report export failed (${response.status}).`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a'); anchor.href = url; anchor.download = `nids-sentinel-alerts-${new Date().toISOString().slice(0, 10)}.csv`; anchor.click(); URL.revokeObjectURL(url);
    } catch (error) { onError(error instanceof Error ? error.message : 'Could not export the report.'); }
    finally { setBusy(false); }
  };
  const severity = ['critical', 'high', 'medium', 'low'].map((level) => ({ level, count: alerts.filter((item) => (item.severity || '').toLowerCase() === level).length }));
  const totalPackets = history.reduce((total, item) => total + (readNumber(item, ['total_packets', 'packets_total']) || 0), 0);
  return <><PageHeading eyebrow="REPORTS & ANALYTICS" title="The full picture, ready to share." description="A practical summary of backend observations, with a direct export of your alert data." actions={<button className="primary-button" onClick={() => void downloadCsv()} disabled={busy}>{busy ? <LoaderCircle size={16} className="spin" /> : <Download size={16} />} Export alerts CSV</button>} />
    <section className="report-hero"><div className="report-hero-icon"><FileBarChart2 size={23} /></div><div><span className="eyebrow">CURRENT SNAPSHOT</span><h2>Security activity at a glance</h2><p>These figures reflect the records currently returned by your Sentinel backend.</p></div><div className="report-date"><Clock3 size={15} />Prepared {new Date().toLocaleDateString([], { month: 'long', day: 'numeric', year: 'numeric' })}</div></section>
    <div className="report-summary-grid"><div className="surface report-number"><span>Total alerts loaded</span><strong>{formatNumber(alerts.length)}</strong><small>Current API response window</small></div><div className="surface report-number"><span>Traffic snapshots</span><strong>{formatNumber(history.length)}</strong><small>Stored backend history points</small></div><div className="surface report-number"><span>Packets in snapshots</span><strong>{totalPackets ? formatNumber(totalPackets) : '—'}</strong><small>{totalPackets ? 'Sum of returned total counters' : 'Not reported by current snapshots'}</small></div></div>
    <div className="report-content-grid"><section className="surface report-breakdown"><div className="surface-heading compact"><div><span className="section-kicker">SEVERITY OVERVIEW</span><h3>Alerts by priority</h3></div><AlertTriangle size={18} className="muted-icon" /></div>{alerts.length ? severity.map(({ level, count }) => <div className="report-severity-row" key={level}><span className={`severity-pill ${severityClass(level)}`}>{labelize(level)}</span><div className="bar-track"><span className={severityClass(level)} style={{ width: `${Math.max(count ? 5 : 0, count / alerts.length * 100)}%` }} /></div><strong>{count}</strong></div>) : <div className="inline-empty"><CircleHelp size={15} />No alert data is available for a breakdown.</div>}</section><section className="surface report-export"><div className="report-export-art"><div className="export-orbit export-orbit-one" /><div className="export-orbit export-orbit-two" /><FileBarChart2 size={25} /></div><div><span className="section-kicker">TAKE IT WITH YOU</span><h3>One clean export.</h3><p>Download the CSV generated by your backend. Alert fields are preserved for deeper analysis and sharing.</p><button className="outline-button" disabled={busy} onClick={() => void downloadCsv()}><Download size={15} /> Download CSV</button></div></section></div>
    <div className="report-footnote"><ShieldCheck size={15} /><span>Reports use live backend data. No sample or fabricated events are included in this view.</span></div>
  </>;
}

function SettingsPage({ theme, onTheme, health, session, rules, onSave, onSignOut }: { theme: Theme; onTheme: () => void; health: Health | null; session: SessionInfo | null; rules: UnknownRecord[]; onSave: (values: UnknownRecord) => void; onSignOut: () => void }) {
  const rule = rules[0] || {};
  const fromBackend = (): ThresholdState => ({ port_scan_threshold: readNumber(rule, ['port_scan_threshold']) ?? '', syn_flood_threshold: readNumber(rule, ['syn_flood_threshold']) ?? '', icmp_sweep_threshold: readNumber(rule, ['icmp_sweep_threshold']) ?? '', brute_force_threshold: readNumber(rule, ['brute_force_threshold']) ?? '' });
  const [thresholds, setThresholds] = useState<ThresholdState>(fromBackend);
  const [saved, setSaved] = useState(false);
  useEffect(() => setThresholds(fromBackend()), [rules]);
  const submit = (event: FormEvent) => { event.preventDefault(); const values = Object.fromEntries(Object.entries(thresholds).filter(([, value]) => typeof value === 'number')); if (Object.keys(values).length) onSave(values); setSaved(true); window.setTimeout(() => setSaved(false), 3000); };
  const fields: [ThresholdKey, string, string][] = [['port_scan_threshold', 'Port scan', 'Connections before a port-scan signal'], ['syn_flood_threshold', 'SYN flood', 'SYN packets before a flood signal'], ['icmp_sweep_threshold', 'ICMP sweep', 'Hosts before a sweep signal'], ['brute_force_threshold', 'Brute force', 'Attempts before a brute-force signal']];
  return <><PageHeading eyebrow="WORKSPACE PREFERENCES" title="Make Sentinel yours." description="Tune the workspace and review how this console connects to your network." />
    <div className="settings-layout"><div className="settings-main"><section className="surface settings-card"><div className="surface-heading compact"><div><span className="section-kicker">DETECTION RULES</span><h3>Behavior thresholds</h3><p>Changes are sent to the existing backend rule engine.</p></div><ShieldAlert size={18} className="muted-icon" /></div><form className="threshold-form" onSubmit={submit}>{fields.map(([key, label, helper]) => <label className="threshold-row" key={key}><span><strong>{label}</strong><small>{helper}</small></span><input type="number" min="1" value={thresholds[key]} onChange={(e) => setThresholds((value) => ({ ...value, [key]: e.target.value === '' ? '' : Number(e.target.value) }))} /></label>)}<div className="settings-form-footer"><span>{saved && <><CheckCircle2 size={14} /> Saved to backend</>}</span><button className="primary-button" type="submit"><Check size={15} /> Save thresholds</button></div></form></section>
      <section className="surface settings-card"><div className="surface-heading compact"><div><span className="section-kicker">APPEARANCE</span><h3>A workspace that feels right.</h3><p>Choose how Sentinel looks on this device.</p></div><Sun size={18} className="muted-icon" /></div><button className="appearance-toggle" onClick={onTheme}><span className="appearance-icon">{theme === 'dark' ? <Moon size={18} /> : <Sun size={18} />}</span><span><strong>{theme === 'dark' ? 'Dark theme' : 'Light theme'}</strong><small>{theme === 'dark' ? 'Easy on the eyes, even on late shifts.' : 'A brighter, open workspace.'}</small></span><span className={`switch ${theme === 'dark' ? 'on' : ''}`}><i /></span></button></section>
      <section className="surface settings-card"><div className="surface-heading compact"><div><span className="section-kicker">YOUR SESSION</span><h3>Access & sign-in</h3><p>Identity and role as reported by the backend.</p></div><LockKeyhole size={18} className="muted-icon" /></div><div className="session-detail-row"><div className="profile-avatar large-avatar">{(session?.username || 'A').slice(0, 1).toUpperCase()}</div><div><strong>{session?.username || 'Local operator'}</strong><span>{labelize(session?.role || 'operator')} · {session?.auth_enabled ? 'Authenticated session' : 'Local authentication disabled'}</span></div><button className="outline-button small-button" onClick={onSignOut}><LogOut size={14} /> Sign out</button></div></section></div>
      <aside className="settings-aside"><section className="surface connection-card"><div className="connection-card-head"><div className="small-icon-badge"><Network size={16} /></div><span className={`status-pill ${health ? 'healthy' : 'offline'}`}><i />{health ? 'Connected' : 'Offline'}</span></div><span className="section-kicker">BACKEND CONNECTION</span><h3>Your detection service</h3><p>API origin configured for this frontend.</p><div className="api-origin">{getApiOrigin()}</div><div className="connection-facts"><div><span>Service</span><strong>{readString(health as UnknownRecord | null || undefined, ['status'], 'No response')}</strong></div><div><span>Capture mode</span><strong>{labelize(readString(health as UnknownRecord | null || undefined, ['mode'], 'unknown'))}</strong></div><div><span>Model ready</span><strong>{health?.model_ready === undefined ? 'Not reported' : health.model_ready ? 'Yes' : 'No'}</strong></div></div></section><div className="settings-help"><CircleHelp size={16} /><span><strong>Need to change the API?</strong> Set <code>VITE_API_URL</code> in your environment file, then restart the frontend.</span></div><button className="danger-outline-button" onClick={onSignOut}><LogOut size={15} /> Sign out of this workspace</button></aside></div>
  </>;
}
