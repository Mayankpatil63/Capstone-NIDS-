import { useEffect, useMemo, useState } from 'react';
import {
  AnimatePresence,
  MotionConfig,
  motion,
  useScroll,
  useSpring,
} from 'framer-motion';
import { ArrowUpRight, Download, Menu, X } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BrandMark } from './BrandMark';
import { ConfusionMatrixViz } from './ConfusionMatrixViz';
import { DownloadHub } from './DownloadHub';
import { HeroConsolePreview } from './HeroConsolePreview';
import { PacketTapeCanvas } from './PacketTapeCanvas';
import { SpotlightSurface } from './SpotlightSurface';
import { StageDiagram } from './StageDiagram';
import { ThemeToggle, readInitialTheme, type ThemeMode } from './ThemeToggle';
import { ThresholdPlayground } from './ThresholdPlayground';
import ReasonsToSwitch from '../sections/reasons-to-switch/App.jsx';
import '../sections/reasons-to-switch/style.css';
import {
  fetchAssistantPackStatus,
  fetchLiveHealth,
  fetchLiveMetrics,
  fetchManifest,
  getPostureReportUrl,
  SAVED_ARTIFACT_METRICS,
  type AssistantPackStatus,
  type AuthSession,
  type BundleManifest,
  type LiveHealth,
  type LiveMetrics,
} from '../lib/saasApi';

interface LandingPageProps {
  session: AuthSession | null;
  onOpenAuth: (mode: 'login' | 'register') => void;
}

const EASE = [0.16, 1, 0.3, 1] as const;

const RULE_SIGNATURES = [
  'SYN Flood',
  'Port Scan',
  'SQL Injection',
  'ICMP Sweep',
  'Brute Force',
  'DNS Tunneling',
  'Beaconing',
  'TLS SNI / JA3',
  'MITRE ATT&CK',
  'PCAP Replay',
];

const TEAM_MEMBERS = [
  {
    initials: 'VG',
    name: 'Ved Gharat',
    role: 'Team Lead · Frontend & UI Engineering',
    focus: 'Led overall product direction, React/Expo SOC dashboard design, interactive alert triage flows, theme architecture, and the SaaS landing page.',
  },
  {
    initials: 'SD',
    name: 'Sara Dongare',
    role: 'ML & Detection Modeling',
    focus: 'Built the NSL-KDD and modern CSV training pipelines covering Random Forest, Isolation Forest, PyTorch 1D-CNN, and holdout benchmarking.',
  },
  {
    initials: 'MP',
    name: 'Mayank Patil',
    role: 'Backend & Packet Capture',
    focus: 'Engineered FastAPI services, Scapy Npcap/libpcap capture agents, 45-feature flow extraction, auth/RBAC, and Windows/Unix packaging.',
  },
  {
    initials: 'SG',
    name: 'Shubhra Gharat',
    role: 'Detection Rules, QA & Local AI Helper',
    focus: 'Designed deterministic signature rules, benign noise suppression, MITRE ATT&CK mapping, pytest coverage, and SmolLM2/ChromaDB helper integration.',
  },
];

const PIPELINE = [
  {
    id: 'capture',
    num: '01',
    title: 'Packet capture',
    summary: 'Reads live IPv4 TCP, UDP, and ICMP frames straight from the network adapter.',
    driver: 'Windows: Npcap | Linux & macOS: libpcap',
    detail:
      'Runs Scapy AsyncSniffer with a bounded 2,000-event queue and strict IP BPF filtering so burst traffic stays predictable.',
  },
  {
    id: 'window',
    num: '02',
    title: 'Flow windowing',
    summary: 'Builds 45 NSL-KDD-aligned flow features every 10 seconds without decryption.',
    driver: '10.0s sliding window | 45 features',
    detail:
      'Tracks connection flags, destination port fan-out, SYN ratios, and optional TLS SNI/JA3 metadata inside a rolling deque.',
  },
  {
    id: 'score',
    num: '03',
    title: 'Dual-path detection',
    summary: 'Runs deterministic signature rules alongside Random Forest, Isolation Forest, and 1D-CNN.',
    driver: 'Local CPU inference | saved artifacts',
    detail:
      'Hard rules catch known floods, scans, and injection signatures immediately. Machine learning handles secondary anomaly scoring.',
  },
  {
    id: 'triage',
    num: '04',
    title: 'Provenance and response',
    summary: 'Stamps every alert as rule-confirmed or model suspicion before operators see it.',
    driver: '2.5s rule cooldown | 15.0s ML cooldown',
    detail:
      'Suppresses routine DNS and loopback noise by default, maps MITRE ATT&CK tactics, stores evidence, and sends webhooks.',
  },
];

export function LandingPage({ session, onOpenAuth }: LandingPageProps) {
  const [manifest, setManifest] = useState<BundleManifest | null>(null);
  const [health, setHealth] = useState<LiveHealth | null>(null);
  const [metrics, setMetrics] = useState<LiveMetrics>(SAVED_ARTIFACT_METRICS);
  const [metricsLive, setMetricsLive] = useState(false);
  const [assistantStatus, setAssistantStatus] = useState<AssistantPackStatus | null>(null);
  const [activeStage, setActiveStage] = useState('capture');
  const [activeNav, setActiveNav] = useState<string>('');
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => readInitialTheme());
  const [scrolled, setScrolled] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const { scrollYProgress } = useScroll();
  const railScale = useSpring(scrollYProgress, { stiffness: 260, damping: 36, restDelta: 0.001 });

  useEffect(() => {
    let active = true;
    void Promise.all([
      fetchManifest(),
      fetchLiveHealth(),
      fetchLiveMetrics(),
      fetchAssistantPackStatus(),
    ]).then(([man, h, m, asst]) => {
      if (!active) return;
      if (man) setManifest(man);
      if (h) setHealth(h);
      if (m && typeof m.binary_accuracy === 'number') {
        setMetrics(m);
        setMetricsLive(true);
      }
      if (asst) setAssistantStatus(asst);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 18);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const ids = ['how-it-works', 'downloads', 'accuracy', 'compare', 'deploy', 'about'];
    const els = ids.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => Boolean(el));
    if (!els.length) return;
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
        if (visible?.target.id) setActiveNav(visible.target.id);
      },
      { rootMargin: '-28% 0px -56% 0px', threshold: [0.05, 0.25, 0.5] },
    );
    els.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, []);

  const stage = PIPELINE.find((s) => s.id === activeStage) ?? PIPELINE[0];

  const chartData = useMemo(
    () => [
      {
        metric: 'Binary Acc',
        inDist: +(metrics.binary_accuracy * 100).toFixed(2),
        holdout: +(metrics.holdout_binary_accuracy * 100).toFixed(2),
      },
      {
        metric: '1D-CNN Acc',
        inDist: +(metrics.cnn_accuracy * 100).toFixed(2),
        holdout: +(metrics.holdout_cnn_accuracy * 100).toFixed(2),
      },
      {
        metric: 'Multiclass',
        inDist: +(metrics.multiclass_accuracy * 100).toFixed(2),
        holdout: +(metrics.holdout_multiclass_accuracy * 100).toFixed(2),
      },
      {
        metric: 'Precision',
        inDist: +(metrics.precision * 100).toFixed(2),
        holdout: +(metrics.holdout_precision * 100).toFixed(2),
      },
      {
        metric: 'AUC',
        inDist: +(metrics.isolation_forest_auc * 100).toFixed(2),
        holdout: +(metrics.holdout_cnn_auc * 100).toFixed(2),
      },
    ],
    [metrics],
  );

  const confusionMatrix = metrics.confusion_matrix ?? SAVED_ARTIFACT_METRICS.confusion_matrix!;
  const reasonsData = useMemo(
    () => [
      {
        label: 'In-distribution accuracy',
        value: (metrics.binary_accuracy * 100).toFixed(1),
        suffix: '%',
        description: `measured on ${metrics.test_samples.toLocaleString('en-US')} matched ${metrics.dataset_source} test flows`,
      },
      {
        label: 'Holdout precision',
        value: (metrics.holdout_precision * 100).toFixed(1),
        suffix: '%',
        description: `across ${metrics.external_test_samples.toLocaleString('en-US')} unseen external KDDTest+ records`,
      },
      {
        label: '1D-CNN holdout accuracy',
        value: (metrics.holdout_cnn_accuracy * 100).toFixed(1),
        suffix: '%',
        description: `with ${metrics.holdout_cnn_auc.toFixed(4)} ROC-AUC on shifted attack traffic`,
      },
    ],
    [metrics],
  );
  const isSignedIn = Boolean(
    session?.authenticated &&
      session?.username &&
      session.username !== 'anonymous' &&
      session.username !== 'local-admin',
  );

  return (
    <MotionConfig reducedMotion="user">
      <div className="ns-root">
        <motion.div className="ns-scroll-rail" style={{ scaleX: railScale }} aria-hidden="true" />

        <header className={`ns-nav ${scrolled ? 'is-scrolled' : ''}`}>
          <div className="ns-nav-inner">
            <a href="#top" className="ns-nav-brand" aria-label="NIDS Sentinel home">
              <BrandMark size={26} />
            </a>

            <nav className="ns-nav-links" aria-label="Primary navigation">
              {[
                { id: 'how-it-works', label: 'Architecture' },
                { id: 'downloads', label: 'Downloads' },
                { id: 'accuracy', label: 'Benchmarks' },
                { id: 'compare', label: 'Compare' },
                { id: 'deploy', label: 'Deploy' },
                { id: 'about', label: 'About' },
              ].map((item) => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  className={activeNav === item.id ? 'is-active' : undefined}
                >
                  {item.label}
                </a>
              ))}
            </nav>

            <div className="ns-nav-actions">
              <ThemeToggle onChange={setThemeMode} />
              <button
                type="button"
                className="ns-nav-text-btn"
                onClick={() => onOpenAuth('login')}
              >
                {isSignedIn ? session?.username : 'Sign in'}
              </button>
              <a href="#downloads" className="ns-btn ns-btn-primary ns-btn-sm">
                Download app
              </a>
              <button
                type="button"
                className="ns-mobile-toggle"
                onClick={() => setMobileMenuOpen((v) => !v)}
                aria-label="Toggle navigation menu"
                aria-expanded={mobileMenuOpen}
              >
                {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
              </button>
            </div>
          </div>

          <AnimatePresence>
            {mobileMenuOpen ? (
              <motion.div
                className="ns-mobile-drawer"
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: 'auto' }}
                exit={{ opacity: 0, height: 0 }}
                transition={{ duration: 0.2 }}
              >
                <a href="#how-it-works" onClick={() => setMobileMenuOpen(false)}>Architecture</a>
                <a href="#downloads" onClick={() => setMobileMenuOpen(false)}>Downloads</a>
                <a href="#accuracy" onClick={() => setMobileMenuOpen(false)}>Benchmarks</a>
                <a href="#compare" onClick={() => setMobileMenuOpen(false)}>Compare</a>
                <a href="#deploy" onClick={() => setMobileMenuOpen(false)}>Deploy</a>
                <a href="#about" onClick={() => setMobileMenuOpen(false)}>About</a>
                <button
                  type="button"
                  className="ns-btn ns-btn-secondary ns-btn-full"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    onOpenAuth('login');
                  }}
                >
                  {isSignedIn ? `Account (${session?.username})` : 'Sign in'}
                </button>
              </motion.div>
            ) : null}
          </AnimatePresence>
        </header>

        <main id="top">
          {/* Hero */}
          <section className="ns-hero">
            <div className="ns-container">
              <div className="ns-hero-copy">
                <h1 aria-label="Built to catch intrusions. Engineered to stay quiet.">
                  <span className="ns-mask-line">
                    <motion.span
                      className="ns-mask-inner"
                      initial={{ y: '108%' }}
                      animate={{ y: 0 }}
                      transition={{ duration: 0.68, ease: EASE }}
                    >
                      Built to catch intrusions.
                    </motion.span>
                  </span>
                  <span className="ns-mask-line">
                    <motion.span
                      className="ns-mask-inner"
                      initial={{ y: '108%' }}
                      animate={{ y: 0 }}
                      transition={{ duration: 0.68, delay: 0.08, ease: EASE }}
                    >
                      Engineered to stay quiet.
                    </motion.span>
                  </span>
                </h1>
                <motion.p
                  className="ns-lead"
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.5, delay: 0.18, ease: EASE }}
                >
                  Local packet inspection combining stateful security rules with machine learning.
                  Zero cloud lock-in.
                </motion.p>
                <motion.div
                  className="ns-hero-cta"
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.5, delay: 0.25, ease: EASE }}
                >
                  <motion.a
                    whileTap={{ scale: 0.98 }}
                    href="https://github.com/Mayankpatil63/Capstone-NIDS-/releases/download/v1.0.0/NIDS-Sentinel-Setup.exe"
                    className="ns-btn ns-btn-primary"
                  >
                    <Download size={16} />
                    Download app
                  </motion.a>
                  <motion.button
                    whileTap={{ scale: 0.98 }}
                    type="button"
                    className="ns-btn ns-btn-secondary"
                    onClick={() => onOpenAuth('register')}
                  >
                    Create account
                  </motion.button>
                </motion.div>
              </div>

              <HeroConsolePreview metrics={metrics} health={health} />
            </div>
          </section>

          {/* Hardware-style animated packet tape */}
          <section className="ns-tape-section" aria-label="Sample packet rate raster">
            <div className="ns-container">
              <PacketTapeCanvas />
            </div>
          </section>

          {/* Bold Statement + Heavy Typographic Figures */}
          <section className="ns-statement-section">
            <div className="ns-container">
              <motion.h2
                className="ns-statement"
                initial={{ opacity: 0, y: 16 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 'some' }}
                transition={{ duration: 0.5, ease: EASE }}
              >
                Most ML detectors bury real threats under harmless traffic.{' '}
                <span>We tag every alert with rule provenance first.</span>
              </motion.h2>

              <div className="reasons-to-switch-root">
                <ReasonsToSwitch
                  heading="Why switch to NIDS Sentinel?"
                  reasons={reasonsData}
                />
              </div>
              <ThresholdPlayground />
            </div>
          </section>

          {/* Single marquee ticker listing supported detection signatures */}
          <div className="ns-ticker" aria-label="Supported detection capabilities">
            <div className="ns-ticker-track">
              {[...RULE_SIGNATURES, ...RULE_SIGNATURES].map((sig, i) => (
                <span key={`${sig}-${i}`} className="ns-ticker-item ns-mono">
                  {sig}
                </span>
              ))}
            </div>
          </div>

          {/* Architecture / How it works */}
          <section id="how-it-works" className="ns-section">
            <div className="ns-container ns-split-layout">
              <div className="ns-split-left">
                <h2>Four stages. Local execution.</h2>
                <p className="ns-section-sub">
                  Raw packet capture, feature extraction, and scoring run directly on your machine.
                </p>

                <div
                  className="ns-stage-list"
                  role="tablist"
                  aria-label="Detection stages"
                  onKeyDown={(e) => {
                    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
                    e.preventDefault();
                    const idx = Math.max(0, PIPELINE.findIndex((p) => p.id === activeStage));
                    const next = PIPELINE[(idx + (e.key === 'ArrowDown' ? 1 : PIPELINE.length - 1)) % PIPELINE.length];
                    if (next) setActiveStage(next.id);
                  }}
                >
                  {PIPELINE.map((item) => {
                    const active = item.id === activeStage;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setActiveStage(item.id)}
                        className={`ns-stage-btn ${active ? 'is-active' : ''}`}
                      >
                        {active ? (
                          <motion.span
                            layoutId="stage-active-bar"
                            className="ns-stage-active-dot"
                            transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                          />
                        ) : null}
                        <span className="ns-mono ns-tabular">{item.num}</span>
                        <span>{item.title}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="ns-split-right">
                <StageDiagram activeId={activeStage} />
                <SpotlightSurface className="ns-stage-panel">
                  <AnimatePresence mode="wait">
                    <motion.div
                      key={stage.id}
                      initial={{ opacity: 0, y: 10 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -8 }}
                      transition={{ duration: 0.2, ease: EASE }}
                    >
                      <span className="ns-stage-num ns-mono ns-tabular">Stage {stage.num}</span>
                      <h3>{stage.title}</h3>
                      <p className="ns-stage-summary">{stage.summary}</p>
                      <p className="ns-stage-detail">{stage.detail}</p>
                      <div className="ns-stage-spec ns-mono">{stage.driver}</div>
                    </motion.div>
                  </AnimatePresence>
                </SpotlightSurface>
              </div>
            </div>
          </section>

          {/* Downloads */}
          <section id="downloads" className="ns-section ns-section-alt">
            <div className="ns-container">
              <div className="ns-section-head">
                <h2>Downloads.</h2>
                <p>
                  Native installers for Windows (.exe), macOS (.dmg with .app), and Linux
                  (.AppImage) — each bundling the Web UI, FastAPI backend, trained ML/1D-CNN
                  models, and the 258 MB SmolLM2 AI Helper Pack.
                </p>
              </div>

              <DownloadHub manifest={manifest} assistantStatus={assistantStatus} />
            </div>
          </section>

          {/* Benchmarks */}
          <section id="accuracy" className="ns-section">
            <div className="ns-container">
              <div className="ns-section-head">
                <h2>Accuracy and benchmarks.</h2>
                <p>
                  {metricsLive ? 'Live metrics from /api/metrics' : 'Saved artifact model_metrics.json'}:{' '}
                  {metrics.dataset_source} ({metrics.train_samples.toLocaleString('en-US')} train,{' '}
                  {metrics.test_samples.toLocaleString('en-US')} test,{' '}
                  {metrics.external_test_samples.toLocaleString('en-US')} KDDTest+ holdout).
                </p>
                <div className="ns-section-head-action">
                  <a
                    href={getPostureReportUrl()}
                    target="_blank"
                    rel="noreferrer"
                    className="ns-btn ns-btn-secondary ns-btn-sm"
                  >
                    Posture report
                    <ArrowUpRight size={14} />
                  </a>
                </div>
              </div>

              <div className="ns-bench-data-grid">
                <SpotlightSurface className="ns-panel ns-chart-panel">
                  <div className="ns-chart-legend">
                    <span><i className="is-white" /> In-distribution test</span>
                    <span><i className="is-sky" /> External KDDTest+ holdout</span>
                  </div>
                  <div className="ns-chart-box">
                    <ResponsiveContainer width="100%" height={300}>
                      <BarChart data={chartData} barGap={6}>
                        <CartesianGrid
                          stroke={themeMode === 'light' ? 'rgba(9,9,11,0.1)' : 'rgba(255,255,255,0.08)'}
                          vertical={false}
                        />
                        <XAxis
                          dataKey="metric"
                          stroke={themeMode === 'light' ? '#71717a' : '#71717a'}
                          tick={{
                            fill: themeMode === 'light' ? '#3f3f46' : '#d4d4d8',
                            fontSize: 12,
                            fontWeight: 500,
                          }}
                          axisLine={{
                            stroke: themeMode === 'light' ? 'rgba(9,9,11,0.14)' : 'rgba(255,255,255,0.14)',
                          }}
                          tickLine={false}
                        />
                        <YAxis
                          domain={[0, 100]}
                          stroke="#71717a"
                          tick={{ fill: '#71717a', fontSize: 11 }}
                          tickFormatter={(v) => `${v}%`}
                          axisLine={false}
                          tickLine={false}
                        />
                        <Tooltip
                          cursor={{
                            fill: themeMode === 'light' ? 'rgba(9,9,11,0.04)' : 'rgba(255,255,255,0.03)',
                          }}
                          contentStyle={{
                            backgroundColor: themeMode === 'light' ? '#ffffff' : '#0b0d11',
                            border: themeMode === 'light'
                              ? '1px solid rgba(9,9,11,0.14)'
                              : '1px solid rgba(255,255,255,0.16)',
                            borderRadius: 6,
                            color: themeMode === 'light' ? '#09090b' : '#ffffff',
                            fontSize: 12,
                          }}
                          formatter={(value: number) => `${value.toFixed(2)}%`}
                        />
                        <Bar
                          dataKey="inDist"
                          name="In-distribution"
                          fill={themeMode === 'light' ? '#09090b' : '#FFFFFF'}
                          radius={[2, 2, 0, 0]}
                        />
                        <Bar
                          dataKey="holdout"
                          name="KDDTest+ holdout"
                          fill={themeMode === 'light' ? '#0284c7' : '#0EA5E9'}
                          radius={[2, 2, 0, 0]}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </SpotlightSurface>

                <SpotlightSurface className="ns-panel ns-cm-panel">
                  <ConfusionMatrixViz
                    labels={confusionMatrix.labels}
                    matrix={confusionMatrix.matrix}
                  />
                </SpotlightSurface>
              </div>
            </div>
          </section>

          {/* Competitor Comparison */}
          <section id="compare" className="ns-section ns-section-alt">
            <div className="ns-container">
              <div className="ns-section-head">
                <h2>Why teams switch to NIDS Sentinel.</h2>
                <p>
                  Hybrid rule and ML detection, clean alert provenance, and a single lightweight
                  sensor built to deploy in minutes without heavy SIEM overhead.
                </p>
              </div>

              <div className="ns-compare-wrap">
                <table className="ns-compare-table">
                  <thead>
                    <tr>
                      <th className="ns-cmp-sticky">Capability</th>
                      <th className="ns-cmp-us">NIDS Sentinel</th>
                      <th>Suricata / Snort</th>
                      <th>Zeek</th>
                      <th>Wazuh</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Rules + ML / 1D-CNN in one engine</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">Built in</span></td>
                      <td>Signatures only</td>
                      <td>Scripts / external ML</td>
                      <td>Rules + decoders</td>
                    </tr>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Rule vs ML alert provenance</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">Tagged on every alert</span></td>
                      <td>Rule alerts only</td>
                      <td>Log notices only</td>
                      <td>Rule level only</td>
                    </tr>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Benign noise suppression</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">Enabled by default</span></td>
                      <td>Manual rule tuning</td>
                      <td>Custom scripts</td>
                      <td>Manual decoder edits</td>
                    </tr>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Windows remote sensor</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">12.4 MB .exe</span></td>
                      <td>Manual setup</td>
                      <td>Unix focused</td>
                      <td>MSI agent + manager</td>
                    </tr>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Time to first live alert</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">Under 5 minutes</span></td>
                      <td>Moderate to high</td>
                      <td>Moderate to high</td>
                      <td>Multi-service cluster</td>
                    </tr>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Optional local AI helper</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">258 MB GGUF</span></td>
                      <td className="ns-dim">Not included</td>
                      <td className="ns-dim">Not included</td>
                      <td className="ns-dim">Not included</td>
                    </tr>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Cross-platform bundles</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">Win, Linux &amp; macOS</span></td>
                      <td>OS package builds</td>
                      <td>Linux / BSD primary</td>
                      <td>Agent packages</td>
                    </tr>
                    <tr>
                      <td className="ns-cmp-sticky ns-strong">Data ownership &amp; privacy</td>
                      <td className="ns-cmp-us"><span className="ns-cmp-yes">100% local, zero cloud</span></td>
                      <td>Open source, local</td>
                      <td>Open source, local</td>
                      <td>Open source, local</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          {/* Deploy */}
          <section id="deploy" className="ns-section">
            <div className="ns-container">
              <div className="ns-section-head">
                <h2>Deploy across your subnet.</h2>
                <p>
                  Start on one workstation, then add remote Windows, Linux, or macOS sensors with
                  revocable API keys and built-in authentication.
                </p>
              </div>

              <div className="ns-hairline-table-wrap">
                <table className="ns-hairline-table">
                  <thead>
                    <tr>
                      <th>Mode</th>
                      <th>Use case</th>
                      <th>Run</th>
                      <th>Security</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td className="ns-strong">Local workstation</td>
                      <td>Single PC monitoring and demos</td>
                      <td className="ns-mono ns-dim">python capstone-project/run_local.py</td>
                      <td>Loopback capture, optional login</td>
                    </tr>
                    <tr>
                      <td className="ns-strong">LAN devices</td>
                      <td>Multiple laptops on one Wi-Fi or subnet</td>
                      <td className="ns-mono ns-dim">nids-sensor.exe -&gt; &lt;LAN_IP&gt;:8005</td>
                      <td>Scoped X-Sensor-Key per host</td>
                    </tr>
                    <tr>
                      <td className="ns-strong">Self-hosted team</td>
                      <td>Windows, Linux, and macOS endpoints</td>
                      <td className="ns-mono ns-dim">OS bundles + CI workflow</td>
                      <td>HS256 RBAC JWT + webhooks</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </section>

          {/* About Us & Team */}
          <section id="about" className="ns-section ns-section-alt">
            <div className="ns-container">
              <div className="ns-about-grid">
                <div className="ns-about-lead">
                  <h2>About NIDS Sentinel.</h2>
                  <p>
                    We built NIDS Sentinel as an independent security engineering capstone to solve a
                    practical problem: modern network monitoring tools either bury small teams in
                    false-positive ML alerts or demand a full cloud SIEM before capturing a single
                    packet.
                  </p>
                  <p>
                    Our focus is fast, explainable, local-first detection. Every packet stays on
                    your hardware, every alert shows whether a deterministic rule or ML model fired
                    it, and every download is verified with SHA-256 checksums.
                  </p>
                </div>

                <dl className="ns-about-facts">
                  <div>
                    <dt>Detection stack</dt>
                    <dd>Stateful signature rules, Random Forest, Isolation Forest, and PyTorch 1D-CNN on 45 flow features.</dd>
                  </div>
                  <div>
                    <dt>Capture drivers</dt>
                    <dd>Scapy AsyncSniffer over Npcap on Windows and native libpcap on Linux and macOS.</dd>
                  </div>
                  <div>
                    <dt>Backend &amp; security</dt>
                    <dd>FastAPI, WebSockets, SQLAlchemy async, PBKDF2-SHA256 passwords, HS256 JWT, and revocable X-Sensor-Key tokens.</dd>
                  </div>
                  <div>
                    <dt>On-device assistant</dt>
                    <dd>Optional 258 MB SmolLM2-360M GGUF pack with local ChromaDB guide lookup. Zero data leaves your machine.</dd>
                  </div>
                </dl>
              </div>

              <div className="ns-team-block">
                <h3>The team</h3>
                <div className="ns-team-grid">
                  {TEAM_MEMBERS.map((member) => (
                    <SpotlightSurface key={member.name} as="article" className="ns-team-card">
                      <div className="ns-team-head">
                        <span className="ns-team-avatar ns-mono" aria-hidden="true">
                          {member.initials}
                        </span>
                        <div>
                          <h4>{member.name}</h4>
                          <p className="ns-team-role">{member.role}</p>
                        </div>
                      </div>
                      <p className="ns-team-focus">{member.focus}</p>
                    </SpotlightSurface>
                  ))}
                </div>
              </div>
            </div>
          </section>

          {/* Final CTA */}
          <section className="ns-final-cta">
            <div className="ns-container ns-final-inner">
              <h2>Run it on your own network.</h2>
              <div className="ns-hero-cta">
                <motion.a
                  whileTap={{ scale: 0.98 }}
                  href="https://github.com/Mayankpatil63/Capstone-NIDS-/releases/download/v1.0.0/NIDS-Sentinel-Setup.exe"
                  className="ns-btn ns-btn-primary"
                >
                  <Download size={16} />
                  Download app
                </motion.a>
                <motion.button
                  whileTap={{ scale: 0.98 }}
                  type="button"
                  className="ns-btn ns-btn-secondary"
                  onClick={() => onOpenAuth('register')}
                >
                  Create account
                </motion.button>
              </div>
            </div>
          </section>
        </main>

        <footer className="ns-footer">
          <div className="ns-container ns-footer-inner">
            <BrandMark size={22} />
            <div className="ns-footer-links">
              <a href="#downloads">Downloads</a>
              <a href="#download-ai-pack">AI Helper Pack</a>
              <a
                href="https://github.com/Mayankpatil63/Capstone-NIDS-/releases/download/v1.0.0/SHA256SUMS.txt"
                target="_blank"
                rel="noreferrer"
              >
                Checksums
              </a>
              <a href="#accuracy">Benchmarks</a>
              <a href="#compare">Compare</a>
              <a href="#deploy">Deploy</a>
              <a href="#about">About</a>
              <a href={getPostureReportUrl()} target="_blank" rel="noreferrer">Posture Report</a>
              <button type="button" onClick={() => onOpenAuth('login')}>Sign in</button>
            </div>
          </div>
        </footer>
      </div>
    </MotionConfig>
  );
}
