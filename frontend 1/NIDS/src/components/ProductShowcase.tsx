import { useMemo, useRef, useState } from 'react';
import {
  AnimatePresence,
  motion,
  useScroll,
  useTransform,
} from 'framer-motion';
import { Check, ShieldAlert } from 'lucide-react';
import { BrandMark } from './BrandMark';
import type { LiveHealth, LiveMetrics } from '../lib/saasApi';

interface ProductShowcaseProps {
  health: LiveHealth | null;
  metrics: LiveMetrics;
  metricsLive: boolean;
}

type PreviewTab = 'alerts' | 'models' | 'sensors';

interface DemoRow {
  id: string;
  time: string;
  source: string;
  dest: string;
  proto: string;
  title: string;
  kind: 'rule_confirmed' | 'ml_suspicion';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  mitre: string;
  confidence: string;
  action: string;
}

const DEMO_ROWS: DemoRow[] = [
  {
    id: 'r1',
    time: '14:22:08',
    source: '192.168.1.44',
    dest: '192.168.1.104:443',
    proto: 'TCP',
    title: 'SQL Injection Probe',
    kind: 'rule_confirmed',
    severity: 'CRITICAL',
    mitre: 'T1190 · Initial Access',
    confidence: '1.00',
    action: 'Matched signature rule; recommended host isolation.',
  },
  {
    id: 'r2',
    time: '14:22:07',
    source: '8.8.8.8',
    dest: '192.168.1.104:53',
    proto: 'UDP',
    title: 'Public DNS response',
    kind: 'ml_suspicion',
    severity: 'MEDIUM',
    mitre: 'No rule matched',
    confidence: '0.64',
    action: 'Suppressed by benign DNS infrastructure filter.',
  },
  {
    id: 'r3',
    time: '14:22:04',
    source: '10.0.0.19',
    dest: '192.168.1.104:22',
    proto: 'TCP',
    title: 'SYN Flood Burst',
    kind: 'rule_confirmed',
    severity: 'HIGH',
    mitre: 'T1498 · Impact',
    confidence: '0.96',
    action: 'Exceeded stateful SYN count inside 10s window.',
  },
  {
    id: 'r4',
    time: '14:22:02',
    source: '1.1.1.1',
    dest: '192.168.1.104:443',
    proto: 'TCP',
    title: 'HTTPS keep-alive',
    kind: 'ml_suspicion',
    severity: 'LOW',
    mitre: 'No rule matched',
    confidence: '0.58',
    action: 'Below 0.88 live ML-only alert threshold.',
  },
  {
    id: 'r5',
    time: '14:21:58',
    source: '192.168.1.73',
    dest: '192.168.1.104:1–1024',
    proto: 'TCP',
    title: 'Vertical Port Scan',
    kind: 'rule_confirmed',
    severity: 'HIGH',
    mitre: 'T1046 · Discovery',
    confidence: '0.94',
    action: 'Distinct destination ports exceeded rule limit.',
  },
];

const SPRING = { type: 'spring' as const, stiffness: 380, damping: 36, mass: 0.85 };

export function ProductShowcase({ health, metrics, metricsLive }: ProductShowcaseProps) {
  const frameRef = useRef<HTMLDivElement>(null);
  const [tab, setTab] = useState<PreviewTab>('alerts');
  const [confirmedOnly, setConfirmedOnly] = useState(true);
  const [selectedId, setSelectedId] = useState('r1');

  const { scrollYProgress } = useScroll({
    target: frameRef,
    offset: ['start end', 'center center'],
  });
  const rotateX = useTransform(scrollYProgress, [0, 1], [7, 0]);
  const scale = useTransform(scrollYProgress, [0, 1], [0.96, 1]);
  const y = useTransform(scrollYProgress, [0, 1], [28, 0]);

  const rows = useMemo(
    () => (confirmedOnly ? DEMO_ROWS.filter((r) => r.kind === 'rule_confirmed') : DEMO_ROWS),
    [confirmedOnly],
  );

  const selected = rows.find((r) => r.id === selectedId) ?? rows[0];

  return (
    <div ref={frameRef} className="ps-perspective">
      <motion.div className="ps-window" style={{ rotateX, scale, y }}>
        {/* Window chrome */}
        <div className="ps-chrome">
          <div className="ps-chrome-brand">
            <BrandMark size={18} withWordmark={false} />
            <span>NIDS Sentinel — Sample preview</span>
          </div>

          <div className="ps-tabs" role="tablist" aria-label="Product preview views">
            {(
              [
                ['alerts', 'Alerts'],
                ['models', 'Models'],
                ['sensors', 'Sensors'],
              ] as const
            ).map(([id, label]) => {
              const active = tab === id;
              return (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setTab(id)}
                  className={`ps-tab ${active ? 'is-active' : ''}`}
                >
                  {active ? (
                    <motion.span layoutId="ps-tab-bg" className="ps-tab-bg" transition={SPRING} />
                  ) : null}
                  <span>{label}</span>
                </button>
              );
            })}
          </div>

          <span className="ps-mode-note ns-mono">
            {health ? `API :8005 (${health.mode.toUpperCase()})` : 'DEMO PREVIEW'}
          </span>
        </div>

        {/* Body */}
        <AnimatePresence mode="wait">
          {tab === 'alerts' ? (
            <motion.div
              key="alerts"
              className="ps-body-alerts"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18 }}
            >
              <div className="ps-list-col">
                <div className="ps-toolbar">
                  <span className="ps-toolbar-count ns-tabular">
                    {rows.length} {rows.length === 1 ? 'event' : 'events'} shown
                  </span>
                  <button
                    type="button"
                    onClick={() => setConfirmedOnly((v) => !v)}
                    className={`ps-toggle ${confirmedOnly ? 'is-on' : ''}`}
                    aria-pressed={confirmedOnly}
                  >
                    <Check size={12} />
                    Rule-confirmed only
                  </button>
                </div>

                <div className="ps-rows">
                  {rows.map((row) => {
                    const active = selected?.id === row.id;
                    return (
                      <button
                        key={row.id}
                        type="button"
                        onClick={() => setSelectedId(row.id)}
                        className={`ps-row ${active ? 'is-selected' : ''}`}
                      >
                        <div className="ps-row-top">
                          <span className="ps-row-title">{row.title}</span>
                          <span
                            className={`ps-tag ${
                              row.kind === 'rule_confirmed'
                                ? row.severity === 'CRITICAL'
                                  ? 'is-crit'
                                  : 'is-rule'
                                : 'is-ml'
                            }`}
                          >
                            {row.kind === 'rule_confirmed' ? 'RULE' : 'ML'}
                          </span>
                        </div>
                        <div className="ps-row-sub ns-mono ns-tabular">
                          <span>{row.source}</span>
                          <span>→</span>
                          <span>{row.dest}</span>
                          <span className="ps-row-time">{row.time}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {selected ? (
                <aside className="ps-detail-col" aria-live="polite">
                  <div className="ps-detail-head">
                    <ShieldAlert size={15} />
                    <strong>{selected.title}</strong>
                  </div>
                  <dl className="ps-detail-meta">
                    <div>
                      <dt>Provenance</dt>
                      <dd>{selected.kind === 'rule_confirmed' ? 'Rule-confirmed' : 'ML suspicion'}</dd>
                    </div>
                    <div>
                      <dt>Severity</dt>
                      <dd>{selected.severity}</dd>
                    </div>
                    <div>
                      <dt>Protocol</dt>
                      <dd className="ns-mono">{selected.proto}</dd>
                    </div>
                    <div>
                      <dt>Confidence</dt>
                      <dd className="ns-mono ns-tabular">{selected.confidence}</dd>
                    </div>
                    <div>
                      <dt>MITRE ATT&amp;CK</dt>
                      <dd>{selected.mitre}</dd>
                    </div>
                  </dl>
                  <p className="ps-detail-note">{selected.action}</p>
                </aside>
              ) : null}
            </motion.div>
          ) : tab === 'models' ? (
            <motion.div
              key="models"
              className="ps-body-models"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18 }}
            >
              <div className="ps-model-grid">
                <div>
                  <span className="ps-metric-label">In-distribution binary</span>
                  <strong className="ns-tabular">
                    {(metrics.binary_accuracy * 100).toFixed(2)}%
                  </strong>
                  <p>22,676 matched test flows · FPR {(metrics.false_positive_rate * 100).toFixed(2)}%</p>
                </div>
                <div>
                  <span className="ps-metric-label">Holdout 1D-CNN (KDDTest+)</span>
                  <strong className="ns-tabular">
                    {(metrics.holdout_cnn_accuracy * 100).toFixed(2)}%
                  </strong>
                  <p>22,544 unseen flows · F1 {(metrics.holdout_cnn_f1 * 100).toFixed(2)}%</p>
                </div>
                <div>
                  <span className="ps-metric-label">Holdout ROC-AUC</span>
                  <strong className="ns-tabular">
                    {metrics.holdout_cnn_auc.toFixed(4)}
                  </strong>
                  <p>Holdout FPR {(metrics.holdout_false_positive_rate * 100).toFixed(2)}%</p>
                </div>
              </div>
              <p className="ps-model-foot ns-mono">
                Source: {metricsLive ? 'live GET /api/metrics' : 'saved backend/ml/artifacts/model_metrics.json'} ·{' '}
                {metrics.dataset_source}
              </p>
            </motion.div>
          ) : (
            <motion.div
              key="sensors"
              className="ps-body-sensors"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18 }}
            >
              <table className="ns-table ns-table-compact">
                <thead>
                  <tr>
                    <th>Platform</th>
                    <th>Package</th>
                    <th>Capture Driver</th>
                    <th>Auth</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td className="ns-strong">Windows 10/11</td>
                    <td className="ns-mono">nids-sensor.exe (12.4 MB)</td>
                    <td>Npcap (WinPcap compatible)</td>
                    <td>Scoped X-Sensor-Key</td>
                  </tr>
                  <tr>
                    <td className="ns-strong">Linux (x86_64)</td>
                    <td className="ns-mono">nids-sensor-linux.tar.gz</td>
                    <td>libpcap + sudo / setcap</td>
                    <td>Scoped X-Sensor-Key</td>
                  </tr>
                  <tr>
                    <td className="ns-strong">macOS (arm64 / x64)</td>
                    <td className="ns-mono">nids-sensor-macos.tar.gz</td>
                    <td>Built-in libpcap + sudo</td>
                    <td>Scoped X-Sensor-Key</td>
                  </tr>
                </tbody>
              </table>
              <p className="ps-model-foot">
                Install drivers once on each monitored endpoint, generate a revocable key in the
                dashboard, and forward events to port 8005.
              </p>
            </motion.div>
          )}
        </AnimatePresence>
      </motion.div>
    </div>
  );
}
