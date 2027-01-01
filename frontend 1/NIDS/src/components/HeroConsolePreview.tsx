import React, { useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion, useScroll, useTransform } from 'framer-motion';
import { BrandMark } from './BrandMark';
import type { LiveHealth, LiveMetrics } from '../lib/saasApi';

interface HeroConsolePreviewProps {
  metrics: LiveMetrics;
  health: LiveHealth | null;
}

interface PreviewAlert {
  id: string;
  time: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  provenance: 'rule_confirmed' | 'ml_suspicion';
  title: string;
  src: string;
  dst: string;
  mitre: string;
  detail: string;
  action: string;
}

const PREVIEW_ALERTS: PreviewAlert[] = [
  {
    id: 'a1',
    time: '14:22:08',
    severity: 'Critical',
    provenance: 'rule_confirmed',
    title: 'SQL injection payload',
    src: '192.168.1.44',
    dst: '192.168.1.104:443',
    mitre: 'T1190 · Initial Access',
    detail: 'Matched deterministic UNION/OR signature in HTTP request buffer inside 10s flow window.',
    action: 'Block source IP and inspect target web endpoint logs.',
  },
  {
    id: 'a2',
    time: '14:22:04',
    severity: 'High',
    provenance: 'rule_confirmed',
    title: 'SYN flood burst',
    src: '10.0.0.19',
    dst: '192.168.1.104:22',
    mitre: 'T1498 · Impact',
    detail: 'Half-open TCP SYN count crossed stateful rule threshold within 10 seconds.',
    action: 'Rate-limit ingress on port 22 or isolate source host.',
  },
  {
    id: 'a3',
    time: '14:22:02',
    severity: 'Medium',
    provenance: 'ml_suspicion',
    title: 'Public DNS response',
    src: '8.8.8.8',
    dst: '192.168.1.104:53',
    mitre: 'Model guess (0.64)',
    detail: 'Low-confidence ML flag on known public DNS resolver. Suppressed by default in live mode.',
    action: 'No action required. Filtered by benign infrastructure policy.',
  },
  {
    id: 'a4',
    time: '14:21:58',
    severity: 'High',
    provenance: 'rule_confirmed',
    title: 'Vertical port scan',
    src: '192.168.1.73',
    dst: '192.168.1.104:1–1024',
    mitre: 'T1046 · Discovery',
    detail: 'Single source probed distinct destination ports above configured scan limit.',
    action: 'Verify whether host is running an authorized scanner.',
  },
  {
    id: 'a5',
    time: '14:21:53',
    severity: 'Low',
    provenance: 'ml_suspicion',
    title: 'HTTPS keep-alive flow',
    src: '1.1.1.1',
    dst: '192.168.1.104:443',
    mitre: 'Model guess (0.58)',
    detail: 'Below the 0.88 ML-only confidence threshold and on a known resolver prefix.',
    action: 'Automatically muted to prevent alert fatigue.',
  },
];

const SPRING = { type: 'spring' as const, stiffness: 380, damping: 38, mass: 0.9 };

export function HeroConsolePreview({ metrics, health }: HeroConsolePreviewProps) {
  const stageRef = useRef<HTMLDivElement>(null);
  const [filter, setFilter] = useState<'all' | 'confirmed'>('confirmed');
  const [selectedId, setSelectedId] = useState<string>('a1');

  const { scrollYProgress } = useScroll({
    target: stageRef,
    offset: ['start end', 'center center'],
  });
  const rotateX = useTransform(scrollYProgress, [0, 1], [10, 0]);
  const scale = useTransform(scrollYProgress, [0, 1], [0.95, 1]);
  const y = useTransform(scrollYProgress, [0, 1], [28, 0]);

  const rows = useMemo(
    () =>
      filter === 'confirmed'
        ? PREVIEW_ALERTS.filter((a) => a.provenance === 'rule_confirmed')
        : PREVIEW_ALERTS,
    [filter],
  );

  const selected = rows.find((r) => r.id === selectedId) ?? rows[0] ?? PREVIEW_ALERTS[0];

  const onListKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const idx = Math.max(0, rows.findIndex((r) => r.id === selected.id));
    const next = rows[(idx + (e.key === 'ArrowDown' ? 1 : rows.length - 1)) % rows.length];
    if (next) setSelectedId(next.id);
  };

  const onShowcaseMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    const rect = el.getBoundingClientRect();
    el.style.setProperty('--mx', `${(e.clientX - rect.left).toFixed(1)}px`);
    el.style.setProperty('--my', `${(e.clientY - rect.top).toFixed(1)}px`);
  };

  const onShowcaseLeave = (e: React.PointerEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    el.style.removeProperty('--mx');
    el.style.removeProperty('--my');
  };

  return (
    <div ref={stageRef} className="ns-showcase-perspective">
      <motion.div
        className="ns-window ns-spotlight"
        style={{ rotateX, scale, y, transformOrigin: '50% 0%' }}
        onPointerMove={onShowcaseMove}
        onPointerLeave={onShowcaseLeave}
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.65, delay: 0.12, ease: [0.16, 1, 0.3, 1] }}
      >
        {/* Minimal product bar */}
        <div className="ns-window-bar">
          <div className="ns-window-brand">
            <span className="ns-win-dots" aria-hidden="true">
              <i />
              <i />
              <i />
            </span>
            <BrandMark size={17} withWordmark={false} />
            <span>Alert Inbox</span>
            <span className="ns-window-divider">/</span>
            <span className="ns-dim">Sample preview</span>
          </div>

          <div className="ns-win-tabs" role="tablist" aria-label="Filter preview alerts">
            {([
              { id: 'confirmed', label: 'Confirmed (3)' },
              { id: 'all', label: 'All events (5)' },
            ] as const).map((tab) => {
              const active = filter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setFilter(tab.id)}
                  className={`ns-win-tab ${active ? 'is-active' : ''}`}
                >
                  {active ? (
                    <motion.span
                      layoutId="preview-filter-pill"
                      className="ns-win-tab-bg"
                      transition={SPRING}
                    />
                  ) : null}
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Two-pane interactive triage layout */}
        <div className="ns-window-grid">
          <div
            className="ns-win-list"
            role="listbox"
            tabIndex={0}
            onKeyDown={onListKey}
            aria-label="Sample alerts. Use up and down arrows to inspect rows."
          >
            <AnimatePresence initial={false}>
              {rows.map((row) => {
                const active = selected.id === row.id;
                return (
                  <motion.button
                    key={row.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    layout
                    initial={{ opacity: 0, y: 4 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -4 }}
                    transition={{ duration: 0.16 }}
                    onClick={() => setSelectedId(row.id)}
                    className={`ns-win-row ${active ? 'is-selected' : ''}`}
                  >
                    <div className="ns-win-row-top">
                      <span className={`ns-sev-text is-${row.severity.toLowerCase()}`}>
                        {row.severity}
                      </span>
                      <span className="ns-mono ns-dim ns-tabular">{row.time}</span>
                    </div>
                    <strong className="ns-win-row-title">{row.title}</strong>
                    <span className="ns-mono ns-win-row-flow ns-tabular">
                      {row.src} → {row.dst}
                    </span>
                  </motion.button>
                );
              })}
            </AnimatePresence>
          </div>

          <div className="ns-win-detail">
            <AnimatePresence mode="wait">
              <motion.div
                key={selected.id}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16 }}
                className="ns-win-detail-inner"
              >
                <div className="ns-detail-meta">
                  <span
                    className={`ns-prov-chip ${
                      selected.provenance === 'rule_confirmed' ? 'is-sky' : 'is-muted'
                    }`}
                  >
                    {selected.provenance === 'rule_confirmed'
                      ? 'Rule confirmed'
                      : 'ML suspicion'}
                  </span>
                  <span className="ns-mono ns-dim">{selected.mitre}</span>
                </div>

                <h3>{selected.title}</h3>
                <p className="ns-detail-flow ns-mono ns-tabular">
                  {selected.src} → {selected.dst}
                </p>

                <dl className="ns-detail-dl">
                  <div>
                    <dt>Why it triggered</dt>
                    <dd>{selected.detail}</dd>
                  </div>
                  <div>
                    <dt>Next step</dt>
                    <dd>{selected.action}</dd>
                  </div>
                </dl>
              </motion.div>
            </AnimatePresence>
          </div>
        </div>

        {/* Quiet status footer */}
        <div className="ns-window-foot ns-tabular">
          <span className="ns-window-hint">Use ↑↓ keys to browse alerts</span>
          <span>
            Engine:{' '}
            <strong>
              {health ? `Connected (${health.mode})` : 'Local ready'}
            </strong>
          </span>
          <span>
            In-dist acc: <strong>{(metrics.binary_accuracy * 100).toFixed(2)}%</strong>
          </span>
          <span>
            FPR: <strong>{(metrics.false_positive_rate * 100).toFixed(2)}%</strong>
          </span>
        </div>
      </motion.div>
    </div>
  );
}
