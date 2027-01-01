import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import { SpotlightSurface } from './SpotlightSurface';

interface SimEvent {
  id: string;
  label: string;
  kind: 'rule' | 'ml';
  score: number;
}

// Clearly labeled sample capture set demonstrating how NIDS_ML_ONLY_MIN_CONFIDENCE cuts noise
const SAMPLE_EVENTS: SimEvent[] = [
  { id: 'e1', label: 'SQLi payload', kind: 'rule', score: 0.99 },
  { id: 'e2', label: 'SYN flood burst', kind: 'rule', score: 0.97 },
  { id: 'e3', label: 'Vertical port scan', kind: 'rule', score: 0.95 },
  { id: 'e4', label: 'SSH brute force', kind: 'rule', score: 0.94 },
  { id: 'e5', label: 'Anomalous outbound beacon', kind: 'ml', score: 0.92 },
  { id: 'e6', label: 'Unusual TLS burst', kind: 'ml', score: 0.89 },
  { id: 'e7', label: 'CDN HTTPS retry', kind: 'ml', score: 0.84 },
  { id: 'e8', label: 'Public DNS response', kind: 'ml', score: 0.79 },
  { id: 'e9', label: 'NTP clock sync', kind: 'ml', score: 0.74 },
  { id: 'e10', label: 'Browser preconnect', kind: 'ml', score: 0.69 },
  { id: 'e11', label: 'Keep-alive ACK', kind: 'ml', score: 0.65 },
  { id: 'e12', label: 'Update polling', kind: 'ml', score: 0.61 },
  { id: 'e13', label: 'mDNS LAN discovery', kind: 'ml', score: 0.56 },
  { id: 'e14', label: 'ARP cache refresh', kind: 'ml', score: 0.52 },
];

export function ThresholdPlayground() {
  const [floor, setFloor] = useState(0.88);

  const summary = useMemo(() => {
    const kept = SAMPLE_EVENTS.filter((ev) => ev.kind === 'rule' || ev.score >= floor);
    const rules = kept.filter((ev) => ev.kind === 'rule').length;
    const ml = kept.filter((ev) => ev.kind === 'ml').length;
    const muted = SAMPLE_EVENTS.length - kept.length;
    return { kept, rules, ml, muted };
  }, [floor]);

  return (
    <SpotlightSurface className="ns-threshold-lab">
      <div className="ns-lab-top">
        <div>
          <h3>Test the ML confidence floor</h3>
          <p>
            Sample stream of 14 events. Drag the slider to see how{' '}
            <code>NIDS_ML_ONLY_MIN_CONFIDENCE</code> filters model guesses without muting rule
            hits.
          </p>
        </div>

        <div className="ns-lab-control">
          <div className="ns-lab-label-row">
            <label htmlFor="ml-floor-slider">Threshold</label>
            <span className="ns-mono ns-tabular ns-lab-value">{floor.toFixed(2)}</span>
          </div>
          <input
            id="ml-floor-slider"
            type="range"
            min={0.5}
            max={0.96}
            step={0.02}
            value={floor}
            onChange={(e) => setFloor(Number(e.target.value))}
            className="ns-range"
          />
          <div className="ns-lab-counts ns-tabular">
            <span>
              <strong>{summary.rules}/4</strong> rules kept
            </span>
            <span>
              <strong>{summary.ml}</strong> ML flagged
            </span>
            <span className="ns-sky">
              <strong>{summary.muted}</strong> muted
            </span>
          </div>
        </div>
      </div>

      <div className="ns-lab-grid" aria-live="polite">
        {SAMPLE_EVENTS.map((ev) => {
          const active = ev.kind === 'rule' || ev.score >= floor;
          return (
            <motion.div
              key={ev.id}
              animate={{ opacity: active ? 1 : 0.28, scale: active ? 1 : 0.98 }}
              transition={{ duration: 0.18 }}
              className={`ns-lab-chip ${
                ev.kind === 'rule' ? 'is-rule' : active ? 'is-ml' : 'is-muted'
              }`}
            >
              <span className="ns-lab-chip-name">{ev.label}</span>
              <span className="ns-mono ns-tabular ns-lab-chip-score">
                {ev.kind === 'rule' ? 'RULE' : ev.score.toFixed(2)}
              </span>
            </motion.div>
          );
        })}
      </div>
    </SpotlightSurface>
  );
}
