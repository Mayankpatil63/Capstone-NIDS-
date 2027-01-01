import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';

interface ConfusionMatrixVizProps {
  labels: string[];
  matrix: number[][];
}

export function ConfusionMatrixViz({ labels, matrix }: ConfusionMatrixVizProps) {
  const [hovered, setHovered] = useState<{ r: number; c: number } | null>(null);

  const stats = useMemo(() => {
    const rowTotals = matrix.map((row) => row.reduce((a, b) => a + b, 0));
    const maxVal = Math.max(1, ...matrix.flat());
    const grandTotal = rowTotals.reduce((a, b) => a + b, 0);
    return { rowTotals, maxVal, grandTotal };
  }, [matrix]);

  const activeCell = hovered
    ? {
        actual: labels[hovered.r],
        predicted: labels[hovered.c],
        count: matrix[hovered.r]?.[hovered.c] ?? 0,
        rowTotal: stats.rowTotals[hovered.r] ?? 1,
        isDiag: hovered.r === hovered.c,
      }
    : null;

  return (
    <div className="ns-cm-wrap">
      <div className="ns-cm-header">
        <div>
          <h3>Confusion matrix (in-distribution test)</h3>
          <p className="ns-cm-sub">
            {stats.grandTotal.toLocaleString('en-US')} labeled flows evaluated across 5 classes
          </p>
        </div>
        <div className="ns-cm-readout ns-tabular" aria-live="polite">
          {activeCell ? (
            <>
              <span className="ns-dim">
                {activeCell.actual} → {activeCell.predicted}:
              </span>{' '}
              <strong className={activeCell.isDiag ? 'ns-sky' : 'ns-rose'}>
                {activeCell.count.toLocaleString('en-US')}
              </strong>{' '}
              <span className="ns-dim">
                ({((activeCell.count / activeCell.rowTotal) * 100).toFixed(2)}%)
              </span>
            </>
          ) : (
            <span className="ns-dim">Hover a cell to inspect exact count</span>
          )}
        </div>
      </div>

      <div className="ns-cm-scroll">
        <div className="ns-cm-grid" role="table" aria-label="Model confusion matrix">
          <div className="ns-cm-corner">Actual \ Pred</div>
          {labels.map((lbl) => (
            <div key={`col-${lbl}`} className="ns-cm-axis">
              {lbl}
            </div>
          ))}

          {matrix.map((row, r) => (
            <div key={`row-${labels[r]}`} className="ns-cm-row-contents">
              <div className="ns-cm-axis ns-cm-row-axis">{labels[r]}</div>
              {row.map((val, c) => {
                const isDiag = r === c;
                const intensity =
                  val === 0
                    ? 0
                    : Math.max(0.18, Math.log10(val + 1) / Math.log10(stats.maxVal + 1));
                const bg =
                  val === 0
                    ? 'var(--ns-cm-zero, rgba(148,163,184,0.03))'
                    : isDiag
                      ? `rgba(14, 165, 233, ${(intensity * 0.65).toFixed(3)})`
                      : `rgba(239, 68, 68, ${(Math.max(0.24, intensity * 0.72)).toFixed(3)})`;
                const textColor =
                  val === 0 ? 'var(--ns-dim)' : isDiag && intensity > 0.7 ? '#04101d' : 'var(--ns-cm-fg, #F8FAFC)';
                const isHot = hovered?.r === r && hovered?.c === c;

                return (
                  <motion.button
                    key={`${r}-${c}`}
                    type="button"
                    className={`ns-cm-cell ns-tabular ${isHot ? 'is-hot' : ''}`}
                    style={{ backgroundColor: bg, color: textColor }}
                    onMouseEnter={() => setHovered({ r, c })}
                    onMouseLeave={() => setHovered(null)}
                    onFocus={() => setHovered({ r, c })}
                    onBlur={() => setHovered(null)}
                    whileHover={{ scale: 1.05 }}
                    transition={{ duration: 0.14 }}
                    aria-label={`Actual ${labels[r]}, predicted ${labels[c]}: ${val}`}
                  >
                    {val.toLocaleString('en-US')}
                  </motion.button>
                );
              })}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
