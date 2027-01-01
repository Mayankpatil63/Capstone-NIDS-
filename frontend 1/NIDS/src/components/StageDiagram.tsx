import { motion } from 'framer-motion';

interface StageDiagramProps {
  activeId: string;
}

const NODES = [
  { id: 'capture', label: 'NIC', x: 38 },
  { id: 'window', label: '10s', x: 138 },
  { id: 'score', label: 'Rules+ML', x: 238 },
  { id: 'triage', label: 'Alert', x: 338 },
];

export function StageDiagram({ activeId }: StageDiagramProps) {
  const activeIdx = Math.max(
    0,
    NODES.findIndex((n) => n.id === activeId),
  );

  return (
    <div className="ns-diagram-wrap" aria-hidden="true">
      <svg viewBox="0 0 376 68" className="ns-diagram-svg">
        {/* Base connector rail */}
        <line
          x1="38"
          y1="26"
          x2="338"
          y2="26"
          style={{ stroke: 'var(--ns-line-strong, rgba(255,255,255,0.14))' }}
          strokeWidth="1.5"
        />
        {/* Active animated progress segment */}
        <motion.line
          x1="38"
          y1="26"
          x2="338"
          y2="26"
          style={{ stroke: 'var(--ns-signal-hi, #38BDF8)' }}
          strokeWidth="1.5"
          initial={false}
          animate={{ pathLength: activeIdx / (NODES.length - 1) }}
          transition={{ type: 'spring', stiffness: 280, damping: 32 }}
        />

        {NODES.map((node, i) => {
          const isCurrent = i === activeIdx;
          const isDone = i <= activeIdx;
          return (
            <g key={node.id}>
              <motion.rect
                x={node.x - 10}
                y="16"
                width="20"
                height="20"
                rx="4"
                initial={false}
                animate={{
                  scale: isCurrent ? 1.12 : 1,
                }}
                transition={{ type: 'spring', stiffness: 360, damping: 30 }}
                style={{
                  transformOrigin: `${node.x}px 26px`,
                  fill: isCurrent
                    ? 'var(--ns-signal-hi, #38BDF8)'
                    : isDone
                      ? 'var(--ns-ink, #FFFFFF)'
                      : 'var(--ns-surface, #0b0d11)',
                  stroke: isDone
                    ? 'var(--ns-signal-hi, #38BDF8)'
                    : 'var(--ns-line-strong, rgba(255,255,255,0.2))',
                }}
                strokeWidth="1"
              />
              <text
                x={node.x}
                y="56"
                textAnchor="middle"
                style={{ fill: isCurrent ? 'var(--ns-ink, #FFFFFF)' : 'var(--ns-dim, #71717a)' }}
                fontSize="11"
                fontFamily="IBM Plex Mono, monospace"
                fontWeight={isCurrent ? '600' : '400'}
              >
                {node.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
