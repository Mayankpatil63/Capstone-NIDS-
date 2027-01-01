import { motion } from 'framer-motion';

const DEFAULT_REASONS = [
  {
    label: 'In-distribution accuracy',
    value: '99.9',
    suffix: '%',
    description: 'measured on 22,676 matched NSL-KDD test flows',
  },
  {
    label: 'Holdout precision',
    value: '96.8',
    suffix: '%',
    description: 'across 22,544 unseen external KDDTest+ records',
  },
  {
    label: '1D-CNN holdout accuracy',
    value: '81.2',
    suffix: '%',
    description: 'with 0.9573 ROC-AUC on shifted attack traffic',
  },
];

const EASE = [0.16, 1, 0.3, 1];

export default function ReasonsToSwitch({
  heading = 'Why switch to NIDS Sentinel?',
  reasons = DEFAULT_REASONS,
}) {
  return (
    <section className="reasons" aria-labelledby="why-switch-heading">
      <div className="container">
        <motion.h2
          id="why-switch-heading"
          initial={{ opacity: 0, y: 12 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, amount: 'some' }}
          transition={{ duration: 0.45, ease: EASE }}
        >
          {heading}
        </motion.h2>
        <div className="statistics">
          {reasons.map((reason, idx) => (
            <motion.div
              className="statistic"
              key={reason.label}
              initial={{ opacity: 0, y: 18 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true, amount: 'some' }}
              transition={{ duration: 0.5, delay: idx * 0.08, ease: EASE }}
            >
              <span className="label">{reason.label}</span>
              <div className="stat-value">
                <div className="number-wrapper">
                  <span className="number">{reason.value}</span>
                  <span className="percent">{reason.suffix ?? '%'}</span>
                </div>
              </div>
              <div className="description">
                <p>{reason.description}</p>
              </div>
            </motion.div>
          ))}
        </div>
      </div>
    </section>
  );
}
