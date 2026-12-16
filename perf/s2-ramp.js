// S2: throughput as concurrency doubles from 1 to 64. Each level runs for
// STEP and is reported on its own row.
import { body, KiB, prompt, scan, summary, summaryTrendStats, tracked } from './lib.js';

const payload = body(prompt(4 * KiB));
const levels = [1, 2, 4, 8, 16, 32, 64];
const step = parseInt(__ENV.STEP_SECONDS || '20', 10);

const scenarios = {};
levels.forEach((vus, i) => {
  scenarios[`vus${vus}`] = {
    executor: 'constant-vus', vus, duration: `${step}s`,
    // A short gap lets the queue drain between levels.
    startTime: `${i * (step + 5)}s`, gracefulStop: '30s',
    tags: { level: `vus${String(vus).padStart(2, '0')}` },
  };
});

export const options = {
  summaryTrendStats,
  scenarios,
  thresholds: tracked(levels.map((v) => `level:vus${String(v).padStart(2, '0')}`)),
};

export default function () {
  scan(payload);
}

export function handleSummary(data) {
  return summary('s2-ramp', data);
}
