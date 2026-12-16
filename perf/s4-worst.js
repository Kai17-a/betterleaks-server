// S4: the worst body a sender can make, distinct tokens on one line filling
// the 1 MiB body limit: once alone, then CONCURRENT (default 4) at the same time. run.sh
// reads the server's peak memory afterwards.
import { fullBody, scan, summary, summaryTrendStats, tokens, tracked } from './lib.js';

const n = parseInt(__ENV.CONCURRENT || '4', 10);
const payloads = [];
for (let i = 0; i < n; i++) payloads.push(fullBody(tokens, undefined, i + 1));

export const options = {
  summaryTrendStats,
  scenarios: {
    single: {
      executor: 'per-vu-iterations', vus: 1, iterations: 1, maxDuration: '2m',
      tags: { phase: 'single' },
    },
    concurrent: {
      executor: 'per-vu-iterations', vus: n, iterations: 1, maxDuration: '5m',
      startTime: __ENV.GAP || '40s', tags: { phase: `concurrent${n}` },
    },
  },
  thresholds: Object.assign(tracked(['phase:single', `phase:concurrent${n}`]), {
    // Each must finish within the server's 30 s scan timeout.
    failed: ['rate==0'],
    rejected: ['rate==0'],
  }),
};

export default function () {
  scan(payloads[(__VU - 1) % n]);
}

export function handleSummary(data) {
  return summary('s4-worst', data);
}
