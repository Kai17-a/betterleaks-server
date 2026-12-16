// S1: latency of a 4 KiB prompt sent one at a time.
import { body, KiB, prompt, scan, summary, summaryTrendStats, TARGET, tracked } from './lib.js';

const payload = body(prompt(4 * KiB));

// The p95 goal: 10 ms for secrets only, 300 ms with personal data.
const goal = TARGET === 'pii' ? 300 : 10;

export const options = {
  summaryTrendStats,
  scenarios: {
    warmup: { executor: 'shared-iterations', vus: 1, iterations: 20, tags: { phase: 'warmup' } },
    baseline: {
      executor: 'constant-vus', vus: 1, duration: __ENV.DURATION || '30s',
      startTime: '10s', tags: { phase: 'baseline' },
    },
  },
  thresholds: Object.assign(tracked(['phase:baseline']), {
    'http_req_duration{phase:baseline}': ['max>=0', `p(95)<${goal}`],
    'failed{phase:baseline}': ['rate==0'],
    'rejected{phase:baseline}': ['rate==0'],
  }),
};

export default function () {
  scan(payload);
}

export function handleSummary(data) {
  return summary('s1-baseline', data);
}
