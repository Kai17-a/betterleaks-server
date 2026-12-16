// S5: far more requests than the server takes, then a light load to see that
// it recovers. Expect 503 during the overload and none afterwards.
import { body, KiB, prompt, scan, summary, summaryTrendStats, tracked } from './lib.js';

const medium = body(prompt(parseInt(__ENV.BODY_KIB || '256', 10) * KiB));
const small = body(prompt(4 * KiB));

export const options = {
  summaryTrendStats,
  scenarios: {
    overload: {
      executor: 'constant-arrival-rate', rate: parseInt(__ENV.RATE || '200', 10), timeUnit: '1s',
      duration: '20s', preAllocatedVUs: 200, maxVUs: 2000, exec: 'sendMedium',
      tags: { phase: 'overload' }, gracefulStop: '60s',
    },
    recovery: {
      executor: 'constant-vus', vus: 1, duration: '20s', startTime: '50s',
      exec: 'sendSmall', tags: { phase: 'recovery' },
    },
  },
  thresholds: Object.assign(tracked(['phase:overload', 'phase:recovery']), {
    // Shedding must be quick: a 503 should not wait for the scan timeout.
    'http_req_duration{phase:overload,status:503}': ['p(95)<1000'],
    'rejected{phase:recovery}': ['rate==0'],
    failed: ['rate==0'],
  }),
};

export function sendMedium() {
  scan(medium);
}

export function sendSmall() {
  scan(small);
}

export function handleSummary(data) {
  return summary('s5-overload', data);
}
