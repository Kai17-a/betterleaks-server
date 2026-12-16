// S3: small prompts while large bodies (prose filling the 1 MiB body limit,
// or LARGE_KIB) keep the scan slots busy. Compare the
// small rows of "alone" and "mixed" to see how long a small one waits.
import { body, fullBody, KiB, prompt, prose, scan, summary, summaryTrendStats, tracked } from './lib.js';

const small = body(prompt(4 * KiB));
const large = __ENV.LARGE_KIB ? body(prose(parseInt(__ENV.LARGE_KIB, 10) * KiB, 2)) : fullBody(prose, undefined, 2);
const dur = __ENV.DURATION || '60s';

export const options = {
  summaryTrendStats,
  scenarios: {
    alone: {
      executor: 'constant-arrival-rate', rate: 5, timeUnit: '1s', duration: '20s',
      preAllocatedVUs: 20, exec: 'sendSmall', tags: { kind: 'small', phase: 'alone' },
    },
    large: {
      executor: 'constant-vus', vus: 2, duration: dur, startTime: '25s',
      exec: 'sendLarge', tags: { kind: 'large', phase: 'mixed' }, gracefulStop: '120s',
    },
    mixed: {
      executor: 'constant-arrival-rate', rate: 5, timeUnit: '1s', duration: dur, startTime: '25s',
      preAllocatedVUs: 50, maxVUs: 200, exec: 'sendSmall', tags: { kind: 'small', phase: 'mixed' },
    },
  },
  thresholds: tracked(['kind:small,phase:alone', 'kind:small,phase:mixed', 'kind:large,phase:mixed']),
};

export function sendSmall() {
  scan(small);
}

export function sendLarge() {
  scan(large);
}

export function handleSummary(data) {
  return summary('s3-mixed', data);
}
