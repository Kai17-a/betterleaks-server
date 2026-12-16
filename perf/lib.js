// Shared helpers of the k6 scenarios: the target server, generated request
// bodies and a summary that k6 prints and saves as JSON.
import http from 'k6/http';
import { Counter, Rate } from 'k6/metrics';

// TARGET picks the server of perf/compose.yaml: "pii" (secrets and personal
// data) or "nopii" (secrets only).
export const TARGET = __ENV.TARGET || 'nopii';
const BASES = { pii: 'http://server:8080', nopii: 'http://server-no-pii:8080' };
export const BASE = __ENV.BASE_URL || BASES[TARGET];
if (!BASE) {
  throw new Error(`unknown TARGET ${TARGET}: use pii or nopii`);
}

// 503 means the server shed the request (queue full, timeout, PII service
// busy). Anything else but 200 is a failure.
export const rejected = new Rate('rejected');
export const failed = new Rate('failed');
export const statuses = new Counter('statuses');

// A seeded generator, so every run sends the same bodies.
function prng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
function randString(rand, n) {
  let s = '';
  for (let i = 0; i < n; i++) s += ALNUM[Math.floor(rand() * ALNUM.length)];
  return s;
}

// Tokens are assembled at run time; no token-shaped literal is in the repo.
function fakeToken(rand) {
  return 'ghp' + '_' + randString(rand, 36);
}

const PROSE = [
  '本日の打ち合わせでは、来期の開発計画とリリース時期について確認しました。',
  'The service receives a prompt, removes secrets and personal data, and forwards the rest.',
  '検索結果の表示が遅いという問い合わせがあり、原因を調べたところキャッシュの設定が漏れていました。',
  'Please review the attached design document before the meeting on Thursday.',
  'テストの手順書を更新し、確認する項目に境界値のケースを追加しました。',
];

// Byte length of a string as UTF-8.
function utf8Len(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) { n += 4; i++; }
    else n += 3;
  }
  return n;
}

function fill(size, next) {
  const parts = [];
  let n = 0;
  while (n < size) {
    const p = next();
    parts.push(p);
    n += utf8Len(p);
  }
  return parts.join('');
}

// prompt is what an agent usually sends: prose with a name, a phone number,
// an email address and one secret. size is in bytes, roughly.
export function prompt(size, seed = 1) {
  const rand = prng(seed);
  const head =
    `山田太郎さん（電話 090-1234-5678、メール taro.yamada@example.com）から問い合わせがありました。\n` +
    `設定ファイルには token = "${fakeToken(rand)}" と書かれていました。\n`;
  return head + fill(size - utf8Len(head), () => PROSE[Math.floor(rand() * PROSE.length)] + '\n');
}

// prose is ordinary text without secrets or personal data.
export function prose(size, seed = 1) {
  const rand = prng(seed);
  return fill(size, () => PROSE[Math.floor(rand() * PROSE.length)] + '\n');
}

// tokens is the worst case for the secret scanner: one line of distinct
// tokens, so every window is full of findings on a line as long as itself.
export function tokens(size, seed = 1) {
  const rand = prng(seed);
  return fill(size, () => fakeToken(rand) + ' ');
}

export const KiB = 1024;
export const MiB = 1024 * KiB;

// The server's default limit on a request body (-max-body-bytes).
export const MAX_BODY = 1 * MiB;

// fullBody is the JSON of POST /v1/scan with content made by gen(size, seed)
// as large as fits in limit bytes: the largest body the server accepts.
export function fullBody(gen, limit = MAX_BODY, seed = 1) {
  let content = gen(limit, seed);
  let json = body(content);
  for (let over = utf8Len(json) - limit; over > 0; over = utf8Len(json) - limit) {
    // Drop at least one character per byte too many; a character is one to
    // four bytes, so this never cuts more than the overshoot needs.
    content = content.slice(0, content.length - Math.max(1, Math.ceil(over / 4)));
    json = body(content);
  }
  return json;
}

const warned = new Set();

// scan sends content to POST /v1/scan and records the outcome.
export function scan(body, tags = {}) {
  const res = http.post(`${BASE}/v1/scan`, body, {
    headers: { 'Content-Type': 'application/json' },
    timeout: '120s',
    tags,
    responseCallback: http.expectedStatuses(200, 503),
  });
  rejected.add(res.status === 503, tags);
  failed.add(res.status !== 200 && res.status !== 503, tags);
  statuses.add(1, Object.assign({ status: String(res.status) }, tags));
  if (res.status !== 200 && res.status !== 503 && !warned.has(res.status)) {
    // Once per status and VU, so a misconfigured run is easy to spot.
    warned.add(res.status);
    console.warn(`unexpected status ${res.status}: ${String(res.body).slice(0, 200)}`);
  }
  return res;
}

// body builds the JSON of POST /v1/scan once, so the scenarios do not pay
// for it on every request.
export function body(content) {
  return JSON.stringify({ content });
}

// Thresholds that never fail make k6 keep per-tag values in the summary.
export function tracked(tagSets) {
  const t = {};
  for (const tag of tagSets) {
    t[`http_req_duration{${tag}}`] = ['max>=0'];
    t[`rejected{${tag}}`] = ['rate>=0'];
    t[`failed{${tag}}`] = ['rate>=0'];
    t[`http_reqs{${tag}}`] = ['count>=0'];
  }
  return t;
}

function fmtMs(v) {
  if (v === undefined) return '-';
  return v >= 1000 ? `${(v / 1000).toFixed(2)}s` : `${v.toFixed(1)}ms`;
}

// summary prints one row per tagged group and writes the whole k6 summary
// to /results/<name>-<target>.json.
export function summary(name, data) {
  const rows = [];
  // The groups are the tag sets passed to tracked().
  const groups = new Set(['']);
  for (const key of Object.keys(data.metrics)) {
    const m = key.match(/^rejected\{(.+)\}$/);
    if (m) groups.add(m[1]);
  }
  const secs = data.state.testRunDurationMs / 1000;
  const table = [['group', 'reqs', 'p50', 'p90', 'p95', 'p99', 'max', '503', 'failed']];
  for (const g of [...groups].sort()) {
    const sfx = g ? `{${g}}` : '';
    const d = data.metrics[`http_req_duration${sfx}`];
    if (!d) continue;
    const reqs = data.metrics[`http_reqs${sfx}`];
    const rej = data.metrics[`rejected${sfx}`];
    const fail = data.metrics[`failed${sfx}`];
    const v = d.values;
    table.push([
      g || 'all',
      reqs ? String(reqs.values.count) : '-',
      fmtMs(v.med), fmtMs(v['p(90)']), fmtMs(v['p(95)']), fmtMs(v['p(99)']), fmtMs(v.max),
      rej ? `${(rej.values.rate * 100).toFixed(1)}%` : '-',
      fail ? `${(fail.values.rate * 100).toFixed(1)}%` : '-',
    ].map(String));
  }
  const widths = table[0].map((_, i) => Math.max(...table.map((r) => r[i].length)) + 2);
  rows.push(`\n${name} (TARGET=${TARGET}, ${secs.toFixed(0)}s)`);
  for (const r of table) rows.push(r.map((c, i) => c.padEnd(widths[i])).join('').trimEnd());
  const failedChecks = Object.entries(data.metrics)
    .filter(([k, m]) => m.thresholds && Object.values(m.thresholds).some((t) => !t.ok))
    .map(([k]) => k);
  rows.push(failedChecks.length ? `thresholds failed: ${failedChecks.join(', ')}` : 'thresholds: ok');
  return {
    stdout: rows.join('\n') + '\n',
    [`/results/${name}-${TARGET}.json`]: JSON.stringify(data, null, 2),
  };
}

export const summaryTrendStats = ['avg', 'min', 'med', 'max', 'p(90)', 'p(95)', 'p(99)'];
