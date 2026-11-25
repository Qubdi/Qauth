// SPDX-License-Identifier: Apache-2.0
// How many requests of ONE kind the server takes per second. VUS clients send that request one after the other
// as fast as the server answers (no think time), for DURATION; the first WARMUP seconds are not counted.
// OP: health | config | jwks | me | introspect | sessions | refresh | login | logout | admin_users
// The sessions come from seeds.json (made by seed.py), so only `login` pays for password hashing.
import http from 'k6/http';
import exec from 'k6/execution';
import { SharedArray } from 'k6/data';
import { Counter, Rate, Trend } from 'k6/metrics';

const BASE = __ENV.BASE_URL;
const OP = __ENV.OP;
const VUS = Number(__ENV.VUS || 48);
const DURATION = __ENV.DURATION || '20s';
const WARMUP_MS = Number(__ENV.WARMUP || 3) * 1000;
const PASSWORD = __ENV.LOAD_PASSWORD;
const ACCOUNTS = Number(__ENV.ACCOUNTS || 1000);
const SECRET = __ENV.INTROSPECTION_SECRET;
const SEEDED = ['me', 'introspect', 'sessions', 'refresh', 'logout', 'admin_users'].includes(OP);
const FINITE = OP === 'logout'; // one session is used up per request: run until the seeds are used

const seeds = SEEDED ? new SharedArray('seeds', () => [JSON.parse(open('/load/results/seeds.json'))])[0] : null;

const okCount = new Counter('op_ok');
const failedRate = new Rate('op_failed');
const opMs = new Trend('op_ms', true);

export const options = {
  scenarios: FINITE
    ? { ops: { executor: 'shared-iterations', vus: VUS, iterations: seeds.sessions.length, maxDuration: '300s' } }
    : { ops: { executor: 'constant-vus', vus: VUS, duration: DURATION } },
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max'],
};

const JSON_HEADERS = { 'content-type': 'application/json' };
const bearer = (t) => ({ headers: { authorization: `Bearer ${t}` } });
let chain = null; // refresh: each client keeps the refresh token of its own session, which changes at every call

function once() {
  const i = exec.scenario.iterationInTest;
  const s = SEEDED && OP !== 'admin_users' ? seeds.sessions[(FINITE ? i : __VU * 7919 + __ITER) % seeds.sessions.length] : null;
  switch (OP) {
    case 'health': return http.get(`${BASE}/auth/health`);
    case 'config': return http.get(`${BASE}/auth/config`);
    case 'jwks': return http.get(`${BASE}/auth/jwks`);
    case 'me': return http.get(`${BASE}/auth/me`, bearer(s.a));
    case 'sessions': return http.get(`${BASE}/auth/sessions`, bearer(s.a));
    case 'admin_users': return http.get(`${BASE}/auth/admin/users?limit=50`, bearer(seeds.admin.a));
    case 'introspect':
      return http.post(`${BASE}/auth/introspect`, JSON.stringify({ token: s.a }), { headers: { ...JSON_HEADERS, authorization: `Bearer ${SECRET}` } });
    case 'refresh': {
      if (chain === null) chain = seeds.sessions[(__VU - 1) % seeds.sessions.length].r;
      const r = http.post(`${BASE}/auth/refresh`, JSON.stringify({ refresh_token: chain }), { headers: JSON_HEADERS });
      if (r.status === 200) chain = r.json('refresh_token');
      return r;
    }
    case 'login': {
      const n = Math.floor(Math.random() * ACCOUNTS);
      return http.post(`${BASE}/auth/login`, JSON.stringify({ email: `load${n}@example.com`, password: PASSWORD }), { headers: JSON_HEADERS });
    }
    case 'logout': return http.post(`${BASE}/auth/logout`, null, bearer(s.a));
    default: throw new Error(`unknown OP ${OP}`);
  }
}

export default function () {
  const res = once();
  if (FINITE || exec.instance.currentTestRunDuration > WARMUP_MS) {
    const good = res.status >= 200 && res.status < 300;
    failedRate.add(!good);
    if (good) { okCount.add(1); opMs.add(res.timings.duration); }
  }
}

export function handleSummary(data) {
  const m = data.metrics;
  const ms = (k) => (m.op_ms && m.op_ms.values[k] !== undefined ? Math.round(m.op_ms.values[k] * 10) / 10 : null);
  const seconds = (data.state.testRunDurationMs - (FINITE ? 0 : WARMUP_MS)) / 1000;
  const ok = m.op_ok ? m.op_ok.values.count : 0;
  const out = {
    op: OP, vus: VUS, seconds: Math.round(seconds * 10) / 10, ok,
    rps: Math.round((ok / seconds) * 10) / 10,
    p50: ms('p(50)'), p95: ms('p(95)'), p99: ms('p(99)'),
    error_pct: Math.round((m.op_failed ? m.op_failed.values.rate : 0) * 10000) / 100,
  };
  return { [`/load/results/ops-${OP}.json`]: JSON.stringify(out) };
}
