// SPDX-License-Identifier: Apache-2.0
// "USERS" signed-in people, each doing one request every THINK seconds on average:
// that is USERS/THINK requests per second. Most are token checks (GET /auth/me, which
// looks the session up: the job the Redis cache takes over); LOGIN_PCT % are sign-ins
// (password hashing). Arrival-rate keeps the generator's own memory small at 20K users.
import http from 'k6/http';
import { check } from 'k6';
import { Trend, Rate } from 'k6/metrics';

const BASE = __ENV.BASE_URL;
const PASSWORD = __ENV.LOAD_PASSWORD;
const USERS = Number(__ENV.USERS || 500);
const THINK = Number(__ENV.THINK || 30);
const LOGIN_PCT = Number(__ENV.LOGIN_PCT || 2);
const ACCOUNTS = Number(__ENV.ACCOUNTS || 1000);
const POOL = 200; // sessions shared by the token checks
const rate = Math.max(1, Math.round(USERS / THINK));

const meMs = new Trend('me_ms', true);
const loginMs = new Trend('login_ms', true);
const failed = new Rate('failed');

export const options = {
  setupTimeout: '600s', // the sign-ins that make the tokens are slow on a small CPU limit
  scenarios: {
    users: {
      executor: 'constant-arrival-rate',
      rate, timeUnit: '1s', duration: __ENV.DURATION || '60s',
      preAllocatedVUs: Math.min(500, rate), maxVUs: Math.min(5000, Math.max(100, rate * 3)),
    },
  },
  thresholds: {
    failed: ['rate<0.01'],
    me_ms: ['p(95)<500'],
    login_ms: ['p(95)<1500'],
    dropped_iterations: ['count==0'], // the generator could not keep the rate: the server is queueing
  },
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max'],
};

export function setup() {
  const tokens = [];
  for (let i = 0; i < Math.min(POOL, ACCOUNTS); i++) {
    const r = http.post(`${BASE}/auth/login`, JSON.stringify({ email: `load${i}@example.com`, password: PASSWORD }),
      { headers: { 'content-type': 'application/json' }, timeout: '120s' });
    if (r.status === 200) tokens.push(r.json('access_token'));
  }
  if (tokens.length === 0) throw new Error('setup: no sign-in worked');
  return { tokens };
}

export default function (data) {
  if (Math.random() * 100 < LOGIN_PCT) {
    const n = Math.floor(Math.random() * ACCOUNTS);
    const r = http.post(`${BASE}/auth/login`, JSON.stringify({ email: `load${n}@example.com`, password: PASSWORD }),
      { headers: { 'content-type': 'application/json' }, tags: { name: 'login' } });
    loginMs.add(r.timings.duration);
    failed.add(!check(r, { 'login 200': (x) => x.status === 200 }));
  } else {
    // access tokens last 10 minutes: a refresh would only measure the pool, so a 401 after that is the test's end
    const t = data.tokens[Math.floor(Math.random() * data.tokens.length)];
    const r = http.get(`${BASE}/auth/me`, { headers: { authorization: `Bearer ${t}` }, tags: { name: 'me' } });
    meMs.add(r.timings.duration);
    failed.add(!check(r, { 'me 200': (x) => x.status === 200 }));
  }
}
