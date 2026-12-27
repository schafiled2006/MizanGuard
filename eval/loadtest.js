import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '10s', target: 20 },
    { duration: '20s', target: 50 },
    { duration: '10s', target: 0 },
  ],
  thresholds: {
    http_req_duration: ['p(95)<250'],
    http_req_failed: ['rate<0.01'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://127.0.0.1:5000';

export function setup() {
  const res = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({ email: 'finance@mizanguard.local', password: 'Demo@12345' }),
    { headers: { 'Content-Type': 'application/json' } }
  );
  check(res, { 'login succeeded': (r) => r.status === 200 });
  return { token: res.json('accessToken') };
}

export default function (data) {
  const params = {
    headers: {
      Authorization: `Bearer ${data.token}`,
      'Content-Type': 'application/json',
    },
  };
  const payload = JSON.stringify({
    query: 'سقف مرخصی استحقاقی در بخشنامه ۱۴۰۴ چند روز است؟',
    top_k: 3,
    retrieval_mode: 'hybrid_rerank',
  });
  const res = http.post(`${BASE_URL}/api/rag/query`, payload, params);
  check(res, {
    'rag status is 200': (r) => r.status === 200,
    'has correlation id': (r) => !!r.headers['X-Correlation-Id'],
  });
  sleep(0.2);
}
