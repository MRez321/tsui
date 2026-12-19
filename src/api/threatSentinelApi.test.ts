import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildQueryString,
  createThreatSentinelClient,
  normalizeBaseUrl,
  parseErrorPayload,
} from './threatSentinelApi.js';
import { createDemoTransport } from '../data/demoAdapter.js';

test('normalizeBaseUrl strips trailing slashes', () => {
  assert.equal(normalizeBaseUrl('http://127.0.0.1:8000///'), 'http://127.0.0.1:8000');
  assert.equal(normalizeBaseUrl(''), '');
});

test('buildQueryString omits empty values', () => {
  assert.equal(
    buildQueryString({ domain: 'a.test', risk_min: 100, cursor: null, type: '' }),
    '?domain=a.test&risk_min=100'
  );
  assert.equal(buildQueryString({}), '');
});

test('parseErrorPayload handles Threat-Sentinel envelope and FastAPI 422', () => {
  const env = parseErrorPayload(409, {
    error: { code: 'revision_conflict', message: 'Stale rev', request_id: 'req-123' },
  });
  assert.equal(env.code, 'revision_conflict');
  assert.equal(env.requestId, 'req-123');

  const fastapi = parseErrorPayload(422, {
    detail: [{ loc: ['body', 'reason'], msg: 'String too short', type: 'string_too_short' }],
  });
  assert.equal(fastapi.code, 'validation_failed');
  assert.match(fastapi.message, /body\.reason/);
});

test('demo transport supports login, health, CSRF token, and RBAC enforcement', async () => {
  const client = createThreatSentinelClient({ mode: 'demo', demoTransport: createDemoTransport() });

  const operator = await client.auth.login({ username: 'operator', password: 'pw' });
  assert.equal(operator.role, 'operator');
  assert.ok(client.getCsrfToken());

  const health = await client.system.health();
  assert.equal(health.status, 'ok');
  assert.equal(health.analysis[0].per_stage.length, 7);

  await assert.rejects(
    () => client.settings.patch({ revision: 3, changes: { 'baseline.days': 14 }, reason: 'Test' }),
    (err: any) => err.status === 403 && err.code === 'request_denied'
  );

  await client.auth.logout();
  assert.equal(client.getCsrfToken(), null);

  await client.auth.login({ username: 'admin', password: 'pw' });
  const updated = await client.settings.patch({
    revision: 3,
    changes: { 'baseline.days': 14 },
    reason: 'Admin update',
  });
  assert.equal(updated.revision, 4);
  assert.equal(updated.settings['baseline.days'], 14);
});
