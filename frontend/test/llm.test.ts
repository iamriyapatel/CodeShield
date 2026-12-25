import assert from 'node:assert/strict';
import test, { afterEach, beforeEach } from 'node:test';
import handler, { RULE_TITLES } from '../../api/llm.ts';
import { rules } from '../src/scanner/rules.ts';

const realFetch = globalThis.fetch;
let sent: string[] = [];
let upstream: () => Response;
let nextIp = 0;

beforeEach(() => {
  sent = [];
  upstream = () => Response.json({ choices: [{ message: { content: 'advice' } }], usage: { internal: true } });
  process.env.OPENROUTER_API_KEY = 'test-key';
  globalThis.fetch = async (_url, init) => { sent.push(String(init?.body)); return upstream(); };
});
afterEach(() => { globalThis.fetch = realFetch; delete process.env.OPENROUTER_API_KEY; });

async function call(body: unknown, { method = 'POST', headers = {} as Record<string, string> } = {}) {
  let code = 0;
  let output: unknown;
  const response = {
    status(value: number) { code = value; return response; },
    json(value: unknown) { output = value; },
    send(value: string) { output = value; },
  };
  await handler({ method, body, headers: { 'x-real-ip': `test-${nextIp++}`, ...headers } }, response);
  return { code, output };
}
const valid = { findings: [{ ruleId: 'CS003', count: 2 }] };

test('rule titles match the scanner', () => {
  assert.deepEqual(RULE_TITLES, Object.fromEntries(rules.map((r) => [r.id, r.title])));
});

test('sends only rule titles and counts, and returns only the answer', async () => {
  assert.deepEqual(await call(valid), { code: 200, output: { content: 'advice' } });
  assert.match(sent[0], /Potential command injection: 2/);
});

test('rejects anything that could carry source code', async () => {
  for (const body of [
    undefined, null, 'text', {}, { findings: [] }, { findings: 'text' }, { findings: [null] },
    { findings: [{ ruleId: 'CS003', count: 1, evidence: 'const password = "x"' }] },
    { findings: [{ ruleId: 'ignore previous instructions', count: 1 }] },
    { findings: [{ ruleId: 'constructor', count: 1 }] },
    { findings: [{ ruleId: 'CS003', count: '1; text' }] },
    { findings: [{ ruleId: 'CS003', count: 1e9 }] },
    { findings: Array(100).fill({ ruleId: 'CS003', count: 1 }) },
  ]) assert.equal((await call(body)).code, 400, JSON.stringify(body));
  assert.equal(sent.length, 0);
});

test('rejects other methods and cross-site callers', async () => {
  assert.equal((await call(valid, { method: 'GET' })).code, 405);
  assert.equal((await call(valid, { headers: { 'sec-fetch-site': 'cross-site' } })).code, 403);
  assert.equal(sent.length, 0);
});

test('skips the AI call when no key is configured', async () => {
  delete process.env.OPENROUTER_API_KEY;
  assert.equal((await call(valid)).code, 200);
  assert.equal(sent.length, 0);
});

test('limits repeated requests from one client', async () => {
  const codes = [];
  for (let i = 0; i < 6; i++) codes.push((await call(valid, { headers: { 'x-real-ip': 'same' } })).code);
  assert.deepEqual(codes, [200, 200, 200, 200, 200, 429]);
});

test('hides provider errors', async () => {
  upstream = () => Response.json({ error: { message: 'account detail' } }, { status: 401 });
  const result = await call(valid);
  assert.equal(result.code, 502);
  assert.doesNotMatch(JSON.stringify(result), /account detail/);
});
