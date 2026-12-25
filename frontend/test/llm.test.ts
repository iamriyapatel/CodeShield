import assert from 'node:assert/strict';
import test, { afterEach, beforeEach } from 'node:test';
import handler, { RULE_TITLES } from '../../api/llm.ts';
import { rules } from '../src/scanner/rules.ts';

const realFetch = globalThis.fetch;
const realError = console.error;
let sent: string[] = [];
let logged: string[] = [];
let upstream: (model: string) => Response;
let nextIp = 0;

beforeEach(() => {
  sent = [];
  logged = [];
  upstream = () => Response.json({ choices: [{ message: { content: 'advice' } }], usage: { internal: true } });
  process.env.CROWLLM_API_KEY = 'test-key';
  process.env.CROWLLM_MODEL = 'model-a, model-b';
  globalThis.fetch = async (_url, init) => { sent.push(String(init?.body)); return upstream(JSON.parse(String(init?.body)).model); };
  console.error = (...args) => { logged.push(args.join(' ')); };
});
afterEach(() => { globalThis.fetch = realFetch; console.error = realError; delete process.env.CROWLLM_API_KEY; delete process.env.CROWLLM_MODEL; });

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
  assert.equal(JSON.parse(sent[0]).model, 'model-a');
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

test('skips the AI call when the key or model is not configured', async () => {
  for (const name of ['CROWLLM_API_KEY', 'CROWLLM_MODEL']) {
    const saved = process.env[name];
    delete process.env[name];
    const { code, output } = await call(valid);
    assert.equal(code, 200);
    assert.equal((output as { skipped: boolean }).skipped, true);
    process.env[name] = saved;
  }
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
  assert.doesNotMatch(JSON.stringify([result, logged]), /account detail/);
  assert.equal(sent.length, 1, 'a rejected key is not retried');
});

test('tries the next configured model when one fails', async () => {
  const working = upstream;
  upstream = (model) => (model === 'model-a' ? Response.json({ error: {} }, { status: 404 }) : working(model));
  assert.deepEqual(await call(valid), { code: 200, output: { content: 'advice' } });
  assert.equal(sent.length, 2);
  assert.equal(JSON.parse(sent[1]).model, 'model-b');
  assert.deepEqual(logged, ['AI guidance: model-a returned 404']);
});

test('moves on from an empty answer, and says when models are busy', async () => {
  let calls = 0;
  upstream = () => (calls++ === 0
    ? Response.json({ choices: [{ message: { content: null } }] })
    : Response.json({}, { status: 429 }));
  const { code, output } = await call(valid);
  assert.equal(code, 502);
  assert.match(JSON.stringify(output), /busy/);
  assert.equal(calls, 2);
});
