/**
 * Checks the built app in headless Chrome, served with the headers in vercel.json.
 * Run `npm run build` first. Set CHROME_PATH if Chrome isn't on the PATH.
 *
 * It proves that a scan sends nothing, that it works with the network off, and
 * that the browser blocks the scan worker from making requests.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const { headers: rules } = JSON.parse(await readFile(new URL('../../vercel.json', import.meta.url), 'utf8'));
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm' };
const MARKER = 'marker-9f3a71c2';
const STUB_ANSWER = "### Potential SQL injection\n\n*   **Root Cause:** Joining input into a query.\n*   **Safe Pattern:** Use parameters, e.g. `db.query('SELECT * FROM users WHERE id = ?', [id])`.\n\n```js\nconst rows = await db.query(sql, [id]);\n```\n\n<img src=x onerror=alert(1)>";

const apiBodies = [];
const requests = [];
const server = createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://localhost');
  let body = '';
  for await (const chunk of req) body += chunk;
  requests.push(`${req.method} ${req.url} ${body}`);
  for (const rule of rules) {
    if (new RegExp(`^${rule.source}$`).test(pathname)) for (const h of rule.headers) res.setHeader(h.key, h.value);
  }
  if (pathname === '/api/llm') {
    apiBodies.push(body);
    res.setHeader('content-type', 'application/json').end(JSON.stringify({ content: STUB_ANSWER }));
    return;
  }
  const file = pathname === '/' ? 'index.html' : normalize(pathname).slice(1);
  try {
    const bytes = await readFile(join(dist, file));
    res.setHeader('content-type', TYPES[extname(file)] ?? 'application/octet-stream').end(bytes);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const origin = `http://127.0.0.1:${server.address().port}`;

const profile = await mkdtemp(join(tmpdir(), 'codeshield-chrome-'));
const chrome = spawn(process.env.CHROME_PATH ?? 'google-chrome', [
  '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--disable-background-networking', '--disable-component-update', 'about:blank',
], { stdio: ['ignore', 'ignore', 'pipe'] });
const exited = new Promise((resolve) => chrome.once('exit', resolve));
const deadline = setTimeout(() => { console.error('Timed out after 60 seconds'); chrome.kill('SIGKILL'); process.exit(1); }, 60_000);

try {
  const endpoint = await new Promise((resolve, reject) => {
    let log = '';
    chrome.once('error', reject);
    chrome.stderr.on('data', (chunk) => {
      log += chunk;
      const match = /DevTools listening on (ws:\S+)/.exec(log);
      if (match) resolve(match[1]);
    });
    chrome.once('exit', () => reject(new Error(`Chrome exited early: ${log}`)));
  });

  const socket = new WebSocket(endpoint);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  const pending = new Map();
  const events = [];
  const waiters = [];
  let id = 0;
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    pending.set(++id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params, sessionId }));
  });
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const call = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) call.reject(new Error(message.error.message));
      else call.resolve(message.result);
      return;
    }
    events.push(message);
    for (const waiter of waiters) waiter(message);
  };

  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId: page } = await send('Target.attachToTarget', { targetId, flatten: true });
  const workerSession = new Promise((resolve) => waiters.push((m) => {
    if (m.method === 'Target.attachedToTarget' && m.params.targetInfo.type === 'worker') resolve(m.params.sessionId);
  }));
  await send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, page);
  for (const domain of ['Page', 'Runtime', 'Network', 'Log']) await send(`${domain}.enable`, {}, page);

  const evaluate = async (expression, sessionId = page) => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  const until = async (expression, what) => {
    for (let i = 0; i < 200; i++) {
      if (await evaluate(expression)) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error(`Never happened: ${what}. Page text: ${await evaluate('document.body.innerText')}`);
  };
  const type = (text) => evaluate(`(() => {
    const box = document.querySelector('textarea');
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(box, ${JSON.stringify(text)});
    box.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  const click = (label) => evaluate(`[...document.querySelectorAll('button')].find((b) => b.textContent.trim() === ${JSON.stringify(label)}).click()`);
  const pageRequests = () => events.filter((m) => m.method === 'Network.requestWillBeSent').map((m) => m.params.request.url);

  await send('Page.navigate', { url: origin }, page);
  await until(`document.querySelector('.badge')?.textContent.includes('WASM')`, 'the engine becomes ready');
  await evaluate('document.fonts.ready.then(() => true)');
  assert.deepEqual(pageRequests().filter((url) => !url.startsWith(origin) && !url.startsWith('data:')), []);
  console.log('ok - loading the page contacts no third party');

  const worker = await workerSession;
  const blocked = await evaluate(`fetch('${origin}/leak?x=${MARKER}').then(() => 'allowed', () => 'blocked')`, worker);
  assert.equal(blocked, 'blocked');
  assert.ok(!requests.some((r) => r.includes('/leak')));
  console.log('ok - the browser blocks requests from the scan worker');

  const serverBefore = requests.length;
  const pageBefore = pageRequests().length;
  await type(`import { exec } from 'child_process';\nconst password = '${MARKER}';\nexec('ls ' + input);\nel.innerHTML = input;`);
  await click('Analyze source');
  await until(`document.querySelectorAll('.findings article').length === 3`, 'three findings appear');
  await new Promise((resolve) => setTimeout(resolve, 500));
  assert.deepEqual(requests.slice(serverBefore), []);
  assert.deepEqual(pageRequests().slice(pageBefore), []);
  assert.ok(!(await evaluate(`document.querySelector('.findings').innerText`)).includes(MARKER));
  console.log('ok - a scan sends no requests and masks the secret');

  await click('Send and get guidance');
  await until(`document.querySelector('.ai-output h3')?.textContent === 'Potential SQL injection'`, 'AI guidance appears');
  assert.deepEqual(await evaluate(`['li strong', 'li code', 'pre', 'img'].map((s) => document.querySelectorAll('.ai-output ' + s).length)`), [2, 1, 1, 0]);
  assert.ok(!(await evaluate(`document.querySelector('.ai-output').textContent`)).includes('**'));
  assert.deepEqual(JSON.parse(apiBodies[0]), {
    findings: [{ ruleId: 'CS001', count: 1 }, { ruleId: 'CS003', count: 1 }, { ruleId: 'CS005', count: 1 }],
  });
  assert.equal(apiBodies.length, 1);
  assert.ok(!requests.some((r) => r.includes(MARKER)));
  console.log('ok - AI guidance is sent only on request, without code');
  if (process.env.SCREENSHOT) {
    const { writeFile } = await import('node:fs/promises');
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false }, page);
    const { data } = await send('Page.captureScreenshot', { captureBeyondViewport: true }, page);
    await writeFile(process.env.SCREENSHOT, Buffer.from(data, 'base64'));
  }

  await send('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 }, page);
  await type('eval(input);');
  await click('Analyze source');
  await until(`document.querySelectorAll('.findings article').length === 1`, 'one finding appears offline');
  console.log('ok - scanning works with the network off');

  const violations = events.filter((m) => m.sessionId === page && m.method === 'Log.entryAdded' && /Content Security Policy/.test(m.params.entry.text)
    // The deliberate attempt above is meant to be blocked.
    && !m.params.entry.text.includes('/leak?'));
  assert.deepEqual(violations.map((m) => m.params.entry.text), []);
  console.log('ok - the page itself triggers no policy violations');
  socket.close();
} finally {
  clearTimeout(deadline);
  chrome.kill();
  await exited;
  server.close();
  server.closeAllConnections();
  await rm(profile, { recursive: true, force: true, maxRetries: 5 });
}
