import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { Engine, MAX_SOURCE_LENGTH } from '../src/scanner/engine.ts';
import type { Language } from '../src/types.ts';

const grammars = new URL('../src/scanner/grammars/', import.meta.url);
const engine = await Engine.create({
  runtime: readFileSync(new URL('../node_modules/web-tree-sitter/web-tree-sitter.wasm', import.meta.url)),
  grammars: {
    typescript: readFileSync(new URL('tree-sitter-typescript.wasm', grammars)),
    tsx: readFileSync(new URL('tree-sitter-tsx.wasm', grammars)),
  },
});
const scan = (source: string, language?: Language) => engine.scan('test.ts', source, language);
const ids = (source: string) => scan(source).findings.map((f) => f.ruleId);

test('vendored grammars match their recorded checksums', () => {
  for (const line of readFileSync(new URL('SHA256SUMS', grammars), 'utf8').trim().split('\n')) {
    const [expected, name] = line.split(/\s+/);
    assert.equal(createHash('sha256').update(readFileSync(new URL(name, grammars))).digest('hex'), expected);
  }
});

const vulnerable: Record<string, string[]> = {
  CS001: [
    `const password = 'super-secret-value';`,
    `const config = { apiKey: "abcd1234efgh" };`,
    `class A { private token = 'abcd1234efgh' }`,
    `config.db_password = 'abcd1234efgh';`,
    'const secret = `abcd1234efgh`;',
  ],
  CS002: [`eval(input)`, `window.eval(input)`, `new Function(input)()`, `Function("a", body)`],
  CS003: [
    `import { exec } from 'child_process'; exec('ls ' + dir);`,
    `import { exec as run } from 'node:child_process'; run(cmd);`,
    `import * as cp from 'child_process'; cp.execSync(cmd);`,
    `import cp from 'child_process'; cp.exec(cmd);`,
    `const { exec } = require('child_process'); exec(\`ls \${dir}\`);`,
    `const { exec: run } = require('child_process'); run(cmd);`,
    `const cp = require('child_process'); const run = cp.exec; run(cmd);`,
    `require('child_process').exec(cmd);`,
  ],
  CS004: [
    `db.query("SELECT * FROM users WHERE name = '" + input);`,
    `db.query("SELECT * FROM users WHERE name = '" + input + "' LIMIT 1");`,
    'db.query(`SELECT * FROM users WHERE id = ${id}`);',
    'db.query(`\n  DELETE FROM users\n  WHERE id = ${id}`);',
    `const base = "SELECT * FROM users WHERE id = "; db.query(base + id);`,
    `db.query("UPDATE users SET name = '" + name + "'");`,
  ],
  CS005: [
    `el.innerHTML = input;`,
    `el.innerHTML += input;`,
    `document.write(input);`,
    `el.insertAdjacentHTML('beforeend', input);`,
    `const a = <div dangerouslySetInnerHTML={{ __html: input }} />;`,
    `const a = <div dangerouslySetInnerHTML={props.html} />;`,
  ],
};
for (const [rule, cases] of Object.entries(vulnerable)) {
  test(`${rule} reports each vulnerable case once`, () => {
    for (const source of cases) assert.deepEqual(ids(source), [rule], source);
  });
}

const safe: Record<string, string[]> = {
  CS001: [
    `const password = process.env.PASSWORD;`,
    `const passwordLabel = 'Enter your password';`,
    `// const password = 'super-secret-value';`,
    `const example = "password = 'super-secret-value'";`,
  ],
  CS002: [`// eval(input)`, `const s = "eval(input)";`, `model.eval(input)`, `evaluate(input)`],
  CS003: [
    `import { exec } from 'child_process'; exec('ls -la');`,
    `import { exec } from 'child_process'; const cmd = 'ls ' + '-la'; exec(cmd);`,
    `import { execFile } from 'child_process'; execFile('ls', [dir]);`,
    `const match = /a/.exec(input);`,
    `function exec(x) {} exec(input);`,
  ],
  CS004: [
    `db.query('SELECT * FROM users WHERE id = ?', [id]);`,
    'sql`SELECT * FROM users WHERE id = ${id}`;',
    `const t = 'users'; db.query('SELECT * FROM ' + t);`,
    `const label = 'Select an option: ' + name;`,
  ],
  CS005: [
    `el.innerHTML = '';`,
    `el.innerHTML = DOMPurify.sanitize(input);`,
    `el.textContent = input;`,
    `const a = <div dangerouslySetInnerHTML={{ __html: '<b>x</b>' }} />;`,
  ],
};
for (const [rule, cases] of Object.entries(safe)) {
  test(`${rule} stays quiet on safe code`, () => {
    for (const source of cases) {
      const result = scan(source);
      assert.deepEqual(result.findings, [], source);
      assert.equal(result.coverage.status, 'complete', source);
    }
  });
}

test('a const is not trusted when the name is bound again', () => {
  const head = `import { exec } from 'child_process'; const cmd = 'ls';`;
  for (const tail of [
    `function f(cmd) { exec(cmd) }`,
    `const f = cmd => exec(cmd);`,
    `const f = ({ cmd }) => exec(cmd);`,
    `for (const cmd of list) exec(cmd);`,
    `function f() { let cmd = input; exec(cmd) }`,
  ]) assert.deepEqual(ids(`${head} ${tail}`), ['CS003'], tail);
});

test('eval of a constant string is low severity', () => {
  assert.equal(scan(`eval('1 + 1')`).findings[0].severity, 'Low');
});

test('evidence never contains secrets or comments', () => {
  for (const source of [
    `const password = 'hunter2-hunter2';`,
    `db.query("SELECT * FROM a WHERE b = " + c); const token = 'hunter2-hunter2';`,
    `eval(input); // hunter2-hunter2`,
    `eval(connect('postgres://admin:hunter2-hunter2@db/app'));`,
    'el.innerHTML = x; const secret = `line one\nhunter2-hunter2`; eval(y);',
  ]) {
    const { findings } = scan(source);
    assert.ok(findings.length > 0, source);
    assert.doesNotMatch(JSON.stringify(findings), /hunter2/, source);
  }
});

test('reports accurate lines with CRLF and non-ASCII text', () => {
  const { findings } = scan(`const a = '😀é';\r\n\r\neval(input);\r\n`);
  assert.equal(findings[0].line, 3);
  assert.equal(findings[0].evidence, 'eval(input);');
});

test('code that cannot be parsed is never reported as clean', () => {
  const result = scan('def hello(name):\n    print("hi " + name)\n');
  assert.equal(result.posture, 'Incomplete');
  assert.equal(result.coverage.status, 'partial');
});

test('auto detection falls back to TypeScript for angle-bracket casts', () => {
  const result = scan(`const a = <string>value; const b = <T,>(x: T) => x;`);
  assert.equal(result.coverage.grammar, 'typescript');
  assert.equal(result.coverage.status, 'complete');
});

test('rejects source over the size limit', () => {
  assert.throws(() => scan('a'.repeat(MAX_SOURCE_LENGTH + 1)), /512 KB/);
});

test('constants that refer to themselves terminate', () => {
  scan('const a = a; eval(a);');
  scan('const a = b; const b = a; eval(a);');
});

// Scans are stopped after 10 seconds in the browser, so these must stay well under it.
const hostile: Record<string, string> = {
  'long concatenation': `const q = ${Array(20_000).fill('x').join(' + ')};`,
  'unclosed brackets': '('.repeat(20_000),
  'deep nesting': `const f = ${'['.repeat(5_000)}${']'.repeat(5_000)};`,
  'nested SQL templates': `q(${'`SELECT a FROM b ${'.repeat(2_000)}x${'}`'.repeat(2_000)});`,
};
for (const [name, source] of Object.entries(hostile)) {
  test(`${name} is scanned in reasonable time`, { timeout: 20_000 }, () => {
    const start = performance.now();
    scan(source);
    assert.ok(performance.now() - start < 5_000);
  });
}

test('very long finding lists are capped and marked partial', () => {
  const result = scan('eval(x);\n'.repeat(2_000));
  assert.equal(result.findings.length, 500);
  assert.equal(result.coverage.status, 'partial');
});

test('one scan does not affect the next', () => {
  assert.equal(scan('eval(x)').findings.length, 1);
  for (let i = 0; i < 300; i++) scan(`const value${i} = ${i};`);
  assert.equal(scan('const answer = 42;').posture, 'No known patterns found');
});
