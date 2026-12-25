import assert from 'node:assert/strict';
import test from 'node:test';
import { parseInline, parseMarkdown } from '../src/markdown.ts';

test('parses the usual shape of AI guidance', () => {
  const blocks = parseMarkdown('### SQL injection\n\n*   **Root Cause:** Bad input.\n*   **Safe Pattern:** Use `db.query(\'SELECT * FROM a\', [id])`.\n\nDone.');
  assert.deepEqual(blocks, [
    { type: 'heading', content: [{ type: 'text', text: 'SQL injection' }] },
    {
      type: 'list', ordered: false, start: 1, items: [
        [{ type: 'strong', text: 'Root Cause:' }, { type: 'text', text: ' Bad input.' }],
        [{ type: 'strong', text: 'Safe Pattern:' }, { type: 'text', text: ' Use ' },
          { type: 'code', text: "db.query('SELECT * FROM a', [id])" }, { type: 'text', text: '.' }],
      ],
    },
    { type: 'paragraph', content: [{ type: 'text', text: 'Done.' }] },
  ]);
});

test('keeps code blocks intact, even indented or unclosed', () => {
  assert.deepEqual(parseMarkdown('1. Do this:\n   ```js\n   if (a) {\n     # **b**\n   }\n   ```\n2. Next'), [
    { type: 'list', ordered: true, start: 1, items: [[{ type: 'text', text: 'Do this:' }]] },
    { type: 'code', text: 'if (a) {\n  # **b**\n}' },
    { type: 'list', ordered: true, start: 2, items: [[{ type: 'text', text: 'Next' }]] },
  ]);
  assert.deepEqual(parseMarkdown('```\na'), [{ type: 'code', text: 'a' }]);
});

test('leaves plain asterisks, HTML and links as text', () => {
  for (const text of ['2 * 3 * 4', '<img src=x onerror=alert(1)>', '[click](javascript:alert(1))', '**unclosed']) {
    assert.deepEqual(parseInline(text), [{ type: 'text', text }]);
  }
});

test('handles long hostile replies quickly', () => {
  const start = performance.now();
  for (const text of ['*'.repeat(20_000), '**a*'.repeat(5_000), '`'.repeat(20_000), '#'.repeat(20_000), '- '.repeat(10_000), '**' + 'a*b'.repeat(6_000)]) parseMarkdown(text);
  assert.ok(performance.now() - start < 2_000);
});
