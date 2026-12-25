/**
 * Parses the small part of Markdown that AI guidance uses. The result is plain
 * data that React renders as text, so a reply can't inject HTML. Links are left
 * as text on purpose: AI output is untrusted. Unknown syntax also stays as text.
 */
export type Inline = { type: 'text' | 'strong' | 'em' | 'code'; text: string };

export type Block =
  | { type: 'heading' | 'paragraph'; content: Inline[] }
  | { type: 'list'; ordered: boolean; start: number; items: Inline[][] }
  | { type: 'code'; text: string };

const INLINE = /`([^`]+)`|\*\*([^*]+(?:\*[^*]+)*)\*\*|\*([^\s*](?:[^*]*[^\s*])?)\*/g;

export function parseInline(source: string): Inline[] {
  const parts: Inline[] = [];
  let position = 0;
  for (const match of source.matchAll(INLINE)) {
    if (match.index > position) parts.push({ type: 'text', text: source.slice(position, match.index) });
    const [whole, code, strong, em] = match;
    if (code !== undefined) parts.push({ type: 'code', text: code });
    // Code is common inside bold text; show it as bold without the backticks.
    else if (strong !== undefined) parts.push({ type: 'strong', text: strong.replaceAll('`', '') });
    else parts.push({ type: 'em', text: em });
    position = match.index + whole.length;
  }
  if (position < source.length) parts.push({ type: 'text', text: source.slice(position) });
  return parts;
}

export function parseMarkdown(source: string): Block[] {
  const blocks: Block[] = [];
  const lines = source.split(/\r?\n/);
  let paragraph: string[] = [];
  let list: { ordered: boolean; start: number; items: string[] } | null = null;

  const flush = () => {
    if (paragraph.length) blocks.push({ type: 'paragraph', content: parseInline(paragraph.join(' ')) });
    if (list) blocks.push({ type: 'list', ordered: list.ordered, start: list.start, items: list.items.map(parseInline) });
    paragraph = [];
    list = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.startsWith('```')) {
      flush();
      const indent = lines[i].length - lines[i].trimStart().length;
      const code: string[] = [];
      while (++i < lines.length && !lines[i].trim().startsWith('```')) {
        code.push(lines[i].slice(0, indent).trim() === '' ? lines[i].slice(indent) : lines[i]);
      }
      blocks.push({ type: 'code', text: code.join('\n') });
      continue;
    }
    const heading = /^#{1,6}\s+(.+?)\s*#*$/.exec(line);
    const item = /^(?:[-*+]|(\d{1,9})[.)])\s+(.+)$/.exec(line);
    if (heading) {
      flush();
      blocks.push({ type: 'heading', content: parseInline(heading[1]) });
    } else if (/^([-*_])(?:\s*\1){2,}$/.test(line)) {
      flush();
    } else if (item) {
      const ordered = item[1] !== undefined;
      if (!list || list.ordered !== ordered) {
        flush();
        list = { ordered, start: Number(item[1] ?? 1), items: [] };
      }
      list.items.push(item[2]);
    } else if (!line) {
      // A blank line may sit between list items, so it only ends a paragraph.
      if (!list) flush();
    } else if (list && /^\s/.test(lines[i])) {
      list.items[list.items.length - 1] += ` ${line}`;
    } else {
      if (list) flush();
      paragraph.push(line);
    }
  }
  flush();
  return blocks;
}
