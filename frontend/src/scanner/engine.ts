import { Language, Parser, type Node, type Tree } from 'web-tree-sitter';
import type { AnalysisResult, Coverage, Finding, Language as LanguageChoice } from '../types.ts';
import { FileModel } from './model.ts';
import { findSecretLiterals, rules } from './rules.ts';

export const MAX_SOURCE_LENGTH = 512 * 1024;
const MAX_FINDINGS = 500;
const MAX_EVIDENCE = 240;

export type GrammarName = Coverage['grammar'];

export interface EngineBinaries {
  runtime: Uint8Array;
  grammars: Record<GrammarName, Uint8Array>;
}

/** The scanner itself. It takes WASM bytes and source text, and performs no I/O. */
export class Engine {
  private readonly parsers: Record<GrammarName, Parser>;

  private constructor(parsers: Record<GrammarName, Parser>) {
    this.parsers = parsers;
  }

  static async create({ runtime, grammars }: EngineBinaries): Promise<Engine> {
    await Parser.init({ wasmBinary: runtime });
    const load = async (bytes: Uint8Array) => new Parser().setLanguage(await Language.load(bytes));
    return new Engine({ typescript: await load(grammars.typescript), tsx: await load(grammars.tsx) });
  }

  scan(file: string, source: string, language: LanguageChoice = 'auto'): AnalysisResult {
    if (source.length > MAX_SOURCE_LENGTH) throw new Error('Source is larger than the 512 KB limit.');
    const { tree, grammar } = this.parse(source, language);
    try {
      const model = new FileModel(tree.rootNode);
      const evidence = evidenceReader(source, model);
      const findings: Finding[] = [];
      for (const rule of rules) {
        for (const match of rule.find(model)) {
          const { row, column } = match.node.startPosition;
          findings.push({
            id: `${rule.id}-${file}-${row + 1}-${column}`,
            ruleId: rule.id,
            title: rule.title,
            description: rule.description,
            remediation: rule.remediation,
            severity: match.severity ?? rule.severity,
            confidence: match.confidence ?? rule.confidence,
            file,
            line: row + 1,
            evidence: evidence(row),
          });
        }
      }
      const unique = [...new Map(findings.map((f) => [f.id, f])).values()]
        .sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));
      const kept = unique.slice(0, MAX_FINDINGS);
      const partial = tree.rootNode.hasError || kept.length < unique.length;
      return {
        posture: unique.some((f) => f.severity === 'Critical') ? 'Critical'
          : unique.length ? 'Needs attention'
          : partial ? 'Incomplete'
          : 'No known patterns found',
        filesAnalyzed: 1,
        findings: kept,
        coverage: {
          status: partial ? 'partial' : 'complete',
          grammar,
          rulesRun: rules.length,
          unparsedLines: errorLines(tree.rootNode),
        },
      };
    } finally {
      tree.delete();
    }
  }

  /** TSX covers JS, JSX and most TS; plain TS is needed for `<T>value` casts. */
  private parse(source: string, language: LanguageChoice): { tree: Tree; grammar: GrammarName } {
    const run = (grammar: GrammarName) => {
      const tree = this.parsers[grammar].parse(source);
      if (!tree) throw new Error('The parser stopped before finishing.');
      return { tree, grammar };
    };
    if (language !== 'auto') return run(language);
    const first = run('tsx');
    if (!first.tree.rootNode.hasError) return first;
    const second = run('typescript');
    const secondWins = !second.tree.rootNode.hasError || errorSize(second.tree) < errorSize(first.tree);
    (secondWins ? first : second).tree.delete();
    return secondWins ? second : first;
  }
}

const errorSize = (tree: Tree) =>
  tree.rootNode.descendantsOfType('ERROR').reduce((sum, n) => sum + n.endIndex - n.startIndex, 0);

function errorLines(root: Node): number[] {
  if (!root.hasError) return [];
  const lines = new Set(root.descendantsOfType('ERROR').map((n) => n.startPosition.row + 1));
  return [...lines].sort((a, b) => a - b).slice(0, 10);
}

/** Reads a source line with comments, known secrets and long token-like strings masked. */
function evidenceReader(source: string, model: FileModel): (row: number) => string {
  const masks: { start: number; end: number }[] = [];
  for (const n of findSecretLiterals(model)) masks.push({ start: n.startIndex + 1, end: n.endIndex - 1 });
  for (const n of model.all('string_fragment')) {
    if (/^\S{16,}$/.test(n.text) || n.text.includes('PRIVATE KEY')) masks.push({ start: n.startIndex, end: n.endIndex });
  }
  for (const n of model.all('comment')) masks.push({ start: n.startIndex, end: n.endIndex });
  masks.sort((a, b) => a.start - b.start);

  const lineStarts = [0];
  for (let i = source.indexOf('\n'); i !== -1; i = source.indexOf('\n', i + 1)) lineStarts.push(i + 1);

  return (row) => {
    const end = row + 1 < lineStarts.length ? lineStarts[row + 1] - 1 : source.length;
    let position = lineStarts[row];
    let out = '';
    for (const mask of masks) {
      if (mask.end <= position) continue;
      if (mask.start >= end) break;
      out += `${source.slice(position, Math.max(position, mask.start))}••••`;
      position = Math.min(mask.end, end);
    }
    return (out + source.slice(position, end)).trim().slice(0, MAX_EVIDENCE);
  };
}
