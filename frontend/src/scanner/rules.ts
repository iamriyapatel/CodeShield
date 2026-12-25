import type { Node } from 'web-tree-sitter';
import type { Confidence, Severity } from '../types.ts';
import type { FileModel } from './model.ts';

export interface Match {
  node: Node;
  severity?: Severity;
  confidence?: Confidence;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  remediation: string;
  find(model: FileModel): Match[];
}

const SECRET_NAME = /(api[_-]?key|secret|password|passwd|token|private[_-]?key|credentials?)$/i;
const SQL = /^\s*(SELECT\b[\s\S]*\bFROM\b|INSERT\s+INTO\b|UPDATE\b[\s\S]+\bSET\b|DELETE\s+FROM\b)/i;

/** String literals assigned to a credential-like name. Also used to mask evidence. */
export function findSecretLiterals(model: FileModel): Node[] {
  const found: Node[] = [];
  const check = (name: Node | null, value: Node | null) => {
    if (!name || !value) return;
    const target = name.type === 'member_expression' ? name.childForFieldName('property') : name;
    const label = target?.text.replace(/^['"#]|['"]$/g, '') ?? '';
    const literal = model.unwrap(value);
    const text = model.literalText(literal);
    if (text !== null && text.length >= 8 && SECRET_NAME.test(label)) found.push(literal);
  };
  for (const n of model.all('variable_declarator', 'public_field_definition')) {
    check(n.childForFieldName('name'), n.childForFieldName('value'));
  }
  for (const n of model.all('pair')) check(n.childForFieldName('key'), n.childForFieldName('value'));
  for (const n of model.all('assignment_expression')) check(n.childForFieldName('left'), n.childForFieldName('right'));
  return found;
}

const args = (call: Node): Node[] =>
  call.childForFieldName('arguments')?.namedChildren.filter((n) => n.type !== 'comment') ?? [];

const GLOBALS = new Set(['window', 'globalThis', 'self', 'global']);

/** `name(...)` or `window.name(...)`. */
function callsGlobal(callee: Node | null, name: string): boolean {
  if (callee?.type === 'identifier') return callee.text === name;
  return callee?.type === 'member_expression'
    && GLOBALS.has(callee.childForFieldName('object')?.text ?? '')
    && callee.childForFieldName('property')?.text === name;
}

export const rules: Rule[] = [
  {
    id: 'CS001',
    title: 'Potential hardcoded secret',
    severity: 'High',
    confidence: 'Medium',
    description: 'A credential-like value appears to be assigned directly in source code.',
    remediation: 'Move secrets to a managed environment variable or secret store and rotate exposed credentials.',
    find: (model) => findSecretLiterals(model).map((node) => ({
      node,
      // Text with spaces under a "password" key is often a UI label, not a credential.
      confidence: /\s/.test(model.literalText(node) ?? '') ? 'Low' : 'Medium',
    })),
  },
  {
    id: 'CS002',
    title: 'Dynamic code execution',
    severity: 'High',
    confidence: 'High',
    description: 'eval and the Function constructor execute strings as code and can turn attacker-controlled input into code execution.',
    remediation: 'Avoid eval and Function; use explicit, constrained parsing or dispatch logic.',
    find(model) {
      const matches: Match[] = [];
      const add = (node: Node) => {
        const dynamic = args(node).some((arg) => !model.isStatic(arg));
        matches.push(dynamic ? { node } : { node, severity: 'Low' });
      };
      for (const call of model.all('call_expression')) {
        const callee = call.childForFieldName('function');
        if (callsGlobal(callee, 'eval') || callsGlobal(callee, 'Function')) add(call);
      }
      for (const n of model.all('new_expression')) {
        if (callsGlobal(n.childForFieldName('constructor'), 'Function')) add(n);
      }
      return matches;
    },
  },
  {
    id: 'CS003',
    title: 'Potential command injection',
    severity: 'Critical',
    confidence: 'Medium',
    description: 'A shell command is built from a value that is not constant. If an attacker can influence it, they can run their own commands.',
    remediation: 'Prefer execFile with fixed arguments and validate every user-controlled value.',
    find: (model) => model.all('call_expression')
      .filter((call) => {
        const name = model.childProcessFunction(call.childForFieldName('function'));
        const command = args(call)[0];
        return (name === 'exec' || name === 'execSync') && command && !model.isStatic(command);
      })
      .map((node) => ({ node })),
  },
  {
    id: 'CS004',
    title: 'Potential SQL injection',
    severity: 'High',
    confidence: 'Medium',
    description: 'A SQL statement is assembled by inserting a non-constant value into the query text.',
    remediation: 'Use parameterized queries or the database client’s safe query builder.',
    find(model) {
      const matches: Match[] = [];
      for (const node of model.all('binary_expression', 'template_string')) {
        // Report the whole concatenation once, not each nested part.
        if (model.isInsideConcat(node)) continue;
        // sql`...${x}` tags normally parameterize their values.
        if (node.type === 'template_string' && model.parentOf(node)?.type === 'call_expression') continue;
        if (!model.isStatic(node) && SQL.test(model.staticText(node))) matches.push({ node });
      }
      return matches;
    },
  },
  {
    id: 'CS005',
    title: 'Unsafe HTML rendering',
    severity: 'High',
    confidence: 'Medium',
    description: 'Non-constant HTML is inserted into a document and may enable cross-site scripting.',
    remediation: 'Render trusted structured data or sanitize HTML with a well-maintained allowlist sanitizer.',
    find(model) {
      const matches: Match[] = [];
      const check = (node: Node, html: Node | null | undefined) => {
        if (html && !model.isStatic(html) && !model.isSanitized(html)) matches.push({ node });
      };
      for (const n of model.all('assignment_expression', 'augmented_assignment_expression')) {
        const property = n.childForFieldName('left')?.childForFieldName('property')?.text;
        if (property === 'innerHTML' || property === 'outerHTML') check(n, n.childForFieldName('right'));
      }
      for (const call of model.all('call_expression')) {
        const callee = call.childForFieldName('function');
        const property = callee?.childForFieldName('property')?.text;
        if (property === 'insertAdjacentHTML') check(call, args(call)[1]);
        if ((property === 'write' || property === 'writeln') && callee?.childForFieldName('object')?.text === 'document') {
          for (const arg of args(call)) check(call, arg);
        }
      }
      for (const attr of model.all('jsx_attribute')) {
        if (attr.namedChild(0)?.text !== 'dangerouslySetInnerHTML') continue;
        const value = attr.namedChild(1)?.namedChild(0);
        const object = value ? model.resolve(value) : null;
        const html = object?.type === 'object'
          ? object.namedChildren.find((p) => p.type === 'pair' && p.childForFieldName('key')?.text === '__html')?.childForFieldName('value')
          : null;
        // If the object can't be inspected, treat it as dynamic.
        check(attr, html ?? value);
      }
      return matches;
    },
  },
];
