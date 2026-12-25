import type { Node } from 'web-tree-sitter';

const WRAPPERS = new Set(['parenthesized_expression', 'as_expression', 'satisfies_expression', 'non_null_expression']);
const LITERALS = new Set(['string', 'number', 'true', 'false', 'null', 'undefined', 'regex']);
const COLLECTED = new Set([
  'variable_declarator', 'public_field_definition', 'pair', 'assignment_expression',
  'augmented_assignment_expression', 'call_expression', 'new_expression', 'binary_expression',
  'template_string', 'jsx_attribute', 'import_statement', 'identifier',
  'shorthand_property_identifier_pattern', 'comment', 'string_fragment',
]);
const isConcat = (n: Node) => n.type === 'binary_expression' && n.childForFieldName('operator')?.type === '+';

/**
 * Facts about one parsed file that rules share. This is a per-file approximation:
 * it does not follow values across functions or files, and anything it cannot
 * prove constant counts as dynamic.
 */
export class FileModel {
  private readonly nodes = new Map<string, Node[]>();
  private readonly parents = new Map<number, Node>();
  private readonly constants = new Map<string, Node>();
  private readonly processModules = new Set<string>();
  private readonly processFunctions = new Map<string, string>();
  private readonly staticMemo = new Map<number, boolean>();

  constructor(root: Node) {
    this.index(root);
    this.collectConstants();
    this.collectChildProcess();
  }

  private index(root: Node): void {
    // One cursor pass that also records parents. `node.parent` searches down from
    // the root on every call, which is quadratic on deeply nested code.
    const cursor = root.walk();
    const ancestors: Node[] = [];
    try {
      for (;;) {
        const node = cursor.currentNode;
        const parent = ancestors.at(-1);
        if (parent) this.parents.set(node.id, parent);
        if (COLLECTED.has(node.type)) {
          const list = this.nodes.get(node.type);
          if (list) list.push(node);
          else this.nodes.set(node.type, [node]);
        }
        if (cursor.gotoFirstChild()) {
          ancestors.push(node);
          continue;
        }
        while (!cursor.gotoNextSibling()) {
          if (!cursor.gotoParent()) return;
          ancestors.pop();
        }
      }
    } finally {
      cursor.delete();
    }
  }

  all(...types: string[]): Node[] {
    return types.flatMap((type) => this.nodes.get(type) ?? []);
  }

  unwrap(node: Node): Node {
    let current = node;
    while (WRAPPERS.has(current.type) && current.namedChild(0)) current = current.namedChild(0)!;
    return current;
  }

  /** Follow an identifier to its initializer when it is an unambiguous `const`. */
  resolve(node: Node): Node {
    let current = this.unwrap(node);
    for (let i = 0; i < 10 && current.type === 'identifier'; i++) {
      const init = this.constants.get(current.text);
      if (!init) break;
      current = this.unwrap(init);
    }
    return current;
  }

  /** Text of a string or a template without substitutions, otherwise null. */
  literalText(node: Node): string | null {
    if (node.type === 'string') return node.text.slice(1, -1);
    if (node.type === 'template_string' && !node.namedChildren.some((c) => c.type === 'template_substitution')) {
      return node.text.slice(1, -1);
    }
    return null;
  }

  isStatic(input: Node, depth = 0): boolean {
    const node = this.unwrap(input);
    if (LITERALS.has(node.type)) return true;
    const known = this.staticMemo.get(node.id);
    if (known !== undefined) return known;
    if (depth > 40) return false;
    // Assume dynamic while evaluating, so a self-referencing const terminates.
    this.staticMemo.set(node.id, false);
    const every = (nodes: (Node | null)[]) => nodes.every((n) => n !== null && this.isStatic(n, depth + 1));
    let result = false;
    if (node.type === 'identifier') {
      const init = this.constants.get(node.text);
      result = init !== undefined && every([init]);
    } else if (isConcat(node)) {
      result = every(this.operands(node));
    } else if (node.type === 'template_string') {
      result = every(node.namedChildren.filter((c) => c.type === 'template_substitution').map((c) => c.namedChild(0)));
    } else if (node.type === 'ternary_expression') {
      result = every([node.childForFieldName('consequence'), node.childForFieldName('alternative')]);
    }
    this.staticMemo.set(node.id, result);
    return result;
  }

  /** Known text of a concatenation or template, with `?` for each unknown part. */
  staticText(node: Node): string {
    return this.operands(node).map((part) => {
      const value = this.resolve(part);
      const literal = this.literalText(value);
      if (literal !== null) return literal;
      if (value.type !== 'template_string') return '?';
      return value.namedChildren.map((c) => (c.type === 'template_substitution' ? '?' : c.text)).join('');
    }).join('');
  }

  parentOf(node: Node): Node | undefined {
    return this.parents.get(node.id);
  }

  isInsideConcat(node: Node): boolean {
    let parent = this.parentOf(node);
    while (parent && WRAPPERS.has(parent.type)) parent = this.parentOf(parent);
    return parent !== undefined && isConcat(parent);
  }

  isSanitized(node: Node): boolean {
    const value = this.resolve(node);
    return value.type === 'call_expression' && value.childForFieldName('function')?.text === 'DOMPurify.sanitize';
  }

  /** Original child_process function name for a callee, following imports and aliases. */
  childProcessFunction(callee: Node | null): string | null {
    if (!callee) return null;
    if (callee.type === 'identifier') return this.processFunctions.get(callee.text) ?? null;
    if (callee.type !== 'member_expression') return null;
    const object = callee.childForFieldName('object');
    if (!object) return null;
    const isModule = this.isProcessRequire(object)
      || (object.type === 'identifier' && this.processModules.has(object.text));
    return isModule ? callee.childForFieldName('property')?.text ?? null : null;
  }

  /** Parts of a `+` chain, in order. Iterative so long chains can't overflow the stack. */
  private operands(node: Node): Node[] {
    const parts: Node[] = [];
    const stack = [node];
    while (stack.length) {
      const current = this.unwrap(stack.pop()!);
      const left = current.childForFieldName('left');
      const right = current.childForFieldName('right');
      if (isConcat(current) && left && right) stack.push(right, left);
      else parts.push(current);
    }
    return parts;
  }

  private collectConstants(): void {
    const ambiguous = new Set<string>();
    const declared = new Map<string, Node>();
    for (const n of this.all('variable_declarator')) {
      const name = n.childForFieldName('name');
      const value = n.childForFieldName('value');
      if (name?.type !== 'identifier') continue;
      const isConst = this.parentOf(n)?.childForFieldName('kind')?.text === 'const';
      if (!isConst || !value || declared.has(name.text)) ambiguous.add(name.text);
      else declared.set(name.text, value);
    }
    // The same name bound elsewhere (parameter, loop, destructuring) might shadow the const.
    for (const n of this.all('shorthand_property_identifier_pattern')) ambiguous.add(n.text);
    const BINDERS = new Set([
      'required_parameter', 'optional_parameter', 'rest_pattern', 'array_pattern', 'assignment_pattern',
      'pair_pattern', 'object_assignment_pattern', 'catch_clause', 'for_in_statement',
      'function_declaration', 'function_expression', 'import_specifier', 'import_clause', 'namespace_import',
    ]);
    for (const n of this.all('identifier')) {
      const parent = this.parentOf(n);
      if (!parent) continue;
      if (BINDERS.has(parent.type)) ambiguous.add(n.text);
      if (parent.type === 'arrow_function' && parent.childForFieldName('parameter')?.id === n.id) ambiguous.add(n.text);
    }
    for (const [name, value] of declared) if (!ambiguous.has(name)) this.constants.set(name, value);
  }

  private isProcessModuleName(node: Node | null | undefined): boolean {
    const text = node ? this.literalText(node) : null;
    return text === 'child_process' || text === 'node:child_process';
  }

  private isProcessRequire(node: Node): boolean {
    return node.type === 'call_expression'
      && node.childForFieldName('function')?.text === 'require'
      && this.isProcessModuleName(node.childForFieldName('arguments')?.namedChild(0));
  }

  private collectChildProcess(): void {
    for (const statement of this.all('import_statement')) {
      if (!this.isProcessModuleName(statement.childForFieldName('source'))) continue;
      for (const n of statement.descendantsOfType('import_specifier')) {
        const name = n.childForFieldName('name')?.text;
        if (name) this.processFunctions.set(n.childForFieldName('alias')?.text ?? name, name);
      }
      // Default and namespace imports: `import cp from` and `import * as cp from`.
      for (const n of statement.descendantsOfType('identifier')) {
        const parent = this.parentOf(n)?.type;
        if (parent === 'import_clause' || parent === 'namespace_import') this.processModules.add(n.text);
      }
    }
    for (const n of this.all('variable_declarator')) {
      const name = n.childForFieldName('name');
      const value = n.childForFieldName('value');
      if (!name || !value) continue;
      if (this.isProcessRequire(value)) {
        if (name.type === 'identifier') this.processModules.add(name.text);
        for (const p of name.namedChildren) {
          if (p.type === 'shorthand_property_identifier_pattern') this.processFunctions.set(p.text, p.text);
          if (p.type === 'pair_pattern') {
            const key = p.childForFieldName('key')?.text;
            const local = p.childForFieldName('value')?.text;
            if (key && local) this.processFunctions.set(local, key);
          }
        }
      } else if (name.type === 'identifier') {
        // `const run = cp.exec`
        const original = this.childProcessFunction(value);
        if (original) this.processFunctions.set(name.text, original);
      }
    }
  }
}
