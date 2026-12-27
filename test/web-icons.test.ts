import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import ts from 'typescript';

test('static inbox icon references have SVG symbols', () => {
  const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  const symbols = new Set(Array.from(html.matchAll(/<symbol\b[^>]*\sid\s*=\s*["']([^"']+)["']/g), match => match[1]));
  const app = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
  const source = ts.createSourceFile('app.js', app, ts.ScriptTarget.Latest);
  const missing = new Set<string>();

  function visit(node: ts.Node) {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const name = node.expression.text;
      const graphic = name === 'icon' ? node.arguments[0] : name === 'button' ? node.arguments[1] : undefined;
      if (graphic && ts.isStringLiteralLike(graphic) && !symbols.has(graphic.text)) missing.add(graphic.text);
    }
    ts.forEachChild(node, visit);
  }

  visit(source);
  assert.deepEqual([...missing], [], 'Inbox icons missing SVG symbols');
});
