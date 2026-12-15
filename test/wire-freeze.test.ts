import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';

const root = join(import.meta.dirname, '..');
const reviewCommit = 'e54a9f31fce02c2a52c480cf30c3f31490f557fa';

function read(path: string): string {
  return readFileSync(join(root, path), 'utf8');
}

test('suite 2 freeze claims cite the Fable review note and fix trail', () => {
  const note = read('docs/fable-review.md');
  assert.match(note, /Independent cryptographic review with Fable/);
  assert.match(note, new RegExp(reviewCommit));
  assert.match(note, /issues\/11/);
  assert.match(note, /issues\/12/);
  assert.match(note, /issues\/13/);
  assert.match(note, /pull\/14/);

  for (const path of ['docs/plan.md', 'docs/pairwise.md', 'README.md']) {
    const text = read(path);
    assert.match(text, /\[independent cryptographic review with Fable\]\([^)]*fable-review\.md\)/);
    assert.match(text, new RegExp(reviewCommit));
    assert.match(text, /issues\/11/);
    assert.match(text, /issues\/13/);
    assert.match(text, /pull\/14/);
    assert.doesNotMatch(text, /no open findings/);
  }
});

test('frozen genesis is epoch 1, not a competing epoch-zero target', () => {
  const plan = read('docs/plan.md');
  assert.match(plan, /Suite 2 genesis is epoch 1/);
  assert.match(plan, /genesis use epoch 1/);
  assert.doesNotMatch(plan, /epoch-zero genesis/);
  assert.match(read('docs/identity.md'), /original room starts at epoch 1/);
});

test('audit disclaimers distinguish wire-format review from a full audit', () => {
  for (const path of ['docs/hosted-relay.md', 'docs/local-handoff.md', 'docs/plan.md', 'README.md']) {
    assert.match(read(path), /full product\s+security audit/i);
  }
});
