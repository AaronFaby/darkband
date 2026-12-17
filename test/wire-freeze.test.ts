import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';

const root = join(import.meta.dirname, '..');
const reviewCommit = 'e54a9f31fce02c2a52c480cf30c3f31490f557fa';

function read(path: string): string {
  return readFileSync(join(root, path), 'utf8');
}

test('suite 2 freeze claims attribute the AI review and cite the fix trail', () => {
  const note = read('docs/fable-review.md');
  assert.match(note, /Claude \(Anthropic's AI model\) reviewed commit/);
  assert.doesNotMatch(note, /\bindependent\s+cryptographic\s+review\b/i);
  assert.match(note, new RegExp(reviewCommit));
  assert.match(note, /issues\/11/);
  assert.match(note, /issues\/12/);
  assert.match(note, /issues\/13/);
  assert.match(note, /pull\/14/);

  for (const path of ['docs/plan.md', 'docs/pairwise.md', 'README.md']) {
    const text = read(path);
    assert.match(text, /\[cryptographic review by Claude \(AI\)\]\([^)]*fable-review\.md\)/);
    assert.doesNotMatch(text, /\[independent\s+cryptographic\s+review[^\]]*\]\([^)]*fable-review\.md\)/i, path);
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
  for (const path of ['docs/hosted-relay.md', 'docs/local-handoff.md', 'docs/plan.md',
    'docs/cryptographic-review.md', 'docs/fable-review.md', 'README.md']) {
    assert.match(read(path), /full product\s+security audit/i);
  }
});

test('the review report links to the recorded suite 2 freeze', () => {
  const report = read('docs/cryptographic-review.md');
  assert.match(report, new RegExp(reviewCommit));
  assert.match(report, /\]\(plan\.md#8-first-milestone-3-to-4-agents\)/);
  assert.doesNotMatch(report, /before\s+a\s+wire-format\s+freeze/i);
});

test('the review cites the historical suite and differential check totals on their bullets', () => {
  const bullets = read('docs/cryptographic-review.md').split(/^(?:- |#+ )/m);
  const ci = bullets.find(bullet => bullet.includes('/actions/runs/49119193614/job/151096348997'));
  assert.ok(ci, 'missing the CI results link');
  assert.match(ci, /\b57\b\s+TypeScript/i);
  assert.match(ci, /\b42\b\s+Python/i);
  assert.match(ci, /\b16\b\s+interoperability/i);

  const parity = bullets.find(bullet => bullet.includes('105'));
  assert.ok(parity, 'missing the differential checks');
  assert.match(parity, /\b105\s+payload/i);
  assert.match(parity, /\b173\s+envelope/i);
  assert.match(parity, /\]\(https:\/\/github\.com\/AaronFaby\/darkband\/issues\/12\)/);
});

test('the review links the retention regression tests in both clients', () => {
  const report = read('docs/cryptographic-review.md');
  assert.match(report, /\]\(\.\.\/test\/identity\.test\.ts\)/);
  assert.match(report, /\]\(\.\.\/python\/tests\/test_identity\.py\)/);
});
