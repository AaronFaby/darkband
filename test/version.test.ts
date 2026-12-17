import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compareReleaseVersions, isReleaseVersion } from '../cli/version.ts';

test('release versions use bounded SemVer tags', () => {
  for (const tag of ['v0.0.0', 'v10.2.0-0.alpha-2', `v1.0.0-${'a'.repeat(93)}`]) {
    assert.ok(isReleaseVersion(tag), tag);
  }
  for (const tag of ['dev', '1.0.0', 'v01.0.0', 'v1.0.0-01', 'v1.0.0-a..1', 'v1.0.0-', 'v1.0.0+build',
    'v1.0.0\n', `v1.0.0-${'a'.repeat(94)}`]) {
    assert.ok(!isReleaseVersion(tag), JSON.stringify(tag));
  }
});

test('release ordering compares numeric components and prerelease identifiers', () => {
  const ordered = ['v1.0.0-alpha', 'v1.0.0-alpha.1', 'v1.0.0-alpha.2', 'v1.0.0-alpha.10',
    'v1.0.0-alpha.a-1', 'v1.0.0', 'v1.0.1', 'v1.0.10', 'v2.0.0', 'v10.0.0'];
  for (let i = 1; i < ordered.length; i++) {
    assert.ok(compareReleaseVersions(ordered[i - 1], ordered[i]) < 0);
    assert.ok(compareReleaseVersions(ordered[i], ordered[i - 1]) > 0);
  }
  assert.equal(compareReleaseVersions('v1.0.0-alpha-2', 'v1.0.0-alpha-2'), 0);
});
