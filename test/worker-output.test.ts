import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { deploymentRequests } from '../cli/deploy.ts';
import { workerOutput } from '../cli/worker-output.ts';

test('guided deployment prepares the bundled relay and binds it to the supplied Worker and pin', async () => {
  const workerName = 'darkband-test-relay';
  const pin = '7a'.repeat(32);
  const { config, bundle } = await workerOutput(workerName, pin);

  const limited = deploymentRequests({ config, bundle }, workerName, pin, undefined, true, '2097152');
  assert.deepEqual(limited.version.bindings.find(b => b.name === 'DARKBAND_ATTACHMENT_BYTES'),
    { name: 'DARKBAND_ATTACHMENT_BYTES', type: 'plain_text', text: '2097152' });
  for (const limit of ['-1', '0', '26214401', '25M']) {
    assert.throws(() => deploymentRequests({ config, bundle }, workerName, pin, undefined, true, limit), /DARKBAND_ATTACHMENT_BYTES/);
  }
  assert.equal(config.name, workerName);
  assert.deepEqual(config.env, {
    ROOMS: { type: 'durable-object', worker: workerName, exportName: 'Room' },
    DARKBAND_MASTER_SHA256: { type: 'text', value: pin },
  });
  assert.deepEqual(config.exports, { Room: { type: 'durable-object', storage: 'sqlite' } });
  assert.deepEqual(config.manifest, { type: 'partial', mainModule: 'index.js', modules: {} });
  assert.equal(config.previewUrls, false);
  assert.deepEqual(config.compatibilityFlags, ['global_fetch_strictly_public']);
  assert.throws(() => deploymentRequests({ config: { ...config, compatibilityFlags: [] }, bundle }, workerName, pin),
    /Invalid bundled deployment configuration/);
  assert.equal(config.observability?.redactQueryString, true);
  assert.match(bundle, /DARKBAND_MASTER_SHA256/);
  assert.doesNotMatch(bundle, /sourceMappingURL/);
  assert.ok(!bundle.includes(fileURLToPath(new URL('../', import.meta.url))));
  assert.throws(() => deploymentRequests({ config, bundle }, workerName, '0'.repeat(64)),
    /Invalid bundled deployment configuration/);
  assert.throws(() => deploymentRequests({ config, bundle }, 'another-worker', pin),
    /Invalid bundled deployment configuration/);
  config.env.DARKBAND_MASTER_SHA256.value = 'invalid';
  assert.throws(() => deploymentRequests({ config, bundle }, workerName, 'invalid'),
    /Invalid bundled deployment configuration/);
});
