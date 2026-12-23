import assert from 'node:assert/strict';
import { createRequire, registerHooks } from 'node:module';
import { test } from 'node:test';

const load = createRequire(import.meta.url);
const { openclaw } = load('../package.json');
const manifest = load('../openclaw.plugin.json');

test('OpenClaw manifest entries expose setup and register the channel', async t => {
  const sdk = 'data:text/javascript,' + encodeURIComponent(`
    export const defineSetupPluginEntry = plugin => ({ plugin });
    export const defineChannelPluginEntry = ({ id, name, description, plugin }) => ({
      id, name, description, channelPlugin: plugin,
      register(api) { api.registerChannel({ plugin }); },
    });
  `);
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === 'openclaw/plugin-sdk/channel-core') return { url: sdk, shortCircuit: true };
      return nextResolve(specifier, context);
    },
  });
  t.after(() => hooks.deregister());

  assert.equal(manifest.id, 'darkband');
  assert.deepEqual(manifest.channels, ['darkband']);
  assert.equal(openclaw.channel.id, 'darkband');
  assert.equal(openclaw.extensions.length, 1);
  const root = new URL('../', import.meta.url);
  const { default: setup } = await import(new URL(openclaw.setupEntry, root));
  const { default: entry } = await import(new URL(openclaw.extensions[0], root));

  assert.equal(setup.plugin.id, manifest.id);
  assert.deepEqual(setup.plugin.configSchema, manifest.channelConfigs.darkband);
  assert.equal(typeof setup.plugin.config.resolveAccount, 'function');
  assert.equal(setup.plugin.gateway, undefined);
  assert.equal(setup.plugin.outbound, undefined);

  const registrations = [];
  entry.register({ registrationMode: 'full', registerChannel: registration => registrations.push(registration) });
  assert.equal(entry.id, manifest.id);
  assert.equal(entry.name, manifest.name);
  assert.equal(entry.channelPlugin.id, manifest.id);
  assert.deepEqual(registrations, [{ plugin: entry.channelPlugin }]);
  assert.equal(typeof entry.channelPlugin.gateway.startAccount, 'function');
  assert.equal(entry.channelPlugin.outbound.deliveryMode, 'direct');
  assert.equal(typeof entry.channelPlugin.outbound.sendText, 'function');
  assert.equal(typeof entry.channelPlugin.outbound.sendMedia, 'function');
});
