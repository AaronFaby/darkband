import { bindings, defineConfig, exports } from '@cloudflare/config/public';

const name = 'darkband-relay';

export default defineConfig({
  worker: () => {
    const pin = process.env.DARKBAND_MASTER_SHA256;
    if (pin === undefined || pin.length !== 64 || !/^[0-9a-f]+$/.test(pin)) {
      throw new Error('Set DARKBAND_MASTER_SHA256 to the SHA-256 fingerprint of the raw organization master public key');
    }
    return {
      name,
      entrypoint: './relay/worker.mjs',
      compatibilityDate: '2026-12-10',
      compatibilityFlags: ['global_fetch_strictly_public'],
      previewUrls: false,
      observability: {
        enabled: true,
        redactQueryString: true,
        logs: { enabled: true },
        traces: { enabled: true },
      },
      exports: { Room: exports.durableObject({ storage: 'sqlite' }) },
      env: {
        ROOMS: bindings.durableObject({ worker: name, exportName: 'Room' }),
        DARKBAND_MASTER_SHA256: bindings.text(pin),
      },
    };
  },
});
