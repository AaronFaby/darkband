import { cloudflare } from '@cloudflare/vite-plugin';
import { defineConfig } from 'vite';
import { isReleaseVersion } from './cli/version.ts';
import { buildWebAssets } from './scripts/web-assets.ts';

export default defineConfig(async () => {
  const version = process.env.DARKBAND_BUILD_VERSION ?? 'dev';
  if (version !== 'dev' && !isReleaseVersion(version)) throw new Error('Invalid Darkband build version');
  return {
    plugins: [cloudflare()],
    define: { DARKBAND_WEB_ASSETS: await buildWebAssets(), DARKBAND_BUILD_VERSION: JSON.stringify(version) },
  };
});
