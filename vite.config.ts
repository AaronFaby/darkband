import { cloudflare } from '@cloudflare/vite-plugin';
import { defineConfig } from 'vite';
import { buildWebAssets } from './scripts/web-assets.ts';

export default defineConfig(async () => ({
  plugins: [cloudflare()],
  define: { DARKBAND_WEB_ASSETS: await buildWebAssets() },
}));
