import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const web = new URL('../web/', import.meta.url);
const path = (name: string) => fileURLToPath(new URL(name, web));

export async function buildWebAssets() {
  const [html, css, icon, { outputFiles }] = await Promise.all([
    readFile(path('index.html'), 'utf8'),
    readFile(path('style.css'), 'utf8'),
    readFile(path('favicon.svg'), 'utf8'),
    build({ entryPoints: [path('app.js')], bundle: true, format: 'esm', minify: true, write: false }),
  ]);
  const files: Record<string, string> = {};
  const assets: Record<string, { type: string; body: string; digest?: string }> = {};
  let page = html.replace('<title>', '<meta name="darkband-master" content="DARKBAND_PUBLIC_MASTER_PIN">\n  <title>');
  for (const { name, ext, body, type } of [
    { name: 'style', ext: 'css', body: css, type: 'text/css' },
    { name: 'app', ext: 'js', body: outputFiles[0].text, type: 'text/javascript' },
    { name: 'favicon', ext: 'svg', body: icon, type: 'image/svg+xml' },
  ]) {
    const hash = createHash('sha256').update(body).digest();
    const hex = hash.toString('hex');
    const base64 = hash.toString('base64');
    const route = `/web/${name}.${hex}.${ext}`;
    files[route] = hex;
    assets[route] = { type, body, digest: `sha-256=:${base64}:` };
    const tagPath = `"/${name}.${ext}"`;
    if (!page.includes(tagPath)) throw new Error(`Missing Darkband HTML asset ${name}.${ext}`);
    // Browsers check subresource integrity on scripts and stylesheets.
    page = page.replace(tagPath, name === 'favicon' ? `"${route}"` : `"${route}" integrity="sha256-${base64}"`);
  }
  assets['/web/'] = { type: 'text/html', body: page };
  const version = createHash('sha256').update(JSON.stringify(files)).digest('hex');
  assets['/web/manifest.json'] = { type: 'application/json', body: JSON.stringify({ version, files }) };
  return JSON.stringify(assets);
}
