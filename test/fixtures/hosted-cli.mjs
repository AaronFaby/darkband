import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const source = fileURLToPath(new URL('../../cli/darkband.ts', import.meta.url));
const workerd = fileURLToPath(new URL('../../node_modules/.bin/workerd', import.meta.url));
const clockModule = new URL('./hosted-clock.mjs', import.meta.url).href;

export function childProcess(command, args, options, input, stdout = 'pipe') {
  const child = spawn(command, args, { ...options, stdio: ['pipe', stdout, 'pipe'] });
  const chunks = { stdout: [], stderr: [] };
  for (const name of ['stdout', 'stderr']) child[name]?.on('data', (chunk) => { chunks[name].push(chunk); });
  const read = (name) => Buffer.concat(chunks[name]);
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  const done = once(child, 'close').then(([status, signal]) => {
    const output = { stdout: read('stdout'), stderr: read('stderr') };
    return { status, signal, stdout: output.stdout.toString(), stderr: output.stderr.toString(), output };
  });
  return {
    done,
    async match(name, pattern) {
      for (let i = 0; i < 200; i++) {
        const match = read(name).toString().match(pattern);
        if (match) return match;
        if (child.exitCode !== null || child.signalCode !== null) break;
        await sleep(50);
      }
      throw new Error(`${command} ${args.join(' ')} did not emit ${pattern}\n${read('stdout')}\n${read('stderr')}`);
    },
    async stop(signal = 'SIGTERM') {
      child.kill(signal);
      const timer = setTimeout(() => child.kill('SIGKILL'), 2500).unref();
      try { await done; }
      finally { clearTimeout(timer); }
    },
  };
}

export async function initializedMasterPin({ done }) {
  const { status, signal, stdout, stderr } = await done;
  const output = `${stdout}\n${stderr}`;
  assert.equal(status, 0, `Remote init exited with ${status ?? signal}\n${output}`);
  const match = stderr.match(/^Organization master key SHA-256 ([a-f0-9]{64})\r?$/m);
  assert.ok(match, `Remote init did not print a valid organization master fingerprint\n${output}`);
  return match[1];
}

export async function workspace(t, { binary, tls = false, hostname = '127.0.0.1' } = {}) {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-hosted-cli-'));
  const command = binary ? join(cwd, 'darkband') : process.execPath;
  const children = new Set();
  t.after(async () => {
    try { await Promise.all([...children].map((child) => child.stop())); }
    finally { rmSync(cwd, { force: true, recursive: true }); }
  });
  if (binary) cpSync(binary, command);
  let tlsOptions;
  const cert = join(cwd, 'loopback.crt');
  if (tls) {
    const key = join(cwd, 'loopback.key');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
      '-nodes', '-days', '1', '-subj', '/CN=darkband-test', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
      '-keyout', key, '-out', cert], { stdio: ['ignore', 'ignore', 'pipe'] });
    tlsOptions = { key: readFileSync(key), cert: readFileSync(cert) };
  }
  function track(child) {
    children.add(child);
    child.done.then(() => children.delete(child), () => children.delete(child));
    return child;
  }
  function launch(args, { input, stdout, clock, env } = {}) {
    const prefix = binary ? [] : [
      ...(hostname === 'localhost' ? ['--dns-result-order=ipv4first'] : []),
      ...(clock ? ['--import', clockModule] : []), source,
    ];
    const options = { cwd, env: { ...process.env,
      ...(binary && { PATH: cwd, NODE_PATH: '', NODE_OPTIONS: '' }),
      ...(tls && { NODE_EXTRA_CA_CERTS: cert, NODE_TLS_REJECT_UNAUTHORIZED: '1' }),
      ...(clock && { DARKBAND_TEST_CLOCK: clock }), ...env,
    } };
    return track(childProcess(command, [...prefix, ...args], options, input, stdout));
  }
  async function cli(args, { failure, ...options } = {}) {
    const result = await launch(args, options).done;
    const diagnostic = `${args.join(' ')}\n${result.stdout}\n${result.stderr}`;
    if (failure) {
      assert.equal(result.status, 1, diagnostic);
      assert.equal(result.stdout, '', diagnostic);
      assert.match(result.stderr, failure);
    } else assert.equal(result.status, 0, diagnostic);
    return result.stdout;
  }
  // Use an unused port for bootstrap, which is intentionally independent of the relay.
  const reservation = createServer().listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const port = String(reservation.address().port);
  const origin = `http${tls ? 's' : ''}://${hostname}:${port}`;
  await new Promise((resolve) => reservation.close(resolve));
  function query(state, sql, ...params) {
    const db = new DatabaseSync(join(cwd, state, 'state.sqlite'), { readOnly: true, timeout: 5000 });
    try { return db.prepare(sql).get(...params); }
    finally { db.close(); }
  }
  function meta(state, key) {
    const row = query(state, 'SELECT value FROM metadata WHERE name = ?', key);
    return row ? JSON.parse(row.value) : undefined;
  }
  return { cwd, port, origin, tlsOptions, track, launch, cli, query, meta };
}

export async function startWorkerd({ cwd, port, tlsOptions, track }, bundle, pin, { now, monitorToken, versionMetadata } = {}) {
  const state = join(cwd, 'relay', pin);
  mkdirSync(state, { recursive: true });
  const clock = now === undefined ? '' : `Date.now = () => ${now * 1000};\n`;
  writeFileSync(join(cwd, 'worker.mjs'), clock + bundle);
  const config = join(cwd, 'worker.capnp');
  const socket = tlsOptions
    ? 'https = (options = (), tlsOptions = (keypair = (privateKey = embed "loopback.key", certificateChain = embed "loopback.crt")))'
    : 'http = ()';
  const versionBinding = versionMetadata ? `, (name = "DARKBAND_WORKER_VERSION", json = ${JSON.stringify(JSON.stringify({ id: "fixture" }))})` : '';
  const monitorBinding = monitorToken ? `, (name = "DARKBAND_MONITOR_TOKEN", text = "${monitorToken}")` : '';
  writeFileSync(config, `
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  sockets = [(name = "test", address = "127.0.0.1:${port}", ${socket}, service = "relay")],
  services = [
    (name = "state", disk = (path = ".", writable = true)),
    (name = "relay", worker = (
      modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
      compatibilityDate = "2026-12-10",
      bindings = [(name = "ROOMS", durableObjectNamespace = "Room"),
        (name = "DARKBAND_MASTER_SHA256", text = "${pin}")${monitorBinding}${versionBinding}],
      durableObjectNamespaces = [(className = "Room", uniqueKey = "hosted-cli-test", enableSql = true)],
      durableObjectStorage = (localDisk = "state"),
    )),
  ],
);
`);
  const relay = track(childProcess(workerd, ['serve', config, '--directory-path', `state=${state}`, '--control-fd', '1'], { cwd }));
  await relay.match('stdout', new RegExp(`"port":\\s*${port}`));
  return relay;
}

export async function eventually(check, message) {
  for (let i = 0; i < 200; i++) {
    const result = await check();
    if (result) return result;
    await sleep(50);
  }
  assert.fail(message);
}
