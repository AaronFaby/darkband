import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { nowSeconds, randomId } from '../../cli/provision.ts';
import { refill } from '../../cli/relay.ts';
import { directory, openState, storeMetadata } from '../../cli/state.ts';
import { generateSigningKeyPair } from '../../src/crypto/mldsa.ts';
import { encode, issue, prove, verifyRoom } from '../../src/local.ts';

const source = fileURLToPath(new URL('../../cli/darkband.ts', import.meta.url));
const relayScript = fileURLToPath(new URL('../../relay/serve.mjs', import.meta.url));
export const alias = 'handoff';

function cliCommand(state, args) {
  const binary = process.env.DARKBAND_BIN;
  const command = binary ? resolve(binary) : process.execPath;
  const prefix = binary ? [] : [source];
  const env = binary ? { ...process.env, PATH: state, NODE_PATH: '', NODE_OPTIONS: '' } : process.env;
  return { command, argv: [...prefix, ...args, '--state-dir', state], options: { cwd: state, env } };
}

export function spawnCli(state, args, env = {}) {
  const { command, argv, options } = cliCommand(state, args);
  return spawn(command, argv, { ...options, env: { ...options.env, ...env } });
}

export function cli(state, args, input = '') {
  const { command, argv, options } = cliCommand(state, args);
  return new Promise((resolve) => {
    const child = execFile(command, argv, { ...options, timeout: 10000 },
      (error, stdout, stderr) => resolve({ code: error ? error.code ?? error.signal : 0, stdout, stderr }));
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

export async function fixture(t, { members = 2, publishReviewer = true, fallbackDays = 0 } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'darkband-send-'));
  const child = spawn(process.execPath, [relayScript, '--port', '0', '--data-dir', join(root, 'relay')], {
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const exit = once(child, 'exit');
  const databases = [];
  t.after(async () => {
    child.kill('SIGTERM');
    try { await exit; }
    finally {
      for (const db of databases) db.close();
      await rm(root, { recursive: true, force: true });
    }
  });
  const lines = createInterface({ input: child.stdout });
  let relay;
  try {
    const [line] = await Promise.race([
      once(lines, 'line', { signal: AbortSignal.timeout(10000) }),
      exit.then(() => { throw new Error('Relay exited before starting'); }),
    ]);
    relay = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:\d+)$/.exec(line)?.[1];
    assert.ok(relay, line);
  } finally {
    lines.close();
  }

  const [master, admin, revoker, ...peers] = Array.from({ length: members + 3 }, () => generateSigningKeyPair());
  const issuedAt = nowSeconds() - 600;
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay, agentId: randomId(), instanceId: randomId(), nonce: randomId(),
    expiresAt: issuedAt + 3600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, issuedAt));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, issuedAt, fallbackDays);
  const room = await verifyRoom(manifest, nowSeconds());
  const agents = peers.map(({ privateSeed: seed }, own) => {
    const state = directory(join(root, String(own)), true, true);
    const db = openState(state);
    databases.push(db);
    const enrollment = { seed: encode(seed), proof: proofs[own] };
    storeMetadata(db, 'enrollment', enrollment);
    db.prepare('INSERT INTO rooms (id, alias, manifest) VALUES (?, ?, ?)').run(room.id, alias, JSON.stringify(manifest));
    return { state, db, context: { room, manifest, enrollment, own }, seed };
  });
  if (publishReviewer) await refill(agents[1].db, agents[1].context);
  return agents;
}

export function successful(result) {
  assert.equal(result.code, 0, result.stderr);
  return result.stdout;
}
