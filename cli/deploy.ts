import { hash } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { hostedDeployment } from './hosted-admin.ts';
import { responseJSON } from './http.ts';
import { workerOutput } from './worker-output.ts';

const dnsLabel = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const workersOrigin = new RegExp(`^https://(${dnsLabel})\\.(${dnsLabel})\\.workers\\.dev$`);
const hexSecret = /^[0-9a-f]{64}$/;
const accountOrWorkerId = /^[0-9a-f]{32}$/;
const credentialHelp = 'Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN with Workers Scripts Write access to that account';

export function deploymentRequests(
  output: Awaited<ReturnType<typeof workerOutput>>, name: string, masterHash: string, monitorToken?: string,
) {
  const { config, bundle } = output;
  const room = config.env?.ROOMS;
  const pin = config.env?.DARKBAND_MASTER_SHA256;
  const roomExport = config.exports?.Room;
  const mainModule = config.manifest?.mainModule;
  if (config.name !== name || room?.type !== 'durable-object' || room.worker !== name || room.exportName !== 'Room'
    || pin?.type !== 'text' || pin.value !== masterHash || pin.value.length !== 64 || !hexSecret.test(pin.value)
    || roomExport?.type !== 'durable-object' || !('storage' in roomExport) || roomExport.storage !== 'sqlite'
    || mainModule !== 'index.js' || !bundle || !config.compatibilityDate || config.previewUrls !== false
    || config.observability?.redactQueryString !== true) {
    throw new Error('Invalid bundled deployment configuration');
  }
  const { observability } = config;
  const worker = {
    name: config.name,
    subdomain: { enabled: true, previews_enabled: config.previewUrls },
    observability: {
      enabled: observability.enabled,
      redact_query_string: observability.redactQueryString,
      logs: { enabled: observability.logs?.enabled },
      traces: { enabled: observability.traces?.enabled },
    },
  };
  const bindings = [
    { name: 'ROOMS', type: 'durable_object_namespace', class_name: room.exportName },
    { name: 'DARKBAND_MASTER_SHA256', type: 'plain_text', text: pin.value },
  ];
  if (monitorToken !== undefined) {
    if (monitorToken.length !== 64 || !hexSecret.test(monitorToken)) {
      throw new Error('Set DARKBAND_MONITOR_TOKEN to a 32-byte lowercase hex secret or unset it');
    }
    bindings.push({ name: 'DARKBAND_MONITOR_TOKEN', type: 'secret_text', text: monitorToken });
  }
  const version = {
    main_module: mainModule,
    modules: [{ name: mainModule, content_type: 'application/javascript+module', content_base64: Buffer.from(bundle).toString('base64') }],
    compatibility_date: config.compatibilityDate,
    compatibility_flags: config.compatibilityFlags,
    exports: { Room: { type: roomExport.type, storage: roomExport.storage } },
    bindings,
  };
  return { worker, version };
}

class CloudflareError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function cloudflareRequest(url: string, token: string, operation: string, body?: object) {
  const response = await fetch(url, {
    method: body === undefined ? 'GET' : 'POST',
    redirect: 'error',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(body === undefined ? 10_000 : 60_000),
  }).catch(() => { throw new Error(`${operation} could not reach Cloudflare`); });
  const envelope = await responseJSON(response, 65_536).catch(() => undefined);
  if (!response.ok || envelope?.success !== true) {
    const code: unknown = Array.isArray(envelope?.errors) ? envelope.errors[0]?.code : undefined;
    const detail = typeof code === 'number' && Number.isSafeInteger(code) ? `, code ${code}` : '';
    const permissionHelp = response.status === 401 || response.status === 403 ? `. ${credentialHelp}` : '';
    throw new CloudflareError(`${operation} failed (HTTP ${response.status}${detail})${permissionHelp}`, response.status);
  }
  const result = envelope.result;
  if (typeof result !== 'object' || result === null || Array.isArray(result)) {
    throw new Error(`${operation} returned an invalid response`);
  }
  return result as Record<string, unknown>;
}

async function healthyRelay(url: string): Promise<boolean> {
  for (const delay of [0, 1000, 2000, 4000, 4000, 4000]) {
    if (delay > 0) await sleep(delay);
    const response = await fetch(url, {
      redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(4000),
    }).catch(() => undefined);
    if (response?.status === 200) {
      const result = await responseJSON(response, 1024).catch(() => undefined);
      if (result?.ok === true) return true;
    } else {
      await response?.body?.cancel().catch(() => {});
    }
  }
  return false;
}

export async function deploy(statePath: string, apply: boolean): Promise<void> {
  const { relay, masterHash } = hostedDeployment(statePath);
  const origin = typeof relay === 'string' && workersOrigin.exec(relay);
  if (!origin || origin[0] !== relay) {
    throw new Error('Deployment requires a hosted administrator initialized with https://WORKER.SUBDOMAIN.workers.dev');
  }
  if (typeof masterHash !== 'string' || masterHash.length !== 64 || !hexSecret.test(masterHash)) {
    throw new Error('Hosted administrator state has an invalid master fingerprint');
  }
  const [, name, subdomain] = origin;
  const output = await workerOutput(name, masterHash);
  const requests = deploymentRequests(output, name, masterHash, process.env.DARKBAND_MONITOR_TOKEN);
  if (!apply) {
    console.log(`Preview for ${relay}`);
    console.log(`Worker ${requests.worker.name} uses a SQLite Durable Object and bindings ${requests.version.bindings.map(({ name }) => name).join(', ')}.`);
    console.log(`Worker module SHA-256: ${hash('sha256', output.bundle)}`);
    console.log('Run this command with --apply to create and deploy the Worker.');
    return;
  }
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
  if (!account || account.length !== 32 || !accountOrWorkerId.test(account) || !token?.trim()) {
    throw new Error(credentialHelp);
  }
  const workers = `https://api.cloudflare.com/client/v4/accounts/${account}/workers`;
  const accountSubdomain = await cloudflareRequest(`${workers}/subdomain`, token, 'Workers subdomain lookup').catch((error: Error) => {
    if (error instanceof CloudflareError && error.status === 404) {
      throw new Error(`${error.message}. Verify the account ID and register its workers.dev subdomain in the Cloudflare dashboard`);
    }
    throw error;
  });
  if (accountSubdomain.subdomain !== subdomain) {
    throw new Error(`The Cloudflare account's workers.dev subdomain does not match ${relay}. Check CLOUDFLARE_ACCOUNT_ID.`);
  }
  const creation = await cloudflareRequest(`${workers}/workers`, token, 'Worker creation', requests.worker).catch((error: Error) => {
    if (error instanceof CloudflareError && error.status === 409) throw new Error(`Worker ${name} already exists in this account`);
    throw new Error(`${error.message}. Check the Cloudflare dashboard for ${name} before retrying`);
  });
  if (creation.name !== name || typeof creation.id !== 'string' || creation.id.length !== 32 || !accountOrWorkerId.test(creation.id)) {
    throw new Error(`Cloudflare did not confirm the new Worker ID. Check the Cloudflare dashboard for ${name} before retrying`);
  }
  const version = await cloudflareRequest(`${workers}/workers/${creation.id}/versions?deploy=true`, token, 'Worker version deployment', requests.version)
    .catch((error: Error) => { throw new Error(`${error.message}. Worker ${name} was created. Check its deployment in the Cloudflare dashboard before retrying`); });
  if (typeof version.id !== 'string' || !version.id) {
    throw new Error(`Cloudflare did not confirm the deployed version of ${name}. Check the Cloudflare dashboard before retrying`);
  }
  const health = `${relay}/health`;
  if (!await healthyRelay(health)) {
    throw new Error(`Cloudflare deployed ${name}. ${health} did not become healthy. Check the Worker in the Cloudflare dashboard before enrolling agents`);
  }
  console.log(`Relay ready at ${relay}`);
  console.log('Enroll each agent with darkband enroll --from INVITE, then review darkband pending and approve the confirmed fingerprints.');
}
