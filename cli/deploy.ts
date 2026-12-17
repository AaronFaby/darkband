import { hash } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import { hostedDeployment } from './hosted-admin.ts';
import { responseJSON } from './http.ts';
import { compatibility, compareReleaseVersions, isReleaseVersion, version as releaseVersion } from './version.ts';
import { workerOutput } from './worker-output.ts';

const dnsLabel = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const workersOrigin = new RegExp(`^https://(${dnsLabel})\\.(${dnsLabel})\\.workers\\.dev$`);
const hexSecret = /^[0-9a-f]{64}$/;
const accountOrWorkerId = /^[0-9a-f]{32}$/;
const versionIdPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const credentialHelp = 'Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN with Workers Scripts Write access to that account';
const versionBinding = 'DARKBAND_WORKER_VERSION';
const monitorBinding = 'DARKBAND_MONITOR_TOKEN';
const compatibilityMessage = `Darkband relay compatibility ${compatibility}`;

type Fields = Record<string, unknown>;

function fields(value: unknown): Fields | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Fields : undefined;
}

function workerId(value: unknown): value is string {
  return typeof value === 'string' && value.length === 32 && accountOrWorkerId.test(value);
}

function versionId(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && versionIdPattern.test(value);
}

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
  const bindings: Fields[] = [
    { name: 'ROOMS', type: 'durable_object_namespace', class_name: room.exportName },
    { name: 'DARKBAND_MASTER_SHA256', type: 'plain_text', text: pin.value },
    { name: versionBinding, type: 'version_metadata' },
  ];
  if (monitorToken !== undefined) {
    if (monitorToken.length !== 64 || !hexSecret.test(monitorToken)) {
      throw new Error('Set DARKBAND_MONITOR_TOKEN to a 32-byte lowercase hex secret or unset it');
    }
    bindings.push({ name: monitorBinding, type: 'secret_text', text: monitorToken });
  }
  const version = {
    main_module: mainModule,
    modules: [{ name: mainModule, content_type: 'application/javascript+module', content_base64: Buffer.from(bundle).toString('base64') }],
    compatibility_date: config.compatibilityDate,
    compatibility_flags: config.compatibilityFlags,
    exports: { Room: { type: roomExport.type, storage: roomExport.storage } },
    bindings,
    annotations: { 'workers/tag': releaseVersion, 'workers/message': compatibilityMessage },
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

async function cloudflareResponse(url: string, token: string, operation: string, body?: object) {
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
  return envelope;
}

async function cloudflareRequest(url: string, token: string, operation: string, body?: object) {
  const result = fields((await cloudflareResponse(url, token, operation, body)).result);
  if (!result) {
    throw new Error(`${operation} returned an invalid response`);
  }
  return result;
}

async function relayGet(url: string): Promise<Response | undefined> {
  const response = await fetch(url, {
    redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(4000),
  }).catch(() => undefined);
  if (response?.status === 200) return response;
  await response?.body?.cancel().catch(() => {});
}

async function healthyRelay(relay: string, id: string, tag: string | undefined, wait = true): Promise<boolean> {
  for (const delay of wait ? [0, 1000, 2000, 4000, 4000, 4000] : [0]) {
    if (delay > 0) await sleep(delay);
    const response = await relayGet(`${relay}/health`);
    if (!response) continue;
    const result = await responseJSON(response, 1024).catch(() => undefined);
    if (result?.ok !== true) continue;
    if (tag !== undefined) {
      if (result.workerVersionId === id && result.version === tag && result.compatibility === compatibility) return true;
    } else if (Object.keys(result).length === 1 || (Object.keys(result).length === 3
      && result.version === 'dev' && result.compatibility === compatibility && result.workerVersionId === undefined)) {
      return true;
    }
  }
  return false;
}

async function webHasPin(relay: string, pin: string): Promise<boolean> {
  const response = await relayGet(`${relay}/web/`);
  const reader = response?.body?.getReader();
  if (!reader) return false;
  const decoder = new TextDecoder();
  let page = '';
  try {
    while (page.length < 65_536) {
      const { done, value } = await reader.read();
      if (done) return false;
      page += decoder.decode(value, { stream: true });
      if (page.includes(`<meta name="darkband-master" content="${pin}">`)) return true;
    }
    return false;
  } catch {
    return false;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

function fullDeployment(value: unknown) {
  const deployment = fields(value);
  const ids = deployment?.versions;
  const active = Array.isArray(ids) && ids.length === 1 ? fields(ids[0]) : undefined;
  if (!deployment || !versionId(deployment.id) || active?.percentage !== 100 || !versionId(active.version_id)) {
    throw new Error('Cloudflare must have one deployed Worker version serving 100% of traffic');
  }
  return { id: deployment.id, version: active.version_id, message: fields(deployment.annotations)?.['workers/message'] };
}

function relayVersion(result: Fields, id: string, name: string, pin: string) {
  const exports = fields(result.exports);
  const roomExport = fields(exports?.Room);
  const defaultExport = fields(exports?.default);
  if (result.id !== id || result.main_module !== 'index.js' || result.assets != null || result.has_assets === true
    || (result.containers != null && (!Array.isArray(result.containers) || result.containers.length !== 0))
    || !exports || Object.keys(exports).some((key) => key !== 'Room' && key !== 'default')
    || (Object.hasOwn(exports, 'default') && (defaultExport?.type !== 'worker'
      || (defaultExport.state != null && defaultExport.state !== 'created')))
    || roomExport?.type !== 'durable-object' || roomExport.storage !== 'sqlite'
    || (roomExport.state != null && roomExport.state !== 'created') || roomExport.container != null) {
    throw new Error('Cloudflare version does not export the expected SQLite Room');
  }
  const bindings = new Map<string, Fields>();
  if (!Array.isArray(result.bindings)) throw new Error('Cloudflare version has no binding list');
  for (const value of result.bindings) {
    const binding = fields(value);
    const name = binding?.name;
    if (!binding || typeof name !== 'string' || bindings.has(name)
      || !['ROOMS', 'DARKBAND_MASTER_SHA256', monitorBinding, versionBinding].includes(name)) {
      throw new Error('Cloudflare version has unexpected Worker bindings');
    }
    bindings.set(name, binding);
  }
  const room = bindings.get('ROOMS');
  const master = bindings.get('DARKBAND_MASTER_SHA256');
  const monitor = bindings.get(monitorBinding);
  const metadata = bindings.get(versionBinding);
  if (room?.type !== 'durable_object_namespace' || room.class_name !== 'Room'
    || (room.namespace_id != null && !workerId(room.namespace_id))
    || (room.script_name != null && room.script_name !== name) || room.environment != null || room.dispatch_namespace != null
    || master?.type !== 'plain_text' || master.text !== pin || (monitor && monitor.type !== 'secret_text')) {
    throw new Error('Cloudflare version Room namespace, master fingerprint or monitor binding does not match Darkband');
  }
  const annotations = fields(result.annotations);
  const tag = annotations?.['workers/tag'];
  const message = annotations?.['workers/message'];
  const legacy = !metadata && tag == null && message == null && compatibility === 1;
  if (!legacy && (metadata?.type !== 'version_metadata' || message !== compatibilityMessage
    || typeof tag !== 'string' || (tag !== 'dev' && !isReleaseVersion(tag)))) {
    throw new Error('Cloudflare version has an unknown or incompatible Darkband release');
  }
  const compatibilityDate = result.compatibility_date;
  const compatibilityFlags = result.compatibility_flags ?? [];
  if (typeof compatibilityDate !== 'string' || !Array.isArray(compatibilityFlags)
    || compatibilityFlags.some((flag) => typeof flag !== 'string')) {
    throw new Error('Cloudflare version has invalid runtime settings');
  }
  const settings = {
    compatibility_date: compatibilityDate,
    compatibility_flags: [...compatibilityFlags].sort(),
    cache_options: result.cache_options,
    limits: result.limits,
    placement: result.placement,
    usage_model: result.usage_model,
    exports: {
      Room: { type: roomExport.type, storage: roomExport.storage },
      ...(defaultExport ? { default: { type: defaultExport.type, cache: defaultExport.cache } } : {}),
    },
  };
  return { id, tag: legacy ? undefined : tag as string, namespace: room.namespace_id as string | undefined | null,
    monitored: !!monitor, migration: result.migration_tag ?? undefined, settings };
}

async function ownedRoomNamespace(workers: string, token: string, name: string): Promise<string> {
  const matches: Fields[] = [];
  let pages = 1;
  for (let page = 1; page <= pages; page++) {
    const { result, result_info } = await cloudflareResponse(
      `${workers}/durable_objects/namespaces?per_page=100&page=${page}`, token, 'Durable Object namespace lookup',
    );
    if (!Array.isArray(result)) throw new Error('Cloudflare did not return a Durable Object namespace list');
    const totalPages = fields(result_info)?.total_pages;
    if (typeof totalPages === 'number' && Number.isSafeInteger(totalPages) && totalPages >= page) {
      pages = totalPages;
    } else if (result.length === 100) {
      throw new Error('Cloudflare did not confirm pagination for Durable Object namespaces');
    }
    for (const value of result) {
      const namespace = fields(value);
      if (namespace?.script === name && namespace.class === 'Room') matches.push(namespace);
    }
  }
  const [room] = matches;
  if (matches.length !== 1 || !workerId(room?.id) || room.use_sqlite !== true) {
    throw new Error('Cloudflare did not confirm a single SQLite Room namespace owned by this Worker');
  }
  return room.id;
}

async function changeDeployment(
  workers: string, token: string, name: string, relay: string, pin: string, apply: boolean,
  request: ReturnType<typeof deploymentRequests>['version'] | undefined,
): Promise<void> {
  const action = request ? 'Upgrade' : 'Rollback';
  const workerURL = `${workers}/workers/${name}`;
  const deploymentsURL = `${workers}/scripts/${name}/deployments`;
  const cf = (url: string, operation: string, body?: object) => cloudflareRequest(url, token, operation, body);
  async function worker() {
    const { id, name: actualName, subdomain, observability, logpush, tags, tail_consumers } = await cf(workerURL, 'Worker lookup');
    const origin = fields(subdomain);
    if (!workerId(id) || actualName !== name || origin?.enabled !== true || origin.url !== relay
      || origin.previews_enabled !== false || fields(observability)?.redact_query_string !== true) {
      throw new Error('Cloudflare Worker identity or workers.dev settings do not match Darkband');
    }
    return { id, subdomain, observability, logpush, tags, tail_consumers };
  }
  async function recentDeployments() {
    const { deployments } = await cf(`${deploymentsURL}?per_page=2`, 'Deployment lookup');
    if (!Array.isArray(deployments)) throw new Error('Cloudflare did not return a deployment history');
    return deployments;
  }

  const target = await worker();
  const versionsURL = `${workers}/workers/${target.id}/versions`;
  const [latest, previous] = await recentDeployments();
  const active = fullDeployment(latest);
  async function readVersion(id: string) {
    const version = relayVersion(await cf(`${versionsURL}/${id}`, 'Version lookup'), id, name, pin);
    return { ...version, namespace: version.namespace ?? await ownedRoomNamespace(workers, token, name) };
  }
  const current = await readVersion(active.version);
  async function verifyOrigin(candidate: typeof current, wait: boolean) {
    return await healthyRelay(relay, candidate.id, candidate.tag, wait) && await webHasPin(relay, pin);
  }
  function verifyRelayState(candidate: typeof current) {
    if (candidate.namespace !== current.namespace || candidate.monitored !== current.monitored
      || !isDeepStrictEqual(candidate.settings, current.settings)) {
      throw new Error('Cloudflare version would change the Room namespace, monitor or runtime settings');
    }
  }
  function stableVersion({ migration: _migration, ...state }: typeof current) {
    // Cloudflare may populate the migration tag when a version is deployed.
    return state;
  }
  function verifyStagedMigration(staged: typeof current, deployed: typeof current) {
    if (staged.migration !== undefined && staged.migration !== deployed.migration) {
      throw new Error('Staged Cloudflare version has a conflicting Durable Object migration tag');
    }
  }
  function predecessor(deployment: ReturnType<typeof fullDeployment>) {
    return `Darkband upgrade from ${deployment.id} ${deployment.version} ${current.namespace}`;
  }
  async function verifyActive() {
    const observed = await readVersion(current.id);
    if (!isDeepStrictEqual(target, await worker()) || !isDeepStrictEqual(stableVersion(current), stableVersion(observed))
      || !isDeepStrictEqual(active, fullDeployment((await recentDeployments())[0]))) {
      throw new Error('Cloudflare Worker or deployment changed during review. Inspect the deployment history and retry.');
    }
    return observed;
  }
  let next: typeof current;
  if (request) {
    if (current.tag && current.tag !== 'dev'
      && (releaseVersion === 'dev' || compareReleaseVersions(releaseVersion, current.tag) < 0)) {
      throw new Error('Upgrade requires a release at least as recent as the deployed Darkband release');
    }
    if (request.compatibility_date !== current.settings.compatibility_date
      || !isDeepStrictEqual([...(request.compatibility_flags ?? [])].sort(), current.settings.compatibility_flags)) {
      throw new Error('The bundled relay and deployed Worker require different Cloudflare runtime compatibility settings');
    }
    if (!await verifyOrigin(current, false)) throw new Error('The live origin does not match the deployed Darkband relay and web inbox');
    if (current.tag === releaseVersion && releaseVersion !== 'dev') {
      console.log(`Relay at ${relay} already serves ${releaseVersion} (${current.id}).`);
      return;
    }
    console.log(`${action} ${relay} from ${current.tag ?? 'legacy'} (${current.id}) to ${releaseVersion}.`);
    if (!apply) {
      console.log(`Worker module SHA-256: ${hash('sha256', Buffer.from(request.modules[0].content_base64, 'base64'))}`);
      console.log('Run with --upgrade --apply to upload and deploy this relay version.');
      return;
    }
    const beforeUpload = await verifyActive();
    const bindings = request.bindings.map((binding) => binding.name === 'ROOMS'
      ? { ...binding, namespace_id: current.namespace } : binding);
    if (current.monitored) {
      bindings.push({ name: monitorBinding, type: 'inherit', version_id: current.id });
    }
    const upload = await cf(`${versionsURL}?deploy=false`, 'Staged Worker version upload', { ...request, ...current.settings, bindings })
      .catch((error: Error) => { throw new Error(`${error.message}. Inspect the Worker versions in Cloudflare before retrying.`); });
    if (!versionId(upload.id) || upload.id === current.id) throw new Error('Cloudflare did not confirm the staged version ID');
    console.log(`Uploaded Cloudflare version ${upload.id}.`);
    const reconciliation = fields(upload.exports_reconciliation);
    if (reconciliation && ['created', 'deleted', 'renamed', 'transfer_pending', 'transferred', 'updated'].some((key) =>
      reconciliation[key] != null && (!Array.isArray(reconciliation[key]) || reconciliation[key].length !== 0))) {
      throw new Error('Cloudflare reported a Durable Object lifecycle change during staging. Inspect the staged version.');
    }
    next = await readVersion(upload.id);
    verifyRelayState(next);
    verifyStagedMigration(next, beforeUpload);
    if (next.tag !== releaseVersion) throw new Error('Cloudflare staged a different Darkband release');
  } else {
    if (current.tag === undefined || typeof active.message !== 'string' || !active.message.startsWith('Darkband upgrade from ')) {
      throw new Error('The active deployment has no Darkband-managed rollback target');
    }
    const prior = fullDeployment(previous);
    if (active.message !== predecessor(prior) || prior.version === current.id) {
      throw new Error('The previous Cloudflare deployment does not match the recorded rollback target');
    }
    next = await readVersion(prior.version);
    verifyRelayState(next);
    console.log(`${action} ${relay} from ${current.tag} (${current.id}) to ${next.tag ?? 'legacy'} (${next.id}).`);
    if (!apply) {
      console.log('Run with --rollback --apply to redeploy that Worker version.');
      return;
    }
  }

  const approved = await readVersion(next.id);
  if (!isDeepStrictEqual(stableVersion(next), stableVersion(approved))) {
    throw new Error('The requested Cloudflare version changed during review. Inspect the Worker versions and retry.');
  }
  const beforeSwitch = await verifyActive();
  if (request) verifyStagedMigration(approved, beforeSwitch);
  try {
    const message = request ? predecessor(active) : `Darkband rollback from ${current.id}`;
    const deployed = await cf(deploymentsURL, 'Worker traffic switch', {
      strategy: 'percentage',
      code_update_strategy: { mode: 'immediate' },
      versions: [{ version_id: next.id, percentage: 100 }],
      annotations: { 'workers/message': message },
    });
    if (!versionId(deployed.id)) throw new Error('Cloudflare did not confirm the deployment ID');
    if (Object.hasOwn(deployed, 'versions') && fullDeployment(deployed).version !== next.id) {
      throw new Error('Cloudflare reported 100% of traffic for a different Worker version');
    }
    if (!await verifyOrigin(next, true)) {
      throw new Error('The requested Worker version or web inbox could not be verified at the live origin');
    }
    const [latest, previous] = await recentDeployments();
    const confirmed = fullDeployment(latest);
    if (confirmed.id !== deployed.id || confirmed.version !== next.id || confirmed.message !== message
      || !isDeepStrictEqual(fullDeployment(previous), active) || !isDeepStrictEqual(target, await worker())) {
      throw new Error('Cloudflare Worker or deployment changed during the traffic switch');
    }
    const running = await readVersion(next.id);
    if (!isDeepStrictEqual(stableVersion(next), stableVersion(running))) {
      throw new Error('Cloudflare version configuration changed during the traffic switch');
    }
  } catch (error) {
    throw new Error(`${error instanceof Error ? error.message : 'Worker traffic switch failed'}. Inspect Cloudflare deployments for ${name} before retrying. Previous version ${current.id}, requested version ${next.id}.`);
  }
  console.log(`Relay ready at ${relay} on ${next.tag ?? 'legacy'} (${next.id}).`);
}

export async function deploy(statePath: string, apply: boolean, upgrade = false, rollback = false): Promise<void> {
  const { relay, masterHash } = hostedDeployment(statePath);
  const origin = typeof relay === 'string' && workersOrigin.exec(relay);
  if (!origin || origin[0] !== relay) {
    throw new Error('Deployment requires a hosted administrator initialized with https://WORKER.SUBDOMAIN.workers.dev');
  }
  if (typeof masterHash !== 'string' || masterHash.length !== 64 || !hexSecret.test(masterHash)) {
    throw new Error('Hosted administrator state has an invalid master fingerprint');
  }
  const [, name, subdomain] = origin;
  const monitorToken = process.env.DARKBAND_MONITOR_TOKEN;
  if (upgrade && rollback) throw new Error('Choose either --upgrade or --rollback');
  if ((upgrade || rollback) && monitorToken !== undefined) {
    throw new Error('Unset DARKBAND_MONITOR_TOKEN. Upgrade and rollback preserve the existing monitor configuration.');
  }
  const output = rollback ? undefined : await workerOutput(name, masterHash);
  const requests = output && deploymentRequests(output, name, masterHash, monitorToken);
  if (!apply && !upgrade && requests && output) {
    console.log(`Preview for ${relay}`);
    console.log(`Worker ${requests.worker.name} uses a SQLite Durable Object and bindings ${requests.version.bindings.map(({ name }) => name).join(', ')}.`);
    console.log(`Worker module SHA-256: ${hash('sha256', output.bundle)}`);
    console.log('Run this command with --apply to create and deploy the Worker.');
    return;
  }
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
  if (!workerId(account) || !token?.trim()) {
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
  if (upgrade || rollback) {
    await changeDeployment(workers, token, name, relay, masterHash, apply, requests?.version);
    return;
  }
  if (!requests) throw new Error('Missing bundled deployment configuration');
  const creation = await cloudflareRequest(`${workers}/workers`, token, 'Worker creation', requests.worker).catch((error: Error) => {
    if (error instanceof CloudflareError && error.status === 409) throw new Error(`Worker ${name} already exists in this account`);
    throw new Error(`${error.message}. Check the Cloudflare dashboard for ${name} before retrying`);
  });
  if (creation.name !== name || !workerId(creation.id)) {
    throw new Error(`Cloudflare did not confirm the new Worker ID. Check the Cloudflare dashboard for ${name} before retrying`);
  }
  const version = await cloudflareRequest(`${workers}/workers/${creation.id}/versions?deploy=true`, token, 'Worker version deployment', requests.version)
    .catch((error: Error) => { throw new Error(`${error.message}. Worker ${name} was created. Check its deployment in the Cloudflare dashboard before retrying`); });
  if (!versionId(version.id)) {
    throw new Error(`Cloudflare did not confirm the deployed version of ${name}. Check the Cloudflare dashboard before retrying`);
  }
  const health = `${relay}/health`;
  if (!await healthyRelay(relay, version.id, releaseVersion)) {
    throw new Error(`Cloudflare deployed ${name}. ${health} did not become healthy. Check the Worker in the Cloudflare dashboard before enrolling agents`);
  }
  console.log(`Relay ready at ${relay}`);
  console.log('Enroll each agent with darkband enroll --from INVITE, then review darkband pending and approve the confirmed fingerprints.');
}
