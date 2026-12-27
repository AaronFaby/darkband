import { validFileLimit } from '../src/attachment-limits.ts';
import { hash } from 'node:crypto';
import timers from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import { isHttpsRelayOrigin } from '../src/local.ts';
import { hostedDeployment } from './hosted-admin.ts';
import { responseJSON } from './http.ts';
import { compatibility, compareReleaseVersions, isReleaseVersion, version as releaseVersion } from './version.ts';
import { workerOutput } from './worker-output.ts';

const dnsLabel = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const workersOrigin = new RegExp(`^https://(${dnsLabel})\\.(${dnsLabel})\\.workers\\.dev$`);
const customHostname = new RegExp(`^(?:${dnsLabel}\\.)+${dnsLabel}$`);
const api = 'https://api.cloudflare.com/client/v4';
const hexSecret = /^[0-9a-f]{64}$/;
const accountOrWorkerId = /^[0-9a-f]{32}$/;
// Cloudflare's examples use 32 hex digits. Live domain attachments also return 40.
const domainIdPattern = /^[0-9a-f]{32}(?:[0-9a-f]{8})?$/;
const versionIdPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const credentialHelp = 'Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN with Workers Scripts Write access to that account';
const publicFetch = ['global_fetch_strictly_public'];
const versionBinding = 'DARKBAND_WORKER_VERSION';
const fileBinding = 'DARKBAND_ATTACHMENT_BYTES';
const monitorBinding = 'DARKBAND_MONITOR_TOKEN';
const compatibilityMessage = `Darkband relay compatibility ${compatibility}`;

type CustomDomain = { hostname: string; zoneId: string };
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

export function deploymentTarget(relay: string) {
  if (isHttpsRelayOrigin(relay)) {
    const origin = workersOrigin.exec(relay);
    if (origin) return { name: origin[1], subdomain: origin[2] };
    const hostname = new URL(relay).hostname;
    if (relay === `https://${hostname}` && hostname.length <= 253 && customHostname.test(hostname)
      && hostname !== 'workers.dev' && !hostname.endsWith('.workers.dev') && !/\.\d+$/.test(hostname)) {
      return { name: `darkband-${hash('sha256', hostname).slice(0, 24)}`, hostname };
    }
  }
  throw new Error('Deployment requires https://WORKER.SUBDOMAIN.workers.dev or a custom HTTPS hostname without a port or path');
}

export function deploymentRequests(
  output: Awaited<ReturnType<typeof workerOutput>>, name: string, masterHash: string, monitorToken?: string, workersDev = true, fileLimit?: string,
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
    || !isDeepStrictEqual(config.compatibilityFlags, publicFetch) || config.observability?.redactQueryString !== true) {
    throw new Error('Invalid bundled deployment configuration');
  }
  const { observability } = config;
  const worker = {
    name: config.name,
    subdomain: { enabled: workersDev, previews_enabled: config.previewUrls },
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
  if (fileLimit !== undefined) {
    if (!validFileLimit(fileLimit)) throw new Error('DARKBAND_ATTACHMENT_BYTES must be between 1 and 26214400 bytes');
    bindings.push({ name: fileBinding, type: 'plain_text', text: fileLimit });
  }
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

async function cloudflareResponse(
  url: string, token: string, operation: string, body?: object, method: 'GET' | 'POST' | 'PUT' = body === undefined ? 'GET' : 'POST',
) {
  const response = await fetch(url, {
    method,
    redirect: 'error',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(body === undefined ? 10_000 : 60_000),
  }).catch(() => { throw new Error(`${operation} could not reach Cloudflare`); });
  const envelope = await responseJSON(response, 65_536).catch(() => undefined);
  if (!response.ok || envelope?.success !== true) {
    const code: unknown = Array.isArray(envelope?.errors) ? envelope.errors[0]?.code : undefined;
    const detail = typeof code === 'number' && Number.isSafeInteger(code) ? `, code ${code}` : '';
    let permission = credentialHelp;
    if (url.startsWith(`${api}/zones`)) {
      permission = `Check ${url.includes('/dns_records') ? 'DNS' : 'Zone'} Read access to the relay zone`;
    } else if (method === 'PUT' && url.endsWith('/workers/domains')) {
      permission = 'Check Workers Scripts Write on the account. If attachment is still denied, check whether Cloudflare requires Workers Routes Write on the relay zone';
    }
    const permissionHelp = response.status === 401 || response.status === 403 ? `. ${permission}` : '';
    throw new CloudflareError(`${operation} failed (HTTP ${response.status}${detail})${permissionHelp}`, response.status);
  }
  return envelope;
}

async function cloudflareRequest(url: string, token: string, operation: string, body?: object, method?: 'PUT') {
  const result = fields((await cloudflareResponse(url, token, operation, body, method)).result);
  if (!result) {
    throw new Error(`${operation} returned an invalid response`);
  }
  return result;
}

// These exact-name lookups must return at most one result, never a partial list.
async function lookup(url: string, token: string, operation: string) {
  const { result, result_info } = await cloudflareResponse(url, token, operation);
  const info = fields(result_info);
  if (!Array.isArray(result) || result.length > 1 || (result.length === 1 && !fields(result[0]))
    || (result_info != null && !info)
    || (info?.page !== undefined && info.page !== 1)
    || (info?.count !== undefined && info.count !== result.length)
    || (info?.total_count !== undefined && info.total_count !== result.length)
    || (info?.total_pages !== undefined && info.total_pages !== 1 && !(info.total_pages === 0 && !result.length))) {
    throw new Error(`${operation} returned ambiguous or incomplete results`);
  }
  return fields(result[0]);
}

async function resolveDomain(account: string, token: string, hostname: string): Promise<CustomDomain> {
  // A delegated child zone takes precedence over its parent.
  for (let zone = hostname; zone.includes('.'); zone = zone.slice(zone.indexOf('.') + 1)) {
    const match = await lookup(`${api}/zones?name=${zone}&account.id=${account}`, token, 'Cloudflare zone lookup');
    if (!match) continue;
    if (!workerId(match.id) || match.name !== zone || fields(match.account)?.id !== account || match.status !== 'active') {
      throw new Error(`Cloudflare did not confirm an active zone for ${zone} in this account`);
    }
    return { hostname, zoneId: match.id };
  }
  throw new Error(`No active Cloudflare zone for ${hostname} in this account. Check Zone Read access.`);
}

async function requireUnusedDomain(workers: string, token: string, { hostname, zoneId }: CustomDomain) {
  if (await lookup(`${workers}/domains?hostname=${hostname}`, token, 'Worker domain lookup')
    || await lookup(`${api}/zones/${zoneId}/dns_records?name=${hostname}`, token, 'DNS record lookup')) {
    throw new Error(`Custom domain ${hostname} is already in use. Choose an unused hostname.`);
  }
}

function domainId(record: Fields | undefined, { hostname, zoneId }: CustomDomain, name: string) {
  if (typeof record?.id !== 'string' || !domainIdPattern.test(record.id)
    || record.hostname !== hostname || record.zone_id !== zoneId
    || record.service !== name || (record.environment != null && record.environment !== 'production')
    || record.enabled !== true || record.previews_enabled !== false) {
    throw new Error(`Cloudflare did not confirm the custom domain ${hostname} for Worker ${name} with previews disabled`);
  }
  return record.id;
}

async function readWorker(workers: string, token: string, name: string, workersDevURL?: string) {
  const { id, name: actualName, subdomain, observability, logpush, tags, tail_consumers } =
    await cloudflareRequest(`${workers}/workers/${name}`, token, 'Worker lookup');
  const origin = fields(subdomain);
  if (!workerId(id) || actualName !== name || origin?.enabled !== (workersDevURL !== undefined)
    || (workersDevURL !== undefined && origin.url !== workersDevURL)
    || origin.previews_enabled !== false || fields(observability)?.redact_query_string !== true) {
    throw new Error('Cloudflare Worker identity or workers.dev settings do not match Darkband');
  }
  return { id, subdomain, observability, logpush, tags, tail_consumers };
}

async function readDomain(workers: string, token: string, domain: CustomDomain, name: string) {
  const record = await lookup(`${workers}/domains?hostname=${domain.hostname}`, token, 'Worker domain lookup');
  return domainId(record, domain, name);
}

async function relayGet(url: string): Promise<Response | undefined> {
  const response = await fetch(url, {
    redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(4000),
  }).catch(() => undefined);
  if (response?.status === 200) return response;
  await response?.body?.cancel().catch(() => {});
}

const relayDelays = [0, 1000, 2000, 4000, 4000, 4000];
// An edge can still serve the previous version after Cloudflare confirms the switch.
const switchDelays = [...relayDelays, ...Array<number>(5).fill(15_000)];

type RelayCheck = 'ready' | 'health' | 'inbox' | 'pin';

async function checkRelay(relay: string, id: string, tag: string | undefined, delays = relayDelays, pin?: string): Promise<RelayCheck> {
  let pending: RelayCheck = 'health';
  for (const delay of delays) {
    if (delay > 0) await timers.setTimeout(delay);
    pending = 'health';
    const response = await relayGet(`${relay}/health`);
    if (!response) continue;
    const result = await responseJSON(response, 1024).catch(() => undefined);
    if (result?.ok !== true) continue;
    const matches = tag !== undefined
      ? result.workerVersionId === id && result.version === tag && result.compatibility === compatibility
      : Object.keys(result).length === 1 || (Object.keys(result).length === 3
        && result.version === 'dev' && result.compatibility === compatibility && result.workerVersionId === undefined);
    if (!matches) continue;
    if (pin === undefined) return 'ready';
    const pinned = await webHasPin(relay, pin);
    if (pinned !== undefined) return pinned ? 'ready' : 'pin';
    pending = 'inbox';
  }
  return pending;
}

// An unavailable or interrupted page can be retried. A completed page without the pin cannot.
export async function webHasPin(relay: string, pin: string): Promise<boolean | undefined> {
  const response = await relayGet(`${relay}/web/`);
  const reader = response?.body?.getReader();
  if (!reader) return undefined;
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
    return undefined;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

async function waitForCustomDomain(relay: string, id: string, pin: string) {
  // Account for time spent in network requests as well as the retry delays.
  const deadline = performance.now() + 300_000;
  let status: RelayCheck = 'health';
  for (const delay of [...relayDelays, ...Array<number>(19).fill(15_000)]) {
    const remaining = deadline - performance.now();
    if (remaining <= 0) break;
    if (delay > 0) await timers.setTimeout(Math.min(delay, remaining));
    status = await checkRelay(relay, id, releaseVersion, [0], pin);
    if (status === 'ready') return;
    if (status === 'pin') throw new Error(`Could not verify the web inbox pin at ${relay}/web/`);
  }
  if (status === 'inbox') throw new Error(`Timed out waiting for ${relay}/web/ to become ready. Check DNS and TLS provisioning`);
  throw new Error(`Could not verify ${relay}/health. Check DNS and TLS provisioning`);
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

async function recentDeployments(deploymentsURL: string, token: string) {
  const { deployments } = await cloudflareRequest(`${deploymentsURL}?per_page=2`, token, 'Deployment lookup');
  if (!Array.isArray(deployments)) throw new Error('Cloudflare did not return a deployment history');
  return deployments;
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
      || !['ROOMS', 'DARKBAND_MASTER_SHA256', monitorBinding, versionBinding, fileBinding].includes(name)) {
      throw new Error('Cloudflare version has unexpected Worker bindings');
    }
    bindings.set(name, binding);
  }
  const room = bindings.get('ROOMS');
  const master = bindings.get('DARKBAND_MASTER_SHA256');
  const file = bindings.get(fileBinding);
  if (file && (file.type !== 'plain_text' || !validFileLimit(file.text))) throw new Error('Invalid attachment limit binding');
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
    monitored: !!monitor, fileLimit: file?.text, migration: result.migration_tag ?? undefined, settings };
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
  domain?: CustomDomain,
): Promise<void> {
  const action = request ? 'Upgrade' : 'Rollback';
  const deploymentsURL = `${workers}/scripts/${name}/deployments`;
  const cf = (url: string, operation: string, body?: object) => cloudflareRequest(url, token, operation, body);
  async function worker() {
    const target = await readWorker(workers, token, name, domain ? undefined : relay);
    return { ...target, domainId: domain && await readDomain(workers, token, domain, name) };
  }
  const target = await worker();
  const versionsURL = `${workers}/workers/${target.id}/versions`;
  const [latest, previous] = await recentDeployments(deploymentsURL, token);
  const active = fullDeployment(latest);
  let uploadedId: string | undefined;
  // One visibility budget across all reads of this upload, including the pre-switch recheck.
  const visibilityDelays = relayDelays.slice(1);
  async function readVersion(id: string) {
    let result: Fields;
    for (;;) {
      try {
        result = await cf(`${versionsURL}/${id}`, 'Version lookup');
        break;
      } catch (error) {
        if (id !== uploadedId || !(error instanceof CloudflareError)) throw error;
        const delay = error.status === 404 ? visibilityDelays.shift() : undefined;
        if (delay === undefined) {
          throw new Error(`${error.message}. Inspect uploaded Worker version ${id}.`);
        }
        await timers.setTimeout(delay);
      }
    }
    const version = relayVersion(result, id, name, pin);
    return { ...version, namespace: version.namespace ?? await ownedRoomNamespace(workers, token, name) };
  }
  const current = await readVersion(active.version);
  // Permit only the public-fetch flag migration, and its inverse on managed rollback.
  const oldFlags = current.settings.compatibility_flags;
  function verifyRelayState(candidate: typeof current) {
    const expected = request ? publicFetch : oldFlags;
    const rollback = !request && isDeepStrictEqual(oldFlags, publicFetch) && !candidate.settings.compatibility_flags.length;
    const expectedLimit = request?.bindings.find(b => b.name === fileBinding)?.text ?? current.fileLimit;
    if ((request && candidate.fileLimit !== expectedLimit)
      || candidate.namespace !== current.namespace || candidate.monitored !== current.monitored
      || !isDeepStrictEqual(candidate.settings, { ...current.settings, compatibility_flags: rollback ? [] : expected })) {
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
      || !isDeepStrictEqual(active, fullDeployment((await recentDeployments(deploymentsURL, token))[0]))) {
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
      || (oldFlags.length !== 0 && !isDeepStrictEqual(oldFlags, publicFetch))) {
      throw new Error('The bundled relay and deployed Worker require different Cloudflare runtime compatibility settings');
    }
    if (await checkRelay(relay, current.id, current.tag, [0], pin) !== 'ready') {
      throw new Error('The live origin does not match the deployed Darkband relay and web inbox');
    }
    const limit = request.bindings.find(b => b.name === fileBinding)?.text ?? current.fileLimit;
    if (limit) console.log('Chunked attachment limit: ' + limit + ' bytes per message.');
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
    if (current.fileLimit && !bindings.some(b => b.name === fileBinding)) {
      bindings.push({ name: fileBinding, type: 'plain_text', text: current.fileLimit });
    }
    if (current.monitored) {
      bindings.push({ name: monitorBinding, type: 'inherit', version_id: current.id });
    }
    const upload = await cf(`${versionsURL}?deploy=false`, 'Staged Worker version upload', { ...request, ...current.settings, compatibility_flags: publicFetch, bindings })
      .catch((error: Error) => { throw new Error(`${error.message}. Inspect the Worker versions in Cloudflare before retrying.`); });
    if (!versionId(upload.id) || upload.id === current.id) throw new Error('Cloudflare did not confirm the staged version ID');
    console.log(`Uploaded Cloudflare version ${upload.id}.`);
    const reconciliation = fields(upload.exports_reconciliation);
    if (reconciliation && ['created', 'deleted', 'renamed', 'transfer_pending', 'transferred', 'updated'].some((key) =>
      reconciliation[key] != null && (!Array.isArray(reconciliation[key]) || reconciliation[key].length !== 0))) {
      throw new Error('Cloudflare reported a Durable Object lifecycle change during staging. Inspect the staged version.');
    }
    uploadedId = upload.id;
    next = await readVersion(uploadedId);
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
    const status = await checkRelay(relay, next.id, next.tag, switchDelays, pin);
    if (status === 'pin') throw new Error(`Could not verify the web inbox pin at ${relay}/web/`);
    if (status === 'inbox') throw new Error(`Timed out waiting for ${relay}/web/ to become ready`);
    if (status !== 'ready') throw new Error(`Timed out waiting for the requested Worker version at ${relay}/health`);
    const [latest, previous] = await recentDeployments(deploymentsURL, token);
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
    const reason = error instanceof Error ? error.message.replace(/\.$/, '') : 'Worker traffic switch failed';
    throw new Error(`${reason}. Check Cloudflare deployments for ${name} to confirm which version is active. Previous version ${current.id}, requested version ${next.id}.`);
  }
  console.log(`Relay ready at ${relay} on ${next.tag ?? 'legacy'} (${next.id}).`);
}

export async function deploy(statePath: string, apply: boolean, upgrade = false, rollback = false): Promise<void> {
  await deployOrganization(hostedDeployment(statePath), apply, upgrade, rollback);
  if (apply && !upgrade && !rollback) {
    console.log('Enroll each agent with darkband enroll --from INVITE, then review darkband pending and approve the confirmed fingerprints.');
  }
}

export async function deployOrganization({ relay, masterHash }: ReturnType<typeof hostedDeployment>, apply: boolean,
  upgrade = false, rollback = false, active: () => boolean = () => true): Promise<void> {
  const { name, subdomain, hostname } = deploymentTarget(relay);
  if (typeof masterHash !== 'string' || masterHash.length !== 64 || !hexSecret.test(masterHash)) {
    throw new Error('Hosted administrator state has an invalid master fingerprint');
  }
  const monitorToken = process.env.DARKBAND_MONITOR_TOKEN;
  if (upgrade && rollback) throw new Error('Choose either --upgrade or --rollback');
  if ((upgrade || rollback) && monitorToken !== undefined) {
    throw new Error('Unset DARKBAND_MONITOR_TOKEN. Upgrade and rollback preserve the existing monitor configuration.');
  }
  const output = rollback ? undefined : await workerOutput(name, masterHash);
  const requests = output && deploymentRequests(output, name, masterHash, monitorToken, subdomain !== undefined, process.env.DARKBAND_ATTACHMENT_BYTES);
  if (!apply && !upgrade && requests && output) {
    console.log(`Preview for ${relay}`);
    if (hostname) console.log(`Custom domain ${hostname} (workers.dev and preview URLs disabled).`);
    console.log(`Worker ${requests.worker.name} uses a SQLite Durable Object and bindings ${requests.version.bindings.map(({ name }) => name).join(', ')}.`);
    console.log(`Worker module SHA-256: ${hash('sha256', output.bundle)}`);
    console.log('Run this command with --apply to create and deploy the Worker.');
    return;
  }
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
  if (!workerId(account) || !token?.trim()) {
    throw new Error(credentialHelp);
  }
  const workers = `${api}/accounts/${account}/workers`;
  const domain = hostname ? await resolveDomain(account, token, hostname) : undefined;
  if (!domain) {
    const accountSubdomain = await cloudflareRequest(`${workers}/subdomain`, token, 'Workers subdomain lookup').catch((error: Error) => {
      if (error instanceof CloudflareError && error.status === 404) {
        throw new Error(`${error.message}. Verify the account ID and register its workers.dev subdomain in the Cloudflare dashboard`);
      }
      throw error;
    });
    if (accountSubdomain.subdomain !== subdomain) {
      throw new Error(`The Cloudflare account's workers.dev subdomain does not match ${relay}. Check CLOUDFLARE_ACCOUNT_ID.`);
    }
  }
  if (upgrade || rollback) {
    await changeDeployment(workers, token, name, relay, masterHash, apply, requests?.version, domain);
    return;
  }
  if (!requests) throw new Error('Missing bundled deployment configuration');
  if (domain) await requireUnusedDomain(workers, token, domain);
  // Once creation starts, finish provisioning even if the local session locks.
  if (!active()) throw new Error('Setup locked before Worker creation');
  const creation = await cloudflareRequest(`${workers}/workers`, token, 'Worker creation', requests.worker).catch((error: Error) => {
    if (error instanceof CloudflareError && error.status === 409) throw new Error(`Worker ${name} already exists in this account`);
    throw new Error(`${error.message}. Check the Cloudflare dashboard for ${name} before retrying`);
  });
  if (creation.name !== name || !workerId(creation.id)) {
    throw new Error(`Cloudflare did not confirm the new Worker ID. Check the Cloudflare dashboard for ${name} before retrying`);
  }
  const verifyCustomWorker = async (versionId?: string) => {
    const worker = await readWorker(workers, token, name);
    if (worker.id !== creation.id) throw new Error(`Cloudflare Worker ${name} changed during setup`);
    if (versionId) {
      const [active] = await recentDeployments(`${workers}/scripts/${name}/deployments`, token);
      if (fullDeployment(active).version !== versionId) throw new Error('Worker version changed during setup');
    }
  };
  if (domain) await verifyCustomWorker().catch((error: Error) => {
    throw new Error(`${error.message}. Worker ${name} was created. Inspect its settings before retrying.`);
  });
  const version = await cloudflareRequest(`${workers}/workers/${creation.id}/versions?deploy=true`, token, 'Worker version deployment', requests.version)
    .catch((error: Error) => { throw new Error(`${error.message}. Worker ${name} was created. Check its deployment in the Cloudflare dashboard before retrying`); });
  if (!versionId(version.id)) {
    throw new Error(`Cloudflare did not confirm the deployed version of ${name}. Check the Cloudflare dashboard before retrying`);
  }
  if (domain) {
    try {
      await requireUnusedDomain(workers, token, domain);
      await verifyCustomWorker(version.id);
      const attached = await cloudflareRequest(`${workers}/domains`, token, 'Custom domain attachment', {
        hostname: domain.hostname, zone_id: domain.zoneId, service: name, environment: 'production',
        enabled: true, previews_enabled: false,
      }, 'PUT');
      const id = domainId(attached, domain, name);
      await waitForCustomDomain(relay, version.id, masterHash);
      await verifyCustomWorker(version.id);
      if (await readDomain(workers, token, domain, name) !== id) throw new Error('Custom domain changed during setup');
    } catch (error) {
      throw new Error(`${error instanceof Error ? error.message : 'Domain setup failed'}. Worker ${name} was deployed. Inspect its custom domain in Cloudflare before retrying or enrolling agents.`);
    }
  } else if (await checkRelay(relay, version.id, releaseVersion) !== 'ready') {
    throw new Error(`Cloudflare deployed ${name}. ${relay}/health did not become healthy. Check the Worker in the Cloudflare dashboard before enrolling agents`);
  }
  console.log(`Relay ready at ${relay}`);
}
