import { relayRequestTimeout } from '../../src/attachment-limits.ts';
import { CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../../src/crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_SEED_BYTES } from '../../src/crypto/mldsa.ts';
import { sameDirectory, verifyDirectory, type Directory } from '../../src/directory.ts';
import { EnrollmentExpiredError, signHostedRequest, verifyInvite, type Invite } from '../../src/enrollment.ts';
import { decode, encode, fields, prove, requireGrant, requireProof, type Proof, type Room } from '../../src/local.ts';
import { preparePasskey, useVault } from './vault.ts';

export { forget, hasProfile } from './vault.ts';

export interface Access {
  fingerprint: string;
  instance: string;
  refresh(): Promise<{ room: Room; own: number; directory: Directory } | null>;
  seed: Uint8Array;
  state: Record<string, any>;
  save(): Promise<void>;
  signal: AbortSignal;
}

export class AccessDenied extends Error {}
export class StaleDirectory extends AccessDenied {
  constructor() {
    super('The relay’s signed revocation list is stale. Keep this profile. Check the clock and ask your administrator to run darkband refresh.');
  }
}

export class BrowserResponseError extends Error {
  readonly status: number;
  readonly code: unknown;

  constructor(status: number, code: unknown) {
    super(`Relay request failed (HTTP ${status})`);
    this.status = status;
    this.code = code;
  }
}

type Profile = { pin: string; proof: Proof; invite?: Invite; directory?: Directory; state: Access['state'] };
type Write = (payload: object) => Promise<void>;
const now = () => Math.floor(Date.now() / 1000);
const directoryLimit = 2 * 1024 * 1024;

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function requirePin(pin: unknown) {
  const expected = document.querySelector<HTMLMetaElement>('meta[name="darkband-master"]')?.content;
  const value = typeof pin === 'string' ? pin.trim().toLowerCase() : '';
  if (!/^[0-9a-f]{64}$/.test(expected ?? '')) throw new AccessDenied('The relay has no valid organization fingerprint');
  if (!/^[0-9a-f]{64}$/.test(value)) throw new AccessDenied('Enter the 64-digit organization fingerprint from your administrator');
  if (value !== expected) throw new AccessDenied('The organization fingerprint does not match this relay');
  return value;
}

async function checkedInvite(value: unknown, pin: string) {
  const master = requirePin(pin);
  if (!object(value) || typeof value.adminCert !== 'string') throw new Error('A delegated invitation for a human participant is required');
  const invite = value as Invite;
  try {
    const grant = requireGrant(invite.grant);
    if (location.protocol !== 'https:' || grant.relay !== location.origin) throw new AccessDenied('This invitation belongs to a different HTTPS relay');
    if (grant.kind !== 'human') throw new AccessDenied('This invitation is for an agent. A human invitation is required');
    await verifyInvite(invite, master, now());
    return { invite, grant, master, name: grant.name ?? invite.identityName ?? 'Additional device' };
  } catch (error) {
    if (error instanceof AccessDenied || error instanceof EnrollmentExpiredError) throw error;
    throw new Error('The invitation could not be verified for this organization');
  }
}

export async function inspectInvite(value: unknown, pin: string) {
  const { grant, name } = await checkedInvite(value, pin);
  return { name, instance: grant.instanceId, coHosted: grant.coHosted === true };
}

export async function browserPost(path: string, input: object, signal: AbortSignal, limit = 1024 * 1024) {
  const endpoint = new URL(path, location.origin);
  if (endpoint.protocol !== 'https:' || endpoint.origin !== location.origin || !endpoint.pathname.startsWith('/v1/')) {
    throw new Error('Darkband relay requests must stay on this HTTPS origin');
  }
  const response = await fetch(endpoint, {
    method: 'POST', redirect: 'error', mode: 'same-origin', credentials: 'omit', cache: 'no-store',
    headers: { 'content-type': 'application/json' }, body: JSON.stringify(input),
    signal: AbortSignal.any([signal, AbortSignal.timeout(relayRequestTimeout(endpoint.pathname))]),
  }).catch(() => {
    signal.throwIfAborted();
    throw new Error('The relay could not be reached. Try again');
  });
  if (response.status >= 500 || response.status === 408 || response.status === 429) {
    await response.body?.cancel().catch(() => {});
    throw new BrowserResponseError(response.status, undefined);
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('The relay returned an empty response');
  const text = new TextDecoder('utf-8', { fatal: true });
  const chunks: string[] = [];
  let size = 0;
  let output: unknown;
  try {
    for (;;) {
      const result = await reader.read();
      if (result.done) break;
      size += result.value.byteLength;
      if (size > limit) throw new Error('Response too large');
      chunks.push(text.decode(result.value, { stream: true }));
    }
    chunks.push(text.decode());
    output = JSON.parse(chunks.join(''));
    if (!object(output)) throw new Error('Invalid response');
  } catch {
    await reader.cancel().catch(() => {});
    signal.throwIfAborted();
    throw new Error('The relay returned an invalid or oversized response');
  } finally {
    reader.releaseLock();
  }
  signal.throwIfAborted();
  if (!response.ok) throw new BrowserResponseError(response.status, output.error);
  return output;
}

async function hostedDirectory(profile: Profile, seed: Uint8Array, signal: AbortSignal): Promise<Directory | null> {
  const { invite, proof } = profile;
  const request = async (operation: 'enroll' | 'directory', value: object) => {
    const body = JSON.stringify(value);
    const auth = await signHostedRequest(operation, body, seed, now());
    return browserPost(`/v1/hosted/${operation}`, { auth, body }, signal, directoryLimit);
  };
  if (invite && now() < proof.grant.expiresAt) {
    try {
      const result = await request('enroll', { invite, proof });
      if (result.status === 'pending' && Object.keys(result).length === 1) return null;
      if (result.status === 'approved' && object(result.directory) && Object.keys(result).length === 2) return result.directory as Directory;
      throw new AccessDenied('The relay returned an invalid approval status');
    } catch (error) {
      if (!(error instanceof BrowserResponseError && error.status === 403 && error.code === 'enrollment_expired')) throw error;
    }
  }
  try {
    const result = await request('directory', { proof });
    if (!object(result.directory) || Object.keys(result).length !== 1) throw new AccessDenied('The relay returned an invalid directory');
    return result.directory as Directory;
  } catch (error) {
    if (invite && error instanceof BrowserResponseError && error.status === 404 && error.code === 'unknown_enrollment') {
      throw new AccessDenied('The invitation expired before approval');
    }
    throw error;
  }
}

async function makeAccess(profile: Profile, seed: Uint8Array<ArrayBuffer>, write: Write, signal: AbortSignal): Promise<Access> {
  const { pin, proof, state } = profile;
  const instance = proof.grant.instanceId;
  const digest = await crypto.subtle.digest('SHA-256', decode(proof.publicKey));
  const fingerprint = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
  signal.throwIfAborted();
  const clear = () => seed.fill(0);
  signal.addEventListener('abort', clear, { once: true });
  let persistenceFailure: AccessDenied | undefined;
  const persist = async () => {
    try {
      await write({ ...profile, seed: encode(seed) });
    } catch (error) {
      signal.throwIfAborted();
      persistenceFailure = new AccessDenied('The encrypted profile could not be saved. Unlock it again to continue', { cause: error });
      throw persistenceFailure;
    }
  };
  let tail: Promise<void> = Promise.resolve();
  function serial<T>(action: () => Promise<T>) {
    const result = tail.then(() => {
      signal.throwIfAborted();
      if (persistenceFailure) throw persistenceFailure;
      return action();
    });
    tail = result.then(() => {}, () => {});
    return result;
  }

  async function refresh(): ReturnType<Access['refresh']> {
    signal.throwIfAborted();
    requirePin(pin);
    const directory = await hostedDirectory(profile, seed, signal).catch((error: unknown) => {
      if (error instanceof BrowserResponseError && error.status < 500 && ![408, 429].includes(error.status)) {
        if (error.code === 'enrollment_denied') throw new AccessDenied('The administrator denied this enrollment');
        if (error.code === 'agent_revoked') throw new AccessDenied('The administrator revoked this participant');
        throw new AccessDenied('The relay no longer accepts this browser enrollment');
      }
      throw error;
    });
    if (!directory) return null;
    let room: Room;
    try {
      room = await verifyDirectory(directory, pin, now(), profile.directory, proof);
    } catch (error) {
      if (error instanceof RevocationListFreshnessError) throw new StaleDirectory();
      throw new AccessDenied('The relay directory failed verification or rolled back');
    }
    const own = room.peers.findIndex((member) => encode(member.instanceId) === instance);
    if (room.relay !== location.origin || room.relay !== proof.grant.relay || own < 0 || !room.allowHumans) {
      throw new AccessDenied('The directory does not authorize this human profile for this relay');
    }
    signal.throwIfAborted();
    if (!sameDirectory(profile.directory, directory) || profile.invite) {
      // Pin verified revocations before authorizing any inbox access.
      profile.directory = directory;
      delete profile.invite;
      await persist();
    }
    if (room.trust.revocations?.deniedInstanceIds.some((id) => encode(id) === instance)) {
      throw new AccessDenied('The administrator revoked this browser identity');
    }
    const member = room.peers[own];
    try {
      const certificate = await room.trust.verify(member.chain, member.agentId, member.instanceId, now());
      const checkedAt = now();
      if (checkedAt >= room.cutoff) throw new RevocationListFreshnessError();
      if (certificate.kind !== 'human' || checkedAt >= certificate.expiresAt) {
        throw new CertificateValidityError();
      }
    } catch (error) {
      if (error instanceof RevocationListFreshnessError) throw new StaleDirectory();
      if (error instanceof RevokedCertificateError) throw new AccessDenied('The administrator revoked this browser identity');
      if (error instanceof CertificateValidityError) throw new AccessDenied('This browser’s membership certificate is no longer current. Keep this profile and ask the administrator to review this instance for renewal.');
      throw new AccessDenied('This browser’s membership could not be verified');
    }
    signal.throwIfAborted();
    return { room, own, directory };
  }

  return { fingerprint, instance, seed, state, signal, save: () => serial(persist), refresh: () => serial(async () => {
    try {
      return await refresh();
    } catch (error) {
      if (!(error instanceof StaleDirectory)) throw error;
      await new Promise((resolve) => setTimeout(resolve, 1000));
      return refresh();
    }
  }) };
}

function passkeyError(error: unknown, signal: AbortSignal, step = 'verification'): never {
  signal.throwIfAborted();
  if (error instanceof DOMException && ['NotAllowedError', 'AbortError'].includes(error.name)) {
    throw new Error(`Passkey ${step} was canceled or timed out. Try again`);
  }
  if (error instanceof AccessDenied || error instanceof EnrollmentExpiredError
    || (error instanceof Error && Object.getPrototypeOf(error) === Error.prototype)) throw error;
  throw new Error('The browser could not open the encrypted Darkband vault');
}

export async function prepareRegistration(value: unknown, pin: string, createSignal: AbortSignal) {
  const { grant, invite, master, name } = await checkedInvite(value, pin);
  const pending = await preparePasskey(name, createSignal).catch((error: unknown) => passkeyError(error, createSignal, 'creation'));
  return (signal: AbortSignal) => useVault(pending, signal, async ({ write }) => {
    await verifyInvite(invite, master, now());
    signal.throwIfAborted();
    const seed = crypto.getRandomValues(new Uint8Array(ML_DSA_SEED_BYTES));
    try {
      const profile: Profile = { pin: master, proof: prove(grant, seed, now()), invite, state: {} };
      await write({ ...profile, seed: encode(seed) });
      return await makeAccess(profile, seed, write, signal);
    } catch (error) {
      seed.fill(0);
      throw error;
    }
  }).catch((error: unknown) => passkeyError(error, signal));
}

export function unlock(signal: AbortSignal) {
  return useVault(undefined, signal, async ({ payload, write }) => {
    const pending = Object.hasOwn(payload ?? {}, 'invite');
    const saved = fields(payload, 'pin', 'proof', 'state', 'seed', pending ? 'invite' : 'directory');
    const pin = requirePin(saved.pin);
    const proof = requireProof(saved.proof);
    if (proof.grant.kind !== 'human' || proof.grant.relay !== location.origin || !object(saved.state)
      || (pending ? !object(saved.invite) : !object(saved.directory))) throw new Error('Invalid Darkband browser profile');
    const seed = decode(saved.seed as string, ML_DSA_SEED_BYTES);
    try {
      const pair = generateSigningKeyPair(seed);
      pair.privateSeed.fill(0);
      if (encode(pair.publicKey) !== proof.publicKey) throw new Error('The vault key does not match its enrollment proof');
      const profile: Profile = { pin, proof, state: saved.state,
        ...(pending ? { invite: saved.invite as Invite } : { directory: saved.directory as Directory }),
      };
      return await makeAccess(profile, seed, write, signal);
    } catch (error) {
      seed.fill(0);
      throw error;
    }
  }).catch((error: unknown) => passkeyError(error, signal));
}
