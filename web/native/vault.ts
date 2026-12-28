import { decode, decodeFirst } from 'cborg';
import { concatBytes, equalBytes } from '@noble/post-quantum/utils.js';
import { decodeField, utf8 } from '../../src/crypto/pairwise-wire.ts';
import { encode, fields } from '../../src/local.ts';

const database = 'darkband-browser';
const store = 'vault';
const recordKey = 'profile';
const lock = 'darkband-browser-vault';
const decoder = new TextDecoder('utf-8', { fatal: true });
const p256 = { name: 'ECDSA', namedCurve: 'P-256' };

type Passkey = { id: string; spki: string; salt: string; user: string };
type Ciphertext = { passkey: Passkey; iv: Uint8Array<ArrayBuffer>; data: ArrayBuffer };
type Vault = { payload: unknown; write(payload: object): Promise<void> };

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(database, 1);
    request.onupgradeneeded = () => { request.result.createObjectStore(store); };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function record<T>(db: IDBDatabase, mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>, signal?: AbortSignal): Promise<T> {
  signal?.throwIfAborted();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, mode, mode === 'readwrite' ? { durability: 'strict' } : undefined);
    const request = run(tx.objectStore(store));
    const abort = () => {
      try { tx.abort(); } catch { /* Transaction already completed. */ }
    };
    signal?.addEventListener('abort', abort, { once: true });
    tx.oncomplete = () => {
      signal?.removeEventListener('abort', abort);
      if (signal?.aborted) reject(signal.reason);
      else resolve(request.result);
    };
    tx.onabort = () => {
      signal?.removeEventListener('abort', abort);
      reject(signal?.reason ?? tx.error ?? new Error('Browser vault transaction failed'));
    };
  });
}

async function exclusive<T>(run: (db: IDBDatabase) => Promise<T>) {
  if (!navigator.locks) throw new Error('This browser lacks the local locking required for Darkband access');
  return navigator.locks.request(lock, { ifAvailable: true }, async (held) => {
    if (!held) throw new Error('Darkband access is already open in another tab');
    const db = await openDatabase();
    try {
      return await run(db);
    } finally {
      db.close();
    }
  });
}

export async function hasProfile(): Promise<boolean> {
  const db = await openDatabase();
  try {
    return (await record(db, 'readonly', (entries) => entries.getKey(recordKey))) !== undefined;
  } finally {
    db.close();
  }
}

export async function forget(): Promise<void> {
  await exclusive((db) => record(db, 'readwrite', (entries) => entries.delete(recordKey)));
}

function random(length = 32) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function credential(value: Credential | null): PublicKeyCredential {
  if (!(value instanceof PublicKeyCredential) || value.type !== 'public-key' || value.rawId.byteLength < 1
    || value.rawId.byteLength > 1023 || value.id !== encode(new Uint8Array(value.rawId))) {
    throw new Error('The browser did not return a valid passkey');
  }
  return value;
}

export async function verifyAuthenticatorData(
  clientDataJSON: ArrayBuffer, data: Uint8Array<ArrayBuffer>, challenge: Uint8Array,
  type: 'webauthn.create' | 'webauthn.get', relay: Pick<Location, 'hostname' | 'origin'>,
) {
  const client = JSON.parse(decoder.decode(clientDataJSON));
  const rp = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(relay.hostname)));
  const flags = data[32];
  const backupEligible = Boolean(flags & 0x08);
  const backedUp = Boolean(flags & 0x10);
  if (client.type !== type || client.challenge !== encode(challenge) || client.origin !== relay.origin
    || (client.crossOrigin !== undefined && client.crossOrigin !== false) || client.topOrigin !== undefined
    || data.length < 37 || !equalBytes(rp, data.subarray(0, 32)) || (flags & 0x05) !== 0x05
    || Boolean(flags & 0x40) !== (type === 'webauthn.create') || (backedUp && !backupEligible)) {
    throw new Error('The passkey response did not verify for this relay and device user');
  }
}

// WebAuthn reports ASN.1 DER for ES256. WebCrypto verifies fixed-width r || s.
export function es256Signature(der: Uint8Array) {
  const signature = new Uint8Array(64);
  let offset = 2;
  const invalid = () => new Error('Invalid passkey signature encoding');
  if (der[0] !== 0x30 || der[1] !== der.length - 2 || der.length < 8 || der.length > 72) throw invalid();
  for (const end of [32, 64]) {
    const tag = der[offset++];
    const length = der[offset++];
    const first = der[offset];
    if (tag !== 0x02 || length < 1 || length > 33 || offset + length > der.length || first >= 128
      || (length > 1 && first === 0 && der[offset + 1] < 128) || (length === 33 && first !== 0)) throw invalid();
    const size = Math.min(length, 32);
    signature.set(der.subarray(offset + length - size, offset + length), end - size);
    offset += length;
  }
  if (offset !== der.length) throw invalid();
  return signature;
}

function passkeyPrf(value: Credential | null) {
  return value instanceof PublicKeyCredential ? value.getClientExtensionResults().prf : undefined;
}

function wipePrf(results: AuthenticationExtensionsPRFValues | undefined) {
  for (const output of [results?.first, results?.second]) {
    if (!output) continue;
    const bytes = ArrayBuffer.isView(output)
      ? new Uint8Array(output.buffer, output.byteOffset, output.byteLength) : new Uint8Array(output);
    bytes.fill(0);
  }
}

async function assertPasskey(passkey: Passkey, signal: AbortSignal) {
  const publicKey = await crypto.subtle.importKey('spki', decodeField(passkey.spki, 91), p256, false, ['verify']);
  signal.throwIfAborted();
  const challenge = random();
  const selected = await navigator.credentials.get({ signal, publicKey: {
    challenge, rpId: location.hostname, userVerification: 'required', timeout: 60_000,
    allowCredentials: [{ id: decodeField(passkey.id), type: 'public-key' }],
    extensions: { prf: { eval: { first: decodeField(passkey.salt, 32) } } },
  } });
  const results = passkeyPrf(selected)?.results;
  const wipe = () => wipePrf(results);
  signal.addEventListener('abort', wipe, { once: true });
  try {
    signal.throwIfAborted();
    const value = credential(selected);
    const { response } = value;
    if (value.id !== passkey.id || !(response instanceof AuthenticatorAssertionResponse)
      || (response.userHandle && encode(new Uint8Array(response.userHandle)) !== passkey.user)) {
      throw new Error('The selected passkey does not match this browser vault');
    }
    const data = new Uint8Array(response.authenticatorData);
    await verifyAuthenticatorData(response.clientDataJSON, data, challenge, 'webauthn.get', location);
    const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', response.clientDataJSON));
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey,
      es256Signature(new Uint8Array(response.signature)), concatBytes(data, clientHash))) {
      throw new Error('The passkey signature does not match this browser vault');
    }
    signal.throwIfAborted();
    const result = results?.first;
    if (result?.byteLength !== 32) throw new Error('This passkey cannot unlock an encrypted vault with WebAuthn PRF');
    const key = await crypto.subtle.importKey('raw', result, 'AES-GCM', false, ['encrypt', 'decrypt']);
    signal.throwIfAborted();
    return key;
  } finally {
    signal.removeEventListener('abort', wipe);
    wipe();
  }
}

// Some WebKit registrations return algorithm 0 and no SPKI. Only accept the
// requested none attestation and a complete ES256 COSE key in that case.
export async function registrationKey(response: AuthenticatorAttestationResponse, rawId: ArrayBuffer, challenge: Uint8Array,
  relay: Pick<Location, 'hostname' | 'origin'>) {
  const algorithm = response.getPublicKeyAlgorithm();
  if (algorithm !== -7 && algorithm !== 0) throw new Error('This credential uses an unsupported algorithm. Choose an ES256 passkey provider.');
  const publicKey = response.getPublicKey();
  const cbor = { useMaps: true, rejectDuplicateMapKeys: true, strict: true, allowIndefinite: false, rejectInvalidUtf8: true };
  let data: Uint8Array<ArrayBuffer>;
  if (algorithm === 0 && !publicKey) {
    try {
      if (response.attestationObject.byteLength > 16_384) throw new Error();
      const attestation = decode(new Uint8Array(response.attestationObject), cbor);
      if (!(attestation instanceof Map) || attestation.size !== 3 || attestation.get('fmt') !== 'none'
        || !(attestation.get('attStmt') instanceof Map) || attestation.get('attStmt').size !== 0
        || !(attestation.get('authData') instanceof Uint8Array)) throw new Error();
      data = attestation.get('authData');
    } catch {
      throw new Error('The browser returned incomplete passkey registration data. Try another browser or passkey provider.');
    }
  } else {
    if (algorithm !== -7 || !publicKey) throw new Error('The browser returned inconsistent passkey details. Try another passkey provider.');
    data = new Uint8Array(response.getAuthenticatorData());
  }
  await verifyAuthenticatorData(response.clientDataJSON, data, challenge, 'webauthn.create', relay);
  const offset = 55 + rawId.byteLength;
  if (data.length <= offset || new DataView(data.buffer, data.byteOffset).getUint16(53) !== rawId.byteLength
    || !equalBytes(data.subarray(55, offset), new Uint8Array(rawId))) {
    throw new Error('The browser did not register the expected passkey');
  }
  if (publicKey) return new Uint8Array(publicKey);
  try {
    const [key, rest] = decodeFirst(data.subarray(offset), cbor);
    if (!(key instanceof Map) || key.size !== 5 || key.get(1) !== 2 || key.get(3) !== -7 || key.get(-1) !== 1
      || ((data[32] & 0x80) ? !(decode(rest, cbor) instanceof Map) : rest.length !== 0)) throw new Error();
    const x = key.get(-2), y = key.get(-3);
    if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) throw new Error();
    const point = Uint8Array.of(4, ...x, ...y);
    const checked = await crypto.subtle.importKey('raw', point, p256, true, ['verify']);
    return new Uint8Array(await crypto.subtle.exportKey('spki', checked));
  } catch {
    throw new Error('The registered passkey has no valid ES256 public key. Try another passkey provider.');
  }
}

async function createPasskey(name: string, signal: AbortSignal) {
  const challenge = random();
  const user = random();
  const created = await navigator.credentials.create({ signal, publicKey: {
    challenge, rp: { id: location.hostname, name: 'Darkband' }, user: { id: user, name, displayName: name },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 60_000, attestation: 'none',
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    extensions: { prf: {} },
  } });
  const prf = passkeyPrf(created);
  wipePrf(prf?.results);
  signal.throwIfAborted();
  const value = credential(created);
  const { response } = value;
  if (!(response instanceof AuthenticatorAttestationResponse)) throw new Error('The browser did not return a passkey registration response.');
  const publicKey = await registrationKey(response, value.rawId, challenge, location);
  if (prf?.enabled !== true) throw new Error('This passkey does not support WebAuthn PRF');
  signal.throwIfAborted();
  return { id: value.id, spki: encode(publicKey), salt: encode(random()), user: encode(user) };
}

export function sealedRecord(value: unknown): Ciphertext {
  const { passkey: metadata, iv, data } = fields(value, 'passkey', 'iv', 'data');
  const passkey = fields(metadata, 'id', 'spki', 'salt', 'user');
  if (typeof passkey.id !== 'string' || passkey.id.length > 1364 || !(iv instanceof Uint8Array) || iv.byteLength !== 12
    || !(data instanceof ArrayBuffer) || data.byteLength < 16) throw new Error('Invalid browser vault record');
  decodeField(passkey.id);
  decodeField(passkey.spki, 91);
  decodeField(passkey.salt, 32);
  decodeField(passkey.user, 32);
  return { passkey: passkey as Passkey, iv: new Uint8Array(iv), data };
}

async function readVault(db: IDBDatabase, enrolling: boolean, signal: AbortSignal) {
  if (!isSecureContext || location.protocol !== 'https:' || window.top !== window || !window.PublicKeyCredential
    || !navigator.credentials) throw new Error('Darkband requires a browser with passkeys on the relay’s HTTPS page');
  const saved: unknown = await record(db, 'readonly', (entries) => entries.get(recordKey), signal);
  if (enrolling && saved !== undefined) throw new Error('This browser already has a Darkband profile');
  return saved === undefined ? undefined : sealedRecord(saved);
}

export function preparePasskey(name: string, signal: AbortSignal): Promise<Passkey> {
  return exclusive(async (db) => {
    await readVault(db, true, signal);
    return createPasskey(name, signal);
  });
}

export function useVault<T>(pending: Passkey | undefined, signal: AbortSignal, open: (vault: Vault) => Promise<T>): Promise<T> {
  const ready = Promise.withResolvers<T>();
  void exclusive(async (db) => {
    // Another tab may have saved a profile between creation and verification.
    const ciphertext = await readVault(db, pending !== undefined, signal);
    const metadata = pending ?? ciphertext?.passkey;
    if (!metadata) throw new Error('This browser has no Darkband profile');
    let key: CryptoKey | undefined = await assertPasskey(metadata, signal);
    const aad = utf8.encode(JSON.stringify(['darkband/browser-vault/v1', location.origin, metadata.id,
      metadata.spki, metadata.salt, metadata.user]));
    const closed = Promise.withResolvers<void>();
    const close = () => { key = undefined; closed.resolve(); };
    signal.addEventListener('abort', close, { once: true });
    try {
      signal.throwIfAborted();
      let payload: unknown;
      if (ciphertext) {
        const plaintext = new Uint8Array(await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: ciphertext.iv, additionalData: aad }, key!, ciphertext.data));
        try {
          payload = JSON.parse(decoder.decode(plaintext));
        } finally {
          plaintext.fill(0);
        }
      }
      signal.throwIfAborted();
      const value = await open({ payload, async write(payload) {
        signal.throwIfAborted();
        if (!key) throw new Error('Darkband access is locked');
        const iv = random(12);
        const plaintext = utf8.encode(JSON.stringify(payload));
        try {
          const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext);
          await record(db, 'readwrite', (entries) => entries.put({ passkey: metadata, iv, data }, recordKey), signal);
        } finally {
          plaintext.fill(0);
        }
      } }).finally(() => { payload = undefined; });
      signal.throwIfAborted();
      ready.resolve(value);
      await closed.promise;
    } finally {
      close();
      signal.removeEventListener('abort', close);
    }
  }).catch(ready.reject);
  return ready.promise;
}
