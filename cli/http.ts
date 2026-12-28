import { PROJECT_LIST_BYTES } from '../src/membership.ts';
import { DIRECTORY_WIRE_LIMIT } from '../src/directory.ts';
import { relayRequestTimeout } from '../src/attachment-limits.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { signHostedRequest, type HostedOperation } from '../src/enrollment.ts';
import { decode } from '../src/local.ts';

type Fields = Record<string, unknown>;
const relayResponseLimit = 1024 * 1024;
export const directoryResponseLimit = DIRECTORY_WIRE_LIMIT;

export class RelayUnavailableError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : 'Relay transport failed', { cause });
  }
}

export class RelayResponseError extends Error {
  readonly status: number;
  readonly code: unknown;

  constructor(operation: string, status: number, code: unknown) {
    super(`Relay ${operation} failed (HTTP ${status}${typeof code === 'string' && /^[a-z_]{1,64}$/.test(code) ? `, ${code}` : ''})`);
    this.status = status;
    this.code = code;
  }
}

export async function responseJSON(response: Response, limit: number): Promise<Fields> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Relay response is missing its body');
  let length = 0;
  const chunks: Uint8Array[] = [];
  try {
    for (;;) {
      const next = await reader.read().catch((error: unknown) => { throw new RelayUnavailableError(error); });
      if (next.done) break;
      length += next.value.length;
      if (length > limit) throw new Error('Relay response exceeds the size limit');
      chunks.push(next.value);
    }
    const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
    if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) throw new Error('Invalid relay response');
    return decoded as Fields;
  } catch (error) {
    await reader.cancel().catch(() => {});
    if (error instanceof RelayUnavailableError) throw error;
    throw new Error('Invalid or oversized relay response');
  } finally {
    reader.releaseLock();
  }
}

export async function request(origin: string, path: string, input: object, authorization?: string): Promise<Fields> {
  const operation = path.slice(path.lastIndexOf('/') + 1);
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (authorization !== undefined) headers.authorization = authorization;
  const response = await fetch(origin + path, {
    method: 'POST', redirect: 'error', headers,
    body: JSON.stringify(input), signal: AbortSignal.timeout(relayRequestTimeout(path)),
  }).catch((error: unknown) => { throw new RelayUnavailableError(error); });
  if (response.status >= 500 || response.status === 408 || response.status === 429) {
    await response.body?.cancel().catch(() => {});
    throw new RelayUnavailableError(new RelayResponseError(operation, response.status, undefined));
  }
  const limit = /^\/v1\/hosted\/(directory|enroll|monitor|rotation-base|recovery)$/.test(path) ? directoryResponseLimit
    : path.endsWith('/rooms') ? PROJECT_LIST_BYTES : relayResponseLimit;
  const output = await responseJSON(response, limit);
  if (!response.ok) throw new RelayResponseError(operation, response.status, output.error);
  return output;
}

export function hostedRequest(origin: string, operation: string, input: object): Promise<Fields> {
  return request(origin, `/v1/hosted/${operation}`, input);
}

export async function authenticatedHostedRequest(origin: string, operation: HostedOperation, input: object, seed: string, now: number) {
  const body = JSON.stringify(input);
  const signingSeed = decode(seed, ML_DSA_SEED_BYTES);
  try {
    const auth = await signHostedRequest(operation, body, signingSeed, now);
    return hostedRequest(origin, operation, { auth, body });
  } finally {
    signingSeed.fill(0);
  }
}
