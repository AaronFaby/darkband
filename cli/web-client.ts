import { FileDeliveryError, validFileChoice } from '../src/room-inbox.ts';
import type { DatabaseSync } from 'node:sqlite';
import { CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../src/crypto/identity.ts';
import type { Attachment } from '../src/crypto/pairwise-wire.ts';
import { directoryMembers, NoEligibleRecipientsError, recipientEligibility } from '../src/directory.ts';
import { encode, readRoomManifest } from '../src/local.ts';
import { historyView, validChange, validIdleMinutes } from '../src/history.ts';
import { memberSince } from '../src/membership.ts';
import { readPresence } from './presence.ts';
import { localHistory } from './history.ts';
import { directoryAgents } from './hosted-admin.ts';
import { pollInboxRoom, type InboxPollState, type StagedReceipt } from './inbox.ts';
import { nowSeconds, randomId, requireAlias, type Enrollment, type PinnedRoom } from './provision.ts';
import { ProjectUnavailableError, RelayResponseError, RelayUnavailableError, requireOperational, resolveRoom,
  type RoomCache } from './relay.ts';
import { MAX_MESSAGE_TTL, messageStatus, sendPayload, SendInputError } from './send.ts';
import { metadata, setMetadata, pruneSecrets } from './state.ts';

export class WebClientError extends Error {
  readonly status: number;

  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

function invalidInput(): never {
  throw new WebClientError('Invalid request');
}

function requestFields(input: unknown, required: string[], optional: string[] = []): Record<string, unknown> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)
    || !required.every((key) => Object.hasOwn(input, key))
    || Object.keys(input).some((key) => !required.includes(key) && !optional.includes(key))) invalidInput();
  return input as Record<string, unknown>;
}

function requestAlias(alias: unknown): string {
  if (typeof alias !== 'string') invalidInput();
  try {
    requireAlias(alias);
  } catch {
    invalidInput();
  }
  return alias;
}

function sendTarget({ alias, requestId }: Record<string, unknown>) {
  if (typeof requestId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(requestId)) invalidInput();
  return { alias: requestAlias(alias), requestId };
}

function sendAttachments(input: unknown): Attachment[] {
  if (input === undefined) return [];
  if (!Array.isArray(input)) invalidInput();
  return input.map((entry: unknown) => {
    const { name, data } = requestFields(entry, ['name', 'data']);
    if (typeof name !== 'string' || typeof data !== 'string') invalidInput();
    return { name, data };
  });
}

function unavailableRoom(error: unknown): boolean {
  return error instanceof ProjectUnavailableError || error instanceof CertificateValidityError || error instanceof RevokedCertificateError
    || (error instanceof RelayResponseError && error.status === 401 && error.code === 'invalid_auth');
}

export async function roomDetails(db: DatabaseSync, room: PinnedRoom, enrollment: Enrollment, cache: RoomCache) {
  const context = await resolveRoom(db, room, enrollment, cache);
  const { own, directory, manifest } = context;
  const { id, peers, membership, retention, cutoff, allowCoHosted, allowHumans } = context.room;
  const now = nowSeconds();
  const { eligible } = await recipientEligibility(context.room, own, now);
  const names = directoryAgents(directory ? directoryMembers(directory) : readRoomManifest(manifest).data.members);
  const members = await Promise.all([own, ...eligible].map(async (index) => {
    const peer = peers[index];
    const instance = encode(peer.instanceId);
    const agent = encode(peer.agentId);
    const { kind, coHosted } = await context.room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now);
    return { name: names.get(agent)?.name ?? agent, id: instance, agent, kind, admin: membership?.admins.includes(index) ?? false, coHosted };
  }));
  requireOperational(context);
  return {
    id, alias: room.alias, joined: memberSince(context.room, own)!, epoch: membership?.epoch ?? 1, retention, cutoff, members,
    identityPolicy: directory ? (context.room.trust.persistent ? 'persistent' : 'strict') : undefined,
    allowCoHosted: allowCoHosted === true, allowHumans: allowHumans === true,
  };
}

export function createWebClient(db: DatabaseSync, enrollment: Enrollment) {
  const list = db.prepare('SELECT * FROM rooms ORDER BY id');
  const rooms = () => list.all() as unknown as PinnedRoom[];
  const pollState = new Map<string, InboxPollState>();
  let handed: { room: string; ack: string; receipt: StagedReceipt } | undefined;
  let nextRoom = '';

  const poll = async ({ ack, decline, fileRoom, unread }: Record<string, unknown>) => {
    if (unread !== undefined && (unread !== true || !ack)) invalidInput();
    if (decline !== undefined && !validFileChoice(decline)) invalidInput();
    if (ack !== undefined && (typeof ack !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(ack))) invalidInput();
    pruneSecrets(db, nowSeconds());
    const pins = rooms();
    for (const id of pollState.keys()) {
      if (!pins.some((room) => room.id === id)) pollState.delete(id);
    }
    const cache: RoomCache = {};
    const read = async (room: PinnedRoom, confirmation?: StagedReceipt) => {
      const state = pollState.get(room.id) ?? {};
      pollState.set(room.id, state);
      const pending = await pollInboxRoom(db, enrollment, room, cache, state, confirmation, decline, unread === true);
      if (!pending) return;
      const { receipt, record } = pending;
      const previous = handed?.room === room.id ? handed.receipt : undefined;
      const token = previous?.seq === receipt.seq && previous.joined === receipt.joined && previous.digest === receipt.digest
        ? handed!.ack : randomId();
      handed = { room: room.id, ack: token, receipt };
      return { record, ack: token };
    };

    const previous = handed && pins.find(({ id }) => id === handed?.room);
    if (previous && handed) {
      try {
        const pending = await read(previous, ack === handed.ack ? handed.receipt : undefined);
        if (pending) return pending;
      } catch (error) {
        if (!unavailableRoom(error)) throw error;
      }
    }
    handed = undefined;

    // A file decision belongs to the room that displayed it, regardless of the polling cursor.
    if (fileRoom !== undefined) {
      if (typeof fileRoom !== 'string' || !decline || decline === 'review') invalidInput();
      const pin = pins.find(room => room.id === fileRoom);
      if (!pin) invalidInput();
      return await read(pin) ?? { record: null };
    }
    // shortcut: rotate through up to four pins per scan, revisit if larger deployments need faster polling.
    const start = Math.max(0, pins.findIndex(({ id }) => id > nextRoom));
    let available = false;
    for (let i = 0; i < Math.min(pins.length, 4); i++) {
      const room = pins[(start + i) % pins.length];
      nextRoom = room.id;
      try {
        const pending = await read(room);
        if (pending) return pending;
        available = true;
      } catch (error) {
        if (!unavailableRoom(error)) throw error;
      }
    }
    if (!available) throw new WebClientError('No verified pinned inboxes are available', 503);
    return { record: null };
  };

  return async (action: string, input: unknown): Promise<unknown> => {
    try {
      if (action === 'idle') {
        const { minutes } = requestFields(input, ['minutes']);
        if (!validIdleMinutes(minutes)) invalidInput();
        setMetadata(db, 'web:idleMinutes', minutes);
        return { minutes };
      }
      if (action === 'rooms' || action === 'history') {
        if (action === 'rooms') requestFields(input, []);
        if (!validChange(input)) invalidInput();
        const cache: RoomCache = {};
        const verified = [];
        for (const room of rooms()) {
          try {
            verified.push(await roomDetails(db, room, enrollment, cache));
          } catch (error) {
            if (!unavailableRoom(error)) throw error;
          }
        }
        if (verified.length === 0) throw new WebClientError('No verified pinned rooms are available', 503);
        if (action === 'history') {
          const { retention, entries } = localHistory(db, enrollment, verified, input);
          return historyView(retention, entries);
        }
        const { instanceId, relay } = enrollment.proof.grant;
        return { self: instanceId, relay, idleMinutes: metadata<number>(db, 'web:idleMinutes') ?? 10, hosted: enrollment.hosted === true, rooms: verified };
      }
      if (action === 'inbox') return await poll(requestFields(input, [], ['ack', 'decline', 'fileRoom', 'unread']));
      if (action === 'presence') {
        const { alias } = requestFields(input, ['alias']);
        return await readPresence(db, enrollment, requestAlias(alias));
      }
      if (action === 'status') {
        const { alias, requestId } = sendTarget(requestFields(input, ['alias', 'requestId']));
        return await messageStatus(db, enrollment, alias, requestId);
      }
      if (action === 'send') {
        const fields = requestFields(input, ['alias', 'requestId', 'type', 'text'], ['attachments', 'ttl', 'retry']);
        const { alias, requestId } = sendTarget(fields);
        const { type, text, attachments, ttl, retry } = fields;
        if ((type !== 'text/plain' && type !== 'application/json') || typeof text !== 'string'
          || (retry !== undefined && retry !== true)
          || (ttl !== undefined && (retry === true || typeof ttl !== 'number' || !Number.isInteger(ttl)
            || ttl < 1 || ttl > MAX_MESSAGE_TTL))) invalidInput();
        return await sendPayload(db, enrollment, alias, requestId, retry === true, type, text, sendAttachments(attachments), ttl);
      }
      invalidInput();
    } catch (error) {
      if (error instanceof FileDeliveryError) return { blockedFile: error.blocked, record: null };
      if (error instanceof SendInputError) throw new WebClientError(error.message);
      if (error instanceof NoEligibleRecipientsError) throw new WebClientError('This room has no eligible recipients');
      if (unavailableRoom(error)) throw new WebClientError('This room or endpoint is unavailable', 503);
      if (error instanceof RelayUnavailableError || error instanceof RevocationListFreshnessError) {
        throw new WebClientError('Unable to reach or verify the relay. Try again shortly', 503);
      }
      if (error instanceof Error) {
        switch (error.message) {
          case 'No room is pinned under that alias':
          case 'Retry room, input type or stdin content changed, or attachments or mentions differ':
          case 'Retry request ID is missing or expired':
          case 'Send request ID is missing or expired for this room':
          case 'Send expired':
          case 'Payload exceeds the wire size limit':
            throw new WebClientError(error.message);
          case 'Request ID already exists. Use --retry with the original input':
            throw new WebClientError('Request ID already exists. Retry with the original draft');
        }
      }
      throw error;
    }
  };
}
