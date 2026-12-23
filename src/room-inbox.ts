import { downloadFiles } from './attachments.ts';
import { wireDigest } from './room-send.ts';
import { certificateMetadata, CertificateValidityError, CLOCK_SKEW } from './crypto/identity.ts';
import { verify } from './crypto/mldsa.ts';
import { envelopeSignatureInput, parseEnvelopes, type Envelope, type Payload } from './crypto/pairwise-wire.ts';
import { EnvelopeError, PayloadError, type Receiver } from './crypto/pairwise.ts';
import { deliveryRoom, recipientEligibility, type Directory } from './directory.ts';
import { encode, type Room } from './local.ts';
import { membershipAt } from './membership.ts';
import type { SessionControl } from './session-control.ts';

export type WireDelivery = { seq: number; wire: string };
export type Delivery = WireDelivery | { seq: number; expired: true };

export function readDelivery(next: Record<string, unknown> | undefined, after: number): Delivery | undefined {
  if (next && Object.keys(next).length === 0) return;
  if (!next || Object.keys(next).length !== 2 || typeof next.seq !== 'number'
      || !Number.isSafeInteger(next.seq) || next.seq <= 0 || next.seq <= after) {
    throw new Error('Invalid relay delivery sequence');
  }
  if (next.expired === true && next.wire === undefined) return { seq: next.seq, expired: true };
  if (typeof next.wire !== 'string' || next.expired !== undefined) throw new Error('Invalid relay delivery');
  return { seq: next.seq, wire: next.wire };
}

export function sameDelivery(expected: WireDelivery, actual: Delivery | undefined): boolean {
  return actual?.seq === expected.seq && 'wire' in actual && actual.wire === expected.wire;
}

export function expiredGap(roomId: string, seq: number) {
  return { record_type: 'expired_gap' as const, room_id: roomId, from_seq: seq, to_seq: seq };
}

export async function verifyPendingSender(room: Room, own: number, senderId: string | undefined, now: number) {
  const sender = room.peers.find((peer, index) => index !== own && encode(peer.instanceId) === senderId);
  if (!sender) throw new Error('Pending sender does not match the hosted room');
  const { expiresAt } = certificateMetadata(sender.chain.instance);
  // Check revocation even when the cached certificate has already expired.
  await room.trust.verifyHistorical(sender.chain, sender.agentId, sender.instanceId, now, Math.min(now, expiresAt - 1));
  if (now >= expiresAt) throw new CertificateValidityError();
}

type Rejected = { status: 'rejected'; diagnostic?: 'unaddressed' | 'silent' };
type Refresh = { status: 'refresh'; error?: EnvelopeError | CertificateValidityError; epoch?: number };
type Addressed = {
  status: 'addressed'; verifiedRoom: Room; parsed: Envelope; senderIndex: number; senderId: string;
  senderAgent: string; messageId: string; sessionId: string; now: number;
};

export async function prepareDelivery({ room, own, directory }: { room: Room; own: number; directory?: Directory },
  wire: string, clock: () => number, seen: (senderId: string, messageId: string) => boolean,
  originalRoomOnly = false): Promise<Rejected | Refresh | Addressed> {
  let envelopes: Envelope[];
  try {
    envelopes = parseEnvelopes(wire);
  } catch (error) {
    if (!(error instanceof SyntaxError || error instanceof TypeError || error instanceof RangeError)) throw error;
    return { status: 'rejected' };
  }
  const [header] = envelopes;
  const recipientId = encode(room.peers[own].instanceId);
  const senderId = encode(header.senderInstance);
  const senderAgent = encode(header.senderAgent);
  if (encode(header.room) !== room.id || (originalRoomOnly && (header.epoch !== 1 || senderId === recipientId))) {
    return { status: 'rejected' };
  }
  const senderIndex = room.peers.findIndex((peer) => encode(peer.instanceId) === senderId && encode(peer.agentId) === senderAgent);
  if (senderIndex < 0 && directory) return { status: 'refresh' };
  if (senderIndex < 0 || !verify('asm/v1/envelope', envelopeSignatureInput(header.headerBytes, header.ciphertext),
    header.signature, room.keys[senderIndex])) return { status: 'rejected' };
  if (room.membership && header.epoch > room.membership.epoch) return { status: 'refresh', epoch: header.epoch };
  const view = membershipAt(room, header.epoch);
  if (!view?.members.includes(senderIndex) || !view.members.includes(own)) return { status: 'rejected' };

  const parsed = envelopes.find(({ recipientInstance }) => encode(recipientInstance) === recipientId);
  if (!parsed) return { status: 'rejected', diagnostic: senderIndex === own ? 'silent' : 'unaddressed' };
  const messageId = encode(parsed.msgId);
  if (seen(senderId, messageId) || senderIndex === own) return { status: 'rejected' };

  const now = clock();
  let verifiedRoom = room;
  if (directory) {
    try {
      verifiedRoom = await deliveryRoom(directory, room, wire, now, own);
    } catch (error) {
      if (!(error instanceof EnvelopeError || error instanceof CertificateValidityError)) throw error;
      return { status: 'refresh', error };
    }
  }
  return { status: 'addressed', verifiedRoom, parsed, senderIndex, senderId, senderAgent, messageId,
    sessionId: encode(parsed.sessionId), now };
}

export async function openDelivery(receiver: Receiver, wire: string, now: number) {
  let payload: Payload | undefined;
  try {
    payload = await receiver.openPayload(wire, now);
  } catch (error) {
    if (!(error instanceof EnvelopeError)) throw error;
    if (!(error instanceof PayloadError)) return;
    // An authenticated malformed payload still advances the ratchet.
  }
  const snapshot = receiver.snapshot();
  if (!snapshot) throw new Error('Missing authenticated receive state');
  return { payload, snapshot };
}

export function needsSessionAck(room: Room, entry: Envelope, alreadyActive: () => boolean): boolean {
  return entry.hasSetup && entry.epoch === (room.membership?.epoch ?? 1) && !alreadyActive();
}

export async function sessionAckSenders(room: Room, own: number, now: number) {
  const { eligible } = await recipientEligibility(room, own, now);
  return new Set(eligible.map((index) => encode(room.peers[index].instanceId)));
}

export function discardSessionAck(statement: SessionControl, { status, code }: { status: number; code: unknown }, now: number) {
  const invalidParties = status === 403 && (code === 'invalid_recipient' || code === 'invalid_session_parties');
  const expiredAtRelay = status === 400 && code === 'invalid_session_control' && statement.exp <= now + CLOCK_SKEW;
  return invalidParties || expiredAtRelay;
}

export function validFileChoice(value: unknown): value is string {
  return typeof value === 'string' && (value === 'review' || /^[A-Za-z0-9_-]{43}(?::[01]{1,4096})?$/.test(value));
}

export class FileDeliveryError extends Error {
  readonly blocked: { token: string; room: string; seq: number; names: string[]; review: boolean };
  constructor(token: string, room: string, seq: number, names: string[], review: boolean, cause?: unknown) {
    super('Could not retrieve or verify attachments at sequence ' + seq + ' in room ' + room +
      '. Retry inbox or explicitly discard these files with inbox --decline-files=' + token, { cause });
    this.blocked = { token, room, seq, names, review };
  }
}

// Bind a refusal to the exact signed envelope, even if the inbox advances before the next poll.
export async function receiveFiles(payload: Payload | undefined, room: string, id: string, delivery: WireDelivery,
  post: Parameters<typeof downloadFiles>[4], progress: Parameters<typeof downloadFiles>[5], decline?: string) {
  if (!payload?.attachments?.some(file => file.data.startsWith('!'))) return false;
  const token = await wireDigest(delivery.wire);
  const names = payload.attachments.map(file => file.name);
  const mask = decline?.startsWith(token + ':') ? decline.slice(token.length + 1) : '';
  if (decline === 'review' || (decline?.includes(':') && (!validFileChoice(decline) || mask.length !== names.length))) {
    throw new FileDeliveryError(token, room, delivery.seq, names, true);
  }
  if (decline === token || /^1+$/.test(mask)) {
    delete payload.attachments;
    return true;
  }
  try {
    await downloadFiles(payload, room, id, delivery.seq, post, progress, mask);
    return mask.includes('1');
  } catch (error) {
    throw new FileDeliveryError(token, room, delivery.seq, names, false, error);
  }
}
