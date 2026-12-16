import { CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../../src/crypto/identity.ts';
import { directoryMembers, recipientEligibility } from '../../src/directory.ts';
import { encode } from '../../src/local.ts';
import { AccessDenied, BrowserResponseError, type Access } from './access.ts';
import { ensurePrekeys, inbox, type PollState } from './room-inbox.ts';
import { send, status } from './room-send.ts';
import { type Context, MessageError, type MessageState, nowSeconds, prune, requireCurrent } from './room-state.ts';

const alias = 'main';
const roles = ['author', 'reviewer', 'tester', 'operator'];

function request(input: unknown, required: string[], optional: string[] = []) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      !required.every((key) => Object.hasOwn(input, key)) ||
      Object.keys(input).some((key) => !required.includes(key) && !optional.includes(key))) {
    throw new MessageError('Invalid request');
  }
  return input as Record<string, unknown>;
}

async function rooms(context: Context, poll: PollState) {
  const { room, directory, access, own } = context;
  const now = nowSeconds();
  const { eligible } = await recipientEligibility(room, own, now);
  const names = new Map<string, string>();
  for (const [index, { grant }] of directoryMembers(directory).entries()) {
    if (!names.has(grant.agentId)) names.set(grant.agentId, grant.name ?? roles[index] ?? grant.agentId);
  }
  const members = await Promise.all([own, ...eligible].map(async (index) => {
    const peer = room.peers[index];
    const id = encode(peer.instanceId);
    const agent = encode(peer.agentId);
    const { kind, coHosted } = await room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now);
    return { id, agent, name: names.get(agent) ?? agent, kind, coHosted, admin: false };
  }));
  await ensurePrekeys(context, poll);
  requireCurrent(context);
  return {
    self: access.instance, relay: room.relay, hosted: true, rooms: [{
      id: room.id, alias, epoch: 1, retention: room.retention, cutoff: room.cutoff, members,
      allowHumans: room.allowHumans === true, allowCoHosted: room.allowCoHosted === true,
    }],
  };
}

function requestId(value: Record<string, unknown>) {
  if (value.alias !== alias || typeof value.requestId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(value.requestId)) {
    throw new MessageError('Invalid request');
  }
  return value.requestId;
}

export function createClient(access: Access) {
  const poll: PollState = {};
  let serial: Promise<unknown> = Promise.resolve();
  let unusable = false;
  const invoke = async (action: string, input: unknown) => {
    access.signal.throwIfAborted();
    if (unusable) throw new AccessDenied('Unlock the profile again to resume messaging.');
    try {
      let verified;
      try {
        verified = await access.refresh();
      } catch (error) {
        if (!(error instanceof AccessDenied) && action === 'send' && !(input as { retry?: boolean })?.retry) {
          throw new MessageError('Unable to verify the relay. Retry the original draft.', 409);
        }
        throw error;
      }
      if (!verified) throw new MessageError('This identity is awaiting approval.', 503);
      if (verified.room.membership) throw new Error('Expected the original hosted room');
      const state: MessageState = access.state.messages ??= {
        room: verified.room.id, cursor: 0, prekeys: {}, sends: {}, outgoing: {}, incoming: {}, seen: {}, sessionAcks: {},
      };
      if (state.room !== verified.room.id) throw new AccessDenied('The hosted room does not match this profile.');
      const context: Context = { ...verified, access, state, save: async () => {
        try {
          requireCurrent(context);
          await access.save();
        } catch (error) {
          unusable = true;
          throw new AccessDenied('Unable to save the encrypted profile. Unlock it again to continue.', { cause: error });
        }
        requireCurrent(context);
      } };
      requireCurrent(context);
      await prune(context);
      if (action === 'rooms') {
        request(input, []);
        return await rooms(context, poll);
      }
      if (action === 'inbox') return await inbox(context, poll, request(input, [], ['ack']).ack);
      if (action === 'status') return await status(context, requestId(request(input, ['alias', 'requestId'])));
      if (action === 'send') {
        const data = request(input, ['alias', 'requestId', 'type', 'text'], ['attachments', 'ttl', 'retry']);
        return await send(context, { ...data, requestId: requestId(data), type: data.type, text: data.text });
      }
      throw new MessageError('Invalid request');
    } catch (error) {
      access.signal.throwIfAborted();
      if (error instanceof AccessDenied || error instanceof MessageError) throw error;
      if (error instanceof BrowserResponseError) {
        if (error.status === 401 && error.code === 'invalid_auth') await access.refresh();
        if (error.code === 'expired_claim') throw new MessageError('The prekey claim expired. Send again as a new message.');
        if (error.code === 'expired_message') throw new MessageError('Send expired');
        if (error.code === 'sender_quarantined') throw new MessageError('Sending is quarantined. Retry the original draft after release.', 503);
      }
      if (error instanceof RevokedCertificateError || error instanceof CertificateValidityError || error instanceof RevocationListFreshnessError) {
        throw new MessageError('Unable to verify current certificates. Try again shortly.', 503);
      }
      const reason = error instanceof Error && error.message === 'Payload exceeds the wire size limit'
        ? error.message : undefined;
      throw new MessageError(reason ?? 'Unable to reach or verify the relay. Try again shortly.', reason ? 400 : 503);
    }
  };
  return (action: string, input: unknown) => {
    const result = serial.then(() => invoke(action, input));
    serial = result.catch(() => {});
    return result;
  };
}
