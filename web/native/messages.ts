import { CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../../src/crypto/identity.ts';
import { directoryMembers, recipientEligibility, sameDirectory } from '../../src/directory.ts';
import { encode } from '../../src/local.ts';
import { memberSince } from '../../src/membership.ts';
import { AccessDenied, BrowserResponseError, type Access } from './access.ts';
import { ProjectUnavailable, projectListing, readProjectInvite, verifiedProject, verifyProjectInvite, type ProjectPin } from './projects.ts';
import { confirmDelivery, ensurePrekeys, inbox, type PollState } from './room-inbox.ts';
import { send, status } from './room-send.ts';
import { type Context, MessageError, type MessageState, nowSeconds, positiveSequence, prune, requireCurrent } from './room-state.ts';

const mainAlias = 'main';
const roles = ['author', 'reviewer', 'tester', 'operator'];
const validAlias = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
type Verified = NonNullable<Awaited<ReturnType<Access['refresh']>>>;

function request(input: unknown, required: string[], optional: string[] = []) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      !required.every((key) => Object.hasOwn(input, key)) ||
      Object.keys(input).some((key) => !required.includes(key) && !optional.includes(key))) {
    throw new MessageError('Invalid request');
  }
  return input as Record<string, unknown>;
}

async function roomDetails({ room, directory, own }: Verified) {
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
    return { id, agent, name: names.get(agent) ?? agent, kind, coHosted, admin: room.membership?.admins.includes(index) ?? false };
  }));
  return {
    id: room.id, epoch: room.membership?.epoch ?? 1, members,
    allowHumans: room.allowHumans === true, allowCoHosted: room.allowCoHosted === true,
  };
}

function sendTarget({ alias, requestId }: Record<string, unknown>) {
  if (typeof alias !== 'string' || !validAlias.test(alias) ||
      typeof requestId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(requestId)) {
    throw new MessageError('Invalid request');
  }
  return { alias, requestId };
}

function messageState(room: string): MessageState {
  return { room, cursor: 0, prekeys: {}, sends: {}, outgoing: {}, incoming: {}, seen: {}, sessionAcks: {} };
}

export function createClient(access: Access) {
  const pins: Record<string, ProjectPin> = access.state.projects ?? {};
  const polls = new Map<string, PollState>();
  const unavailable = new Set<string>();
  let handed: { room: string; ack: string } | undefined;
  let nextRoom = 0;
  let serial: Promise<unknown> = Promise.resolve();
  let unusable = false;

  function pollState(id: string) {
    let poll = polls.get(id);
    if (!poll) polls.set(id, poll = {});
    return poll;
  }

  async function verifyMain() {
    const verified = await access.refresh();
    if (!verified) throw new MessageError('This identity is awaiting approval.', 503);
    if (verified.room.membership) throw new Error('Expected the original hosted room');
    return verified;
  }

  function withState(verified: Verified, state: MessageState, reload: () => Promise<Verified>): Context {
    const context: Context = { ...verified, access, state,
      save: async () => {
        requireCurrent(context);
        try {
          await access.save();
        } catch (error) {
          unusable = true;
          throw new AccessDenied('Unable to save the encrypted profile. Unlock it again to continue.', { cause: error });
        }
        requireCurrent(context);
      },
      refresh: async () => {
        const latest = await reload();
        if (latest.room.id !== context.room.id) throw new AccessDenied('The hosted room does not match this profile.');
        const changed = !sameDirectory(latest.directory, context.directory) ||
          latest.room.membership?.head !== context.room.membership?.head;
        Object.assign(context, latest);
        requireCurrent(context);
        return changed;
      },
    };
    requireCurrent(context);
    return context;
  }

  function mainContext(verified: Verified) {
    const state: MessageState = access.state.messages ??= messageState(verified.room.id);
    if (state.room !== verified.room.id) throw new AccessDenied('The hosted room does not match this profile.');
    return withState(verified, state, verifyMain);
  }

  type Project = Awaited<ReturnType<typeof verifiedProject>>;
  async function saveProject(main: Context, project: Project, alias: string) {
    const { room, log } = project;
    const previous = pins[room.id];
    if (previous?.log.length === log.length) return previous.messages;
    let messages = previous?.messages ?? messageState(room.id);
    if (previous && memberSince(room, main.own)! > previous.log.length) {
      const { prekeys, seen, sends } = messages;
      messages = { ...messageState(room.id), prekeys, seen,
        sends: Object.fromEntries(Object.entries(sends).filter(([, record]) => record.receipt)),
      };
      polls.delete(room.id);
    }
    pins[room.id] = { alias, log, messages };
    access.state.projects = pins;
    await main.save();
    return messages;
  }

  async function projectContext(main: Context, project: Project, alias: string, refreshMain: () => Promise<Context>) {
    const state = await saveProject(main, project, alias);
    const id = project.room.id;
    const context = withState({ room: project.room, own: main.own, directory: main.directory }, state, async () => {
      const fresh = await refreshMain();
      const updated = await verifiedProject(fresh, await projectListing(fresh), id, pins[id]);
      if (await saveProject(fresh, updated, alias) !== state) {
        throw new MessageError('Project membership changed. Start a new draft.', 412);
      }
      return { room: updated.room, own: fresh.own, directory: fresh.directory };
    });
    await prune(context);
    return context;
  }

  async function availableProject<T>(id: string, action: () => Promise<T>) {
    try {
      const value = await action();
      unavailable.delete(id);
      return value;
    } catch (error) {
      access.signal.throwIfAborted();
      if (error instanceof AccessDenied) throw error;
      unavailable.add(id);
    }
  }

  const invoke = async (action: string, input: unknown) => {
    access.signal.throwIfAborted();
    if (unusable) throw new AccessDenied('Unlock the profile again to resume messaging.');
    try {
      const starting = action === 'send' && !(input as { retry?: boolean })?.retry;
      const beforeSend = async <T>(operation: () => Promise<T>) => {
        try {
          return await operation();
        } catch (error) {
          if (starting && !(error instanceof AccessDenied) && (!(error instanceof MessageError) || error instanceof ProjectUnavailable)) {
            throw new MessageError('Unable to verify the room. Retry the original draft.', 409);
          }
          throw error;
        }
      };
      let main = mainContext(await beforeSend(verifyMain));
      let listed: ReturnType<typeof projectListing> | undefined;
      let listedFor: Context['directory'] | undefined;
      const listing = () => {
        if (!listed || listedFor !== main.directory) {
          listedFor = main.directory;
          listed = projectListing(main);
        }
        return listed;
      };
      const refreshMain = async () => {
        main = mainContext(await verifyMain());
        listed = undefined;
        return main;
      };
      const resolve = async (id: string) => {
        if (id === main.room.id) {
          await prune(main);
          return main;
        }
        const pin = pins[id];
        return projectContext(main, await verifiedProject(main, await listing(), id, pin), pin.alias, refreshMain);
      };
      const workspace = async (accepted?: Context) => {
        const describe = async (context: Context, alias: string) => {
          const { room, own } = context;
          const details = await roomDetails(context);
          requireCurrent(context);
          return { ...details, alias, retention: room.retention, cutoff: room.cutoff, joined: memberSince(room, own)! };
        };
        await prune(main);
        const rooms = [await describe(main, mainAlias)];
        if (!accepted) await ensurePrekeys(main, pollState(main.room.id));
        for (const [id, pin] of Object.entries(pins)) {
          const details = accepted?.room.id === id ? await describe(accepted, pin.alias) : await availableProject(id, async () => {
            const context = await resolve(id);
            await ensurePrekeys(context, pollState(id));
            return describe(context, pin.alias);
          });
          if (details) rooms.push(details);
        }
        requireCurrent(main);
        return { self: access.instance, relay: main.room.relay, hosted: true, rooms };
      };
      if (action === 'rooms') {
        request(input, []);
        return await workspace();
      }
      if (action === 'previewProject' || action === 'acceptProject') {
        const accepting = action === 'acceptProject';
        const { invite: value, alias } = request(input, accepting ? ['invite', 'alias'] : ['invite']);
        const { id, invite } = readProjectInvite(value);
        if (accepting) {
          if (typeof alias !== 'string' || !validAlias.test(alias)) throw new MessageError('Enter a valid room alias.');
          if (alias === mainAlias || (pins[id] && pins[id].alias !== alias) ||
              Object.entries(pins).some(([room, pin]) => room !== id && pin.alias === alias)) {
            throw new MessageError('This project ID or alias is already pinned differently.');
          }
        }
        const project = await verifiedProject(main, await listing(), id, pins[id], true);
        await verifyProjectInvite(main, project, invite);
        if (!accepting) {
          const details = await roomDetails({ ...main, room: project.room });
          requireCurrent(main);
          return { ...details, ...(pins[id] ? { alias: pins[id].alias } : {}) };
        }
        const context = await projectContext(main, project, alias as string, refreshMain);
        try {
          await ensurePrekeys(context, pollState(id));
        } catch (error) {
          access.signal.throwIfAborted();
          if (error instanceof AccessDenied) throw error;
          throw new MessageError('This project was saved. Retry to finish getting it ready for messages.', 503);
        }
        unavailable.delete(id);
        return await workspace(context);
      }
      if (action === 'inbox') {
        const { ack } = request(input, [], ['ack']);
        if (ack !== undefined && (typeof ack !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(ack))) throw new MessageError('Invalid request');
        const failed = new Set<string>();
        let failure: unknown;
        const read = async (id: string, confirmation?: string) => {
          try {
            const context = await resolve(id);
            const poll = pollState(id);
            const receive = async () => {
              if (confirmation !== undefined) {
                await confirmDelivery(context, poll, confirmation);
                return;
              }
              const result = await inbox(context, poll);
              return result.record && context.room.membership
                ? { ...result, joined: memberSince(context.room, context.own)! } : result;
            };
            let result;
            try {
              result = await receive();
            } catch (error) {
              if (id !== main.room.id && error instanceof BrowserResponseError &&
                  ['membership_changed', 'directory_changed', 'stale_directory', 'unknown_delivery', 'invalid_auth'].includes(String(error.code)) &&
                  await context.refresh()) result = await receive();
              else throw error;
            }
            unavailable.delete(id);
            return result;
          } catch (error) {
            access.signal.throwIfAborted();
            if (id === main.room.id || error instanceof AccessDenied) throw error;
            failed.add(id);
            unavailable.add(id);
            if (!(error instanceof ProjectUnavailable || (error instanceof MessageError && error.status === 412))) failure ??= error;
          }
        };
        const unavailableProjects = () => unavailable.size > 0 ? { unavailableProjects: true } : {};
        if (handed) {
          const previous = await read(handed.room, ack === handed.ack ? handed.ack : undefined);
          if (previous?.record) {
            handed = { room: previous.record.room_id, ack: previous.ack };
            return { ...previous, ...unavailableProjects() };
          }
          handed = undefined;
        }
        const ids = [main.room.id, ...Object.keys(pins)];
        for (let i = 0; i < ids.length; i++) {
          const id = ids[nextRoom % ids.length];
          nextRoom = (nextRoom + 1) % ids.length;
          if (failed.has(id)) continue;
          const result = await read(id);
          if (result?.record) {
            handed = { room: id, ack: result.ack };
            return { ...result, ...unavailableProjects() };
          }
        }
        if (failure) throw failure;
        return { record: null, ...unavailableProjects() };
      }
      if (action === 'send' || action === 'status') {
        const data = action === 'send'
          ? request(input, ['alias', 'requestId', 'type', 'text'], ['attachments', 'ttl', 'retry', 'joined'])
          : request(input, ['alias', 'requestId']);
        const { alias, requestId } = sendTarget(data);
        const id = alias === mainAlias ? main.room.id : Object.keys(pins).find((id) => pins[id].alias === alias);
        if (!id) throw new MessageError('No room is pinned under that alias.');
        const context = await beforeSend(() => resolve(id));
        if (action === 'send' && context.room.membership) {
          if (!positiveSequence(data.joined)) throw new MessageError('Invalid request');
          if (data.joined !== memberSince(context.room, context.own)) {
            throw new MessageError('Project membership changed. Start a new draft.', 412);
          }
        }
        return action === 'status' ? await status(context, requestId) :
          await send(context, { ...data, requestId, type: data.type, text: data.text });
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
