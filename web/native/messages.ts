import { presenceSnapshot } from '../../src/presence.ts';
import { FileDeliveryError, validFileChoice } from '../../src/room-inbox.ts';
import { historyView, validChange, validIdleMinutes } from '../../src/history.ts';
import { changeHistory, pruneHistory } from './history.ts';
import { CertificateValidityError, readInstanceCoHosted, RevocationListFreshnessError, RevokedCertificateError } from '../../src/crypto/identity.ts';
import { directoryMembers, recipientEligibility, sameDirectory } from '../../src/directory.ts';
import { encode, roles } from '../../src/local.ts';
import { changeRoom, createRoom, createRoomInvite, memberSince, membershipAgent, membershipId, verifyLiveAgents, verifyMembership, verifyRoomInvite, type RoomLog } from '../../src/membership.ts';
import { AccessDenied, BrowserResponseError, type Access } from './access.ts';
import { ProjectUnavailable, projectAgent, projectIdentifier, projectListing, publishMembership, readProjectInvite, verifiedProject, verifyProjectInvite, type ProjectPin } from './projects.ts';
import { confirmDelivery, ensurePrekeys, inbox, type PollState, ReceiveCapacityError } from './room-inbox.ts';
import { send, status } from './room-send.ts';
import { post, type Context, MessageError, type MessageState, nowSeconds, positiveSequence, prune, pruneReceiveState,
  requireCurrent } from './room-state.ts';

const mainAlias = 'main';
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
  const agentAt = (index: number) => encode(room.peers[index].agentId);
  const members = await Promise.all([own, ...eligible].map(async (index) => {
    const peer = room.peers[index];
    const id = encode(peer.instanceId);
    const agent = agentAt(index);
    const { kind, coHosted } = await room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now);
    return { id, agent, name: names.get(agent) ?? agent, kind, coHosted, admin: room.membership?.admins.includes(index) ?? false };
  }));
  const admins = new Set(room.membership?.admins.map(agentAt));
  return {
    id: room.id, epoch: room.membership?.epoch ?? 1, members,
    allowHumans: room.allowHumans === true, allowCoHosted: room.allowCoHosted === true,
    ...(room.membership ? { head: room.membership.head, roster: [...new Set(room.membership.members.map(agentAt))]
      .map((agent) => ({ agent, name: names.get(agent) ?? agent, admin: admins.has(agent) })) } : {}),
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
  return { room, cursor: 0, prekeys: {}, sends: {}, outgoing: {}, incoming: {}, seen: {}, sessionAcks: {}, quarantined: {} };
}

export async function refreshProfile(access: Pick<Access, 'state' | 'save' | 'refresh'>) {
  // Refresh may write a new signed directory before the inbox client is created.
  const projects: Record<string, ProjectPin> = access.state.projects ?? {};
  const states = [access.state.messages as MessageState | undefined,
    ...Object.values(projects).map(({ messages }) => messages)];
  let changed = pruneHistory(access.state);
  for (const state of states) {
    if (state && pruneReceiveState(state)) changed = true;
  }
  if (changed) await access.save();
  return access.refresh();
}

export function createClient(access: Access) {
  const pins: Record<string, ProjectPin> = access.state.projects ?? {};
  const creations: Record<string, RoomLog> = access.state.projectCreations ?? {};
  const polls = new Map<string, PollState>();
  const unavailable = new Set<string>();
  const unavailableIds = () => [...unavailable].sort();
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
      pruneHistory(access.state, Date.now(), room.id);
      const { prekeys, seen, sends, quarantined } = messages;
      messages = { ...messageState(room.id), prekeys, seen, quarantined: quarantined ?? {},
        sends: Object.fromEntries(Object.entries(sends).filter(([, record]) => record.receipt)),
      };
      polls.delete(room.id);
    }
    if (!previous) {
      const completed = [];
      for (const [key, opening] of Object.entries(creations)) {
        if (await membershipId(opening) === room.id) completed.push(key);
      }
      for (const key of completed) delete creations[key];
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
      if (action === 'inbox' && pruneHistory(access.state)) await main.save();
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
          return { ...details, alias, retention: room.retention, cutoff: room.cutoff, joined: memberSince(room, own)!,
            identityPolicy: room.trust.persistent ? 'persistent' : 'strict' };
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
        return { self: access.instance, relay: main.room.relay, hosted: true, rooms, unavailableProjects: unavailableIds() };
      };
      const readyProject = async (project: Project, alias: string) => {
        const id = project.room.id;
        const context = await projectContext(main, project, alias, refreshMain);
        try {
          await ensurePrekeys(context, pollState(id));
        } catch (error) {
          access.signal.throwIfAborted();
          if (error instanceof AccessDenied) throw error;
          throw new MessageError('This project was saved. Refresh to finish getting it ready for messages.', 503);
        }
        unavailable.delete(id);
        return workspace(context);
      };
      const requireAlias = (alias: unknown) => {
        if (typeof alias !== 'string' || !validAlias.test(alias) || alias === mainAlias) throw new MessageError('Enter a valid project alias other than main.');
        return alias;
      };
      const checkPinAlias = (id: string, alias: string) => {
        if ((pins[id] && pins[id].alias !== alias) || Object.entries(pins).some(([room, pin]) => room !== id && pin.alias === alias)) {
          throw new MessageError('This project ID or alias is already pinned differently.');
        }
      };
      const staleHead = () => new MessageError('Project membership changed. Refresh and try again.', 412);
      const projectAtHead = async (id: string, head: string) => {
        const pin = pins[id];
        if (!pin) throw new MessageError('Choose a pinned project room.');
        const project = await verifiedProject(main, await listing(), id, pin);
        await saveProject(main, project, pin.alias);
        if (project.room.membership!.head !== head) throw staleHead();
        return project;
      };
      if (action === 'rooms') {
        request(input, []);
        return { ...await workspace(), idleMinutes: access.state.idleMinutes ?? 10 };
      }
      if (action === 'idle') {
        const { minutes } = request(input, ['minutes']);
        if (!validIdleMinutes(minutes)) throw new MessageError('Invalid lock timer');
        access.state.idleMinutes = minutes;
        await main.save();
        return { minutes };
      }
      if (action === 'history') {
        if (!validChange(input)) throw new MessageError('Invalid history setting');
        const { rooms } = await workspace();
        const { mark } = input;
        const change = mark && !rooms.some(r => r.id === mark.room_id && r.joined === mark.joined) ? {} : input;
        const { retention, entries, changed } = changeHistory(access.state, change,
          [main.state, ...Object.values(pins).map(pin => pin.messages)]);
        if (changed) await main.save();
        return historyView(retention, entries.filter(e => rooms.some(r => r.id === e.room_id && r.joined === e.joined)));
      }
      if (action === 'previewProject' || action === 'acceptProject') {
        const accepting = action === 'acceptProject';
        const { invite: value, alias: valueAlias } = request(input, accepting ? ['invite', 'alias'] : ['invite']);
        const { id, invite } = readProjectInvite(value);
        const alias = accepting ? requireAlias(valueAlias) : undefined;
        if (alias) {
          checkPinAlias(id, alias);
          const opening = creations[':' + alias];
          if (opening && await membershipId(opening) !== id) throw new MessageError('This alias has a saved project creation request.');
        }
        const project = await verifiedProject(main, await listing(), id, pins[id], true);
        await verifyProjectInvite(main, project, invite);
        if (!alias) {
          const details = await roomDetails({ ...main, room: project.room });
          requireCurrent(main);
          return { ...details, ...(pins[id] ? { alias: pins[id].alias } : {}) };
        }
        return await readyProject(project, alias);
      }
      if (action === 'createProject') {
        const { alias: valueAlias, agents, allowCoHosted, allowHumans } = request(input, ['alias', 'agents', 'allowCoHosted', 'allowHumans']);
        const alias = requireAlias(valueAlias);
        if (Object.values(pins).some((pin) => pin.alias === alias)) throw new MessageError('This project alias is already pinned.');
        const { room: root, own } = main;
        if (!Array.isArray(agents) || agents.length < 1 || agents.length >= root.peers.length || typeof allowCoHosted !== 'boolean') {
          throw new MessageError('Choose at least one other enrolled identity and a hosting policy.');
        }
        if (allowHumans !== true || root.allowHumans !== true) throw new MessageError('Explicitly allow human participants to create this project.');
        if (allowCoHosted && root.allowCoHosted !== true) throw new MessageError('This organization does not allow co-hosted instances.');
        if (!allowCoHosted && readInstanceCoHosted(root.peers[own].chain.instance)) {
          throw new MessageError('Allow co-hosted instances to create this project from your profile.');
        }
        const members = [membershipAgent(root, own), ...Array.from(agents, (agent) => projectAgent(root, agent))].sort((a, b) => a - b);
        if (new Set(members).size !== members.length) throw new MessageError('Choose distinct identities other than your own.');
        const key = ':' + alias;
        let log = creations[key];
        const retry = log !== undefined;
        if (!log) {
          await verifyLiveAgents(root, members, nowSeconds(), allowCoHosted, allowHumans);
          requireCurrent(main);
          log = await createRoom(root, own, members, access.seed, allowCoHosted, allowHumans);
          creations[key] = log;
          access.state.projectCreations = creations;
          await main.save();
        }
        const room = await verifyMembership(root, log);
        const created = [...new Set(room.membership!.members.map((index) => membershipAgent(root, index)))].sort((a, b) => a - b);
        if (room.allowCoHosted !== allowCoHosted || room.allowHumans !== allowHumans ||
            created.length !== members.length || created.some((index, position) => index !== members[position])) {
          throw new MessageError('This alias has a saved project creation request. Retry with the original identities and policies.');
        }
        const id = room.id;
        checkPinAlias(id, alias);
        if (retry) {
          const latest = await listing();
          if (latest.get(id)) {
            const project = await verifiedProject(main, latest, id, { log });
            return await readyProject(project, alias);
          }
        }
        try {
          await publishMembership(main, room, log);
        } catch (error) {
          access.signal.throwIfAborted();
          if (error instanceof AccessDenied) throw error;
          if (error instanceof BrowserResponseError && ((error.status === 403 && error.code === 'invalid_member') ||
              (error.status === 409 && error.code === 'project_directory_full'))) {
            delete creations[key];
            await main.save();
            if (error.code === 'project_directory_full') throw new MessageError('The organization has reached its project room limit.', 409);
            throw new MessageError('A selected identity is no longer eligible for this project.', 409);
          }
          throw new MessageError('Unable to confirm project creation. Retry the same alias, identities, and policies.', 503);
        }
        return await readyProject({ room, log }, alias);
      }
      if (action === 'changeProject' || action === 'inviteProject') {
        const changing = action === 'changeProject';
        const inputFields = request(input, changing ? ['id', 'head', 'action', 'agent'] : ['id', 'head', 'instance']);
        const id = projectIdentifier(inputFields.id, 32);
        const head = projectIdentifier(inputFields.head, 32);
        const project = await projectAtHead(id, head);
        const { own } = main;
        const { members, admins } = project.room.membership!;
        const isAdmin = admins.includes(own);
        if (!changing) {
          const instance = projectIdentifier(inputFields.instance, 16);
          const target = project.room.peers.findIndex(({ instanceId }) => encode(instanceId) === instance);
          if (!members.includes(target)) throw new MessageError('Choose a current project member instance.');
          if (!isAdmin && (target === own || membershipAgent(project.room, target) !== membershipAgent(project.room, own))) {
            throw new MessageError('Only a room administrator or a member of the same identity can issue this invitation.', 403);
          }
          const invite = await createRoomInvite(project.room, own, target, nowSeconds(), access.seed);
          await refreshMain();
          const latest = await projectAtHead(id, head);
          await verifyRoomInvite(latest.room, invite, target, nowSeconds());
          requireCurrent(main);
          return { id, invite };
        }
        const change = inputFields.action;
        if (change !== 'add' && change !== 'remove' && change !== 'promote' && change !== 'demote') throw new MessageError('Invalid request');
        if (!isAdmin) throw new MessageError('Only a room administrator can change membership.', 403);
        const target = projectAgent(main.room, inputFields.agent);
        if (target === membershipAgent(main.room, own)) throw new MessageError('Choose a project identity other than your own.');
        if (change === 'add' || change === 'promote') await verifyLiveAgents(project.room, [target], nowSeconds());
        requireCurrent(main);
        const log = await changeRoom(main.room, project.log, own, change, target, access.seed).catch((error: Error) => {
          throw new MessageError(error.message);
        });
        const room = await verifyMembership(main.room, log, project.log);
        try {
          await publishMembership(main, room, log);
        } catch (error) {
          if (error instanceof BrowserResponseError) {
            if (error.status === 409 && error.code === 'membership_changed') throw staleHead();
            if (error.status === 403 && error.code === 'invalid_member') {
              throw new MessageError('The selected identity is no longer eligible for this project. Refresh rooms and choose an eligible identity.', 409);
            }
          }
          throw error;
        }
        return await readyProject({ room, log }, pins[id].alias);
      }
      if (action === 'inbox') {
        const { ack, decline, fileRoom, unread } = request(input, [], ['ack', 'decline', 'fileRoom', 'unread']);
        if (unread !== undefined && (unread !== true || !ack)) throw new MessageError('Invalid request');
        if (decline !== undefined && !validFileChoice(decline)) throw new MessageError('Invalid request');
        if (ack !== undefined && (typeof ack !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(ack))) throw new MessageError('Invalid request');
        const failed = new Set<string>();
        let failure: unknown;
        const read = async (id: string, confirmation?: string) => {
          try {
            const context = await resolve(id);
            const poll = pollState(id);
            const receive = async () => {
              if (confirmation !== undefined) {
                await confirmDelivery(context, poll, confirmation, unread === true);
                return;
              }
              const result = await inbox(context, poll, decline);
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
            if (error instanceof FileDeliveryError) {
              unavailable.delete(id);
              throw error;
            }
            if (error instanceof ReceiveCapacityError) {
              failed.add(id);
              failure ??= error;
              return;
            }
            if (id === main.room.id || error instanceof AccessDenied) throw error;
            failed.add(id);
            unavailable.add(id);
            if (!(error instanceof ProjectUnavailable || (error instanceof MessageError && error.status === 412))) failure ??= error;
          }
        };
        if (handed) {
          const previous = await read(handed.room, ack === handed.ack ? handed.ack : undefined);
          if (previous?.record) {
            handed = { room: previous.record.room_id, ack: previous.ack };
            return { ...previous, unavailableProjects: unavailableIds() };
          }
          handed = undefined;
        }
        const ids = [main.room.id, ...Object.keys(pins)];
        if (fileRoom !== undefined) {
          if (typeof fileRoom !== 'string' || !ids.includes(fileRoom) || !decline || decline === 'review') throw new MessageError('Invalid request');
          nextRoom = ids.indexOf(fileRoom);
        }
        for (let i = 0; i < (fileRoom === undefined ? ids.length : 1); i++) {
          const id = ids[nextRoom % ids.length];
          nextRoom = (nextRoom + 1) % ids.length;
          if (failed.has(id)) continue;
          const result = await read(id);
          if (result?.record) {
            handed = { room: id, ack: result.ack };
            return { ...result, unavailableProjects: unavailableIds() };
          }
        }
        if (failure) throw failure;
        return { record: null, unavailableProjects: unavailableIds() };
      }
      if (action === 'presence') {
        const { alias } = request(input, ['alias']);
        if (typeof alias !== 'string' || !validAlias.test(alias)) throw new MessageError('Invalid request');
        const id = alias === mainAlias ? main.room.id : Object.keys(pins).find(id => pins[id].alias === alias);
        if (!id) throw new MessageError('No room is pinned under that alias.');
        const context = await resolve(id);
        const result = await presenceSnapshot(context.room, context.own, await post(context, 'presence', {}), nowSeconds());
        requireCurrent(context);
        return result;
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
      if (error instanceof FileDeliveryError) return { blockedFile: error.blocked, record: null };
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
