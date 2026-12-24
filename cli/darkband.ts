import { verifyBackupFile } from './backup.ts';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { MAX_WIRE_BYTES } from '../src/crypto/pairwise-wire.ts';
import { decapsulate, generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { MAX_FALLBACK_DAYS } from '../src/local.ts';
import { isAvailability } from '../src/presence.ts';
import xwingFixture from '../test-vectors/xwing-kem-11.json' with { type: 'json' };
import { doctor } from './doctor.ts';
import { deploy } from './deploy.ts';
import { defaultHostedAlias, installCertificate, setCertificateAutoRenew } from './hosted-agent.ts';
import { approveEnrollment, approveHosted, deny, denyEnrollment, initializeHosted, installAdminRotation, inviteEnrollment,
  listAgents, listInstances, pending, pendingEnrollments, prepareAdminRotation, publishHosted, refreshHosted, renewDueHosted,
  renewHosted, revokeAgent, revokeHosted, roleIndex, setSenderQuarantine, signAdminRotation } from './hosted-admin.ts';
import { acceptHostedRoom, changeHostedRoom, createHostedRoom, inviteHostedRoom, listHostedRooms } from './hosted-rooms.ts';
import { historyCommand, listTasks } from './history.ts';
import { inbox, resetSession } from './inbox.ts';
import { startMcp } from './mcp.ts';
import { monitor } from './monitor.ts';
import { readPresence } from './presence.ts';
import { acceptRoom, approve, enroll, initialize, requireAlias, requireEnrollment, roles } from './provision.ts';
import { joinHosted, publishRoom } from './relay.ts';
import { validReaction, validTarget, validTask, validTaskOptions } from './conversation.ts';
import { MAX_MESSAGE_TTL, pinnedRoom, sendMessage, sendStatus } from './send.ts';
import { initializeSigner, refreshSigner } from './signer.ts';
import { directory, openState, readDocument } from './state.ts';
import { update } from './update.ts';
import { compatibility, version } from './version.ts';
import { startWeb } from './web.ts';
import { webhookCommand } from './webhook.ts';

const usage: Record<string, string> = {
  setup: 'setup',
  connect: 'connect [--from INVITE] [--room ALIAS]',
  init: 'init [--remote [--owner NAME [--co-hosted]] [--identity-policy {strict|persistent}] [--daily-refresh] [--allow-co-hosted] [--allow-humans]] [--members {2|3|4}] [--fallback-days N] [--retention {ephemeral|persistent}] --relay ORIGIN --out GRANT_DIR',
  deploy: 'deploy [--upgrade|--rollback] [--apply]',
  update: 'update [--check|--rollback]',
  enroll: 'enroll --from INVITE [--as ALIAS | --out LOCAL_PROOF_FILE]',
  pending: 'pending',
  approve: 'approve {--owner SHA256 | --author AUTHOR --reviewer REVIEWER [--tester TESTER] [--operator OPERATOR] [--out LOCAL_ROOM_FILE]}',
  deny: 'deny {owner|author|reviewer|tester|operator}',
  admin: 'admin {--state-dir PATH | prepare --state-dir PATH --out REQUEST | sign --from REQUEST --master MASTER_JSON --fingerprint SHA256 --out CERT | install --state-dir PATH --from CERT}',
  agent: 'agent {invite|pending|approve|deny|list|revoke} ...',
  instance: 'instance {invite|pending|approve|deny|list} ...',
  renew: 'renew {NAME|INSTANCE_ID} --out RENEWAL_FILE | renew --due [--follow]',
  cert: 'cert {install --from RENEWAL_FILE | auto {--enable|--disable}}',
  revoke: 'revoke {NAME|INSTANCE_ID}',
  quarantine: 'quarantine {NAME|INSTANCE_ID}',
  release: 'release {NAME|INSTANCE_ID}',
  refresh: 'refresh [--follow]',
  signer: 'signer {init --out SIGNER_STATE | refresh [--follow]} --state-dir PATH',
  doctor: 'doctor [--room ALIAS] [--json]',
  monitor: 'monitor --relay ORIGIN --master-sha256 PIN [--follow] [--json] --state-dir PATH',
  publish: 'publish',
  room: 'room {accept|create|invite|add|remove|promote|demote|list} ...',
  webhook: 'webhook {add URL (--out KEY_FILE | --auth bearer --secret-file PATH)|list|test|presence (--room ALIAS | --off)|remove} [--json]',
  task: 'task {assign ALIAS --to NAME [--priority {low|normal|high|urgent}] [--due YYYY-MM-DD] [--after INSTANCE:MESSAGE:SEQ] | reassign ALIAS --to NAME --target INSTANCE:MESSAGE:SEQ | update ALIAS --to NAME --target INSTANCE:MESSAGE:SEQ --status STATE | list ALIAS} [--json]',
  react: 'react ALIAS --target INSTANCE:MESSAGE:SEQ --emoji EMOJI [--remove] [--ttl SECONDS] [--request-id=ID | --retry=ID] [--json]',
  send: 'send ALIAS [--reply-to INSTANCE:MESSAGE:SEQ] [--mention NAME]... [--type {text/plain|application/json}] [--attach PATH]... [--ttl SECONDS] [--request-id=ID | --retry=ID] [--json]',
  status: 'status ALIAS --request-id=ID [--recipient=INSTANCE_ID] [--json]',
  'session-reset': 'session-reset ALIAS --sender=INSTANCE_ID --session=SESSION_ID',
  history: 'history [ALIAS | --retention {off|24h|7d|30d|forever} | --clear]',
  inbox: 'inbox [--json] [--follow [--share-presence ALIAS [--availability {listening|available|busy|away}]]] [--mentions-only] [--decline-files TOKEN]',
  presence: 'presence ALIAS [--json]',
  mcp: 'mcp --state-dir PATH --room ALIAS [--allow-send] [--allow-files] [--allow-task-history] [--claude-channel]',
  mentions: 'mentions [ALIAS]',
  web: 'web {--state-dir PATH [--approvals] | --demo}',
  backup: 'backup verify --from FILE',
  'self-test': 'self-test',
};

const allowed: Record<string, string[]> = {
  setup: [],
  init: ['owner', 'co-hosted', 'remote', 'identity-policy', 'daily-refresh', 'allow-co-hosted', 'allow-humans', 'members', 'fallback-days', 'retention', 'relay', 'out'],
  deploy: ['apply', 'upgrade', 'rollback'], update: ['check', 'rollback'],
  enroll: ['from', 'out', 'as'], approve: [...roles, 'out', 'owner'],
  pending: [], deny: [], renew: ['out', 'due', 'follow'], revoke: [], quarantine: [], release: [], refresh: ['follow'], publish: [],
  connect: ['from', 'room'],
  doctor: ['room', 'json'],
  monitor: ['relay', 'master-sha256', 'follow', 'json'],
  react: ['target', 'emoji', 'remove', 'request-id', 'retry', 'ttl', 'json'],
  send: ['reply-to', 'request-id', 'retry', 'json', 'type', 'attach', 'ttl', 'mention'], status: ['request-id', 'recipient', 'json'],
  'session-reset': ['sender', 'session'], inbox: ['json', 'follow', 'mentions-only', 'decline-files', 'share-presence', 'availability'],
  presence: ['json'], mentions: [],
  history: ['retention', 'clear'], web: ['demo', 'approvals'],
  mcp: ['room', 'allow-send', 'allow-files', 'allow-task-history', 'claude-channel'],
  backup: ['from'],
  'self-test': [],
};

const taskSendOptions = ['to', 'attach', 'ttl', 'request-id', 'retry', 'json'];
const taskOptions: Record<string, string[]> = {
  assign: [...taskSendOptions, 'priority', 'due', 'after'], reassign: [...taskSendOptions, 'target'],
  update: [...taskSendOptions, 'target', 'status'], list: ['json'],
};
const roomOptions: Record<string, string[]> = {
  accept: ['from', 'as'], create: ['members', 'allow-co-hosted', 'allow-humans'], invite: ['out'], add: [], remove: [], promote: [], demote: [], list: ['json'],
};
const instanceOptions: Record<string, string[]> = {
  invite: ['out', 'co-hosted'], pending: [], approve: ['fingerprint'], deny: [], list: ['json'],
};
const agentOptions: Record<string, string[]> = { ...instanceOptions, invite: [...instanceOptions.invite, 'human'], revoke: [] };
const certOptions: Record<string, string[]> = { install: ['from'], auto: ['enable', 'disable'] };
const adminOptions: Record<string, string[]> = { prepare: ['out'], sign: ['from', 'master', 'fingerprint', 'out'], install: ['from'] };
const signerOptions: Record<string, string[]> = { init: ['out'], refresh: ['follow'] };
const webhookOptions: Record<string, string[]> = {
  add: ['out', 'auth', 'secret-file', 'json'], list: ['json'], test: ['json'],
  presence: ['room', 'off', 'json'], remove: ['json'],
};

const optionDefinitions = {
  room: { type: 'string' }, 'allow-send': { type: 'boolean' }, 'allow-files': { type: 'boolean' }, 'claude-channel': { type: 'boolean' },
  'allow-task-history': { type: 'boolean' },
  'state-dir': { type: 'string' }, help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean' }, 'daily-refresh': { type: 'boolean' }, 'identity-policy': { type: 'string' },
  auth: { type: 'string' }, 'secret-file': { type: 'string' },
  relay: { type: 'string' }, out: { type: 'string' }, from: { type: 'string' },
  'master-sha256': { type: 'string' }, master: { type: 'string' },
  owner: { type: 'string' }, author: { type: 'string' }, reviewer: { type: 'string' }, tester: { type: 'string' }, operator: { type: 'string' },
  as: { type: 'string' }, members: { type: 'string' }, 'fallback-days': { type: 'string' },
  retention: { type: 'string' }, ttl: { type: 'string' },
  'request-id': { type: 'string' }, retry: { type: 'string' }, type: { type: 'string' }, attach: { type: 'string', multiple: true },
  'reply-to': { type: 'string' }, target: { type: 'string' }, emoji: { type: 'string' }, remove: { type: 'boolean' },
  to: { type: 'string' }, status: { type: 'string' }, priority: { type: 'string' }, after: { type: 'string' },
  mention: { type: 'string', multiple: true }, 'mentions-only': { type: 'boolean' }, 'decline-files': { type: 'string' },
  'share-presence': { type: 'string' }, availability: { type: 'string' },
  sender: { type: 'string' }, recipient: { type: 'string' }, session: { type: 'string' },
  fingerprint: { type: 'string' },
  json: { type: 'boolean' }, follow: { type: 'boolean' }, remote: { type: 'boolean' },
  apply: { type: 'boolean' }, upgrade: { type: 'boolean' }, rollback: { type: 'boolean' }, check: { type: 'boolean' },
  demo: { type: 'boolean' }, approvals: { type: 'boolean' }, clear: { type: 'boolean' },
  due: { type: 'boolean' }, enable: { type: 'boolean' }, disable: { type: 'boolean' }, off: { type: 'boolean' },
  'allow-co-hosted': { type: 'boolean' }, 'co-hosted': { type: 'boolean' },
  'allow-humans': { type: 'boolean' }, human: { type: 'boolean' },
} as const;

const dashIdOptions = new Set(['--request-id', '--retry', '--sender', '--recipient', '--session']);

function normalizeDashValues(args: string[]): string[] {
  const normalized: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const option = args[i];
    if (option === '--') return normalized.concat(args.slice(i));
    const value = args[i + 1];
    const dashValue = option === '--reply-to' || option === '--target' || option === '--after' ? /^-[\w-]+:[\w-]+:\d+$/
      : option === '--ttl' ? /^-(?:\d|\.\d)/ : dashIdOptions.has(option) ? /^-[\w.-]*$/ : undefined;
    // parseArgs requires equals syntax for values it could mistake for options.
    if (value !== undefined && dashValue?.test(value) && value !== '--' && value !== '-h'
      && !(value.startsWith('--') && Object.hasOwn(optionDefinitions, value.slice(2)))) {
      normalized.push(`${option}=${value}`);
      i++;
    } else {
      normalized.push(option);
    }
  }
  return normalized;
}

function help(command?: string) {
  if (command && usage[command]) console.log(`Usage: darkband ${usage[command]}${['admin', 'monitor', 'signer', 'web', 'mcp', 'backup', 'self-test', 'update'].includes(command) ? '' : ' [--state-dir PATH]'}`);
  else console.log(`Usage: darkband [--state-dir PATH] COMMAND\n       darkband --version [--json]\n\n${Object.values(usage).join('\n')}`);
  if (command === 'mcp') {
    console.log('Run a stdio MCP server for one pinned room. Use an absolute path to a dedicated enrolled instance.');
    console.log('The server locks the inbox. Tool calls can read decrypted messages and acknowledge them.');
    console.log('--allow-files exposes attachment bytes to the client and accepts encoded files with --allow-send.');
    console.log('--allow-task-history exposes the pinned room’s retained task list to the client.');
    console.log('--allow-send enables room sends. --claude-channel stages incoming records and emits content-free notices.');
  }
  if (command === 'setup') {
    console.log('Create or resume a human-first organization on Cloudflare or a standalone relay.');
    console.log('To restore an encrypted administrator backup, choose an empty private directory and use an interactive terminal.');
    console.log('Default private directory: ~/.darkband-admin. Open the entire one-time link on this computer.');
    console.log('For Cloudflare creation set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN before launching.');
  }
  if (!command || command === 'init' || command === 'enroll' || command === 'approve') {
    console.log('\nFor a hosted relay, use init --remote, enroll without --out, and review pending fingerprints before approve.');
    console.log('Confirm each fingerprint over the provisioning channel and supply it to approve.');
  }
  if (!command || command === 'init') {
    console.log('\nFor darkband deploy on Cloudflare, choose a dedicated, unused HTTPS hostname in an active Cloudflare zone before initializing a custom-domain relay.');
    console.log('Pass its origin to init --remote --relay, for example https://chat.example.com.');
    console.log('\nRooms are strict by default and require one-time prekeys for new sessions.');
    console.log(`--fallback-days N accepts 1 through ${MAX_FALLBACK_DAYS} to enable daily fallback prekeys in a new room.`);
    console.log('Local fallback coverage ends at the revocation-list cutoff, less than 24 hours after approval.');
    console.log('Compromise of a retained fallback key can expose recorded sessions opened with that key.');
    console.log('Ephemeral rooms delete relay ciphertext after all recipients acknowledge it or it expires. Persistent rooms keep it until expiry.');
    console.log('Use --remote --owner NAME to invite one human first. Import owner.json at /web/ and approve --owner SHA256.');
    console.log('Hosted identities default to strict (expiring certificates, event-driven revocation).');
    console.log('--identity-policy persistent removes scheduled expiry. A stolen key can remain usable indefinitely.');
    console.log('A dishonest relay can hide a revocation and keep a revoked recipient on new messages indefinitely in persistent mode.');
    console.log('Identity policy is fixed at initialization. --retention controls message storage separately.');
    console.log('Choose --remote --daily-refresh for the 24-hour policy and older clients.');
    console.log('Use --remote --allow-co-hosted to permit relay-operator-hosted agents in the default room and in projects that opt in.');
    console.log('Use --remote --allow-humans to permit human identities in the default room and in projects that opt in.');
  }
  if (!command || command === 'deploy') {
    console.log('\nPreview a first Cloudflare Workers deployment offline using hosted administrator state.');
    console.log('Deploy uses the relay origin from init --remote --relay. Both WORKER.SUBDOMAIN.workers.dev and custom HTTPS hostnames are supported.');
    console.log('For a custom domain, deploy names the Worker darkband- followed by the first 24 hex characters of the hostname SHA-256 and disables workers.dev and preview URLs.');
    console.log('Use --upgrade to deploy the bundled version to an existing relay or --rollback to restore its previous Worker version.');
    console.log('Upgrade and rollback previews and all --apply operations require CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN.');
    console.log('Scope Workers Scripts Write to the Cloudflare account for --apply. Custom domains also require Zone Read scoped to the relay zone for --apply and for upgrade and rollback previews.');
    console.log('For the first --apply on a custom domain, also grant DNS Read scoped to the relay zone.');
    console.log('If Cloudflare denies attachment, check its Workers permissions guide and consider Workers Routes Write scoped only to the relay zone.');
    console.log('First custom-domain creation retries /health and /web/ verification for up to about five minutes while DNS and TLS become ready. A mismatched organization pin fails immediately.');
    console.log('For the first deployment, set DARKBAND_MONITOR_TOKEN to a 32-byte lowercase hex secret to enable the independent monitor.');
    console.log('Unset DARKBAND_MONITOR_TOKEN when upgrading or rolling back.');
  }
  if (!command || command === 'update') {
    console.log('\nUpdate a standalone executable from the latest stable release. Requires an authenticated GitHub CLI (gh) and tar.');
    console.log('--check reports availability without installing.');
    console.log('--rollback restores the previous executable.');
  }
  if (!command || command === 'renew' || command === 'cert' || command === 'refresh') {
    console.log('\nPublish a renewal with renew. Manual profiles install it with cert install.');
    console.log('cert install verifies the renewal against the current signed directory from the relay.');
    console.log('Use renew --due to renew eligible certificates within four days before expiry. Renew expired instances individually.');
    console.log('renew --due --follow checks immediately and every 12 hours. Only daily organizations need refresh --follow.');
    console.log('New hosted profiles install verified same-key renewals automatically. Existing profiles keep their settings. Use cert auto --enable to opt in.');
    console.log('Use cert auto --disable to require explicit installation for future renewals. Use publish to retry a staged revision.');
  }
  if (!command || ['agent', 'instance', 'renew', 'revoke', 'quarantine', 'release', 'room'].includes(command)) {
    console.log('\nFor renew, revoke, quarantine and release, an agent name or initial role selects its original instance.');
    console.log('Put options before -- when passing an instance ID that starts with a dash.');
  }
  if (!command || command === 'agent') {
    console.log('\nagent invite NAME [--human] [--co-hosted] --out FILE creates a hosted enrollment invitation.');
    console.log('Use --human to enroll a human identity in an organization that permits humans.');
    console.log('Choose an unused lowercase kebab-case name of 1–21 characters starting with a letter.');
    console.log('agent pending lists new identity invitations and submitted fingerprints.');
    console.log('agent approve INSTANCE_ID --fingerprint SHA256 approves a confirmed fingerprint.');
    console.log('agent deny INSTANCE_ID denies an invitation.');
    console.log('agent list [--json] lists enrolled and revoked identities.');
    console.log('agent revoke NAME permanently revokes the identity and all of its instances.');
  }
  if (!command || command === 'instance') {
    console.log('\ninstance invite NAME [--co-hosted] --out FILE invites another instance of an enrolled identity with the same kind.');
    console.log('instance pending lists instance IDs and submitted fingerprints.');
    console.log('instance approve INSTANCE_ID --fingerprint SHA256 approves a confirmed fingerprint.');
    console.log('instance deny INSTANCE_ID denies an invitation.');
    console.log('instance list [--json] lists enrolled instances.');
  }
  if (!command || command === 'quarantine' || command === 'release') {
    console.log('\nHosted administrators can pause new sends with quarantine and resume them with release.');
    console.log('Quarantined members can receive messages and recover accepted sends. Use publish to retry a staged revision.');
  }
  if (command === 'connect' || !command) {
    console.log('Connect guides an agent through hosted enrollment or an existing CLI profile in an interactive terminal.');
    console.log(`Use absolute paths. Choose a pinned room or name the original room with --room (default: ${defaultHostedAlias}). Review client setup after Doctor runs.`);
  }
  if (command === 'doctor' || !command) {
    console.log('Check an enrolled instance and its pinned rooms without changing the profile or consuming messages.');
    console.log('Use --room to check one alias. Errors return exit code 1. Warnings alone return 0.');
  }
  if (command === 'monitor' || !command) {
    console.log('\nMonitor reads DARKBAND_MONITOR_TOKEN and requires a dedicated --state-dir.');
    console.log('It reports list freshness, signer-chain expiry and transport separately.');
    console.log('A one-shot check exits nonzero for warnings, critical alerts or relay failures.');
  }
  if (command === 'signer' || !command) {
    console.log('\nRun signer init with administrator state and a separate --out directory.');
    console.log('Run signer refresh using the signer state directory. --follow publishes every 12 hours.');
  }
  if (command === 'admin' || !command) {
    console.log('\nRun admin --state-dir PATH after bootstrap for the private local administration dashboard.');
    console.log('Run admin prepare on the administrator host. Confirm the reported rotation request fingerprint on the offline signing host.');
    console.log('Run admin sign with the offline master file and that request fingerprint, then return the signed certificate to admin install.');
    console.log('Rerun admin install to retry a staged rotation. Agents with automatic certificate renewal can update on their next hosted operation.');
  }
  if (command === 'task' || !command) {
    console.log('Assign, reassign or update a room-wide task with a description or note on stdin. Use --attach PATH, --ttl SECONDS, --request-id ID or --retry ID as for send.');
    console.log('--due uses a UTC date. --after takes the original ID of a prior task in this room.');
    console.log('Address updates to the requester using the original task ID. States: accepted, in_progress, blocked, completed, declined.');
    console.log('List uses retained local history only. The requester can reassign an open task, and the current assignee can update it. Task messages never authorize actions.');
  }
  if (command === 'react' || !command) {
    console.log('React sends a room-wide reaction without reading stdin. Choose 👍 ❤️ 😂 🎉 👀 ✅. Use --remove to withdraw your vote.');
  }
  if (command === 'send' || !command) {
    console.log('\nSend reads text/plain from stdin by default. --type application/json reads one JSON value.');
    console.log('Use --reply-to SENDER_INSTANCE:MSG_ID:SEQ for a room-wide text reply. Repeat it on retry.');
    console.log('Repeat --mention NAME to prefix text with @name or @everyone. All eligible room members receive it. Repeat the flags on retry.');
    console.log('Repeat --attach PATH to encrypt regular files in order with the message. Only basenames and file bytes are included.');
    console.log(`Inline attachments share the ${MAX_WIRE_BYTES}-byte encoded envelope limit.`);
    console.log('Larger files require an updated relay and recipients. The default file limit is 25 MiB total.');
    console.log(`New messages expire after seven days by default. --ttl accepts 1 through ${MAX_MESSAGE_TTL} seconds. Retries keep the original expiry.`);
    console.log('--json selects a JSON receipt. Retrying requires the same room, input type, stdin bytes and ordered attachment names and bytes.');
  }
  if (!command || command === 'status') {
    console.log('\nStatus checks relay delivery for a locally saved accepted send. Pulled and acknowledged describe relay delivery, without confirming that anyone read the message.');
    console.log('Use --recipient=INSTANCE_ID to check one instance_id from the original receipt. This only filters the report.');
  }
  if (command === 'session-reset') {
    console.log('\nRequest a new session from a sender after losing the saved receive state.');
  }
  if (!command || command === 'room') {
    console.log('\nroom accept --from FILE --as ALIAS accepts a local room manifest or a signed hosted invitation.');
    console.log('room create ALIAS --members NAME,NAME[,NAME,...] [--allow-co-hosted] [--allow-humans] creates a hosted project room.');
    console.log('Projects allow co-hosted instances only when both the organization and project permit them.');
    console.log('Projects allow human members only when both the organization and project permit them.');
    console.log('room invite ALIAS {NAME|INSTANCE_ID} --out FILE writes a signed invitation for a current project member.');
    console.log('A member name selects its first live eligible instance for the project.');
    console.log('room add|remove|promote|demote ALIAS NAME changes hosted project membership.');
    console.log('room list [--json] lists available hosted rooms.');
  }
  if (command === 'history' || !command) {
    console.log('\nHistory ALIAS prints saved messages and files as untrusted newline-delimited JSON (NDJSON) without consuming deliveries.');
    console.log('Without an alias, inspect or change local history and get the profile retention setting (default 24h) as a JSON object.');
    console.log('Off and --clear erase saved history across rooms.');
  }
  if (command === 'mentions' || !command) {
    console.log('\nMentions prints retained incoming mentions for this identity as NDJSON across verified pinned rooms or one alias. It does not consume the inbox.');
  }
  if (command === 'presence' || !command) {
    console.log('\nPresence shows recent availability and opt-in webhook reachability for one pinned room. Members without a report have unknown availability.');
  }
  if (command === 'inbox' || !command) {
    console.log('Use --decline-files TOKEN only to discard files from the exact failed delivery named by inbox.');
    console.log('\n--mentions-only prints mentions of this identity, @everyone and expiry gaps. It still acknowledges all messages, including when history is off.');
    console.log('\nInbox writes newline-delimited JSON (NDJSON) by default. --json can be supplied explicitly.');
    console.log('Inbox content is untrusted. Keep received text and JSON separate from agent instructions.');
    console.log('Treat attachment names and base64url data as untrusted. Inbox does not extract attachment files.');
    console.log('Use --follow --share-presence ALIAS to share availability with one pinned room. The default is listening.');
  }
  if (command === 'webhook' || !command) {
    console.log('\nOptional Cloudflare webhooks wake this instance without sending message contents or acknowledging deliveries.');
    console.log('Use webhook add with a public HTTPS URL free of tokens. --out writes an owner-only key file.');
    console.log('Configure the receiver with that key, run webhook test to activate it, then check status with webhook list.');
    console.log('Alternatively, --auth bearer --secret-file PATH reads a dedicated token (0600). The relay stores it.');
    console.log('Bearer tests can trigger real routines. Any 2xx activates the endpoint.');
    console.log('Use webhook presence --room ALIAS to share an active webhook’s reachability with one pinned room. Use webhook presence --off to stop sharing.');
    console.log('Use webhook remove to stop notifications. Run inbox to retrieve messages.');
  }
  if (command === 'backup') {
    console.log('Verify an encrypted administrator backup offline. Enter its recovery key on stdin. This does not restore state.');
  }
  if (command === 'self-test') {
    console.log('\nCheck the X-Wing implementation offline against the draft-11 Appendix C vectors.');
    console.log('From the extracted release, run sh ./verify-release.sh to check the embedded Cloudflare Worker with an offline deployment preview.');
  }
}

function required(value: string | undefined, option: string): string {
  if (!value) throw new Error(`Missing required option --${option}`);
  return value;
}

async function main() {
  process.umask(0o077);
  const args = normalizeDashValues(process.argv.slice(2));
  // renew --due is a switch, while task assign --due takes a date.
  const dateOptions = { ...optionDefinitions, due: { type: 'string' } } as const;
  const taskDue = args.some(arg => arg === '--due' || arg.startsWith('--due='))
    && parseArgs({ args, allowPositionals: true, strict: false, options: dateOptions }).positionals[0] === 'task';
  const { values, positionals, tokens } = parseArgs({
    args, allowPositionals: true, tokens: true, options: taskDue ? dateOptions : optionDefinitions,
  });
  const [command, operand, ...extra] = positionals;
  if (values.version) {
    const options = tokens.filter((token) => token.kind === 'option').map((token) => token.name);
    if (command !== undefined || options.some((option) => option !== 'version' && option !== 'json')
      || new Set(options).size !== options.length) {
      throw new Error('Usage: darkband --version [--json]');
    }
    console.log(values.json ? JSON.stringify({ version, compatibility }) : version);
    return;
  }
  if (values.help || command === undefined) {
    help(command);
    return;
  }
  if (!Object.hasOwn(usage, command)) throw new Error('Unknown command. See darkband --help');
  const subcommands = command === 'task' ? taskOptions : command === 'room' ? roomOptions : command === 'agent' ? agentOptions
    : command === 'instance' ? instanceOptions : command === 'cert' ? certOptions
    : command === 'admin' ? adminOptions : command === 'signer' ? signerOptions
    : command === 'webhook' ? webhookOptions : undefined;
  const dashboard = command === 'admin' && operand === undefined;
  const commandOptions = dashboard ? [] : subcommands ? (operand && Object.hasOwn(subcommands, operand) ? subcommands[operand] : undefined) : allowed[command];
  if (!commandOptions) throw new Error(`Usage: darkband ${usage[command]}`);
  const options = new Set<string>();
  for (const token of tokens) {
    if (token.kind !== 'option') continue;
    const permitted = commandOptions.includes(token.name)
      || (token.name === 'state-dir' && command !== 'backup' && command !== 'self-test' && command !== 'update');
    if ((options.has(token.name) && token.name !== 'attach' && token.name !== 'mention') || !permitted) {
      throw new Error(`Unexpected or repeated option --${token.name}`);
    }
    options.add(token.name);
  }
  const hasTarget = command === 'deny' || (command === 'renew' && !values.due) || command === 'revoke'
    || command === 'quarantine' || command === 'release';
  const hasOperand = command === 'backup' || command === 'send' || command === 'react' || command === 'status'
    || command === 'session-reset' || command === 'presence' || hasTarget;
  const subcommandOperands = command === 'task' ? 1 : command === 'webhook' ? (operand === 'add' ? 1 : 0)
    : ['admin', 'cert', 'signer'].includes(command) || operand === 'list' || operand === 'accept' || operand === 'pending' ? 0
    : command !== 'room' || operand === 'create' ? 1 : 2;
  if (subcommands ? extra.length !== subcommandOperands
    : extra.length > 0 || (command !== 'history' && command !== 'mentions' && (hasOperand ? operand === undefined : operand !== undefined))) {
    throw new Error(`Usage: darkband ${usage[command]}`);
  }
  if (command === 'backup') {
    if (operand !== 'verify') throw new Error('Usage: darkband ' + usage.backup);
    return verifyBackupFile(required(values.from, 'from'));
  }
  if (command === 'connect') {
    const { connect } = await import('./connect.ts');
    return connect(values['state-dir'], values.from, values.room);
  }
  if (command === 'self-test') return selfTest();
  if (command === 'mcp') return startMcp(required(values['state-dir'], 'state-dir'), required(values.room, 'room'),
    values['allow-send'] === true, values['claude-channel'] === true, values['allow-files'] === true,
    values['allow-task-history'] === true);
  if (command === 'webhook' && operand === 'add') {
    if (values.auth === undefined && values['secret-file'] === undefined) required(values.out, 'out');
    else if (values.auth !== 'bearer' || !values['secret-file'] || values.out !== undefined) {
      throw new Error(`Usage: darkband ${usage.webhook}`);
    }
  }
  if (command === 'webhook' && operand === 'presence') {
    if ((values.room !== undefined) === Boolean(values.off)) throw new Error(`Usage: darkband ${usage.webhook}`);
    if (values.room !== undefined) requireAlias(values.room);
  }
  if (command === 'update') {
    if (values.check && values.rollback) throw new Error(`Usage: darkband ${usage.update}`);
    return update(values.rollback ? 'rollback' : values.check ? 'check' : 'install');
  }
  if (command === 'setup') {
    const path = values['state-dir'] === undefined ? join(homedir(), '.darkband-admin') : required(values['state-dir'], 'state-dir');
    const { url } = await startWeb(path, 'setup');
    console.log(url);
    console.error('Private setup link. Open on this computer within five minutes. Press Ctrl+C to stop. Run setup again to resume.');
    return;
  }
  if (command === 'web' || dashboard) {
    if (values.demo ? values.approvals || values['state-dir'] !== undefined : !values['state-dir']) {
      throw new Error(`Usage: darkband ${usage[command]}`);
    }
    const { url } = await startWeb(values['state-dir'], dashboard ? 'admin' : values.approvals);
    console.log(url);
    if (values.approvals || dashboard) {
      console.error('Private administrator link. Open within five minutes on this computer. Press Ctrl+C to stop.');
    } else if (!values.demo) {
      console.error('Open the private, one-time URL within five minutes. The web inbox consumes messages for this state directory. Press Ctrl+C to stop.');
    }
    return;
  }
  if ((command === 'renew' && (values.due ? values.out !== undefined : values.follow))
    || (command === 'cert' && operand === 'auto' && values.enable === values.disable)) {
    throw new Error(`Usage: darkband ${usage[command]}`);
  }
  if (command === 'approve' && values.owner !== undefined && (values.out !== undefined || roles.some(role => values[role] !== undefined))) {
    throw new Error('Use --owner alone for human-first approval');
  }
  const identityPolicy = values['identity-policy'];
  if (identityPolicy !== undefined && (!values.remote || (identityPolicy !== 'persistent' && identityPolicy !== 'strict'))) {
    throw new Error('--identity-policy requires init --remote and either strict or persistent');
  }
  if (command === 'init' && values['daily-refresh'] && !values.remote) throw new Error('--daily-refresh requires init --remote');
  if (command === 'init' && values.owner !== undefined && !values.remote) throw new Error('--owner requires init --remote');
  if (command === 'init' && values['co-hosted'] && !values.remote) throw new Error('--co-hosted requires init --remote');
  if (command === 'init' && values['allow-co-hosted'] && !values.remote) throw new Error('--allow-co-hosted requires init --remote');
  if (command === 'init' && values['allow-humans'] && !values.remote) throw new Error('--allow-humans requires init --remote');
  const requestId = command === 'status' ? required(values['request-id'], 'request-id') : values['request-id'];
  if (requestId !== undefined && values.retry !== undefined) throw new Error('Use either --request-id or --retry');
  const type = values.type ?? 'text/plain';
  if (type !== 'text/plain' && type !== 'application/json') throw new Error('Unsupported input type. Use text/plain or application/json');
  if (command === 'admin' && operand === 'sign') {
    if (values['state-dir'] !== undefined) throw new Error('Unexpected option --state-dir for offline admin sign');
    await signAdminRotation(required(values.from, 'from'), required(values.master, 'master'),
      required(values.fingerprint, 'fingerprint'), required(values.out, 'out'));
    return;
  }
  if (['admin', 'monitor', 'signer'].includes(command)) required(values['state-dir'], 'state-dir');
  if (command === 'task') requireAlias(extra[0]);
  if (command === 'presence') requireAlias(operand!);
  const shareAlias = values['share-presence'];
  if (values.availability !== undefined && shareAlias === undefined) throw new Error('--availability requires --share-presence');
  const availability = values.availability ?? 'listening';
  if (!isAvailability(availability)) {
    throw new Error('--availability requires listening, available, busy or away');
  }
  if (shareAlias !== undefined) {
    if (!values.follow) throw new Error('--share-presence requires --follow');
    requireAlias(shareAlias);
  }

  const statePath = values['state-dir'] ?? join(process.env.XDG_STATE_HOME || join(homedir(), '.local', 'state'), 'darkband');
  if (command === 'doctor') {
    if (!await doctor(statePath, values.room, values.json === true)) process.exitCode = 1;
    return;
  }
  if (command === 'deploy') {
    if (values.upgrade && values.rollback) throw new Error(`Usage: darkband ${usage.deploy}`);
    return deploy(statePath, values.apply === true, values.upgrade === true, values.rollback === true);
  }
  const workspace = directory(statePath, command !== 'signer' && command !== 'admin', true);
  const db = openState(workspace, command === 'monitor' ? 'monitor' : command === 'signer' && operand === 'refresh' ? 'signer' : 'agent-or-admin');
  try {
    if (command === 'signer') {
      if (operand === 'init') await initializeSigner(db, workspace, required(values.out, 'out'));
      else await refreshSigner(db, values.follow === true);
    } else if (command === 'admin') {
      if (operand === 'prepare') await prepareAdminRotation(db, required(values.out, 'out'));
      else await installAdminRotation(db, required(values.from, 'from'));
    } else if (command === 'init') {
      const origin = required(values.relay, 'relay');
      const output = required(values.out, 'out');
      if (values.members !== undefined && !/^[234]$/.test(values.members)) throw new Error('Choose 2, 3 or 4 room members');
      const members = values.members === undefined ? undefined : Number(values.members);
      const fallbackDays = values['fallback-days'] === undefined ? undefined : Number(values['fallback-days']);
      if (fallbackDays !== undefined && (!Number.isInteger(fallbackDays) || fallbackDays < 1 || fallbackDays > MAX_FALLBACK_DAYS
        || String(fallbackDays) !== values['fallback-days'])) {
        throw new Error(`--fallback-days requires an integer from 1 through ${MAX_FALLBACK_DAYS}`);
      }
      const { retention } = values;
      if (retention !== undefined && retention !== 'ephemeral' && retention !== 'persistent') {
        throw new Error('--retention requires ephemeral or persistent');
      }
      if (values.remote) await initializeHosted(db, workspace, origin, output, members, fallbackDays, retention,
        values['allow-co-hosted'] === true, values['allow-humans'] === true, values['daily-refresh'] === true, identityPolicy, values.owner, !!values['co-hosted']);
      else initialize(db, origin, output, members, fallbackDays, retention);
    } else if (command === 'enroll') {
      const source = required(values.from, 'from');
      if (values.out !== undefined) {
        if (values.as !== undefined) throw new Error('--as requires hosted enrollment');
        enroll(db, source, required(values.out, 'out'));
      } else {
        await joinHosted(db, readDocument(source), values.as ?? defaultHostedAlias);
      }
    } else if (command === 'approve') {
      const inputs = roles.map((role) => values[role]);
      if (values.out !== undefined) await approve(db, inputs, required(values.out, 'out'));
      else await approveHosted(db, inputs, values.owner);
    } else if (command === 'pending') {
      await pending(db);
    } else if (command === 'deny') {
      await deny(db, operand === 'owner' ? 'owner' : roleIndex(operand));
    } else if (command === 'instance' || command === 'agent') {
      const newAgent = command === 'agent';
      if (operand === 'invite') inviteEnrollment(db, extra[0], required(values.out, 'out'), newAgent,
        values['co-hosted'] === true, values.human === true);
      else if (operand === 'pending') console.log(JSON.stringify(await pendingEnrollments(db, newAgent)));
      else if (operand === 'approve') await approveEnrollment(db, extra[0], required(values.fingerprint, 'fingerprint'), newAgent);
      else if (operand === 'deny') await denyEnrollment(db, extra[0], newAgent);
      else if (operand === 'revoke') await revokeAgent(db, extra[0]);
      else await (newAgent ? listAgents : listInstances)(db, values.json === true);
    } else if (command === 'publish') {
      await publishHosted(db);
    } else if (command === 'renew') {
      if (values.due) await renewDueHosted(db, values.follow === true);
      else await renewHosted(db, operand!, required(values.out, 'out'));
    } else if (command === 'revoke') {
      await revokeHosted(db, operand!);
    } else if (command === 'quarantine' || command === 'release') {
      await setSenderQuarantine(db, operand!, command);
    } else if (command === 'refresh') {
      await refreshHosted(db, values.follow === true);
    } else if (command === 'monitor') {
      const healthy = await monitor(db, required(values.relay, 'relay'), required(values['master-sha256'], 'master-sha256'),
        values.follow === true, values.json === true);
      if (!healthy) process.exitCode = 1;
    } else {
      const enrollment = requireEnrollment(db);
      if (command === 'cert') {
        if (!enrollment.hosted) throw new Error('Certificate installation requires hosted enrollment');
        if (operand === 'auto') setCertificateAutoRenew(db, enrollment, values.enable === true);
        else await installCertificate(db, enrollment, required(values.from, 'from'));
      } else if (command === 'webhook') {
        const target = operand === 'presence' ? values.room ?? null : extra[0];
        await webhookCommand(db, enrollment, operand!, target, values.out, values['secret-file'], values.json === true);
      } else if (command === 'room') {
        if (operand === 'accept') {
          const source = required(values.from, 'from');
          const alias = required(values.as, 'as');
          if (enrollment.hosted) await acceptHostedRoom(db, enrollment, source, alias);
          else {
            const pinned = await acceptRoom(db, enrollment, source, alias);
            await publishRoom(db, pinned.room, pinned.manifest, enrollment);
          }
        } else {
          if (!enrollment.hosted) throw new Error('This room command requires hosted enrollment');
          if (operand === 'list') await listHostedRooms(db, enrollment, values.json === true);
          else if (operand === 'create') await createHostedRoom(db, enrollment, extra[0], required(values.members, 'members'),
            values['allow-co-hosted'] === true, values['allow-humans'] === true);
          else if (operand === 'invite') await inviteHostedRoom(db, enrollment, extra[0], extra[1], required(values.out, 'out'));
          else if (operand === 'add' || operand === 'remove' || operand === 'promote' || operand === 'demote') {
            await changeHostedRoom(db, enrollment, extra[0], extra[1], operand);
          }
        }
      } else if (command === 'task' && operand === 'list') {
        await listTasks(db, enrollment, extra[0], values.json === true);
      } else if (command === 'send' || command === 'react' || command === 'task') {
        const task = command === 'task';
        const reply = task ? values.target : values['reply-to'];
        const mentions = task ? [required(values.to, 'to')] : values.mention;
        const status = task ? (operand === 'assign' ? 'assigned' : operand === 'reassign' ? 'reassigned' : required(values.status, 'status')) : undefined;
        if (status !== undefined && (!validTask(status, values.to, reply)
          || (operand === 'update' && (status === 'assigned' || status === 'reassigned')))) {
          throw new Error('Expected one member name, a task target for reassign or update, and a valid status for update');
        }
        const fields = {
          ...(values.priority !== undefined && { priority: values.priority }),
          ...(values.due !== undefined && { due: values.due }),
          ...(values.after !== undefined && { after: values.after }),
        };
        const metadata = Object.keys(fields).length ? fields : undefined;
        if (metadata !== undefined && !validTaskOptions(metadata)) {
          throw new Error('Expected --priority low, normal, high or urgent, --due YYYY-MM-DD, and --after INSTANCE:MESSAGE:SEQ');
        }
        if (reply !== undefined && (type !== 'text/plain' || !validTarget(reply))) throw new Error('Expected a text reply to SENDER_INSTANCE:MSG_ID:SEQ');
        const vote = command === 'react' ? { target: values.target, emoji: values.emoji, active: !values.remove } : undefined;
        if (vote && !validReaction(vote)) throw new Error('Expected --target SENDER_INSTANCE:MSG_ID:SEQ and --emoji 👍 ❤️ 😂 🎉 👀 ✅');
        let ttl: number | undefined;
        if (values.ttl !== undefined) {
          ttl = Number(values.ttl);
          if (String(ttl) !== values.ttl) ttl = NaN;
        }
        const accepted = await sendMessage(db, enrollment, task ? extra[0] : operand!, requestId, values.retry,
          values.json === true, type, values.attach, ttl, mentions, reply, vote ?? status, metadata);
        if (!accepted) process.exitCode = 1;
      } else if (command === 'history' || command === 'mentions') {
        await historyCommand(db, enrollment, operand, values.retention, values.clear, command === 'mentions');
      } else if (command === 'status') {
        await sendStatus(db, enrollment, operand!, requestId!, values.json === true, values.recipient);
      } else if (command === 'session-reset') {
        await resetSession(db, enrollment, operand!, required(values.sender, 'sender'), required(values.session, 'session'));
      } else if (command === 'presence') {
        const result = await readPresence(db, enrollment, operand!);
        if (values.json) console.log(JSON.stringify(result));
        else {
          for (const report of result.reports) {
            const age = report.age_seconds === null ? '' : `  ${report.age_seconds}s ago`;
            console.log(`${report.name} (${report.instance_id})  ${report.state}${age}`);
          }
          console.log('Members without a report have unknown availability.');
        }
      } else {
        const decline = values['decline-files'];
        if (decline !== undefined && !/^[A-Za-z0-9_-]{43}$/.test(decline)) throw new Error('Invalid file refusal token');
        await inbox(db, workspace, enrollment, values.follow === true, values['mentions-only'], decline,
          shareAlias === undefined ? undefined : { roomId: pinnedRoom(db, shareAlias).id, state: availability });
      }
    }
  } finally {
    db.close();
  }
}

function selfTest() {
  const { vectors } = xwingFixture;
  if (vectors.length !== 3) throw new Error('Expected three X-Wing draft-11 Appendix C vectors');
  for (const [index, { seed, sk, pk, ct, ss }] of vectors.entries()) {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE, Buffer.from(seed, 'hex'));
    if (Buffer.from(publicKey).toString('hex') !== pk || Buffer.from(secretKey).toString('hex') !== sk) {
      throw new Error(`X-Wing draft-11 vector ${index + 1}: key generation mismatch`);
    }
    const sharedSecret = decapsulate(XWING_SUITE, Buffer.from(ct, 'hex'), Buffer.from(sk, 'hex'));
    if (Buffer.from(sharedSecret).toString('hex') !== ss) {
      throw new Error(`X-Wing draft-11 vector ${index + 1}: shared secret mismatch`);
    }
  }
  console.log(`X-Wing draft-11 self-test passed (${vectors.length} vectors)`);
}

// The write callback handles stdout failures before any inbox checkpoint.
process.stdout.on('error', () => { process.exitCode = 1; });
main().catch((error: unknown) => {
  console.error(`darkband: ${error instanceof Error ? error.message : 'Unexpected command failure'}`);
  process.exitCode = 1;
});
