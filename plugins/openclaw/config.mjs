import { createRequire } from 'node:module';
import { isAbsolute } from 'node:path';

const load = createRequire(import.meta.url);
const meta = load('./package.json').openclaw.channel;
const configSchema = load('./openclaw.plugin.json').channelConfigs.darkband;
const defaults = {
  enabled: false, requireMention: true, allowSend: false, allowFiles: false,
  autoReply: false, replyLimit: 3, idleMinutes: 30,
};

export function validId(value, size = 16) {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 4 / 3)) return false;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === size && bytes.toString('base64url') === value;
}

function configured(a) {
  return a.accountId === 'default' && [a.binary, a.stateDir].every(p => typeof p === 'string' && isAbsolute(p) && !p.includes('\0'))
    && typeof a.room === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(a.room)
    && validId(a.roomId, 32) && validId(a.self) && Array.isArray(a.allowFrom) && a.allowFrom.length > 0
    && a.allowFrom.every(id => validId(id)) && (!a.autoReply || a.allowSend)
    && Object.keys(defaults).every(key => {
      const { type, minimum, maximum } = configSchema.schema.properties[key];
      return type === 'boolean' ? typeof a[key] === type : Number.isInteger(a[key]) && a[key] >= minimum && a[key] <= maximum;
    });
}

export const base = {
  id: meta.id, meta, configSchema,
  capabilities: { chatTypes: ['group'], media: true },
  config: {
    listAccountIds: cfg => cfg.channels?.darkband ? ['default'] : [],
    resolveAccount: (cfg, id) => ({ ...defaults, ...cfg.channels?.darkband, accountId: id ?? 'default' }),
    isEnabled: a => a.enabled === true,
    isConfigured: configured,
  },
  groups: { resolveToolPolicy: () => ({ deny: ['*'] }) },
};
