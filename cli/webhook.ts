import { randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { bearerToken, maxBearerBytes, webhookURL } from '../src/webhook.ts';
import type { Enrollment } from './provision.ts';
import { post, resolveHostedRoot } from './relay.ts';
import { readPrivateFile, writeDocument } from './state.ts';

export async function webhookCommand(db: DatabaseSync, enrollment: Enrollment, action: string,
  endpoint: string | undefined, output: string | undefined, secretFile: string | undefined, json: boolean) {
  if (!enrollment.hosted) throw new Error('Webhooks require a Cloudflare relay');
  const root = await resolveHostedRoot(db, enrollment);
  let input: object = { action };
  if (action === 'add') {
    const url = webhookURL(endpoint, root.room.relay).href;
    if (secretFile) {
      const bytes = readPrivateFile(secretFile, maxBearerBytes + 2);
      const secret = bearerToken(bytes.toString('latin1').replace(/\r?\n$/, ''));
      input = { action: 'add-bearer', url, secret };
    } else {
      const secret = randomBytes(32).toString('base64url');
      // Save before sending so a lost response cannot leave an inaccessible key.
      writeDocument(output!, { secret });
      input = { action, url, secret };
    }
  }
  const result = webhookStatus(await post(root, 'webhook', input), root.room.relay);
  if (action === 'add' && (!result.configured || (result.auth === 'bearer') !== Boolean(secretFile))) {
    throw new Error('Invalid webhook authentication mode');
  }
  if (!result.configured) {
    console.log(json ? '{"configured":false}' : 'No webhook configured.');
    return;
  }
  const { origin, active, test, delivery, auth } = result;
  const bearer = auth === 'bearer';
  console.log(json ? JSON.stringify(result)
    : `${origin}${bearer ? ' · bearer' : ''} (${active ? 'active' : 'inactive'}) · test ${test} · delivery ${delivery}`);
  if (!json && action === 'add') console.log(bearer
    ? 'Run webhook test to activate. This may start the routine. Any 2xx response activates it.'
    : 'Configure the receiver with the saved key, then run webhook test to activate.');
}

export function webhookStatus(result: Record<string, unknown> | undefined, relay: string) {
  if (!result || typeof result.configured !== 'boolean') throw new Error('Invalid webhook response');
  if (result.auth !== undefined && result.auth !== 'bearer') throw new Error('Invalid webhook authentication mode');
  if (!result.configured) return { configured: false } as const;
  const origin = webhookURL(result.origin, relay).origin;
  const { active, test, delivery } = result;
  if (typeof active !== 'boolean' || ![test, delivery].every(value =>
    typeof value === 'string' && ['none', 'queued', 'delivered', 'failed'].includes(value))) {
    throw new Error('Invalid webhook status');
  }
  return { configured: true, origin, active, test, delivery, auth: result.auth } as const;
}
