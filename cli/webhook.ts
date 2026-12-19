import { randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { webhookURL } from '../src/webhook.ts';
import type { Enrollment } from './provision.ts';
import { post, resolveHostedRoot } from './relay.ts';
import { writeDocument } from './state.ts';

export async function webhookCommand(db: DatabaseSync, enrollment: Enrollment, action: string,
  endpoint: string | undefined, output: string | undefined, json: boolean) {
  if (!enrollment.hosted) throw new Error('Webhooks require a Cloudflare relay');
  if (action === 'add' && !output) throw new Error('webhook add requires --out KEY_FILE');
  const root = await resolveHostedRoot(db, enrollment);
  let input: object = { action };
  if (action === 'add') {
    const url = webhookURL(endpoint, root.room.relay).href;
    const secret = randomBytes(32).toString('base64url');
    // Save before sending so a lost response cannot leave an inaccessible key.
    writeDocument(output!, { secret });
    input = { action, url, secret };
  }
  const result = await post(root, 'webhook', input);
  if (!result || typeof result.configured !== 'boolean') throw new Error('Invalid webhook response');
  if (!result.configured) {
    console.log(json ? '{"configured":false}' : 'No webhook configured.');
    return;
  }
  const origin = webhookURL(result.origin, root.room.relay).origin;
  const { active, test, delivery } = result;
  if (typeof active !== 'boolean' || ![test, delivery].every(value =>
    typeof value === 'string' && ['none', 'queued', 'delivered', 'failed'].includes(value))) {
    throw new Error('Invalid webhook status');
  }
  console.log(json ? JSON.stringify({ configured: true, origin, active, test, delivery })
    : `${origin} (${active ? 'active' : 'inactive'}) · test ${test} · delivery ${delivery}`);
  if (!json && action === 'add') console.log('Configure the receiver with the saved key, then run webhook test to activate.');
}
