import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { nowSeconds, randomId } from '../cli/provision.ts';
import { expectOK, pairFor, post, refill } from '../cli/relay.ts';
import { Receiver, sealRoom } from '../src/crypto/pairwise.ts';
import { parseEnvelope } from '../src/crypto/pairwise-wire.ts';
import { decode, encode, readRoomManifest } from '../src/local.ts';
import { python } from './fixtures/python.mjs';
import { alias, cli, fixture, successful } from './fixtures/send.mjs';
import { inlineAttachments } from './interop-pairwise.mjs';

const type = 'application/json';
const hex = (bytes) => Buffer.from(bytes).toString('hex');

function transferContext(context, pair) {
  const { data } = readRoomManifest(context.manifest);
  const peer = ({ agentId, instanceId, chain }) => ({
    agentId: hex(agentId), instanceId: hex(instanceId), certificate: hex(chain.instance),
  });
  return {
    masterPublicKey: hex(decode(context.enrollment.proof.grant.master)), admin: hex(decode(data.admin)),
    listSigner: hex(decode(data.signer)), list: hex(decode(data.list)), room: hex(pair.room), prekey: hex(pair.prekey),
    sender: peer(pair.sender), recipient: peer(pair.recipient),
  };
}

for (const sdk of ['TypeScript', 'Python']) {
  test(`CLI and the ${sdk} SDK exchange JSON PR messages with attachments`, { timeout: 60000 }, async (t) => {
    const [author, reviewer] = await fixture(t);
    await refill(author.db, author.context);
    const { room } = reviewer.context;
    const request = { type: 'review_requested', pr: 42, commit: 'abc123' };
    const attach = [];
    for (const { name, data } of inlineAttachments) {
      await writeFile(join(author.state, name), Buffer.from(data, 'base64url'));
      attach.push('--attach', name);
    }
    const receipt = JSON.parse(successful(await cli(author.state,
      ['send', alias, '--type', type, '--request-id', 'pr42-abc123-request', '--json', ...attach], JSON.stringify(request))));
    const delivery = await post(reviewer.context, 'pull', { after: 0 });
    const envelope = parseEnvelope(delivery.wire);
    assert.equal(receipt.seq, delivery.seq);
    assert.equal(receipt.msg_id, encode(envelope.msgId));
    const prekey = reviewer.db.prepare('SELECT record, seed FROM prekeys WHERE room_id = ? AND key_id = ?')
      .get(room.id, encode(envelope.prekeyId));
    assert.ok(prekey, 'Missing SDK recipient prekey');
    const inbound = pairFor(reviewer.context, 0, 1, decode(prekey.record));
    let opened;
    try {
      const now = nowSeconds();
      if (sdk === 'Python') {
        ({ messages: [opened] } = await python('pairwiseOpen', {
          context: transferContext(reviewer.context, inbound), wires: [delivery.wire], secretKey: hex(prekey.seed), typed: true, now,
        }));
      } else {
        opened = await new Receiver(room.trust, inbound, prekey.seed).openPayload(delivery.wire, now);
      }
    } finally {
      prekey.seed.fill(0);
    }
    assert.deepEqual(opened, { type, body: request, attachments: inlineAttachments });
    await expectOK(reviewer.context, 'ack', { seq: delivery.seq });

    const msg_id = randomId();
    const claim = await post(reviewer.context, 'claim', { id: msg_id });
    const outbound = pairFor(reviewer.context, 1, 0, decode(claim.record));
    const reply = { type: 'review_completed', pr: 42, commit: 'abc123', checks: [true, 1.5, null] };
    const payload = { type, body: reply, attachments: inlineAttachments };
    const messageId = decode(msg_id);
    const now = nowSeconds();
    const wire = sdk === 'Python'
      ? (await python('roomSeal', {
        contexts: [transferContext(reviewer.context, outbound)], signingSeed: hex(reviewer.seed),
        messageId: hex(messageId), message: payload, now,
      })).wire
      : await sealRoom(room.trust, [outbound], reviewer.seed, payload, now, now + 900, messageId);
    const accepted = await post(reviewer.context, 'send', { wire });
    assert.equal(accepted.msg_id, msg_id);
    assert.equal(accepted.seq, receipt.seq + 1);
    assert.deepEqual(JSON.parse(successful(await cli(author.state, ['inbox', '--json']))), {
      record_type: 'message', room_id: room.id, seq: accepted.seq, msg_id,
      sender_agent: encode(room.peers[1].agentId), sender_instance: encode(room.peers[1].instanceId),
      sender_kind: 'agent', co_hosted: false, ...payload,
    });
    assert.equal(successful(await cli(author.state, ['inbox', '--json'])), '');
  });
}
