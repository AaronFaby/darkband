import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CHUNK_BYTES } from '../src/attachment-limits.ts';
import { checkFiles, transferKey, uploadFiles } from '../src/attachments.ts';
import { type Payload } from '../src/crypto/pairwise-wire.ts';
import { FileDeliveryError, receiveFiles, validFileChoice } from '../src/room-inbox.ts';
import { wireDigest } from '../src/room-send.ts';

const room = 'room';
const id = 'message';
const delivery = { seq: 5, wire: 'delivery fixture' };

async function fixture(firstSize: number) {
  const files = [
    { name: 'skip.bin', data: Buffer.alloc(firstSize, 23).toString('base64url') },
    { name: 'keep.bin', data: Buffer.alloc(37, 193).toString('base64url') },
  ];
  const original: Payload = { type: 'text/plain', body: 'Two attachments', attachments: files };
  const chunks = new Map<number, string>();
  const manifest = await uploadFiles(original, room, id, 100, transferKey(), checkFiles(original), async input => {
    if ('action' in input && input.action === 'begin') return { present: [] };
    assert.ok('data' in input && typeof input.data === 'string');
    assert.deepEqual(input, { action: 'put', id, index: chunks.size, data: input.data });
    chunks.set(chunks.size, input.data);
    return { ok: true };
  });
  const reads: number[] = [];
  const read = async (input: object) => {
    assert.ok('index' in input && typeof input.index === 'number');
    assert.deepEqual(input, { action: 'get', seq: delivery.seq, index: input.index });
    reads.push(input.index);
    return { data: chunks.get(input.index) };
  };
  const token = await wireDigest(delivery.wire);
  return { manifest, files, chunks, reads, token,
    receive: (payload: Payload, choice: string, progress?: Parameters<typeof receiveFiles>[5]) =>
      receiveFiles(payload, room, id, delivery, read, progress, choice) };
}

test('file choices accept review, legacy refusal and binary selections', async () => {
  const token = await wireDigest(delivery.wire);
  for (const choice of ['review', token, token + ':00', token + ':10']) assert.ok(validFileChoice(choice));
  for (const choice of [0, null, 'review:1', token.slice(1) + ':1', token + ':', token + ':02', token + ':' + '1'.repeat(4097)]) {
    assert.equal(validFileChoice(choice), false);
  }
});

test('attachment review exposes only names before fetching and binds selection to the delivery', async () => {
  const { manifest, files, reads, token, receive } = await fixture(CHUNK_BYTES);
  const payload = structuredClone(manifest);
  const staleToken = await wireDigest('different delivery');
  for (const choice of ['review', staleToken + ':10', token + ':1']) {
    await assert.rejects(receive(payload, choice), error => {
      assert.ok(error instanceof FileDeliveryError);
      assert.deepEqual(error.blocked, {
        token, room, seq: delivery.seq, names: files.map(file => file.name), review: true,
      });
      return true;
    });
    assert.deepEqual(payload, manifest);
    assert.deepEqual(reads, []);
  }
  assert.equal(await receive(payload, token + ':00'), false);
  assert.deepEqual(reads, [0, 1]);
  assert.deepEqual(payload.attachments, files);
});

test('declining an individual file skips chunks used only by that file', async () => {
  const { manifest, files, chunks, reads, token, receive } = await fixture(CHUNK_BYTES);
  chunks.delete(0);
  assert.equal(await receive(manifest, token + ':10'), true);
  assert.deepEqual(reads, [1]);
  assert.deepEqual(manifest.attachments, [files[1]]);
});

test('download progress completes once when a trailing chunk is skipped', async () => {
  const { manifest, files, reads, token, receive } = await fixture(CHUNK_BYTES);
  const progress: Array<[number, number]> = [];
  assert.equal(await receive(manifest, token + ':01', (_, completed, total) => progress.push([completed, total])), true);
  assert.deepEqual(reads, [0]);
  assert.deepEqual(manifest.attachments, [files[0]]);
  assert.equal(progress.filter(([completed, total]) => completed === total).length, 1);
  assert.equal(progress.at(-1)?.[0], CHUNK_BYTES + 37);
});

test('declining all attachments preserves the message body and fetches no chunks', async () => {
  const { manifest, reads, token, receive } = await fixture(CHUNK_BYTES);
  for (const choice of [token, token + ':11']) {
    const payload = structuredClone(manifest);
    assert.equal(await receive(payload, choice), true);
    assert.equal(payload.body, manifest.body);
    assert.equal(payload.attachments, undefined);
    assert.deepEqual(reads, []);
  }
});

test('a chunk shared with a declined file must still verify', async () => {
  const { manifest, files, chunks, reads, token, receive } = await fixture(CHUNK_BYTES - 12);
  const payload = structuredClone(manifest);
  const original = chunks.get(0)!;
  chunks.set(0, original.slice(0, 17) + (original[17] === 'A' ? 'B' : 'A') + original.slice(18));
  await assert.rejects(receive(payload, token + ':10'), FileDeliveryError);
  assert.deepEqual(reads, [0]);
  assert.deepEqual(payload, manifest);
  chunks.set(0, original);
  assert.equal(await receive(payload, token + ':10'), true);
  assert.deepEqual(reads, [0, 0, 1]);
  assert.deepEqual(payload.attachments, [files[1]]);
});
