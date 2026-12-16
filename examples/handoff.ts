import { signAdmin, signInstance, signRevocationSigner, signRevocations, Trust } from '../src/crypto/identity.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { Receiver, Sender, type Pair, type Peer } from '../src/crypto/pairwise.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';

export async function setupPairwise(now = Math.floor(Date.now() / 1000), reviewerCoHosted = false, reviewerKind: 'agent' | 'human' = 'agent') {
  const id = () => crypto.getRandomValues(new Uint8Array(16));
  const fields = (publicKey: Uint8Array) => ({
    publicKey, serial: id(), validFrom: now - 900, expiresAt: now + 172800,
  });
  const master = generateSigningKeyPair();
  const admin = generateSigningKeyPair();
  const listSigner = generateSigningKeyPair();
  const adminCert = await signAdmin(master.privateSeed, fields(admin.publicKey));
  master.privateSeed.fill(0);
  async function peer(coHosted = false, kind: 'agent' | 'human' = 'agent') {
    const keys = generateSigningKeyPair();
    const agentId = id();
    const instanceId = id();
    const instance = await signInstance(adminCert, admin.privateSeed, {
      ...fields(keys.publicKey), agentId, instanceId, kind, coHosted,
    });
    const credentials: Peer = { agentId, instanceId, chain: { admin: adminCert, instance } };
    return { credentials, signingSeed: keys.privateSeed };
  }
  const author = await peer();
  const reviewer = await peer(reviewerCoHosted, reviewerKind);
  const signerCert = await signRevocationSigner(adminCert, admin.privateSeed, fields(listSigner.publicKey));
  admin.privateSeed.fill(0);

  const trust = new Trust(master.publicKey);
  const reviewerTrust = new Trust(master.publicKey);
  let sequence = 0;
  async function updateRevocations(deniedInstanceIds: Uint8Array[], at: number) {
    const list = await signRevocations(signerCert, listSigner.privateSeed, {
      sequence: sequence + 1, issuedAt: at - 600, nextUpdate: at + 3600,
      deniedInstanceIds, revokedSerials: [],
    });
    await Promise.all([
      trust.update(adminCert, signerCert, list, at),
      reviewerTrust.update(adminCert, signerCert, list, at),
    ]);
    sequence++;
  }
  await updateRevocations([], now);

  const room = crypto.getRandomValues(new Uint8Array(32));
  async function direction(sender: typeof author, recipient: typeof reviewer) {
    const prekey = generateKeyPair(XWING_SUITE);
    const record = await signPrekey(prekey.publicKey, 'one-time', now - 600, now + 600, recipient.signingSeed);
    const pair: Pair = { room, epoch: 1, sender: sender.credentials, recipient: recipient.credentials, prekey: record, strict: true };
    return { pair, signingSeed: sender.signingSeed, prekeySeed: prekey.secretKey };
  }
  const forward = await direction(author, reviewer);
  const reply = await direction(reviewer, author);
  return { trust, reviewerTrust, forward, reply, now, updateRevocations };
}

if (import.meta.main) {
  const { trust, reviewerTrust, forward, reply, now } = await setupPairwise();
  const handoffSender = new Sender(trust, forward.pair, forward.signingSeed);
  const handoffReceiver = new Receiver(reviewerTrust, forward.pair, forward.prekeySeed);
  const handoff = await handoffSender.seal('Please review the sample build.', now, now + 1800);
  console.log(`Reviewer received "${await handoffReceiver.open(handoff, now)}" (${new TextEncoder().encode(handoff).length} wire bytes)`);

  const replySender = new Sender(reviewerTrust, reply.pair, reply.signingSeed);
  const replyReceiver = new Receiver(trust, reply.pair, reply.prekeySeed);
  const response = await replySender.seal('The sample build passed review.', now, now + 1800);
  console.log(`Author received "${await replyReceiver.open(response, now)}" (${new TextEncoder().encode(response).length} wire bytes)`);
}
