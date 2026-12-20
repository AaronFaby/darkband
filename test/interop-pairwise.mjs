import { NO_EXPIRY, Trust, signAdmin, signInstance, signRevocationSigner, signRevocations } from "../src/crypto/identity.ts";
import { generateSigningKeyPair } from "../src/crypto/mldsa.ts";
import { base64url, parseEnvelope } from "../src/crypto/pairwise-wire.ts";
import { Receiver, sealRoom, sealSessions, Sender } from "../src/crypto/pairwise.ts";

export const inlineAttachments = [
  { name: "café 🌌.bin", data: "AP8K" },
  { name: "empty.bin", data: "" },
];
export const pairwiseMessages = [
  "Review café notes 🌌\n",
  { type: "application/json", body: { type: "review.completed", checks: [true, 0.25, "café 🌌", 9007199254740991] } },
  { type: "application/json", body: null },
  { type: "text/plain", body: "See attached", attachments: inlineAttachments },
];
const fixedCiphertextBytes = 1_024 + 16; // Padding bucket plus authentication tag.
const now = 1;
const random = (length) => crypto.getRandomValues(new Uint8Array(length));
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

export function raw(value) {
  if (typeof value !== "string" || value.length % 2 || /[^0-9a-f]/.test(value)) {
    throw new Error("Invalid interoperability test hex");
  }
  return Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
}

async function restore(context) {
  // Test inputs stand in for the receiver's pinned trust and expected peer identities.
  const admin = raw(context.admin);
  const trust = new Trust(raw(context.masterPublicKey), context.persistent ? "persistent" : false);
  await trust.update(admin, raw(context.listSigner), raw(context.list), now);
  const peer = ({ agentId, instanceId, certificate }) => ({
    agentId: raw(agentId), instanceId: raw(instanceId), chain: { admin, instance: raw(certificate) },
  });
  const pair = {
    room: raw(context.room), epoch: context.epoch ?? 1, sender: peer(context.sender), recipient: peer(context.recipient),
    prekey: raw(context.prekey), strict: context.strict ?? true,
  };
  return { trust, pair };
}

async function transferContexts(recipients, persistent = false) {
  const master = generateSigningKeyPair();
  const admin = generateSigningKeyPair();
  const revoker = generateSigningKeyPair();
  const sender = generateSigningKeyPair();
  const expiresAt = persistent ? NO_EXPIRY : 10000;
  const fields = (publicKey) => ({ publicKey, serial: random(16), validFrom: 0, expiresAt });
  const adminCert = await signAdmin(master.privateSeed, fields(admin.publicKey));
  const listSigner = await signRevocationSigner(adminCert, admin.privateSeed, fields(revoker.publicKey));
  const list = await signRevocations(listSigner, revoker.privateSeed, {
    sequence: 1, issuedAt: 0, nextUpdate: persistent ? NO_EXPIRY : 5000, deniedInstanceIds: [], revokedSerials: [],
  }, persistent);

  async function enroll(publicKey) {
    const agentId = random(16);
    const instanceId = random(16);
    const certificate = await signInstance(adminCert, admin.privateSeed, {
      ...fields(publicKey), agentId, instanceId, kind: "agent", coHosted: false,
    });
    return { agentId: hex(agentId), instanceId: hex(instanceId), certificate: hex(certificate) };
  }

  const shared = {
    masterPublicKey: hex(master.publicKey), admin: hex(adminCert), listSigner: hex(listSigner), list: hex(list),
    room: hex(random(32)), sender: await enroll(sender.publicKey),
  };
  const contexts = await Promise.all(recipients.map(async (recipient) => ({
    ...shared, recipient: await enroll(raw(recipient.signerPublicKey)), prekey: recipient.record,
  })));
  return { contexts, signingSeed: sender.privateSeed };
}

export async function sealPairwise(recipient, messages = pairwiseMessages) {
  const { contexts: [context], signingSeed } = await transferContexts([recipient], recipient.persistent);
  const { trust, pair } = await restore({ ...context, persistent: recipient.persistent });
  const endpoint = new Sender(trust, pair, signingSeed);
  const wires = [];
  for (const message of messages) wires.push(await endpoint.seal(message, now, 901));
  return { context, wires };
}

export async function prepareRoom(recipients, strict = true) {
  const { contexts, signingSeed } = await transferContexts(recipients);
  return {
    contexts: contexts.map((context) => ({ ...context, strict })),
    signingSeed: hex(signingSeed), messageId: hex(random(16)),
    message: { ...pairwiseMessages[1], attachments: inlineAttachments },
  };
}

export async function sealRoomTransfer({ contexts, signingSeed, messageId, message, states, acknowledged, persist }) {
  const restored = await Promise.all(contexts.map(restore));
  if (persist) return sealSessions(restored[0].trust, restored.map(({ pair }, index) => ({
    pair, state: states?.[index], acknowledged: acknowledged?.[index] ?? false,
  })), raw(signingSeed), message, now, 901, raw(messageId));
  const wire = await sealRoom(restored[0].trust, restored.map(({ pair }) => pair), raw(signingSeed), message, now, 901, raw(messageId));
  return { wire };
}

export async function openPairwise({ context, wires, typed = false, state, persist }, seed) {
  const { trust, pair } = await restore(context);
  const receiver = new Receiver(trust, pair, state ?? (typeof seed === "string" ? raw(seed) : seed));
  const messages = [];
  const open = typed ? receiver.openPayload.bind(receiver) : receiver.open.bind(receiver);
  for (const wire of wires.toReversed()) messages.push(await open(wire, now));
  try {
    await receiver.open(wires.at(-1), now);
  } catch (error) {
    if (/replay/i.test(error.message)) return persist ? { messages, state: receiver.snapshot() } : { messages };
    throw error;
  }
  throw new Error("Pairwise receiver accepted a replay");
}

export function expectPairwiseMessages({ messages }, expected = pairwiseMessages, typed = true) {
  const reversed = expected.toReversed().map((message) =>
    typed && typeof message === "string" ? { type: "text/plain", body: message } : message,
  );
  if (JSON.stringify(messages) !== JSON.stringify(reversed)) {
    throw new Error("Pairwise plaintext mismatch");
  }
}

export function expectPairwiseVector(result, { messages, setup, commitments, wires }) {
  expectPairwiseMessages(result, messages, false);
  for (const field of ["openedAt", "sessionId", "senderCertHash", "recipientCertHash"]) {
    if (setup[field] === undefined || result.state[field] !== setup[field]) {
      throw new Error(`Fixed pairwise setup mismatch for ${field}`);
    }
  }
  for (const [index, wire] of wires.entries()) {
    const { n, ciphertext, commitment } = parseEnvelope(wire);
    if (n !== index || ciphertext.length !== fixedCiphertextBytes || base64url(commitment) !== commitments[index]) {
      throw new Error(`Fixed pairwise envelope ${index} mismatch`);
    }
  }
}
