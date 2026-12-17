import assert from 'node:assert/strict';
import test from 'node:test';
import { es256Signature, sealedRecord, verifyAuthenticatorData } from '../web/native/vault.ts';

const fromHex = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'));
const relay = { hostname: 'relay.example', origin: 'https://relay.example:8443' };
const rpHash = '683506b864e77f115863d43389b08ae977c5403170b201b9ae5db050cb2dd02d';
const challenge = Uint8Array.from({ length: 32 }, (_, i) => i);
const encodedChallenge = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';
const verificationError = /passkey response did not verify/;

function clientData(type: string, overrides: object = {}) {
  return new TextEncoder().encode(JSON.stringify({
    type, challenge: encodedChallenge, origin: relay.origin, ...overrides,
  })).buffer;
}

test('WebAuthn authenticator data binds the RP hash and requires UP, UV, and the expected AT bit', async () => {
  for (const [type, flags] of [['webauthn.get', 0x05], ['webauthn.create', 0x45]] as const) {
    const data = fromHex(rpHash + '0000000000');
    data[32] = flags;
    const json = clientData(type);
    await verifyAuthenticatorData(json, data, challenge, type, relay);
    await assert.rejects(verifyAuthenticatorData(json, data.subarray(0, 36), challenge, type, relay), verificationError);

    const wrongRp = data.slice();
    wrongRp[0] ^= 1;
    await assert.rejects(verifyAuthenticatorData(json, wrongRp, challenge, type, relay), verificationError);

    for (const [name, mask] of [['UP', 0x01], ['UV', 0x04], ['AT', 0x40]] as const) {
      const wrongFlags = data.slice();
      wrongFlags[32] ^= mask;
      await assert.rejects(verifyAuthenticatorData(json, wrongFlags, challenge, type, relay), verificationError,
        `${type} with flipped ${name} flag`);
    }
  }
});

test('WebAuthn accepts device-bound and syncable passkeys and requires backup eligibility when backed up', async () => {
  for (const [type, flags] of [['webauthn.get', 0x05], ['webauthn.create', 0x45]] as const) {
    const data = fromHex(rpHash + '0000000000');
    const json = clientData(type);
    for (const backupFlags of [0x00, 0x08, 0x18]) {
      data[32] = flags | backupFlags;
      await verifyAuthenticatorData(json, data, challenge, type, relay);
    }
    data[32] = flags | 0x10;
    await assert.rejects(verifyAuthenticatorData(json, data, challenge, type, relay), verificationError);
  }
});

test('WebAuthn client data binds the ceremony type, exact origin, and challenge', async () => {
  const type = 'webauthn.get';
  const data = fromHex(rpHash + '0500000000');
  await verifyAuthenticatorData(clientData(type, { crossOrigin: false }), data, challenge, type, relay);
  for (const overrides of [
    { type: 'webauthn.create' },
    { origin: 'https://relay.example' },
    { challenge: 'AA' },
    { crossOrigin: true },
    { topOrigin: relay.origin },
  ]) {
    await assert.rejects(verifyAuthenticatorData(clientData(type, overrides), data, challenge, type, relay),
      verificationError, JSON.stringify(overrides));
  }
});

test('ES256 converts canonical DER integers to fixed-width r and s', () => {
  const r = '7e' + '12'.repeat(31);
  const s = '80' + '34'.repeat(31);
  for (const [der, raw] of [
    ['300602010102017f', '00'.repeat(31) + '01' + '00'.repeat(31) + '7f'],
    [`302602017f022100${s}`, '00'.repeat(31) + '7f' + s],
    [`30450220${r}022100${s}`, r + s],
    [`3046022100${s}022100${s}`, s + s],
  ]) {
    assert.deepEqual(es256Signature(fromHex(der)), fromHex(raw));
  }
});

test('ES256 rejects malformed DER sequences and integers', () => {
  for (const [name, der] of Object.entries({
    'wrong sequence tag': '310602010102017f',
    'wrong sequence length': '300702010102017f',
    'wrong integer tag': '300602010103017f',
    'empty integer': '3006020002027f7e',
    'negative integer': '3006020101020180',
    'unnecessary sign pad': '30070202000102017f',
    'unpadded 33-byte integer': `3026022101${'12'.repeat(32)}02017f`,
    '34-byte integer': `302702220080${'12'.repeat(32)}02017f`,
    'truncated integer': '300602010102027f',
    'trailing bytes': '300702010102017f00',
  })) {
    assert.throws(() => es256Signature(fromHex(der)), /Invalid passkey signature encoding/, name);
  }
});

test('browser vault records require a complete IV, authentication tag, and valid passkey fields', () => {
  const passkey = {
    id: 'AA',
    spki: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExIkhEADZH_5eLPyqYzm7nQYiPD8HQ84AmsNjlnYvoFAEv24-m47XEAmDcP2ADjmI2iMie6p6aHwJWnw7Si2o6w',
    salt: encodedChallenge,
    user: 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8',
  };
  const record = { passkey, iv: new Uint8Array(12), data: new ArrayBuffer(16) };
  assert.deepEqual(sealedRecord(record), record);
  assert.throws(() => sealedRecord({ ...record, iv: new Uint8Array(11) }), /Invalid browser vault record/);
  assert.throws(() => sealedRecord({ ...record, data: new ArrayBuffer(15) }), /Invalid browser vault record/);

  for (const metadata of [
    { id: 'AB' },
    { id: 'A'.repeat(1366) },
    { spki: 'AA' },
    { salt: 'AA' },
    { user: 'AA' },
    { extra: 'AA' },
  ]) {
    const field = Object.keys(metadata)[0];
    assert.throws(() => sealedRecord({ ...record, passkey: { ...passkey, ...metadata } }),
      /Invalid .*field|Invalid browser vault record|Unexpected local record fields/, field);
  }
});
