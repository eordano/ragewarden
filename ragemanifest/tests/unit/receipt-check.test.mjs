import test from 'node:test';
import assert from 'node:assert/strict';
import {
    __testing, checkClientData, ctEqualBytes, newPurpose, purposeChallenge,
} from '../../ext/glue/assertion.js';
import { bytesToB64, bytesToB64Url } from '../../ext/glue/b64.js';
import { verifyReceipt } from '../../ext/glue/receipt-check.js';
import { makeCredential, rawToDer, signedReceipt } from './webauthn-fixture.mjs';

const { derToRawEcdsa } = __testing;
const request = { action: 'autofill', destination: 'example.com', cipherId: 'c1', origin: 'https://example.com' };

function makeDer(rBytes, sBytes) {
    const body = [0x02, rBytes.length, ...rBytes, 0x02, sBytes.length, ...sBytes];
    return new Uint8Array([0x30, body.length, ...body]);
}

test('derToRawEcdsa accepts valid DER signatures including required leading zero padding', () => {
    const simple = makeDer([0x01], [0x02]);
    const rawSimple = derToRawEcdsa(simple);
    assert.equal(rawSimple.length, 64);
    assert.equal(rawSimple[31], 0x01);
    assert.equal(rawSimple[63], 0x02);
    assert.equal(rawSimple.slice(0, 31).every(b => b === 0), true);
    assert.equal(rawSimple.slice(32, 63).every(b => b === 0), true);

    const r32 = new Uint8Array(32).fill(0x11);
    r32[0] = 0x80;
    const s32 = new Uint8Array(32).fill(0x22);
    s32[0] = 0xff;
    const der = makeDer([0x00, ...r32], [0x00, ...s32]);
    const out = derToRawEcdsa(der);
    assert.deepEqual(out.slice(0, 32), r32);
    assert.deepEqual(out.slice(32, 64), s32);

    const shortHighBit = makeDer([0x00, 0x80], [0x00, 0xfe]);
    const outShort = derToRawEcdsa(shortHighBit);
    assert.equal(outShort[31], 0x80);
    assert.equal(outShort[63], 0xfe);
});

test('derToRawEcdsa round-trips real P-256 signatures encoded with rawToDer', async () => {
    const cred = await makeCredential();
    const data = new TextEncoder().encode('round-trip test');
    const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, cred.pair.privateKey, data));
    assert.equal(raw.length, 64);
    assert.deepEqual(derToRawEcdsa(rawToDer(raw)), raw);
});

test('derToRawEcdsa accepts valid raw 64-byte P1363 signatures', () => {
    const raw = new Uint8Array(64);
    raw[0] = 0x30;
    raw[31] = 0x01;
    raw[63] = 0x02;
    assert.deepEqual(derToRawEcdsa(raw), raw);
});

test('derToRawEcdsa rejects empty, non-Uint8Array, and truncated buffers', () => {
    assert.throws(() => derToRawEcdsa(new Uint8Array(0)), /empty/);
    assert.throws(() => derToRawEcdsa(null), /empty/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])), /DER sequence/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30])), /truncated/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x81])), /truncated/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01])), /exceeds buffer/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01])), /truncated/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x04, 0x02, 0x01, 0x01, 0x02])), /truncated/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x02, 0x01])), /exceeds buffer/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01])), /INTEGER/);
});

test('derToRawEcdsa rejects non-minimal DER length encodings', () => {
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])), /indefinite/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])), /not minimal/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x82, 0x00, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])), /not minimal/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x07, 0x02, 0x81, 0x01, 0x01, 0x02, 0x01, 0x01])), /not minimal/);
});

test('derToRawEcdsa rejects trailing bytes after or inside the SEQUENCE', () => {
    const valid = makeDer([0x01], [0x02]);
    assert.throws(() => derToRawEcdsa(new Uint8Array([...valid, 0x00])), /trailing/);
    assert.throws(() => derToRawEcdsa(new Uint8Array([0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00])), /trailing/);
});

test('derToRawEcdsa rejects zero-length, negative, non-canonical leading-zero, and oversized INTEGERs', () => {
    assert.throws(() => derToRawEcdsa(makeDer([], [0x01])), /empty/);
    assert.throws(() => derToRawEcdsa(makeDer([0x01], [])), /empty/);
    assert.throws(() => derToRawEcdsa(makeDer([0x80], [0x01])), /negative/);
    assert.throws(() => derToRawEcdsa(makeDer([0x01], [0xff])), /negative/);
    assert.throws(() => derToRawEcdsa(makeDer([0x00, 0x7f], [0x01])), /unnecessary leading zero/);
    assert.throws(() => derToRawEcdsa(makeDer([0x01], [0x00, 0x01])), /unnecessary leading zero/);
    assert.throws(() => derToRawEcdsa(makeDer([0x00, 0x00, 0x80], [0x01])), /unnecessary leading zero/);
    const oversized = new Uint8Array(34);
    oversized[0] = 0x00;
    oversized[1] = 0x80;
    oversized[33] = 0x01;
    assert.throws(() => derToRawEcdsa(makeDer(oversized, [0x01])), /longer than 32 bytes/);
});

test('derToRawEcdsa rejects all-zero r or s in both DER and raw 64-byte forms', () => {
    assert.throws(() => derToRawEcdsa(makeDer([0x00], [0x01])), /zero/);
    assert.throws(() => derToRawEcdsa(makeDer([0x01], [0x00])), /zero/);

    const rawZeroR = new Uint8Array(64);
    rawZeroR[63] = 1;
    assert.throws(() => derToRawEcdsa(rawZeroR), /zero/);

    const rawZeroS = new Uint8Array(64);
    rawZeroS[31] = 1;
    assert.throws(() => derToRawEcdsa(rawZeroS), /zero/);
});

test('ctEqualBytes compares byte arrays in constant time without false positives', () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    assert.equal(ctEqualBytes(a, b), true);
    assert.equal(ctEqualBytes(new Uint8Array(0), new Uint8Array(0)), true);

    assert.equal(ctEqualBytes(a, new Uint8Array([0, 2, 3, 4])), false);
    assert.equal(ctEqualBytes(a, new Uint8Array([1, 2, 3, 5])), false);
    assert.equal(ctEqualBytes(a, new Uint8Array([1, 2, 3])), false);
    assert.equal(ctEqualBytes(a, new Uint8Array([1, 2, 3, 4, 0])), false);
    assert.equal(ctEqualBytes(a, null), false);
    assert.equal(ctEqualBytes('1234', a), false);
});

test('checkClientData validates challenge bytes and rejects mismatches or non-string challenges', async () => {
    const purpose = newPurpose(request);
    const expected = bytesToB64Url(await purposeChallenge(purpose));
    const enc = new TextEncoder();

    const good = enc.encode(JSON.stringify({ type: 'webauthn.get', challenge: expected }));
    const parsed = await checkClientData(good, purpose);
    assert.equal(parsed.challenge, expected);

    const flipped = (expected[0] === 'A' ? 'B' : 'A') + expected.slice(1);
    const badStart = enc.encode(JSON.stringify({ type: 'webauthn.get', challenge: flipped }));
    await assert.rejects(checkClientData(badStart, purpose), /challenge does not match/);

    const badLen = enc.encode(JSON.stringify({ type: 'webauthn.get', challenge: expected + 'A' }));
    await assert.rejects(checkClientData(badLen, purpose), /challenge does not match/);

    const missingChallenge = enc.encode(JSON.stringify({ type: 'webauthn.get' }));
    await assert.rejects(checkClientData(missingChallenge, purpose), /challenge does not match/);

    const nonStringChallenge = enc.encode(JSON.stringify({ type: 'webauthn.get', challenge: 12345 }));
    await assert.rejects(checkClientData(nonStringChallenge, purpose), /challenge does not match/);
});

test('verifyReceipt explicitly refuses malformed/truncated authenticatorData', async () => {
    const cred = await makeCredential();
    const receipt = await signedReceipt(cred, newPurpose(request), {
        mutate: (r) => ({
            ...r,
            authenticatorData: bytesToB64(new Uint8Array(16)),
            userPresent: true,
            userVerified: true,
        }),
    });
    await assert.rejects(verifyReceipt(receipt, { allowMock: false, request }), /malformed or truncated/);
});

test('verifyReceipt fails closed for missing spkiB64, unknown credentials, and prototype keys', async () => {
    const cred = await makeCredential();
    const receipt = await signedReceipt(cred, newPurpose(request));

    await assert.rejects(verifyReceipt(receipt, {
        allowMock: false,
        request,
        publicKeys: { [cred.credentialIdB64]: { alg: -7 } },
    }), /no public key/);

    await assert.rejects(verifyReceipt(receipt, {
        allowMock: false,
        request,
        publicKeys: {},
    }), /unknown/);
    await assert.rejects(verifyReceipt(receipt, {
        allowMock: false,
        request,
    }), /unknown/);

    const protoReceipt = { ...receipt, credentialIdB64: 'toString' };
    await assert.rejects(verifyReceipt(protoReceipt, {
        allowMock: false, request, publicKeys: {},
    }), /unknown/);
});

test('verifyReceipt rejects a valid signature with trailing DER bytes appended', async () => {
    const cred = await makeCredential();
    const receipt = await signedReceipt(cred, newPurpose(request));
    const sigBytes = Uint8Array.from(atob(receipt.signature), c => c.charCodeAt(0));
    const malleable = { ...receipt, signature: bytesToB64(new Uint8Array([...sigBytes, 0x00])) };
    await assert.rejects(verifyReceipt(malleable, {
        allowMock: false,
        request,
        publicKeys: { [cred.credentialIdB64]: { spkiB64: cred.spkiB64, alg: cred.alg } },
    }), /trailing/);
});
