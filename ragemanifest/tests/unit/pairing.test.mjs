import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
    PAIR_ACK_MAC_B64_LEN,
    PAIR_NONCE_B64_LEN,
    PAIR_NONCE_LEN,
    PAIR_SCHEME,
    PQ_PUBKEY_PREFIX,
    createPubkeyAssembler,
    decodePairingNonce,
    encodePairAckTranscript,
    encodePairingUri,
    encodePubkeyFrames,
    generatePairingNonce,
    isValidPqPubkey,
    parsePairingUri,
    shortSas,
    signPairingAck,
    stripPairingNonce,
    verifyPairingAck,
    verifyPairingEntry,
} from '../../ext/glue/pairing.js';
import { qrMatrix } from '../../ext/glue/qr.js';

const SAMPLE_FP = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const SAMPLE_PQ_KEY = PQ_PUBKEY_PREFIX + 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.repeat(80);
const LEGACY_X25519_KEY = 'age1' + 'q'.repeat(58);

test('encodePairingUri and parsePairingUri round-trip with URL encoding and lowercase fp', () => {
    const uri = encodePairingUri({
        entryId: 'browser-sw-1234abcd',
        fingerprint: SAMPLE_FP.toUpperCase(),
        deviceName: 'Alice’s Laptop & Phone',
    });
    assert.ok(uri.startsWith(`${PAIR_SCHEME}?`));
    assert.ok(uri.includes(`fp=${SAMPLE_FP}`));
    assert.ok(!uri.includes('&n='));

    const parsed = parsePairingUri(uri);
    assert.deepEqual(parsed, {
        entryId: 'browser-sw-1234abcd',
        fingerprint: SAMPLE_FP,
        deviceName: 'Alice’s Laptop & Phone',
        nonce: null,
    });
});

test('encodePairingUri / parsePairingUri round-trip with 43-char ephemeral nonce and stripPairingNonce', () => {
    const nonce = generatePairingNonce();
    assert.equal(nonce.length, PAIR_NONCE_B64_LEN);
    assert.match(nonce, /^[A-Za-z0-9_-]{43}$/);
    const decoded = decodePairingNonce(nonce);
    assert.equal(decoded.length, PAIR_NONCE_LEN);

    const qrUri = encodePairingUri({
        entryId: 'passkey-1234',
        fingerprint: SAMPLE_FP.toUpperCase(),
        deviceName: 'Browser Extension',
        nonce,
    });
    assert.ok(qrUri.includes(`&n=${nonce}`));

    const parsed = parsePairingUri(qrUri);
    assert.deepEqual(parsed, {
        entryId: 'passkey-1234',
        fingerprint: SAMPLE_FP,
        deviceName: 'Browser Extension',
        nonce,
    });

    const copyUri = stripPairingNonce(qrUri);
    assert.ok(!copyUri.includes('&n='));
    assert.deepEqual(parsePairingUri(copyUri), {
        entryId: 'passkey-1234',
        fingerprint: SAMPLE_FP,
        deviceName: 'Browser Extension',
        nonce: null,
    });

    const omitted = encodePairingUri({
        entryId: 'passkey-1234',
        fingerprint: SAMPLE_FP,
        deviceName: 'Browser Extension',
        nonce: null,
    });
    assert.equal(omitted, copyUri);
});

test('parsePairingUri enforces strict RFC 3986, 64-hex fp, byte lengths, and rejects malformed n / fragments / duplicates', () => {
    assert.throws(() => parsePairingUri('https://example.com'), /Invalid pairing code/);
    assert.throws(() => parsePairingUri('rw-pair://v2?id=a&fp=' + SAMPLE_FP + '&name=Dev'), /Invalid pairing code/);
    assert.throws(() => parsePairingUri('rw-pair://v1?fp=' + SAMPLE_FP + '&name=Dev'), /Missing device ID/);
    assert.throws(() => parsePairingUri('rw-pair://v1?id=dev1&fp=nothex!!&name=Dev'), /Invalid pairing fingerprint/);
    assert.throws(() => parsePairingUri('rw-pair://v1?id=dev1&fp=abc&name=Dev'), /Invalid pairing fingerprint/);
    // Must be exact 64 hex chars (reject 32, 63, and 66 hex chars).
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${'a'.repeat(32)}&name=Dev`), /Invalid pairing fingerprint/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${'a'.repeat(63)}&name=Dev`), /Invalid pairing fingerprint/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${'a'.repeat(66)}&name=Dev`), /Invalid pairing fingerprint/);
    // Missing name or unknown keys or fragments or duplicates.
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}`), /missing name/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev#frag`), /fragment/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&id=dev2&fp=${SAMPLE_FP}&name=Dev`), /duplicate id/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&fp=${SAMPLE_FP}&name=Dev`), /duplicate fp/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&name=Dev2`), /duplicate name/);
    const validNonce = 'A'.repeat(43);
    assert.throws(
        () => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&n=${validNonce}&n=${validNonce}`),
        /duplicate n/,
    );
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&foo=bar`), /unknown parameter/);

    // Strict `+` preservation (must NOT turn `+` into space).
    const plusUri = `rw-pair://v1?id=dev+1&fp=${SAMPLE_FP}&name=Alice+Phone`;
    assert.deepEqual(parsePairingUri(plusUri), {
        entryId: 'dev+1',
        fingerprint: SAMPLE_FP,
        deviceName: 'Alice+Phone',
        nonce: null,
    });
    const encodedPlus = encodePairingUri({ entryId: 'dev+1', fingerprint: SAMPLE_FP, deviceName: 'Alice+Phone' });
    assert.deepEqual(parsePairingUri(encodedPlus), {
        entryId: 'dev+1',
        fingerprint: SAMPLE_FP,
        deviceName: 'Alice+Phone',
        nonce: null,
    });

    // Strict UTF-8 percent-decoding.
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=%ZZ`), /percent-encoding/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=%2`), /percent-encoding/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=%FF`), /UTF-8/);

    // Byte length limits: id 1..=256, name <= 256.
    const id256 = 'x'.repeat(256);
    assert.equal(parsePairingUri(`rw-pair://v1?id=${id256}&fp=${SAMPLE_FP}&name=`).entryId, id256);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=${'x'.repeat(257)}&fp=${SAMPLE_FP}&name=Dev`), /256/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=${'x'.repeat(257)}`), /256/);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=${'%C3%A9'.repeat(129)}`), /256/);

    // Malformed `n` must hard-fail, never silently degrade to `null`.
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&n=`), /nonce/i);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&n=abc`), /nonce/i);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&n=${'A'.repeat(44)}`), /nonce/i);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&n=${'A'.repeat(42)}=`), /nonce/i);
    assert.throws(() => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&n=${'A'.repeat(42)}+`), /nonce/i);
    // Non-canonical trailing bits in 43rd base64url char ('B' sets bit 0 which must be 0 for 32 bytes).
    assert.throws(
        () => parsePairingUri(`rw-pair://v1?id=dev1&fp=${SAMPLE_FP}&name=Dev&n=${'A'.repeat(42)}B`),
        /nonce/i,
    );
});

test('signPairingAck and verifyPairingAck round-trip, reject reflection and wrong nonce, and match core/src/pairing.rs vector', async () => {
    const targetFp = '1'.repeat(64);
    const scannerFp = '2'.repeat(64);
    const nonceBytes = new Uint8Array(PAIR_NONCE_LEN).fill(0x11);
    const nonceB64 = 'ERERERERERERERERERERERERERERERERERERERERERE';
    const createdAt = 1_700_000_000_000;

    // Exact bit-for-bit transcript & HMAC-SHA512 MAC vector matching core/src/pairing.rs.
    const transcript = encodePairAckTranscript({
        targetId: 'dev-b',
        targetFp,
        scannerId: 'dev-a',
        scannerFp,
        createdAt,
    });
    const transcriptHex = Buffer.from(transcript).toString('hex');
    const expectedTranscriptHex = '000000167261676577617264656e3a706169722d61636b3a7631'
        + '000000056465762d62'
        + '00000040' + '31'.repeat(64)
        + '000000056465762d61'
        + '00000040' + '32'.repeat(64)
        + '0000018bcfe56800';
    assert.equal(transcriptHex, expectedTranscriptHex);

    const ack = await signPairingAck({
        targetId: 'dev-b',
        targetFp: targetFp.toUpperCase(),
        scannerId: 'dev-a',
        scannerFp: scannerFp.toUpperCase(),
        createdAt,
        nonce: nonceBytes,
    });
    assert.equal(ack.mac.length, PAIR_ACK_MAC_B64_LEN);
    assert.equal(
        ack.mac,
        '4bb4TLnOkVnNGWKl7xhuMMc5vaVm38qwc3D_d2INOZq95wvgXlQlX36Y5jrVY02r0hw09_Pew2RY5UaT1AqUlw',
    );
    assert.equal(await verifyPairingAck(ack, { expectedTargetId: 'dev-b', expectedTargetFp: targetFp, nonce: nonceB64 }), true);
    assert.equal(await verifyPairingAck(ack, { expectedTargetId: 'dev-b', expectedTargetFp: targetFp.toUpperCase(), nonce: nonceBytes }), true);

    // Wrong nonce fails.
    const wrongNonce = new Uint8Array(PAIR_NONCE_LEN).fill(0x12);
    assert.equal(await verifyPairingAck(ack, { expectedTargetId: 'dev-b', expectedTargetFp: targetFp, nonce: wrongNonce }), false);

    // Wrong targetId or targetFp fails.
    assert.equal(await verifyPairingAck(ack, { expectedTargetId: 'dev-c', expectedTargetFp: targetFp, nonce: nonceB64 }), false);
    assert.equal(await verifyPairingAck(ack, { expectedTargetId: 'dev-b', expectedTargetFp: '3'.repeat(64), nonce: nonceB64 }), false);

    // Tampered fields fail.
    assert.equal(await verifyPairingAck({ ...ack, scannerFp: '4'.repeat(64) }, { expectedTargetId: 'dev-b', expectedTargetFp: targetFp, nonce: nonceB64 }), false);
    assert.equal(await verifyPairingAck({ ...ack, createdAt: createdAt + 1 }, { expectedTargetId: 'dev-b', expectedTargetFp: targetFp, nonce: nonceB64 }), false);
    assert.equal(await verifyPairingAck({ ...ack, mac: 'A'.repeat(PAIR_ACK_MAC_B64_LEN) }, { expectedTargetId: 'dev-b', expectedTargetFp: targetFp, nonce: nonceB64 }), false);

    // Reflection rejected at both sign and verify.
    await assert.rejects(() => signPairingAck({
        targetId: 'dev-b',
        targetFp,
        scannerId: 'dev-b',
        scannerFp,
        createdAt,
        nonce: nonceB64,
    }), /reflection/i);
    await assert.rejects(() => signPairingAck({
        targetId: 'dev-b',
        targetFp,
        scannerId: 'dev-a',
        scannerFp: targetFp.toUpperCase(),
        createdAt,
        nonce: nonceB64,
    }), /reflection/i);
    assert.equal(await verifyPairingAck(
        { ...ack, scannerId: 'dev-b' },
        { expectedTargetId: 'dev-b', expectedTargetFp: targetFp, nonce: nonceB64 },
    ), false);
    assert.equal(await verifyPairingAck(
        { ...ack, scannerFp: targetFp },
        { expectedTargetId: 'dev-b', expectedTargetFp: targetFp, nonce: nonceB64 },
    ), false);
});

test('shortSas matches exact SHA-512 wire specification (XXXX · XXXX)', async () => {
    const entryId = 'browser-sw-deadbeef';
    const expectedHash = createHash('sha512')
        .update(`ragewarden:pair-sas:v1${entryId}:${SAMPLE_FP}`)
        .digest('hex')
        .slice(0, 8)
        .toUpperCase();
    const expected = `${expectedHash.slice(0, 4)} · ${expectedHash.slice(4, 8)}`;

    const got = await shortSas(entryId, SAMPLE_FP.toUpperCase());
    assert.equal(got, expected);
    assert.match(got, /^[0-9A-F]{4} · [0-9A-F]{4}$/);
});

test('verifyPairingEntry verifies id and fingerprint in constant time and fails closed', async () => {
    const entry = { id: 'dev-42', displayName: 'Pixel 9' };
    const fpFn = () => SAMPLE_FP;
    const payload = { entryId: 'dev-42', fingerprint: SAMPLE_FP, deviceName: 'Pixel 9' };

    assert.equal(await verifyPairingEntry(payload, entry, fpFn), true);
    assert.equal(await verifyPairingEntry({ ...payload, fingerprint: SAMPLE_FP.toUpperCase() }, entry, fpFn), true);
    assert.equal(await verifyPairingEntry({ ...payload, entryId: 'dev-99' }, entry, fpFn), false);
    assert.equal(await verifyPairingEntry({ ...payload, fingerprint: 'ff'.repeat(32) }, entry, fpFn), false);
    assert.equal(await verifyPairingEntry(payload, entry, () => { throw new Error('boom'); }), false);
    assert.equal(await verifyPairingEntry(null, entry, fpFn), false);
    assert.equal(await verifyPairingEntry(payload, null, fpFn), false);
});

test('encodePubkeyFrames and createPubkeyAssembler round-trip out-of-order and verify SHA-512 digest', async () => {
    const frames = await encodePubkeyFrames(SAMPLE_PQ_KEY, 3);
    assert.equal(frames.length, 3);

    const expectedDigest = createHash('sha512')
        .update(`ragewarden:pub-qr:v1${SAMPLE_PQ_KEY}`)
        .digest('hex')
        .slice(0, 8);

    frames.forEach((f, i) => {
        assert.ok(f.startsWith(`rw-pub:${i + 1}/3:${expectedDigest}:`));
        const qr = qrMatrix(f);
        assert.ok(qr.version >= 15 && qr.version <= 25);
    });

    const asm = createPubkeyAssembler();
    assert.deepEqual(asm.push(frames[2]), { received: 1, total: 3, missing: [1, 2], complete: false });
    assert.deepEqual(asm.push(frames[0]), { received: 2, total: 3, missing: [2], complete: false });
    assert.deepEqual(asm.push(frames[0]), { received: 2, total: 3, missing: [2], complete: false });
    assert.deepEqual(asm.push(frames[1]), { received: 3, total: 3, missing: [], complete: true });

    const recovered = await asm.finish();
    assert.equal(recovered, SAMPLE_PQ_KEY);
});

test('pubkey framing enforces PQ-only greenfield keys and rejects corrupted or mixed frames', async () => {
    assert.equal(isValidPqPubkey(SAMPLE_PQ_KEY), true);
    assert.equal(isValidPqPubkey(LEGACY_X25519_KEY), false);
    await assert.rejects(() => encodePubkeyFrames(LEGACY_X25519_KEY), /PQ backup key required/);

    const framesA = await encodePubkeyFrames(SAMPLE_PQ_KEY, 3);
    const keyB = PQ_PUBKEY_PREFIX + 'l7aum6echk45nj3s0wdvt2fg8x9yrzpq'.repeat(80);
    const framesB = await encodePubkeyFrames(keyB, 3);

    const asmMix = createPubkeyAssembler();
    asmMix.push(framesA[0]);
    assert.throws(() => asmMix.push(framesB[1]), /another key/);

    const asmTamper = createPubkeyAssembler();
    asmTamper.push(framesA[0]);
    asmTamper.push(framesA[1].slice(0, -1) + (framesA[1].endsWith('a') ? 'b' : 'a'));
    asmTamper.push(framesA[2]);
    await assert.rejects(() => asmTamper.finish(), /checksum mismatch/);

    const asmIncomplete = createPubkeyAssembler();
    asmIncomplete.push(framesA[0]);
    await assert.rejects(() => asmIncomplete.finish(), /Missing frame/);
});
