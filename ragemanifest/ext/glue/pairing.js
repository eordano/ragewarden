
import { ctEqualBytes } from './assertion.js';
import { b64ToBytes, bytesToB64Url } from './b64.js';

export const PAIR_SCHEME = 'rw-pair://v1';
export const PQ_PUBKEY_PREFIX = 'age1mlkem1024x255191';
export const PAIR_NONCE_LEN = 32;
export const PAIR_NONCE_B64_LEN = 43;
export const PAIR_ACK_MAC_LEN = 64;
export const PAIR_ACK_MAC_B64_LEN = 86;
export const PAIR_SESSION_TTL_MS = 300_000;

const MAX_PAIR_ID_LEN = 256;
const MAX_PAIR_NAME_LEN = 256;

const SAS_DOMAIN = 'ragewarden:pair-sas:v1';
const PAIR_ACK_DOMAIN = 'ragewarden:pair-ack:v1';
const PUB_QR_DOMAIN = 'ragewarden:pub-qr:v1';
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const B64URL_NONCE_RE = /^[A-Za-z0-9_-]{43}$/;
const B64URL_MAC_RE = /^[A-Za-z0-9_-]{86}$/;
const BECH32_BODY_RE = /^[a-z0-9]+$/;
const PUB_FRAME_RE = /^rw-pub:(\d+)\/(\d+):([0-9a-fA-F]{8}):([a-z0-9]+)$/;

const enc = new TextEncoder();
const decFatal = new TextDecoder('utf-8', { fatal: true });

async function sha512Bytes(text) {
    return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-512', enc.encode(text)));
}

function bytesToHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
    return out;
}

function ctEqualStrings(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    return ctEqualBytes(enc.encode(a), enc.encode(b));
}

function normalizeFingerprint(fp) {
    const clean = String(fp || '').trim().toLowerCase();
    if (!HEX_64_RE.test(clean)) {
        throw new Error('Invalid pairing fingerprint');
    }
    return clean;
}

function pctEncode(str) {
    const bytes = enc.encode(String(str));
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i];
        const unreserved = (b >= 0x41 && b <= 0x5a)
            || (b >= 0x61 && b <= 0x7a)
            || (b >= 0x30 && b <= 0x39)
            || b === 0x2d || b === 0x5f || b === 0x2e || b === 0x7e;
        out += unreserved ? String.fromCharCode(b) : `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    }
    return out;
}

function hexNibble(code) {
    if (code >= 0x30 && code <= 0x39) return code - 0x30;
    if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
    if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
    return -1;
}

function pctDecode(str) {
    const bytes = [];
    for (let i = 0; i < str.length; i++) {
        const ch = str.charCodeAt(i);
        if (ch === 0x25) {
            if (i + 2 >= str.length) {
                throw new Error('Invalid pairing code: truncated percent-encoding');
            }
            const hi = hexNibble(str.charCodeAt(i + 1));
            const lo = hexNibble(str.charCodeAt(i + 2));
            if (hi < 0 || lo < 0) {
                throw new Error('Invalid pairing code: invalid percent-encoding');
            }
            bytes.push((hi << 4) | lo);
            i += 2;
        } else if (ch < 0x80) {
            bytes.push(ch);
        } else if (ch >= 0xd800 && ch <= 0xdbff) {
            const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
            if (next < 0xdc00 || next > 0xdfff) {
                throw new Error('Invalid pairing code: invalid UTF-8');
            }
            for (const b of enc.encode(str.slice(i, i + 2))) bytes.push(b);
            i += 1;
        } else if (ch >= 0xdc00 && ch <= 0xdfff) {
            throw new Error('Invalid pairing code: invalid UTF-8');
        } else {
            for (const b of enc.encode(str[i])) bytes.push(b);
        }
    }
    try {
        return decFatal.decode(new Uint8Array(bytes));
    } catch {
        throw new Error('Invalid pairing code: invalid UTF-8');
    }
}

export function generatePairingNonce() {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(PAIR_NONCE_LEN));
    try {
        return bytesToB64Url(bytes);
    } finally {
        bytes.fill(0);
    }
}

export function decodePairingNonce(s) {
    if (typeof s !== 'string' || !B64URL_NONCE_RE.test(s)) {
        throw new Error('Invalid pairing nonce');
    }
    const bytes = b64ToBytes(s);
    if (bytes.length !== PAIR_NONCE_LEN) {
        bytes.fill(0);
        throw new Error('Invalid pairing nonce');
    }
    if (!ctEqualStrings(bytesToB64Url(bytes), s)) {
        bytes.fill(0);
        throw new Error('Invalid pairing nonce');
    }
    return bytes;
}

function resolveNonceBytes(nonce) {
    if (nonce instanceof Uint8Array) {
        if (nonce.length !== PAIR_NONCE_LEN) {
            throw new Error('Invalid pairing nonce');
        }
        return new Uint8Array(nonce);
    }
    return decodePairingNonce(nonce);
}

export function isValidPqPubkey(key) {
    const clean = String(key || '').trim();
    return clean.startsWith(PQ_PUBKEY_PREFIX)
        && clean.length > PQ_PUBKEY_PREFIX.length + 32
        && BECH32_BODY_RE.test(clean);
}

export function encodePairingUri({ entryId, fingerprint, deviceName = '', nonce = null }) {
    const id = String(entryId ?? '').trim();
    const idBytes = enc.encode(id);
    if (idBytes.length === 0 || idBytes.length > MAX_PAIR_ID_LEN) {
        throw new Error(idBytes.length === 0 ? 'Missing device ID' : 'Invalid device ID length');
    }
    const fp = normalizeFingerprint(fingerprint);
    const name = String(deviceName ?? '').trim();
    if (enc.encode(name).length > MAX_PAIR_NAME_LEN) {
        throw new Error('Device name exceeds 256 bytes');
    }
    let uri = `${PAIR_SCHEME}?id=${pctEncode(id)}&fp=${fp}&name=${pctEncode(name)}`;
    if (nonce !== null && nonce !== undefined && nonce !== '') {
        let nonceStr;
        if (nonce instanceof Uint8Array) {
            if (nonce.length !== PAIR_NONCE_LEN) throw new Error('Invalid pairing nonce');
            nonceStr = bytesToB64Url(nonce);
        } else {
            const tmp = decodePairingNonce(nonce);
            tmp.fill(0);
            nonceStr = nonce;
        }
        uri += `&n=${nonceStr}`;
    }
    return uri;
}

export function parsePairingUri(input) {
    const raw = String(input || '').trim();
    if (raw.includes('#')) {
        throw new Error('Invalid pairing code: fragment not allowed');
    }
    if (!raw.startsWith(`${PAIR_SCHEME}?`)) {
        throw new Error('Invalid pairing code');
    }
    const qs = raw.slice(PAIR_SCHEME.length + 1);
    if (!qs) {
        throw new Error('Invalid pairing code: empty query');
    }

    let entryId = null;
    let fpRaw = null;
    let deviceName = null;
    let nonce = null;

    for (const pair of qs.split('&')) {
        const eq = pair.indexOf('=');
        if (eq < 0) {
            throw new Error('Invalid pairing code: malformed query parameter');
        }
        const k = pair.slice(0, eq);
        const v = pair.slice(eq + 1);
        switch (k) {
            case 'id':
                if (entryId !== null) throw new Error('Invalid pairing code: duplicate id');
                entryId = pctDecode(v);
                break;
            case 'fp':
                if (fpRaw !== null) throw new Error('Invalid pairing code: duplicate fp');
                fpRaw = v;
                break;
            case 'name':
                if (deviceName !== null) throw new Error('Invalid pairing code: duplicate name');
                deviceName = pctDecode(v);
                break;
            case 'n': {
                if (nonce !== null) throw new Error('Invalid pairing code: duplicate n');
                const decoded = decodePairingNonce(v);
                decoded.fill(0);
                nonce = v;
                break;
            }
            default:
                throw new Error(`Invalid pairing code: unknown parameter ${k}`);
        }
    }

    if (entryId === null || entryId.length === 0) {
        throw new Error('Missing device ID');
    }
    if (enc.encode(entryId).length > MAX_PAIR_ID_LEN) {
        throw new Error('Invalid pairing code: id exceeds 256 bytes');
    }
    if (fpRaw === null || !HEX_64_RE.test(fpRaw)) {
        throw new Error('Invalid pairing fingerprint');
    }
    const fingerprint = fpRaw.toLowerCase();
    if (deviceName === null) {
        throw new Error('Invalid pairing code: missing name');
    }
    if (enc.encode(deviceName).length > MAX_PAIR_NAME_LEN) {
        throw new Error('Invalid pairing code: name exceeds 256 bytes');
    }
    return { entryId, fingerprint, deviceName, nonce };
}

export function stripPairingNonce(uri) {
    const parsed = parsePairingUri(uri);
    return encodePairingUri({
        entryId: parsed.entryId,
        fingerprint: parsed.fingerprint,
        deviceName: parsed.deviceName,
    });
}

export function encodePairAckTranscript({ targetId, targetFp, scannerId, scannerFp, createdAt }) {
    if (typeof targetId !== 'string') throw new Error('Invalid targetId');
    const targetIdBytes = enc.encode(targetId);
    if (targetIdBytes.length === 0 || targetIdBytes.length > MAX_PAIR_ID_LEN) {
        throw new Error('Invalid targetId length');
    }
    if (typeof scannerId !== 'string') throw new Error('Invalid scannerId');
    const scannerIdBytes = enc.encode(scannerId);
    if (scannerIdBytes.length === 0 || scannerIdBytes.length > MAX_PAIR_ID_LEN) {
        throw new Error('Invalid scannerId length');
    }
    const tfp = normalizeFingerprint(targetFp);
    const sfp = normalizeFingerprint(scannerFp);
    if (typeof createdAt !== 'number' || !Number.isInteger(createdAt)
        || createdAt < 0 || createdAt > Number.MAX_SAFE_INTEGER) {
        throw new Error('Invalid createdAt');
    }

    const parts = [
        enc.encode(PAIR_ACK_DOMAIN),
        targetIdBytes,
        enc.encode(tfp),
        scannerIdBytes,
        enc.encode(sfp),
    ];
    const totalLen = parts.reduce((sum, p) => sum + 4 + p.length, 0) + 8;
    const out = new Uint8Array(totalLen);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    let offset = 0;
    for (const part of parts) {
        view.setUint32(offset, part.length, false);
        offset += 4;
        out.set(part, offset);
        offset += part.length;
    }
    view.setBigUint64(offset, BigInt(createdAt), false);
    return out;
}

export async function signPairingAck({
    targetId,
    targetFp,
    scannerId,
    scannerFp,
    createdAt = Date.now(),
    nonce,
}) {
    const tfp = normalizeFingerprint(targetFp);
    const sfp = normalizeFingerprint(scannerFp);
    if (targetId === scannerId || ctEqualStrings(tfp, sfp)) {
        throw new Error('Refusing to sign self-reflection pairing ack');
    }
    const transcript = encodePairAckTranscript({
        targetId,
        targetFp: tfp,
        scannerId,
        scannerFp: sfp,
        createdAt,
    });
    const keyBytes = resolveNonceBytes(nonce);
    try {
        const key = await globalThis.crypto.subtle.importKey(
            'raw',
            keyBytes,
            { name: 'HMAC', hash: 'SHA-512' },
            false,
            ['sign'],
        );
        const tag = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, transcript));
        return {
            targetId,
            targetFp: tfp,
            scannerId,
            scannerFp: sfp,
            createdAt,
            mac: bytesToB64Url(tag),
        };
    } finally {
        keyBytes.fill(0);
    }
}

export async function verifyPairingAck(ack, { expectedTargetId, expectedTargetFp, nonce }) {
    if (!ack || typeof ack !== 'object') return false;
    if (typeof ack.targetId !== 'string' || typeof ack.targetFp !== 'string'
        || typeof ack.scannerId !== 'string' || typeof ack.scannerFp !== 'string'
        || typeof ack.mac !== 'string') {
        return false;
    }
    if (typeof ack.createdAt !== 'number' || !Number.isInteger(ack.createdAt)
        || ack.createdAt < 0 || ack.createdAt > Number.MAX_SAFE_INTEGER) {
        return false;
    }
    if (typeof expectedTargetId !== 'string' || typeof expectedTargetFp !== 'string') {
        return false;
    }
    let expectedTfp;
    let ackTfp;
    let ackSfp;
    try {
        expectedTfp = normalizeFingerprint(expectedTargetFp);
        ackTfp = normalizeFingerprint(ack.targetFp);
        ackSfp = normalizeFingerprint(ack.scannerFp);
    } catch {
        return false;
    }
    if (!ctEqualStrings(ack.targetId, expectedTargetId) || !ctEqualStrings(ackTfp, expectedTfp)) {
        return false;
    }
    if (ack.scannerId === expectedTargetId || ctEqualStrings(ackSfp, expectedTfp)) {
        return false;
    }
    if (!B64URL_MAC_RE.test(ack.mac)) {
        return false;
    }
    let macBytes;
    try {
        macBytes = b64ToBytes(ack.mac);
    } catch {
        return false;
    }
    if (macBytes.length !== PAIR_ACK_MAC_LEN) {
        return false;
    }
    let transcript;
    let keyBytes;
    try {
        transcript = encodePairAckTranscript({
            targetId: ack.targetId,
            targetFp: ackTfp,
            scannerId: ack.scannerId,
            scannerFp: ackSfp,
            createdAt: ack.createdAt,
        });
        keyBytes = resolveNonceBytes(nonce);
    } catch {
        return false;
    }
    try {
        const key = await globalThis.crypto.subtle.importKey(
            'raw',
            keyBytes,
            { name: 'HMAC', hash: 'SHA-512' },
            false,
            ['sign'],
        );
        const expectedTag = new Uint8Array(
            await globalThis.crypto.subtle.sign('HMAC', key, transcript),
        );
        const expectedB64 = bytesToB64Url(expectedTag);
        return ctEqualBytes(macBytes, expectedTag) && ctEqualStrings(ack.mac, expectedB64);
    } catch {
        return false;
    } finally {
        keyBytes.fill(0);
    }
}

export async function shortSas(entryId, fingerprint) {
    const id = String(entryId || '').trim();
    const fp = normalizeFingerprint(fingerprint);
    if (!id) throw new Error('Missing device ID');
    const digest = await sha512Bytes(`${SAS_DOMAIN}${id}:${fp}`);
    const hex = bytesToHex(digest.subarray(0, 4)).toUpperCase();
    return `${hex.slice(0, 4)} · ${hex.slice(4, 8)}`;
}

export async function verifyPairingEntry(payload, registryEntry, fingerprintFn) {
    if (!payload || !registryEntry || typeof registryEntry !== 'object') return false;
    if (typeof payload.entryId !== 'string' || typeof payload.fingerprint !== 'string') return false;
    if (typeof registryEntry.id !== 'string' || !registryEntry.id) return false;
    if (!ctEqualStrings(payload.entryId, registryEntry.id)) return false;

    let expectedFp;
    try {
        expectedFp = typeof fingerprintFn === 'function'
            ? await fingerprintFn(registryEntry)
            : registryEntry.fingerprint;
    } catch {
        return false;
    }
    if (typeof expectedFp !== 'string' || !expectedFp) return false;
    return ctEqualStrings(payload.fingerprint.trim().toLowerCase(), expectedFp.trim().toLowerCase());
}

async function pubkeyDigest8(armoredPubkey) {
    const digest = await sha512Bytes(`${PUB_QR_DOMAIN}${armoredPubkey}`);
    return bytesToHex(digest.subarray(0, 4)).toLowerCase();
}

export async function encodePubkeyFrames(armoredPubkey, frameCount = 3) {
    const clean = String(armoredPubkey || '').trim();
    if (!isValidPqPubkey(clean)) {
        throw new Error('PQ backup key required');
    }
    const total = Number(frameCount);
    if (!Number.isInteger(total) || total < 1 || total > 9) {
        throw new Error('Frame count must be 1–9');
    }
    const digest8 = await pubkeyDigest8(clean);
    const chunkLen = Math.ceil(clean.length / total);
    const frames = [];
    for (let i = 0; i < total; i++) {
        const chunk = clean.slice(i * chunkLen, (i + 1) * chunkLen);
        frames.push(`rw-pub:${i + 1}/${total}:${digest8}:${chunk}`);
    }
    return frames;
}

export function parsePubkeyFrame(frame) {
    const raw = String(frame || '').trim();
    const m = PUB_FRAME_RE.exec(raw);
    if (!m) throw new Error('Invalid backup key frame');
    const index = Number(m[1]);
    const total = Number(m[2]);
    const digest8 = m[3].toLowerCase();
    const chunk = m[4];
    if (total < 1 || total > 9 || index < 1 || index > total) {
        throw new Error('Invalid backup key frame index');
    }
    return { index, total, digest8, chunk };
}

export function createPubkeyAssembler() {
    let expectedTotal = null;
    let expectedDigest = null;
    const parts = new Map();

    function progress() {
        const total = expectedTotal || 0;
        const missing = [];
        for (let i = 1; i <= total; i++) {
            if (!parts.has(i)) missing.push(i);
        }
        return {
            received: parts.size,
            total,
            missing,
            complete: total > 0 && parts.size === total,
        };
    }

    function push(frame) {
        const parsed = parsePubkeyFrame(frame);
        if (expectedTotal === null) {
            expectedTotal = parsed.total;
            expectedDigest = parsed.digest8;
        } else if (parsed.total !== expectedTotal || !ctEqualStrings(parsed.digest8, expectedDigest)) {
            throw new Error('Frame belongs to another key');
        }
        parts.set(parsed.index, parsed.chunk);
        return progress();
    }

    async function finish() {
        const p = progress();
        if (!p.complete) {
            throw new Error(`Missing frame ${p.missing.join(', ') || '1'}`);
        }
        let combined = '';
        for (let i = 1; i <= expectedTotal; i++) combined += parts.get(i);
        if (!isValidPqPubkey(combined)) {
            throw new Error('PQ backup key required');
        }
        const actualDigest = await pubkeyDigest8(combined);
        if (!ctEqualStrings(actualDigest, expectedDigest)) {
            throw new Error('Backup key checksum mismatch');
        }
        return combined;
    }

    return { push, progress, finish };
}
