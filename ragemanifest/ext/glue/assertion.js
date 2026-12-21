import { b64ToBytes, bytesToB64, bytesToB64Url } from './b64.js';

const PURPOSE_FIELDS = Object.freeze(['action', 'destination', 'cipherId', 'origin', 'nonce']);

export function canonicalPurpose(purpose) {
    const out = {};
    for (const k of PURPOSE_FIELDS) out[k] = String((purpose && purpose[k]) || '');
    return out;
}

export function newPurpose(fields) {
    const nonce = bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
    return canonicalPurpose({ ...fields, nonce });
}

export async function purposeChallenge(purpose) {
    const json = JSON.stringify(canonicalPurpose(purpose));
    return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(json)));
}

export function samePurpose(a, b, fields = ['action', 'destination', 'cipherId', 'origin']) {
    const ca = canonicalPurpose(a);
    const cb = canonicalPurpose(b);
    return fields.every(k => ca[k] === cb[k]);
}

export function ctEqualBytes(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
    const len = a.length > b.length ? a.length : b.length;
    let diff = a.length ^ b.length;
    for (let i = 0; i < len; i++) {
        const av = i < a.length ? a[i] : 0;
        const bv = i < b.length ? b[i] : 0;
        diff |= av ^ bv;
    }
    return diff === 0;
}

function isAllZero(bytes, start, end) {
    let acc = 0;
    for (let i = start; i < end; i++) acc |= bytes[i];
    return acc === 0;
}

function readDerLength(buf, offset, end) {
    if (offset >= end) throw new Error('ECDSA DER length is truncated');
    const first = buf[offset++];
    if ((first & 0x80) === 0) {
        if (offset + first > end) throw new Error('ECDSA DER length exceeds buffer');
        return { len: first, next: offset };
    }
    const numBytes = first & 0x7f;
    if (numBytes === 0) throw new Error('ECDSA DER indefinite length is forbidden');
    if (numBytes > 4) throw new Error('ECDSA DER length is too large');
    if (offset + numBytes > end) throw new Error('ECDSA DER length is truncated');
    if (buf[offset] === 0x00) throw new Error('ECDSA DER length is not minimal');
    let len = 0;
    for (let j = 0; j < numBytes; j++) {
        len = (len * 256) + buf[offset++];
    }
    if (len < 128) throw new Error('ECDSA DER length is not minimal');
    if (offset + len > end) throw new Error('ECDSA DER length exceeds buffer');
    return { len, next: offset };
}

function derToRawEcdsa(der) {
    if (!(der instanceof Uint8Array) || der.length === 0) {
        throw new Error('ECDSA signature is empty');
    }
    if (der.length === 64) {
        if (isAllZero(der, 0, 32) || isAllZero(der, 32, 64)) {
            throw new Error('ECDSA signature component is zero');
        }
        return der;
    }
    let i = 0;
    if (der[i++] !== 0x30) throw new Error('ECDSA signature is not a DER sequence');
    const seq = readDerLength(der, i, der.length);
    i = seq.next;
    const seqEnd = i + seq.len;
    if (seqEnd !== der.length) {
        throw new Error('ECDSA DER signature has trailing bytes');
    }
    const readInt = () => {
        if (i >= seqEnd) throw new Error('ECDSA DER signature is truncated');
        if (der[i++] !== 0x02) throw new Error('ECDSA signature component is not an INTEGER');
        const intLen = readDerLength(der, i, seqEnd);
        i = intLen.next;
        const len = intLen.len;
        if (len === 0) throw new Error('ECDSA signature INTEGER is empty');
        let v = der.subarray(i, i + len);
        i += len;
        if ((v[0] & 0x80) !== 0) {
            throw new Error('ECDSA signature INTEGER is negative');
        }
        if (v[0] === 0x00) {
            if (v.length === 1) throw new Error('ECDSA signature component is zero');
            if ((v[1] & 0x80) === 0) {
                throw new Error('ECDSA signature INTEGER has unnecessary leading zero');
            }
            v = v.subarray(1);
        }
        if (v.length > 32) throw new Error('ECDSA signature component longer than 32 bytes');
        const padded = new Uint8Array(32);
        padded.set(v, 32 - v.length);
        if (isAllZero(padded, 0, 32)) throw new Error('ECDSA signature component is zero');
        return padded;
    };
    const r = readInt();
    const s = readInt();
    if (i !== seqEnd) {
        throw new Error('ECDSA DER signature has trailing bytes');
    }
    const out = new Uint8Array(64);
    out.set(r, 0);
    out.set(s, 32);
    return out;
}

async function importVerifyKey(spki, alg) {
    if (alg === -7) {
        return {
            key: await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']),
            params: { name: 'ECDSA', hash: 'SHA-256' },
            raw: true,
        };
    }
    if (alg === -257) {
        return {
            key: await crypto.subtle.importKey('spki', spki, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']),
            params: { name: 'RSASSA-PKCS1-v1_5' },
            raw: false,
        };
    }
    if (alg === -8) {
        return {
            key: await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']),
            params: { name: 'Ed25519' },
            raw: false,
        };
    }
    throw new Error(`unsupported credential algorithm ${alg}`);
}

export function parseClientData(clientDataJSON) {
    const text = new TextDecoder().decode(clientDataJSON);
    const data = JSON.parse(text);
    if (!data || typeof data !== 'object') throw new Error('clientDataJSON is not an object');
    return data;
}

export async function checkClientData(clientDataJSON, purpose, type = 'webauthn.get') {
    const data = parseClientData(clientDataJSON);
    if (data.type !== type) {
        throw new Error(`assertion clientData.type is ${JSON.stringify(data.type)}, expected ${type}`);
    }
    const expected = bytesToB64Url(await purposeChallenge(purpose));
    const enc = new TextEncoder();
    const gotBytes = typeof data.challenge === 'string' ? enc.encode(data.challenge) : null;
    if (!gotBytes || !ctEqualBytes(gotBytes, enc.encode(expected))) {
        throw new Error('assertion challenge does not match the action it was requested for');
    }
    return data;
}

export async function verifyAssertionSignature({
    publicKeySpki, alg, authenticatorData, clientDataJSON, signature,
}) {
    const spki = publicKeySpki instanceof Uint8Array ? publicKeySpki : b64ToBytes(publicKeySpki);
    const ad = authenticatorData instanceof Uint8Array ? authenticatorData : b64ToBytes(authenticatorData);
    const cd = clientDataJSON instanceof Uint8Array ? clientDataJSON : b64ToBytes(clientDataJSON);
    let sig = signature instanceof Uint8Array ? signature : b64ToBytes(signature);
    const { key, params, raw } = await importVerifyKey(spki, Number(alg));
    if (raw) sig = derToRawEcdsa(sig);
    const cdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', cd));
    const signed = new Uint8Array(ad.length + cdHash.length);
    signed.set(ad, 0);
    signed.set(cdHash, ad.length);
    return crypto.subtle.verify(params, key, sig, signed);
}

export function authenticatorFlags(authenticatorData) {
    const bytes = authenticatorData instanceof Uint8Array
        ? authenticatorData
        : new Uint8Array(authenticatorData || []);
    if (bytes.length < 33) return { userPresent: false, userVerified: false, known: false };
    const f = bytes[32];
    return { userPresent: (f & 0x01) !== 0, userVerified: (f & 0x04) !== 0, known: true };
}

export const __testing = { derToRawEcdsa, ctEqualBytes };
