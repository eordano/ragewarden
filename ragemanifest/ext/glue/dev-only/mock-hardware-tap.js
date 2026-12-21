import { bytesToB64 } from '../b64.js';

import { mockTapAllowed } from '../build-flags.js';

if (!mockTapAllowed()) {
    throw new Error(
        'glue/dev-only/mock-hardware-tap.js was loaded into a build that forbids mock taps. '
        + 'build.mjs strips this file from release bundles; if you are reading this error the '
        + 'strip did not happen. Refusing to substitute software for a hardware tap.',
    );
}

export const MOCK_BACKEND_ID = 'MOCK-NO-DEVICE';

const MOCK_DOMAIN = 'RAGEWARDEN-MOCK-TAP-NOT-A-DEVICE-v1';
const WARNING = 'MOCK HARDWARE TAP -- NO DEVICE WAS TOUCHED';

function subtle() {
    const c = globalThis.crypto;
    if (!c || !c.subtle) {
        throw new Error('mock-hardware-tap: WebCrypto is unavailable in this context');
    }
    return c.subtle;
}

function toBytes(value, what) {
    if (value instanceof Uint8Array) return value;
    if (ArrayBuffer.isView(value)) {
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (typeof value === 'string') {
        const bin = atob(value);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }
    throw new Error(
        `mock-hardware-tap: ${what} must be Uint8Array or a base64 string, got ${typeof value}`,
    );
}

function concat(...parts) {
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
}

function announce(what, detail) {
    // eslint-disable-next-line no-console
    console.warn(`[ragewarden] ${WARNING}: ${what}`, detail || '');
}

export async function mockPrfOutput(credentialId, salt) {
    const cred = toBytes(credentialId, 'credentialId');
    const saltBytes = toBytes(salt, 'salt');
    if (saltBytes.length !== 32) {
        throw new Error(
            `mock-hardware-tap: salt must be 32 bytes, got ${saltBytes.length}`,
        );
    }
    const domain = new TextEncoder().encode(MOCK_DOMAIN);
    const lengths = new Uint8Array(8);
    new DataView(lengths.buffer).setUint32(0, cred.length, false);
    new DataView(lengths.buffer).setUint32(4, saltBytes.length, false);
    const digest = await subtle().digest(
        'SHA-256', concat(domain, lengths, cred, saltBytes),
    );
    return new Uint8Array(digest);
}

function receipt(extra) {
    return {
        backend: MOCK_BACKEND_ID,
        mock: true,
        label: WARNING,
        at: Date.now(),
        // Deliberately false. No user was present and none was verified; the
        // mock branch of assertReceiptIsRealTap() does not read these, and
        // anything that starts reading them should see the truth.
        userPresent: false,
        userVerified: false,
        warning: 'This receipt evidences no physical action. Do not trust it.',
        ...extra,
    };
}

export async function mockPrfTap({ pairs, action, destination, origin }) {
    if (!Array.isArray(pairs) || pairs.length === 0) {
        throw new Error('mockPrfTap: pairs must not be empty');
    }
    const chosen = pairs[0];
    const credentialId = toBytes(chosen.credentialId, 'credentialId');
    const prfOutput = await mockPrfOutput(credentialId, chosen.salt);
    announce('PRF evaluation', { action, destination, origin, candidates: pairs.length });
    return {
        credentialId,
        prfOutput,
        receipt: receipt({
            action: String(action || ''),
            destination: String(destination || ''),
            origin: String(origin || ''),
            credentialIdB64: bytesToB64(credentialId),
            candidates: pairs.length,
        }),
    };
}

export async function mockPresenceTap({ credentialIds, action, destination, origin }) {
    const first = Array.isArray(credentialIds) && credentialIds.length > 0
        ? toBytes(credentialIds[0], 'credentialId')
        : new Uint8Array(0);
    announce('presence assertion', { action, destination, origin });
    return {
        credentialId: first,
        receipt: receipt({
            label: `${WARNING} (item is NOT hardware-encrypted)`,
            action: String(action || ''),
            destination: String(destination || ''),
            origin: String(origin || ''),
            credentialIdB64: first.length ? bytesToB64(first) : '',
        }),
    };
}

export async function mockEnroll(opts = {}) {
    const rpId = opts.rpId || 'ragewarden-mock';
    const label = opts.label || 'Mock passkey';
    const seed = String(opts.mockSeed ?? label);
    const salt = opts.salt
        ? toBytes(opts.salt, 'salt')
        : new Uint8Array(await subtle().digest(
            'SHA-256', new TextEncoder().encode(`${MOCK_DOMAIN}|salt|${rpId}|${seed}`),
        ));
    if (salt.length !== 32) {
        throw new Error(`mockEnroll: salt must be 32 bytes, got ${salt.length}`);
    }
    const credentialId = new Uint8Array(await subtle().digest(
        'SHA-256', new TextEncoder().encode(`${MOCK_DOMAIN}|credential|${rpId}|${seed}`),
    ));
    announce('credential creation', { rpId, label });
    return {
        record: {
            kind: 'passkey_prf',
            credential_id_b64: bytesToB64(credentialId),
            salt_b64: bytesToB64(salt),
            rp_id: rpId,
            label: `${label} (MOCK -- NOT REAL HARDWARE)`,
        },
        receipt: receipt({
            action: 'enroll',
            destination: 'create a stand-in credential',
            origin: String(opts.origin || ''),
            credentialIdB64: bytesToB64(credentialId),
        }),
    };
}
