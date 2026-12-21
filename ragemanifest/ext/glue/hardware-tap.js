import { BUILD_FLAGS, mockTapAllowed } from './build-flags.js';
import { passkeyEnroll, passkeyUnlockMulti, passkeyPresenceAssert } from './passkey.js';
import { loadAllPasskeyRecipients } from './passkey-store.js';
import { newPurpose } from './assertion.js';
import { b64ToBytes, bytesToB64 } from './b64.js';
import { RELAY_ORIGIN, sameCredentialId, verifyRelayAssertion } from './prf-relay.js';
import {
    BACKEND_MOCK, BACKEND_NATIVE_HOST, BACKEND_WEBAUTHN_PRF, NATIVE_HOST_TAP_BACKENDS,
    checkReceiptShape, publicKeysFromRecords, verifyReceipt,
} from './receipt-check.js';

export { mockTapAllowed, BACKEND_MOCK, BACKEND_NATIVE_HOST, BACKEND_WEBAUTHN_PRF, NATIVE_HOST_TAP_BACKENDS };

export class NoHardwareError extends Error {
    constructor(message, detail = {}) {
        super(message);
        this.name = 'NoHardwareError';
        this.code = 'no_hardware';
        this.detail = detail;
    }
}

export class TapDeclinedError extends Error {
    constructor(message) {
        super(message);
        this.name = 'TapDeclinedError';
        this.code = 'tap_declined';
    }
}

export function isUserDecline(err) {
    const name = (err && err.name) || '';
    return name === 'NotAllowedError' || name === 'AbortError'
        || (err && err.code === 'tap_declined');
}

export function webauthnAvailable() {
    return typeof navigator !== 'undefined'
        && !!navigator.credentials
        && typeof navigator.credentials.get === 'function';
}

export function selectedBackend() {
    if (mockTapAllowed() && (BUILD_FLAGS.forceMockTap === true || !webauthnAvailable())) {
        return BACKEND_MOCK;
    }
    return BACKEND_WEBAUTHN_PRF;
}

export function backendIsMock() {
    return selectedBackend() === BACKEND_MOCK;
}

export function backendLabel() {
    return backendIsMock()
        ? 'MOCK HARDWARE TAP -- NO DEVICE WAS TOUCHED (development build)'
        : 'Security key / passkey (WebAuthn PRF)';
}

async function loadMockBackend() {
    if (!mockTapAllowed()) {
        throw new Error(
            'hardware-tap: mock backend requested but this build does not allow it. '
            + 'This is a release build; there is no software substitute for a hardware tap.',
        );
    }
    let mod;
    try {
        mod = await import('./dev-only/mock-hardware-tap.js');
    } catch (e) {
        throw new Error(
            'hardware-tap: mock backend is enabled by build flags but '
            + 'glue/dev-only/mock-hardware-tap.js is not present in this bundle '
            + `(${(e && e.message) || e}). Refusing to continue -- a missing mock must `
            + 'never silently degrade into "no ceremony".',
        );
    }
    return mod;
}

function sealReceipt(receipt, expectMock) {
    if (!receipt || typeof receipt !== 'object') {
        throw new Error('hardware-tap: backend returned no receipt');
    }
    if (expectMock && receipt.mock !== true) {
        throw new Error('hardware-tap: mock backend returned a receipt not marked mock:true');
    }
    if (!expectMock && receipt.mock === true) {
        throw new Error('hardware-tap: real backend returned a receipt marked mock:true');
    }
    if (!expectMock && receipt.userPresent !== true) {
        throw new Error('hardware-tap: real backend produced no user-presence evidence');
    }
    // UV travels with UP, never behind it. The WebAuthn ceremonies request
    // userVerification:'required', so a receipt with UP set and UV clear is
    // either an authenticator that ignored the request or a caller that built
    // the receipt from flags it never checked -- both mean the tap proved a
    // touch and nothing about who touched it. The mock is exempt because its
    // receipts are honestly false on both counts (see mock-hardware-tap.js
    // receipt()) and are gated by `mock: true` instead.
    //
    // The native host inherits this rule unchanged and unexempted: a rageterm
    // unwrap that reports `touched: true, verified: false` -- a PIV slot with
    // touch policy but no PIN, say -- is refused here. That is a deliberate
    // narrowing of what the bridge can carry, not an oversight; loosening it
    // means deciding that "someone touched the key on that desk" authorises a
    // reveal, which is a different policy than this file has ever enforced.
    if (!expectMock && receipt.userVerified !== true) {
        throw new Error('hardware-tap: real backend produced no user-verification evidence');
    }
    return Object.freeze({ ...receipt });
}

async function knownPublicKeys() {
    try {
        return publicKeysFromRecords(await loadAllPasskeyRecipients());
    } catch {
        return {};
    }
}

function mergePublicKeys(base, extra) {
    const out = Object.create(null);
    for (const src of [extra, base]) {
        if (!src || typeof src !== 'object') continue;
        for (const k of Object.keys(src)) {
            if (Object.prototype.hasOwnProperty.call(src, k)) {
                out[k] = src[k];
            }
        }
    }
    return out;
}

async function sealVerified(receipt, extraPublicKeys = null) {
    const publicKeys = mergePublicKeys(await knownPublicKeys(), extraPublicKeys);
    const { signatureVerified } = await verifyReceipt(receipt, {
        allowMock: false, publicKeys,
    });
    return sealReceipt({ ...receipt, signatureVerified }, false);
}

export async function performPrfTap({ pairs, rpId, action, destination, origin, cipherId, extraPublicKeys = null }) {
    if (!Array.isArray(pairs) || pairs.length === 0) {
        throw new NoHardwareError(
            'performPrfTap: this blob carries no webauthn-prf recipient stanza, '
            + 'so no hardware tap can open it',
        );
    }
    const purpose = newPurpose({ action, destination, cipherId, origin });
    const backend = selectedBackend();
    if (backend === BACKEND_MOCK) {
        const mod = await loadMockBackend();
        const r = await mod.mockPrfTap({ pairs, action, destination, origin });
        return {
            credentialId: r.credentialId,
            prfOutput: r.prfOutput,
            receipt: sealReceipt({ ...r.receipt, purpose }, true),
        };
    }
    if (!webauthnAvailable()) {
        throw new NoHardwareError(
            'WebAuthn is unavailable in this context. A hardware tap cannot be performed '
            + 'from a service worker or a page script -- it must run in an extension page.',
        );
    }
    const r = await passkeyUnlockMulti({ pairs, rpId, purpose });
    return {
        credentialId: r.credentialId,
        prfOutput: r.prfOutput,
        receipt: await sealVerified({
            backend: BACKEND_WEBAUTHN_PRF,
            mock: false,
            label: 'WebAuthn PRF assertion',
            at: Date.now(),
            action: String(action || ''),
            destination: String(destination || ''),
            origin: String(origin || ''),
            credentialIdB64: bytesToB64(r.credentialId),
            userPresent: !!(r.flags && r.flags.userPresent),
            userVerified: !!(r.flags && r.flags.userVerified),
            ...r.evidence,
        }, extraPublicKeys),
    };
}

function askWorker(message) {
    const c = globalThis.chrome;
    if (!c || !c.runtime || typeof c.runtime.sendMessage !== 'function') {
        return Promise.reject(new NoHardwareError('the passkey relay needs the extension worker'));
    }
    return new Promise((resolve, reject) => {
        c.runtime.sendMessage(message, (r) => {
            const err = c.runtime.lastError;
            if (err) reject(new Error(err.message || 'worker port error'));
            else resolve(r);
        });
    });
}

export async function performRelayPrfTap({ pairs, credentials, action, destination, origin, cipherId }) {
    const asked = [];
    for (const p of pairs || []) {
        const id = bytesToB64(p.credentialId);
        const c = (credentials || []).find(x => sameCredentialId(x.credentialIdB64, id));
        if (c) asked.push({ ...c, credentialIdB64: id, saltB64: bytesToB64(p.salt) });
    }
    if (asked.length === 0) {
        throw new NoHardwareError('this item names no phone passkey with a published key');
    }
    const purpose = newPurpose({ action, destination, cipherId, origin });
    const resp = await askWorker({
        kind: 'relay.prf', purpose, credentials: asked,
        action: String(action || ''), destination: String(destination || ''),
    });
    if (!resp || !resp.ok) throw new Error((resp && resp.error) || 'the passkey relay failed');
    const assertion = resp.assertion || {};
    const checked = await verifyRelayAssertion({
        result: { ...assertion, prfFirst: resp.prfOutputB64 }, purpose, credentials: asked,
    });
    const used = asked.find(c => sameCredentialId(c.credentialIdB64, checked.credentialIdB64));
    const receipt = {
        backend: BACKEND_WEBAUTHN_PRF,
        mock: false,
        label: 'WebAuthn PRF assertion through the passkey relay',
        relay: RELAY_ORIGIN,
        at: Date.now(),
        action: String(action || ''),
        destination: String(destination || ''),
        origin: String(origin || ''),
        credentialIdB64: used.credentialIdB64,
        userPresent: checked.flags.userPresent,
        userVerified: checked.flags.userVerified,
        purpose,
        clientDataJSON: assertion.clientDataJSON,
        authenticatorData: assertion.authenticatorData,
        signature: assertion.signature,
    };
    const { signatureVerified } = await verifyReceipt(receipt, {
        allowMock: false,
        publicKeys: { [used.credentialIdB64]: { spkiB64: used.spkiB64, alg: used.alg } },
    });
    if (!signatureVerified) throw new Error('the relayed assertion could not be verified -- refusing');
    return {
        credentialId: b64ToBytes(used.credentialIdB64),
        prfOutput: checked.prfOutput,
        receipt: sealReceipt({ ...receipt, signatureVerified }, false),
    };
}

export async function performPresenceTap({ credentialIds, rpId, action, destination, origin, cipherId }) {
    if (!Array.isArray(credentialIds) || credentialIds.length === 0) {
        throw new NoHardwareError(
            'performPresenceTap: no passkey is enrolled in this browser profile, so there is '
            + 'no hardware to tap. Enrol a passkey (or use paper recovery) before releasing '
            + 'any secret.',
        );
    }
    const purpose = newPurpose({ action, destination, cipherId, origin });
    const backend = selectedBackend();
    if (backend === BACKEND_MOCK) {
        const mod = await loadMockBackend();
        const r = await mod.mockPresenceTap({ credentialIds, action, destination, origin });
        return { receipt: sealReceipt({ ...r.receipt, purpose }, true) };
    }
    if (!webauthnAvailable()) {
        throw new NoHardwareError(
            'WebAuthn is unavailable in this context. A hardware tap cannot be performed '
            + 'from a service worker or a page script -- it must run in an extension page.',
        );
    }
    const r = await passkeyPresenceAssert({ credentialIds, rpId, purpose });
    return {
        receipt: await sealVerified({
            backend: BACKEND_WEBAUTHN_PRF,
            mock: false,
            label: 'WebAuthn presence assertion (item is NOT hardware-encrypted)',
            at: Date.now(),
            action: String(action || ''),
            destination: String(destination || ''),
            origin: String(origin || ''),
            credentialIdB64: bytesToB64(r.credentialId),
            userPresent: !!(r.flags && r.flags.userPresent),
            userVerified: !!(r.flags && r.flags.userVerified),
            ...r.evidence,
        }),
    };
}

export class NativeTapRefusedError extends Error {
    constructor(message) {
        super(`hardware-tap: ${message}`);
        this.name = 'NativeTapRefusedError';
        this.code = 'native_tap_refused';
    }
}

export function performNativeHostTap({
    tap, attested = false, host = '', action = '', destination = '', origin = '', cipherId = '',
} = {}) {
    if (!tap || typeof tap !== 'object') {
        throw new NativeTapRefusedError(
            'the native host replied without a `tap` block, so nothing in the reply '
            + 'distinguishes a touched device from a key read off disk (rageterm serves '
            + 'exactly that shape under RAGEWARDEN_NATIVE_HOST_ALLOW_SOFTWARE=1)',
        );
    }
    const tapBackend = typeof tap.backend === 'string' ? tap.backend : '';
    if (!NATIVE_HOST_TAP_BACKENDS.includes(tapBackend)) {
        throw new NativeTapRefusedError(
            `the native host named tap.backend=${JSON.stringify(tap.backend)}, which is not `
            + `one of ${NATIVE_HOST_TAP_BACKENDS.join(', ')} -- refusing a ceremony this side `
            + 'cannot name',
        );
    }
    if (typeof tap.touched !== 'boolean' || typeof tap.verified !== 'boolean') {
        throw new NativeTapRefusedError(
            'tap.touched and tap.verified must be booleans; a missing or non-boolean flag '
            + 'is a malformed attestation, and this side does not guess in the direction '
            + 'that releases a secret',
        );
    }
    return sealReceipt({
        backend: BACKEND_NATIVE_HOST,
        mock: false,
        label: `rageterm native host (${tapBackend})`,
        at: Date.now(),
        action: String(action || ''),
        destination: String(destination || ''),
        origin: String(origin || ''),
        host: String(host || ''),
        tapBackend,
        device: String(tap.device || ''),
        slot: String(tap.slot || ''),
        hostAt: Number.isFinite(tap.at) ? tap.at : 0,
        attested: attested === true,
        purpose: newPurpose({ action, destination, cipherId, origin }),
        userPresent: tap.touched === true,
        userVerified: tap.verified === true,
    }, false);
}

export async function performPrfEnroll(opts = {}) {
    const backend = selectedBackend();
    if (backend === BACKEND_MOCK) {
        const mod = await loadMockBackend();
        if (typeof mod.mockEnroll !== 'function') {
            throw new Error(
                'hardware-tap: the mock backend in this bundle predates mockEnroll(); '
                + 'rebuild the extension. Refusing to fall back to a real credential '
                + 'ceremony the caller did not ask for.',
            );
        }
        const r = await mod.mockEnroll(opts);
        return { record: r.record, receipt: sealReceipt(r.receipt, true) };
    }
    if (!webauthnAvailable() || typeof navigator.credentials.create !== 'function') {
        throw new NoHardwareError(
            'WebAuthn credential creation is unavailable in this context. Enrolment must run '
            + 'in an extension page with an authenticator reachable from this browser.',
        );
    }
    const { record, prfOutput } = await passkeyEnroll(opts);
    return {
        record,
        prfOutput,
        receipt: sealReceipt({
            backend: BACKEND_WEBAUTHN_PRF,
            mock: false,
            label: 'WebAuthn credential creation',
            at: Date.now(),
            action: 'enroll',
            destination: String(opts.label || ''),
            origin: String(opts.origin || ''),
            credentialIdB64: record.credential_id_b64,
            // navigator.credentials.create only resolves after the authenticator
            // has performed the user gesture it was asked for; there is no
            // attestation-free way to read UP/UV off a create() the way
            // authenticatorData gives it to us on get().
            userPresent: true,
            userVerified: true,
        }, false),
    };
}

export function assertReceiptIsRealTap(receipt) {
    checkReceiptShape(receipt, { allowMock: mockTapAllowed() });
}
