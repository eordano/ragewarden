
import {
    BACKEND_NATIVE_HOST,
    NATIVE_HOST_TAP_BACKENDS,
    NativeTapRefusedError,
    performNativeHostTap,
} from './hardware-tap.js';
import { attestationKeysForStanza, newChallenge, verifyUnwrapProof } from './native-proof.js';

export { BACKEND_NATIVE_HOST, NativeTapRefusedError };

export const NATIVE_HOST_NAME = 'com.ragewarden.host';

/*
 * Stanza tags this bridge will carry to the host.
 *
 * Mirrors `tag_is_hardware_gated` in rageterm/src/native_host.rs minus
 * `webauthn-prf-v1`: the host would serve that one too, but the browser opens
 * PRF stanzas itself with a real WebAuthn assertion and a receipt whose
 * user-presence bits come from authenticatorData rather than from a claim.
 * Given a choice between evidence and hearsay, take the evidence.
 */
export const NATIVE_ONLY_STANZA_TAGS = Object.freeze(['piv-x25519-v2', 'piv-p256', 'fido2-hmac']);

export const HOST_ATTESTATION_FIELD = 'tap';

export class NativeHostUnavailableError extends Error {
    constructor(detail) {
        super(`rageterm native host unavailable: ${detail}`);
        this.name = 'NativeHostUnavailableError';
        this.code = 'native_host_unavailable';
    }
}

function chromeApi() {
    const g = typeof globalThis !== 'undefined' ? globalThis : null;
    const c = g && g.chrome;
    if (!c || !c.runtime || typeof c.runtime.sendMessage !== 'function') return null;
    return c;
}

function sendToWorker(message) {
    const c = chromeApi();
    if (!c) {
        return Promise.reject(new NativeHostUnavailableError(
            'not running in an extension context, so there is no worker to relay through',
        ));
    }
    return new Promise((resolve, reject) => {
        try {
            c.runtime.sendMessage(message, r => {
                const err = c.runtime.lastError;
                if (err) reject(new NativeHostUnavailableError(err.message || 'port error'));
                else resolve(r);
            });
        } catch (e) {
            reject(new NativeHostUnavailableError((e && e.message) || String(e)));
        }
    });
}

export function stanzaTag(stanza) {
    if (!stanza) return '';
    if (typeof stanza === 'string') {
        const m = /^\s*->\s+(\S+)/.exec(stanza);
        return m ? m[1] : '';
    }
    if (typeof stanza !== 'object') return '';
    if (typeof stanza.tag === 'string') return stanza.tag;
    if (typeof stanza.type === 'string') return stanza.type;
    return '';
}

function toWireStanza(stanza) {
    const tag = stanzaTag(stanza);
    if (!tag || typeof stanza !== 'object') return null;
    const args = Array.isArray(stanza.args) ? stanza.args.map(a => String(a)) : [];
    const body = typeof stanza.body === 'string' ? stanza.body : '';
    if (!body) return null;
    return { tag, args, body };
}

function stanzaIndexOf(stanza) {
    return (stanza && typeof stanza.index === 'number' && Number.isInteger(stanza.index))
        ? stanza.index
        : undefined;
}

let cachedProbe = null;

export async function probe() {
    const c = chromeApi();
    if (!c) {
        return { capable: false, host: NATIVE_HOST_NAME, reason: 'not in an extension context' };
    }
    if (typeof c.runtime.connectNative === 'function') {
        return {
            capable: true,
            host: NATIVE_HOST_NAME,
            reason: 'the browser can open a native-messaging port; whether rageterm answers it '
              + 'is only knowable by asking for an unwrap',
        };
    }
    if (cachedProbe) return cachedProbe;
    try {
        const resp = await sendToWorker({ kind: 'native.probe' });
        const result = {
            capable: !!(resp && resp.available),
            host: NATIVE_HOST_NAME,
            reason: (resp && resp.available)
                ? 'the browser can open a native-messaging port; whether rageterm answers it '
                  + 'is only knowable by asking for an unwrap'
                : 'this browser exposes no native-messaging port',
        };
        cachedProbe = result;
        return result;
    } catch (err) {
        return {
            capable: false,
            host: NATIVE_HOST_NAME,
            reason: (err && err.message) || String(err),
        };
    }
}

export async function unwrapStanzaWithReceipt(stanza, context = {}) {
    const wire = toWireStanza(stanza);
    if (!wire) {
        throw new NativeHostUnavailableError(
            'the stanza handed to this bridge has no tag/body to send',
        );
    }
    if (!NATIVE_ONLY_STANZA_TAGS.includes(wire.tag)) {
        throw new NativeHostUnavailableError(
            `refusing to relay a \`${wire.tag}\` stanza; this bridge serves only `
            + NATIVE_ONLY_STANZA_TAGS.join(', '),
        );
    }

    const challenge = newChallenge();
    const wireContext = {
        action: String(context.action || ''),
        destination: String(context.destination || ''),
        origin: String(context.origin || ''),
    };
    const reply = await sendToWorker({
        kind: 'native.unwrap',
        stanza: wire,
        context: wireContext,
        challenge,
    });

    if (!reply || reply.ok !== true) {
        throw new NativeHostUnavailableError(
            (reply && reply.error)
                ? `the host did not unwrap this stanza: ${reply.error}`
                : 'no host answered the unwrap (rageterm not installed, or it declined)',
        );
    }

    const fileKeyB64 = typeof reply.fileKeyB64 === 'string' ? reply.fileKeyB64 : '';
    if (!fileKeyB64) {
        throw new NativeTapRefusedError(
            'the host reported success but sent no file key',
        );
    }

    /*
     * Order matters: seal the receipt BEFORE handing the key on. Building the
     * receipt is what can refuse, and a refusal after the key has been passed
     * to a caller is not a refusal.
     */
    const tap = reply[HOST_ATTESTATION_FIELD];
    let attested;
    try {
        ({ attested } = await verifyUnwrapProof({
            proof: tap && tap.proof, challenge, stanza: wire, context: wireContext,
            trustedKeys: await attestationKeysForStanza(wire, context.attestationEntries || []),
        }));
    } catch (e) {
        throw new NativeTapRefusedError(e.message);
    }
    const receipt = performNativeHostTap({
        tap,
        attested,
        host: NATIVE_HOST_NAME,
        action: context.action,
        destination: context.destination,
        origin: context.origin,
        cipherId: context.cipherId,
    });
    const stanzaIndex = stanzaIndexOf(stanza);
    return {
        fileKeyB64,
        receipt,
        tag: wire.tag,
        ...(stanzaIndex === undefined ? {} : { stanzaIndex }),
    };
}

export function nativeHostUnwrapCallback({
    action = '', destination = '', origin = '', cipherId = '', onReceipt = null,
    attestationEntries = [],
} = {}) {
    const context = { action, destination, origin, cipherId, attestationEntries };
    return async function nativeUnwrap(stanzas) {
        const list = Array.isArray(stanzas) ? stanzas : Array.from(stanzas || []);
        const candidates = list.filter(s => NATIVE_ONLY_STANZA_TAGS.includes(stanzaTag(s)));
        if (candidates.length === 0) {
            throw new NativeHostUnavailableError(
                'this item carries no stanza the native host serves '
                + `(looked for ${NATIVE_ONLY_STANZA_TAGS.join(', ')})`,
            );
        }
        let lastUnavailable = null;
        for (const stanza of candidates) {
            let out;
            try {
                out = await unwrapStanzaWithReceipt(stanza, context);
            } catch (e) {
                if (e instanceof NativeTapRefusedError) throw e;
                lastUnavailable = e;
                continue;
            }
            if (typeof onReceipt === 'function') onReceipt(out.receipt);
            return {
                fileKeyB64: out.fileKeyB64,
                receipt: out.receipt,
                ...(out.stanzaIndex === undefined ? {} : { stanzaIndex: out.stanzaIndex }),
            };
        }
        throw lastUnavailable || new NativeHostUnavailableError(
            'no stanza on this item could be unwrapped by the host',
        );
    };
}
