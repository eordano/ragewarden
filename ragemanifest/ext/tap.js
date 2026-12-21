import { BUILD_FLAGS, assertReleaseSafe } from './glue/build-flags.js';
import { icon } from './popup/ui.js';

assertReleaseSafe();

const api = (typeof chrome !== 'undefined' && chrome.runtime) ? chrome
    : ((typeof browser !== 'undefined' && browser.runtime) ? browser : null);

const el = id => document.getElementById(id);
let requestId = null;
let request = null;
let settled = false;
let unlockBundlePromise = null;

const ACTION_META = {
    autofill: { verb: 'Fill', glyph: 'fill' },
    fill: { verb: 'Fill', glyph: 'fill' },
    copy: { verb: 'Copy', glyph: 'copy' },
    reveal: { verb: 'Reveal', glyph: 'eye' },
    totp: { verb: 'Code', glyph: 'eye' },
};

function send(message) {
    return new Promise((resolve, reject) => {
        if (!api) {
            reject(new Error('Extension unavailable'));
            return;
        }
        try {
            api.runtime.sendMessage(message, r => {
                const err = api.runtime.lastError;
                if (err) reject(new Error(err.message));
                else resolve(r);
            });
        } catch (e) { reject(e); }
    });
}

function preloadUnlockBundle() {
    if (!unlockBundlePromise) {
        unlockBundlePromise = Promise.all([
            import('./glue/storage.js'),
            import('./glue/unlock.js'),
            import('./glue/hardware-tap.js'),
            import('./glue/crypto.js'),
            import('./glue/inventory.js'),
            import('./glue/prf-relay.js'),
        ]).then(([storage, unlock, hw, crypto, inventory, relay]) => {
            const wasmPromise = crypto.init().catch(() => null);
            const sessionPromise = storage.loadSession().catch(() => null);
            const invPromise = unlock.hardwareInventory().catch(() => null);
            return { storage, unlock, hw, crypto, inventory, relay, wasmPromise, sessionPromise, invPromise };
        });
    }
    return unlockBundlePromise;
}

function setStatus(text, isError = false) {
    const s = el('status');
    s.textContent = text || '';
    s.classList.toggle('err', !!isError);
}

function renderMockBanner(isMock) {
    if (!isMock) return;
    const b = el('mock-banner');
    b.textContent = 'MOCK TAP — NO HARDWARE';
    b.classList.add('on');
    document.title = 'Ragewarden — MOCK TAP';
}

function renderRequest(req) {
    const key = String(req.action || 'reveal').toLowerCase();
    const meta = ACTION_META[key] || { verb: req.action || 'Reveal', glyph: 'eye' };
    el('action').textContent = key;
    el('headline').textContent = meta.verb;
    const icoHost = el('action-icon');
    icoHost.replaceChildren(icon(meta.glyph, 18));
    el('item').textContent = req.cipherName || req.cipherId || '--';
    el('destination').textContent = req.destination;

    const p = el('protection');
    if (req.rage) {
        p.className = 'hard';
        p.replaceChildren(icon('pqShield', 15), document.createTextNode('Passkey'));
    } else {
        p.className = 'soft';
        p.replaceChildren(icon('unprotected', 15), document.createTextNode('Password only'));
    }
    el('authorize').replaceChildren(icon('passkey', 15), document.createTextNode('Touch passkey'));
}

async function finishOk(plaintext, receipts) {
    settled = true;
    await send({ kind: 'tap.complete', requestId, plaintext, receipts });
    plaintext.username = '';
    plaintext.password = '';
    window.close();
}

async function finishErr(code, message) {
    settled = true;
    try {
        await send({ kind: 'tap.fail', requestId, code, error: message });
    } catch {}
}

async function onAuthorize() {
    el('authorize').disabled = true;
    el('cancel').disabled = true;
    const bundle = await preloadUnlockBundle();
    setStatus(bundle.hw.backendIsMock() ? 'Running mock tap…' : 'Touch passkey…');
    try {
        const [session] = await Promise.all([
            bundle.sessionPromise.then(s => s || bundle.storage.loadSession()),
            bundle.wasmPromise,
            bundle.invPromise,
        ]);
        if (!session) throw new Error('Vault locked. Unlock from toolbar.');
        const out = await bundle.unlock.unlockCipherField({
            session,
            cipher: request.cipher,
            fieldName: request.fieldName || 'password',
            stanzaSummary: request.stanzaSummary || null,
            relayCredentials: async () => bundle.relay.relayCredentialsFromRegistry(
                await bundle.inventory.registryEntries(await bundle.crypto.init(), session)),
            action: request.action,
            destination: request.destination,
            origin: request.origin,
            cipherId: request.cipherId,
        });
        await finishOk({ username: request.username || '', password: out.value }, out.receipts);
    } catch (err) {
        const message = (err && err.message) || String(err);
        if (bundle.unlock.isUserDecline(err)) {
            setStatus('Cancelled. Nothing released.', true);
            await finishErr('tap_declined', 'declined');
            closeSoon();
            return;
        }
        const code = nonRetryableCode(err, bundle.unlock.NoHardwareError);
        setStatus(message, true);
        if (code) {
            await finishErr(code, message);
            offerEnrolment();
            el('cancel').textContent = 'Close';
            el('cancel').disabled = false;
            el('cancel').focus();
            return;
        }
        el('cancel').disabled = false;
        el('authorize').disabled = false;
        el('authorize').focus();
    }
}

const NON_RETRYABLE = new Set(['no_hardware', 'no_identity_available', 'no_matching_identity']);

function nonRetryableCode(err, NoHardwareErrorCtor) {
    if (NoHardwareErrorCtor && err instanceof NoHardwareErrorCtor) return 'no_hardware';
    const code = err && err.code;
    if (NON_RETRYABLE.has(code)) return code;
    if (/none on this device|matched any stanza/.test(String((err && err.message) || ''))) {
        return 'no_matching_identity';
    }
    return null;
}

function closeSoon() {
    el('authorize').disabled = true;
    el('cancel').textContent = 'Close';
    el('cancel').disabled = false;
    el('cancel').focus();
    setTimeout(() => window.close(), 2500);
}

function offerEnrolment() {
    if (el('enrol')) return;
    const b = document.createElement('button');
    b.id = 'enrol';
    b.type = 'button';
    b.textContent = 'Enroll passkey';
    b.addEventListener('click', () => {
        const url = api.runtime.getURL('popup/index.html');
        if (api.tabs && api.tabs.create) api.tabs.create({ url });
        else window.open(url, '_blank');
        window.close();
    });
    el('authorize').replaceWith(b);
}

async function main() {
    renderMockBanner(BUILD_FLAGS.forceMockTap === true);
    const params = new URLSearchParams(location.search);
    requestId = params.get('req');
    if (!requestId) {
        setStatus('Missing request.', true);
        return;
    }
    const bundleWarm = preloadUnlockBundle();
    let claim;
    try {
        claim = await send({ kind: 'tap.claim', requestId });
    } catch (e) {
        setStatus(`Worker unreachable: ${(e && e.message) || e}`, true);
        return;
    }
    if (!claim || !claim.ok) {
        setStatus((claim && claim.error) || 'Request expired.', true);
        return;
    }
    request = claim.request;
    if (!request.destination) {
        setStatus('Missing origin. Refused.', true);
        return;
    }
    renderRequest(request);
    el('authorize').disabled = false;
    try { performance.mark('rw:tap:ready'); } catch {}
    el('authorize').addEventListener('click', onAuthorize);
    el('authorize').focus();
    el('cancel').addEventListener('click', async () => {
        if (!settled) await finishErr('tap_cancelled', 'cancelled');
        window.close();
    });
    bundleWarm.then(({ hw }) => {
        if (hw.backendIsMock()) renderMockBanner(true);
    }).catch(() => {});
}

window.addEventListener('pagehide', () => {
    if (settled || !requestId) return;
    settled = true;
    try {
        api.runtime.sendMessage({
            kind: 'tap.fail',
            requestId,
            code: 'tap_cancelled',
            error: 'closed',
        });
    } catch {}
});

main();
