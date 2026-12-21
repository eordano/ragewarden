import { b64ToBytes, bytesToB64 } from './b64.js';

const LOCAL_KEY = 'ragewarden:sessionEnvelope';
const SESSION_KEY = 'ragewarden:envelopeKey';
const DEVICE_KEY = 'ragewarden:deviceId';
const AUTOLOCK_KEY = 'ragewarden:autoLockMinutes';

export const STORAGE_KEYS = Object.freeze({
    envelope: LOCAL_KEY, unlockKey: SESSION_KEY, autoLock: AUTOLOCK_KEY,
});

export const DEFAULT_AUTOLOCK_MINUTES = 15;
const LOCK_KDF = Object.freeze({ alg: 'PBKDF2-SHA256', iterations: 600_000 });

const subtle = (typeof crypto !== 'undefined' && crypto.subtle) ? crypto.subtle : null;

const ext = (() => {
    if (typeof chrome !== 'undefined' && chrome && chrome.storage) return chrome;
    if (typeof browser !== 'undefined' && browser && browser.storage) return browser;
    return null;
})();

function chromeLocal() {
    return (ext && ext.storage && ext.storage.local) || null;
}
function chromeSession() {
    return (ext && ext.storage && ext.storage.session) || null;
}

function fallbackFor(key) {
    if (key === SESSION_KEY) return typeof sessionStorage !== 'undefined' ? sessionStorage : null;
    return typeof localStorage !== 'undefined' ? localStorage : null;
}

async function storageGet(area, key) {
    if (area && typeof area.get === 'function') {
        return new Promise((resolve, reject) => {
            try {
                area.get([key], (items) => {
                    const lastErr = ext?.runtime?.lastError;
                    if (lastErr) reject(new Error(lastErr.message));
                    else resolve(items?.[key] ?? null);
                });
            } catch (e) { reject(e); }
        });
    }
    const raw = fallbackFor(key)?.getItem(key);
    return raw ? JSON.parse(raw) : null;
}

async function storageSet(area, key, value) {
    if (area && typeof area.set === 'function') {
        return new Promise((resolve, reject) => {
            try {
                area.set({ [key]: value }, () => {
                    const lastErr = ext?.runtime?.lastError;
                    if (lastErr) reject(new Error(lastErr.message));
                    else resolve();
                });
            } catch (e) { reject(e); }
        });
    }
    fallbackFor(key)?.setItem(key, JSON.stringify(value));
}

async function storageRemove(area, key) {
    if (area && typeof area.remove === 'function') {
        return new Promise((resolve, reject) => {
            try {
                area.remove([key], () => {
                    const lastErr = ext?.runtime?.lastError;
                    if (lastErr) reject(new Error(lastErr.message));
                    else resolve();
                });
            } catch (e) { reject(e); }
        });
    }
    fallbackFor(key)?.removeItem(key);
}

const canCacheStorage = () => !!(ext && ext.storage && ext.storage.onChanged
    && !(chromeLocal()?.data instanceof Map));

let cachedCryptoKey = null;
let cachedUnlockEntry = null;
let cachedUnlockKnown = false;
let cachedAutoLock = null;

function clearCachedKeys() {
    cachedCryptoKey = null;
    if (cachedUnlockEntry && cachedUnlockEntry.raw) {
        cachedUnlockEntry.raw.fill(0);
    }
    cachedUnlockEntry = null;
    cachedUnlockKnown = false;
}

if (ext && ext.storage && ext.storage.onChanged && typeof ext.storage.onChanged.addListener === 'function') {
    ext.storage.onChanged.addListener((changes, area) => {
        if (area === 'session' && changes[SESSION_KEY]) {
            const nv = changes[SESSION_KEY].newValue;
            if (nv && nv.v === 2 && cachedUnlockEntry && nv.k === cachedUnlockEntry.k) {
                cachedUnlockEntry.deadline = Number(nv.deadline) || 0;
            } else {
                clearCachedKeys();
            }
        }
        if (area === 'local' && changes[AUTOLOCK_KEY]) cachedAutoLock = null;
    });
}

function requireSubtle() {
    if (!subtle) throw new Error('SubtleCrypto unavailable; cannot protect the session');
    return subtle;
}

async function importAes(raw, usages) {
    return requireSubtle().importKey('raw', raw, { name: 'AES-GCM' }, false, usages);
}

async function cachedAesKeyFor(keyObj) {
    if (keyObj.k && cachedCryptoKey && cachedCryptoKey.k === keyObj.k) {
        return cachedCryptoKey.key;
    }
    const key = await importAes(keyObj.raw, ['encrypt', 'decrypt']);
    if (keyObj.k) cachedCryptoKey = { k: keyObj.k, key };
    return key;
}

async function aesSeal(rawOrKey, plaintext) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = rawOrKey instanceof Uint8Array
        ? await importAes(rawOrKey, ['encrypt'])
        : await cachedAesKeyFor(rawOrKey);
    const ct = new Uint8Array(await requireSubtle().encrypt({ name: 'AES-GCM', iv }, key, plaintext));
    return { iv: bytesToB64(iv), ct: bytesToB64(ct) };
}

async function aesOpen(rawOrKey, box) {
    const key = rawOrKey instanceof Uint8Array
        ? await importAes(rawOrKey, ['decrypt'])
        : await cachedAesKeyFor(rawOrKey);
    return new Uint8Array(await requireSubtle().decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(box.iv) }, key, b64ToBytes(box.ct),
    ));
}

async function derivePasswordKey(password, kdf) {
    if (!kdf || kdf.alg !== LOCK_KDF.alg) throw new Error(`unsupported lock KDF ${kdf && kdf.alg}`);
    const base = await requireSubtle().importKey(
        'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'],
    );
    const bits = await requireSubtle().deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt: b64ToBytes(kdf.salt), iterations: kdf.iterations },
        base, 256,
    );
    return new Uint8Array(bits);
}

export async function autoLockMinutes() {
    if (canCacheStorage() && cachedAutoLock !== null) return cachedAutoLock;
    const v = await storageGet(chromeLocal(), AUTOLOCK_KEY);
    const n = Number(v);
    const mins = Number.isFinite(n) && n >= 1 && n <= 24 * 60 ? n : DEFAULT_AUTOLOCK_MINUTES;
    if (canCacheStorage()) cachedAutoLock = mins;
    return mins;
}

export async function setAutoLockMinutes(minutes) {
    const n = Number(minutes);
    if (!Number.isFinite(n) || n < 1 || n > 24 * 60) {
        throw new Error('auto-lock must be between 1 minute and 24 hours');
    }
    if (canCacheStorage()) cachedAutoLock = n;
    await storageSet(chromeLocal(), AUTOLOCK_KEY, n);
}

const GENERATOR_KEY = 'ragewarden:generator-options';
export const DEFAULT_GENERATOR_OPTIONS = Object.freeze({
    password: { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true },
    passphrase: { words: 6, separator: '-', capitalize: false, includeNumber: false },
});

export async function generatorOptions() {
    const v = await storageGet(chromeLocal(), GENERATOR_KEY);
    const d = DEFAULT_GENERATOR_OPTIONS;
    return {
        password: { ...d.password, ...((v && v.password) || {}) },
        passphrase: { ...d.passphrase, ...((v && v.passphrase) || {}) },
    };
}

export async function setGeneratorOptions(options) {
    await storageSet(chromeLocal(), GENERATOR_KEY, options);
}

export async function sealForDevice(value) {
    const key = await readUnlockKey();
    if (!key || key.v !== 2) return null;
    return aesSeal(key, new TextEncoder().encode(JSON.stringify(value)));
}

export async function openForDevice(box) {
    if (!box) return null;
    const key = await readUnlockKey();
    if (!key || key.v !== 2) return null;
    try {
        return JSON.parse(new TextDecoder().decode(await aesOpen(key, box)));
    } catch {
        return null;
    }
}

async function readUnlockKey() {
    if (canCacheStorage() && cachedUnlockKnown) {
        return cachedUnlockEntry;
    }
    const v = await storageGet(chromeSession(), SESSION_KEY);
    if (!v) {
        if (canCacheStorage()) {
            cachedUnlockEntry = null;
            cachedUnlockKnown = true;
        }
        return null;
    }
    if (typeof v === 'string') return { v: 1, raw: b64ToBytes(v) };
    if (v.v === 2 && typeof v.k === 'string') {
        const entry = { v: 2, k: v.k, raw: b64ToBytes(v.k), deadline: Number(v.deadline) || 0 };
        if (canCacheStorage()) {
            if (cachedUnlockEntry && cachedUnlockEntry.raw) cachedUnlockEntry.raw.fill(0);
            cachedUnlockEntry = entry;
            cachedUnlockKnown = true;
        }
        return entry;
    }
    return null;
}

async function writeUnlockKey(raw) {
    const k = bytesToB64(raw);
    const deadline = Date.now() + (await autoLockMinutes()) * 60_000;
    const rawCopy = new Uint8Array(raw);
    const [imported] = await Promise.all([
        importAes(rawCopy, ['encrypt', 'decrypt']).catch(() => null),
        storageSet(chromeSession(), SESSION_KEY, { v: 2, k, deadline }),
    ]);
    if (imported) cachedCryptoKey = { k, key: imported };
    if (canCacheStorage()) {
        if (cachedUnlockEntry && cachedUnlockEntry.raw) cachedUnlockEntry.raw.fill(0);
        cachedUnlockEntry = { v: 2, k, raw: rawCopy, deadline };
        cachedUnlockKnown = true;
    } else {
        rawCopy.fill(0);
    }
}

export async function lockedEmail() {
    const env = await storageGet(chromeLocal(), LOCAL_KEY);
    return (env && typeof env.email === 'string') ? env.email : '';
}

export async function lockState() {
    const [env, key] = await Promise.all([storageGet(chromeLocal(), LOCAL_KEY), readUnlockKey()]);
    if (!env) return 'signed-out';
    if (env.v === 1) return key && key.v === 1 ? 'legacy-locked' : 'signed-out';
    if (env.v !== 2) return 'signed-out';
    if (!key || key.v !== 2) return 'locked';
    if (key.deadline && Date.now() > key.deadline) return 'locked';
    return 'unlocked';
}

export async function readSessionState() {
    const [env, key] = await Promise.all([storageGet(chromeLocal(), LOCAL_KEY), readUnlockKey()]);
    if (!env) return { state: 'signed-out', email: '', session: null };
    const email = typeof env.email === 'string' ? env.email : '';
    if (env.v === 1) {
        if (!key || key.v !== 1) return { state: 'signed-out', email, session: null };
        return { state: 'legacy-locked', email, session: null };
    }
    if (env.v !== 2) return { state: 'signed-out', email: '', session: null };
    if (!key || key.v !== 2) return { state: 'locked', email, session: null };
    if (key.deadline && Date.now() > key.deadline) {
        await lockSession();
        return { state: 'locked', email, session: null };
    }
    try {
        const session = JSON.parse(new TextDecoder().decode(await aesOpen(key, env)));
        return { state: 'unlocked', email, session };
    } catch {
        return { state: 'unlocked', email, session: null };
    }
}

export async function saveSession(sessionBlob, { password } = {}) {
    const plaintext = new TextEncoder().encode(JSON.stringify(sessionBlob));
    const [env, key] = await Promise.all([storageGet(chromeLocal(), LOCAL_KEY), readUnlockKey()]);
    if (!password && env && env.v === 2 && key && key.v === 2) {
        const sealed = await aesSeal(key, plaintext);
        await storageSet(chromeLocal(), LOCAL_KEY, {
            ...env, email: String(sessionBlob.email || env.email || ''), iv: sealed.iv, ct: sealed.ct,
        });
        return;
    }
    if (!password) {
        throw new Error('the vault is locked; unlock it before saving the session');
    }
    const dk = crypto.getRandomValues(new Uint8Array(32));
    const kdf = { ...LOCK_KDF, salt: bytesToB64(crypto.getRandomValues(new Uint8Array(16))) };
    const pk = await derivePasswordKey(password, kdf);
    try {
        const wrap = await aesSeal(pk, dk);
        const sealed = await aesSeal(dk, plaintext);
        await storageSet(chromeLocal(), LOCAL_KEY, {
            v: 2, email: String(sessionBlob.email || ''), kdf, wrap, iv: sealed.iv, ct: sealed.ct,
        });
        await writeUnlockKey(dk);
    } finally {
        pk.fill(0);
        dk.fill(0);
    }
}

export async function loadSession() {
    const [env, key] = await Promise.all([storageGet(chromeLocal(), LOCAL_KEY), readUnlockKey()]);
    if (!env) return null;
    if (env.v === 1) {
        if (!key || key.v !== 1) {
            await storageRemove(chromeLocal(), LOCAL_KEY);
            return null;
        }
        try {
            return JSON.parse(new TextDecoder().decode(await aesOpen(key.raw, env)));
        } catch {
            return null;
        }
    }
    if (env.v !== 2 || !key || key.v !== 2) return null;
    if (key.deadline && Date.now() > key.deadline) {
        await lockSession();
        return null;
    }
    try {
        return JSON.parse(new TextDecoder().decode(await aesOpen(key, env)));
    } catch {
        return null;
    }
}

export async function unlockSession(password) {
    if (typeof password !== 'string' || password.length === 0) {
        throw new Error('enter your master password');
    }
    const env = await storageGet(chromeLocal(), LOCAL_KEY);
    if (!env || env.v !== 2) throw new Error('no local vault to unlock -- sign in again');
    const pk = await derivePasswordKey(password, env.kdf);
    let dk;
    try {
        dk = await aesOpen(pk, env.wrap);
    } catch {
        throw Object.assign(new Error('wrong master password'), { code: 'wrong_password' });
    } finally {
        pk.fill(0);
    }
    try {
        const session = JSON.parse(new TextDecoder().decode(await aesOpen(dk, env)));
        await writeUnlockKey(dk);
        return session;
    } finally {
        dk.fill(0);
    }
}

export async function verifyLocalPassword(password) {
    const env = await storageGet(chromeLocal(), LOCAL_KEY);
    if (!env || env.v !== 2) return false;
    const pk = await derivePasswordKey(String(password || ''), env.kdf);
    try {
        (await aesOpen(pk, env.wrap)).fill(0);
        return true;
    } catch {
        return false;
    } finally {
        pk.fill(0);
    }
}

export async function touchSession() {
    const key = await readUnlockKey();
    if (!key || key.v !== 2) return false;
    const now = Date.now();
    if (key.deadline && now > key.deadline) {
        await lockSession();
        return false;
    }
    const nextDeadline = now + (await autoLockMinutes()) * 60_000;
    if (!key.deadline || Math.abs(nextDeadline - key.deadline) >= 10_000) {
        await storageSet(chromeSession(), SESSION_KEY, { v: 2, k: key.k, deadline: nextDeadline });
    }
    return true;
}

export async function lockIfIdle() {
    const key = await readUnlockKey();
    if (key && key.v === 2 && key.deadline && Date.now() > key.deadline) {
        await lockSession();
        return true;
    }
    return false;
}

export async function lockSession() {
    clearCachedKeys();
    await storageRemove(chromeSession(), SESSION_KEY);
}

export async function clearSession() {
    clearCachedKeys();
    await Promise.all([
        storageRemove(chromeLocal(), LOCAL_KEY),
        storageRemove(chromeSession(), SESSION_KEY),
        storageRemove(chromeSession(), PASSKEY_UNLOCK_KEY),
    ]);
}

const PASSKEY_UNLOCK_KEY = 'ragewarden:passkey-unlock';

export async function currentDataKey() {
    const key = await readUnlockKey();
    return key && key.v === 2 ? new Uint8Array(key.raw) : null;
}

export async function savePasskeyUnlock(sealed) {
    await storageSet(chromeSession(), PASSKEY_UNLOCK_KEY, sealed);
}

export async function loadPasskeyUnlock() {
    return storageGet(chromeSession(), PASSKEY_UNLOCK_KEY);
}

export async function unlockWithDataKey(dk) {
    const env = await storageGet(chromeLocal(), LOCAL_KEY);
    if (!env || env.v !== 2) throw new Error('no local vault to unlock -- sign in again');
    let session;
    try {
        session = JSON.parse(new TextDecoder().decode(await aesOpen(dk, env)));
    } catch {
        await storageRemove(chromeSession(), PASSKEY_UNLOCK_KEY);
        throw new Error('the passkey unlock no longer matches this vault -- use the master password');
    }
    await writeUnlockKey(dk);
    return session;
}

const TRUST_KEY = 'ragewarden:trustedKeys';

export async function loadTrustedKeys(account) {
    const all = (await storageGet(chromeLocal(), TRUST_KEY)) || {};
    return all[account] || null;
}

export async function saveTrustedKeys(account, state) {
    const all = (await storageGet(chromeLocal(), TRUST_KEY)) || {};
    all[account] = {
        initialized: !!state.initialized,
        trusted: [...new Set(state.trusted || [])].sort(),
        revoked: [...new Set(state.revoked || [])].sort(),
    };
    await storageSet(chromeLocal(), TRUST_KEY, all);
}

export async function getDeviceId() {
    const local = chromeLocal();
    const existing = await storageGet(local, DEVICE_KEY);
    if (existing && typeof existing === 'string') return existing;
    const id = (typeof crypto !== 'undefined' && crypto.randomUUID)
        ? crypto.randomUUID()
        : `${Date.now()}-${bytesToB64(crypto.getRandomValues(new Uint8Array(8)))}`;
    await storageSet(local, DEVICE_KEY, id);
    return id;
}
