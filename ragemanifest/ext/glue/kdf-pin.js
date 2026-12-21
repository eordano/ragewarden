const KEY = 'ragewarden:kdfPins';

function localArea() {
    const api = (typeof chrome !== 'undefined' && chrome.storage) ? chrome
        : ((typeof browser !== 'undefined' && browser.storage) ? browser : null);
    return api && api.storage && api.storage.local;
}

function read(area) {
    return new Promise((resolve) => {
        if (!area) { resolve({}); return; }
        area.get([KEY], (items) => resolve((items && items[KEY]) || {}));
    });
}

function write(area, value) {
    return new Promise((resolve) => {
        if (!area) { resolve(); return; }
        area.set({ [KEY]: value }, () => resolve());
    });
}

export function pinKey(server, email) {
    return `${new URL(server).origin}|${String(email).trim().toLowerCase()}`;
}

export function kdfFromSession(session) {
    const s = typeof session === 'string' ? JSON.parse(session) : session;
    if (!s || !Number.isFinite(s.kdf_iterations) || s.kdf_iterations <= 0) return null;
    const kdf = Number.isFinite(s.kdf_type) ? s.kdf_type : 0;
    if (kdf !== 0 && kdf !== 1) return null;
    const pin = { kdf, iterations: s.kdf_iterations };
    if (Number.isFinite(s.kdf_memory_mib)) pin.memoryMib = s.kdf_memory_mib;
    if (Number.isFinite(s.kdf_parallelism)) pin.parallelism = s.kdf_parallelism;
    return pin;
}

export function isWeakerKdf(candidate, pinned) {
    if (!candidate || !pinned) return false;
    const cType = candidate.kdf;
    const pType = pinned.kdf;
    if (cType !== 0 && cType !== 1) return true;
    if (pType !== 0 && pType !== 1) return false;
    if (pType === 1 && cType === 0) return true;
    if (pType === 0 && cType === 1) return false;
    if (pType === 1 && cType === 1) {
        return (candidate.iterations || 0) < (pinned.iterations || 0)
            || (candidate.memoryMib || 0) < (pinned.memoryMib || 0);
    }
    return (candidate.iterations || 0) < (pinned.iterations || 0);
}

export async function loadKdfPin(server, email, area = localArea()) {
    const all = await read(area);
    const k = pinKey(server, email);
    return Object.prototype.hasOwnProperty.call(all, k) ? (all[k] || null) : null;
}

export async function saveKdfPinFromSession(server, email, session, area = localArea()) {
    const pin = kdfFromSession(session);
    if (!pin) return null;
    const all = await read(area);
    const k = pinKey(server, email);
    const existing = Object.prototype.hasOwnProperty.call(all, k) ? all[k] : null;
    if (existing && isWeakerKdf(pin, existing)) {
        return existing;
    }
    all[k] = pin;
    await write(area, all);
    return pin;
}
