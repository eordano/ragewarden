import { openForDevice, sealForDevice } from './storage.js';

const DB = 'ragewarden-offline';
const STORE = 'kv';
const TEMP = 'offline-';
const EVENT = 'ragewarden:offline-changed';

const realFetch = globalThis.fetch.bind(globalThis);
const state = { offline: false, asOf: 0, pending: 0, conflicts: 0, keptInHistory: 0 };
let queueDepth = 0;
let serverOnlyDepth = 0;
let savedCopyOnce = false;
let savedCopyCache = null;
let preloadedSyncBoxPromise = null;
let dbPromise = null;
let groupSeq = 0;
let currentGroup = 0;
let replaying = false;
let hooks = {
    isHistoryCipher: () => false,
    recordPrior: async () => { throw new Error('offline replay hooks are not installed'); },
    keepSetAside: async () => false,
};

export function setReplayHooks(h) {
    hooks = { ...hooks, ...h };
}

function idb() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve, reject) => {
        const req = indexedDB.open(DB, 1);
        req.onupgradeneeded = () => req.result.createObjectStore(STORE);
        req.onsuccess = () => {
            const db = req.result;
            db.onclose = () => { dbPromise = null; };
            db.onversionchange = () => { db.close(); dbPromise = null; };
            resolve(db);
        };
        req.onerror = () => {
            dbPromise = null;
            reject(req.error);
        };
    });
    return dbPromise;
}

async function idbDo(mode, fn) {
    const db = await idb();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, mode);
        const req = fn(tx.objectStore(STORE));
        tx.oncomplete = () => resolve(req && req.result);
        tx.onerror = () => reject(tx.error);
    });
}

async function load(key) {
    try {
        return await openForDevice(await idbDo('readonly', s => s.get(key)));
    } catch {
        return null;
    }
}

const OUTBOX_HINT_KEY = 'ragewarden:outboxDirty';

function readOutboxHint() {
    try { return typeof localStorage !== 'undefined' ? localStorage.getItem(OUTBOX_HINT_KEY) : null; } catch { return null; }
}

function writeOutboxHint(dirty) {
    try { if (typeof localStorage !== 'undefined') localStorage.setItem(OUTBOX_HINT_KEY, dirty ? '1' : '0'); } catch {}
}

async function save(key, value) {
    const box = await sealForDevice(value);
    if (box) await idbDo('readwrite', s => s.put(box, key));
    if (key === 'outbox') {
        const dirty = !!((value && Array.isArray(value.ops) && value.ops.length > 0)
            || (value && Array.isArray(value.conflicts) && value.conflicts.length > 0));
        writeOutboxHint(dirty);
    }
}

function emit() {
    try { globalThis.dispatchEvent?.(new CustomEvent(EVENT, { detail: status() })); } catch {}
}

async function refreshCounts() {
    const box = await load('outbox');
    state.pending = (box?.ops || []).filter(o => !o.history).length;
    state.conflicts = (box?.conflicts || []).filter(c => !c.history).length;
    state.keptInHistory = (box?.conflicts || []).filter(c => c.kept).length;
    emit();
}

function route(url, method) {
    const path = new URL(url).pathname.replace(/\/+$/, '');
    let m;
    if (method === 'GET' && /\/sync$/.test(path)) return { kind: 'sync' };
    if ((m = /\/ciphers\/([^/]+)\/partial$/.exec(path))) return { kind: 'cipher-partial', id: m[1] };
    if ((m = /\/ciphers\/([^/]+)$/.exec(path))) return { kind: 'cipher', id: m[1] };
    if (/\/ciphers$/.test(path)) return { kind: 'cipher-create' };
    if ((m = /\/folders\/([^/]+)$/.exec(path))) return { kind: 'folder', id: m[1] };
    if (/\/folders$/.test(path)) return { kind: 'folder-create' };
    return { kind: 'other' };
}

const field = (o, name) => o?.[name] ?? o?.[name[0].toUpperCase() + name.slice(1)];
const list = (sync, name) => {
    const key = name in sync ? name : name[0].toUpperCase() + name.slice(1);
    if (!Array.isArray(sync[key])) sync[key] = [];
    return sync[key];
};
const rawJson = (text, status = 200) => new Response(text, {
    status, headers: { 'content-type': 'application/json', 'x-ragewarden-offline': '1' },
});
const json = (value, status = 200) => rawJson(value === null ? '' : JSON.stringify(value), status);
const offlineError = (what) => new TypeError(`offline: ${what} needs a connection to your server`);

async function serveOffline(req, r, body) {
    if (serverOnlyDepth > 0) throw offlineError('this');
    const cache = await load('sync');
    if (!cache) throw offlineError('this device has no saved copy of the vault yet; it');
    state.offline = true;
    state.asOf = cache.at;
    if (r.kind === 'sync') { emit(); return rawJson(cache.body); }
    const sync = JSON.parse(cache.body);
    const ciphers = list(sync, 'ciphers');
    const folders = list(sync, 'folders');
    const find = (arr, id) => arr.findIndex(x => field(x, 'id') === id);
    if (req.method === 'GET' && r.kind === 'cipher') {
        const i = find(ciphers, r.id);
        return i >= 0 ? json(ciphers[i]) : json({ message: 'not in the saved copy' }, 404);
    }
    if (req.method === 'GET' || queueDepth === 0) throw offlineError('this');

    const now = new Date().toISOString();
    const parsed = body ? JSON.parse(body) : null;
    const op = {
        method: req.method, url: req.url, body, contentType: req.headers.get('content-type'), group: currentGroup,
    };
    let response;
    if (r.kind === 'cipher-create') {
        op.tempId = TEMP + crypto.randomUUID();
        const out = { ...parsed, id: op.tempId, revisionDate: now, object: 'cipher' };
        ciphers.push(out);
        response = out;
    } else if (r.kind === 'cipher' && req.method === 'PUT') {
        op.targetId = r.id;
        const out = { ...parsed, id: r.id, revisionDate: now, object: 'cipher' };
        const i = find(ciphers, r.id);
        op.baseRevision = i >= 0 ? field(ciphers[i], 'revisionDate') : null;
        if (i >= 0) ciphers[i] = out; else ciphers.push(out);
        response = out;
    } else if (r.kind === 'cipher-partial') {
        op.targetId = r.id;
        const i = find(ciphers, r.id);
        if (i < 0) throw offlineError('this item is not in the saved copy, so it');
        op.baseRevision = field(ciphers[i], 'revisionDate');
        ciphers[i] = { ...ciphers[i], folderId: parsed?.folderId ?? null, favorite: !!parsed?.favorite, revisionDate: now };
        delete ciphers[i].FolderId;
        response = ciphers[i];
    } else if (r.kind === 'cipher' && req.method === 'DELETE') {
        op.targetId = r.id;
        const i = find(ciphers, r.id);
        op.baseRevision = i >= 0 ? field(ciphers[i], 'revisionDate') : null;
        if (i >= 0) ciphers.splice(i, 1);
        response = null;
    } else if (r.kind === 'folder-create') {
        op.tempId = TEMP + crypto.randomUUID();
        response = { ...parsed, id: op.tempId, revisionDate: now, object: 'folder' };
        folders.push(response);
    } else if (r.kind === 'folder' && req.method === 'PUT') {
        op.folderId = r.id;
        const i = find(folders, r.id);
        response = { ...(i >= 0 ? folders[i] : {}), ...parsed, id: r.id, revisionDate: now };
        if (i >= 0) folders[i] = response; else folders.push(response);
    } else if (r.kind === 'folder' && req.method === 'DELETE') {
        op.folderId = r.id;
        const i = find(folders, r.id);
        if (i >= 0) folders.splice(i, 1);
        for (const c of ciphers) if (field(c, 'folderId') === r.id) { c.folderId = null; delete c.FolderId; }
        response = null;
    } else {
        throw offlineError('this');
    }

    if (op.targetId && req.method === 'PUT' && r.kind === 'cipher' && hooks.isHistoryCipher(op.targetId)) {
        // Not replayed as is: recorded afresh at replay (see the header).
        op.history = true;
        delete op.body;
        delete op.url;
    }
    const box = (await load('outbox')) || { ops: [], conflicts: [] };
    // Only the first queued change to an item is checked against the server;
    // later ones build on it.
    if (op.targetId && !op.history
        && box.ops.some(o => !o.history && (o.targetId === op.targetId || o.tempId === op.targetId))) {
        op.baseRevision = undefined;
    }
    box.ops.push(op);
    await save('outbox', box);
    await save('sync', { url: cache.url, body: JSON.stringify(sync), at: cache.at });
    await refreshCounts();
    return json(response);
}

function rewrite(text, ids) {
    if (!text) return text;
    let out = text;
    for (const [temp, real] of Object.entries(ids)) out = out.split(temp).join(real);
    return out;
}

function isNetworkError(e) {
    const m = String((e && e.message) || e);
    return e instanceof TypeError || /^offline:|transport|Failed to fetch|NetworkError|network error/i.test(m);
}

function withRevision(body, revision) {
    if (!body || !revision) return body;
    try {
        const o = JSON.parse(body);
        if (!('lastKnownRevisionDate' in o)) return body;
        o.lastKnownRevisionDate = revision;
        return JSON.stringify(o);
    } catch {
        return body;
    }
}

async function replay(syncUrl, auth) {
    const box = await load('outbox');
    if (!box || box.ops.length === 0) return true;
    const fresh = await realFetch(syncUrl, { headers: { Authorization: auth } });
    if (!fresh.ok) return false;
    const server = await fresh.json();
    const revisions = new Map(list(server, 'ciphers').map(c => [field(c, 'id'), field(c, 'revisionDate')]));
    const ids = box.ids || {};
    const blocked = new Set();
    const blockedGroups = new Set();
    const lastRevision = {};
    box.conflicts = box.conflicts || [];
    const real = id => (id && ids[id]) || id;
    const setAside = async (op, reason) => {
        if (op.targetId) blocked.add(op.targetId);
        blockedGroups.add(op.group);
        const conflict = { ...op, reason };
        if (!op.history && op.method === 'PUT' && op.body && op.targetId) {
            try {
                conflict.kept = !!(await hooks.keepSetAside(real(op.targetId), rewrite(op.body, ids)));
            } catch (e) {
                console.warn('[ragewarden] could not keep a set-aside change in history:', e);
            }
        }
        box.conflicts.push(conflict);
        box.ops.shift();
        await save('outbox', box);
    };
    const changed = (op) => {
        const target = op.targetId;
        const realTarget = target && !target.startsWith(TEMP) ? target : null;
        return realTarget && op.baseRevision !== undefined && revisions.get(realTarget) !== op.baseRevision
            ? (revisions.has(realTarget)
                ? 'the item changed on another device while this one was offline'
                : 'the item was deleted on another device while this one was offline')
            : null;
    };
    while (box.ops.length > 0) {
        const op = box.ops[0];
        const target = op.targetId;
        if (op.group !== undefined && blockedGroups.has(op.group)) {
            await setAside(op, 'another part of the same change could not be applied');
            continue;
        }
        if (op.history) {
            // The item change this history write belonged to: the next op of the group.
            const item = box.ops.slice(1).find(o => !o.history && o.group === op.group && o.targetId);
            if (!item) { box.ops.shift(); await save('outbox', box); continue; }
            const why = blocked.has(item.targetId) ? 'an earlier change to the item was not applied' : changed(item);
            if (why) { await setAside(op, why); continue; }
            try {
                await hooks.recordPrior(real(item.targetId), item.method === 'DELETE');
            } catch (e) {
                if (isNetworkError(e)) return false;
                await setAside(op, `its history could not be kept (${(e && e.message) || e})`);
                continue;
            }
            box.ops.shift();
            await save('outbox', box);
            continue;
        }
        const why = blocked.has(target) ? 'an earlier change to the item was not applied' : changed(op);
        if (why) { await setAside(op, why); continue; }
        const headers = { Authorization: auth };
        if (op.contentType) headers['content-type'] = op.contentType;
        let body = rewrite(op.body, ids);
        if (op.baseRevision === undefined) body = withRevision(body, lastRevision[real(target)]);
        const res = await realFetch(rewrite(op.url, ids), {
            method: op.method, headers, body: body || undefined,
        });
        if (res.status === 401) return false;
        if (!res.ok && res.status >= 500) return false;
        if (!res.ok) {
            const text = await res.text().catch(() => '');
            await setAside(op, /out of date/i.test(text)
                ? 'the item changed on another device while this one was offline'
                : `the server refused it (${res.status})`);
            continue;
        }
        const out = await res.json().catch(() => null);
        if (op.tempId) {
            const id = field(out, 'id');
            if (id) ids[op.tempId] = id;
        }
        const rev = field(out, 'revisionDate');
        const savedId = field(out, 'id') || real(target);
        if (rev && savedId) lastRevision[savedId] = rev;
        box.ops.shift();
        box.ids = ids;
        await save('outbox', box);
    }
    return true;
}

async function withLock(fn) {
    if (globalThis.navigator?.locks?.request) return navigator.locks.request('ragewarden-outbox', fn);
    return fn();
}

export async function hasPendingOutbox() {
    if (readOutboxHint() === '0') return false;
    const raw = await idbDo('readonly', s => s.get('outbox')).catch(() => null);
    if (!raw) {
        writeOutboxHint(false);
        return false;
    }
    const box = await openForDevice(raw).catch(() => null);
    const pending = !!(box && Array.isArray(box.ops) && box.ops.length > 0);
    const conflicts = !!(box && Array.isArray(box.conflicts) && box.conflicts.length > 0);
    writeOutboxHint(pending || conflicts);
    return pending;
}

async function wrappedFetch(input, init) {
    const req = input instanceof Request ? input : new Request(input, init);
    const r = route(req.url, req.method);
    if (r.kind === 'other') return realFetch(req);
    const auth = req.headers.get('authorization');
    const body = req.method === 'GET' || req.method === 'DELETE' ? null : await req.clone().text();
    if (r.kind === 'sync' && savedCopyOnce && serverOnlyDepth === 0) {
        savedCopyOnce = false;
        const cache = savedCopyCache || await load('sync');
        savedCopyCache = null;
        if (cache) return rawJson(cache.body);
    }
    try {
        if (r.kind === 'sync' && auth && !replaying && await hasPendingOutbox()) {
            try {
                if (await withLock(async () => {
                    replaying = true;
                    try { return await replay(req.url, auth); } finally { replaying = false; }
                })) await refreshCounts();
            } catch (err) {
                if (err instanceof TypeError) throw err;
                console.warn('[ragewarden] replaying offline changes failed; they stay queued:', err);
            }
        }
        const res = await realFetch(req);
        if (state.offline) { state.offline = false; emit(); }
        if (r.kind === 'sync' && res.ok) {
            const copy = res.clone();
            const at = Date.now();
            state.asOf = at;
            copy.text()
                .then(text => save('sync', { url: req.url, body: text, at }))
                .catch(() => {});
        }
        return res;
    } catch (err) {
        if (!(err instanceof TypeError) || String(err.message).startsWith('offline:')) throw err;
        return serveOffline(req, r, body);
    }
}

export function installOfflineFetch() {
    if (globalThis.fetch === wrappedFetch) return;
    globalThis.fetch = wrappedFetch;
    if (readOutboxHint() !== '0') refreshCounts().catch(() => {});
}

export function preloadEncryptedSyncBox() {
    if (!preloadedSyncBoxPromise) {
        preloadedSyncBoxPromise = idbDo('readonly', s => s.get('sync')).catch(() => null);
    }
    return preloadedSyncBoxPromise;
}

export async function useSavedCopyOnce() {
    const rawBox = preloadedSyncBoxPromise ? await preloadedSyncBoxPromise : await idbDo('readonly', s => s.get('sync')).catch(() => null);
    preloadedSyncBoxPromise = null;
    const cache = rawBox ? await openForDevice(rawBox).catch(() => null) : null;
    if (!cache) {
        savedCopyCache = null;
        return false;
    }
    savedCopyCache = cache;
    savedCopyOnce = true;
    return true;
}

export function cancelSavedCopy() {
    savedCopyOnce = false;
    savedCopyCache = null;
}

export async function withOfflineQueue(fn) {
    queueDepth += 1;
    const outer = currentGroup;
    currentGroup = ++groupSeq;
    savedCopyOnce = false;
    savedCopyCache = null;
    try {
        return await fn();
    } finally {
        queueDepth -= 1;
        currentGroup = outer;
    }
}

export async function withServerOnly(fn) {
    serverOnlyDepth += 1;
    savedCopyOnce = false;
    savedCopyCache = null;
    try {
        return await fn();
    } finally {
        serverOnlyDepth -= 1;
    }
}

export function status() {
    return { ...state };
}

export async function patchSavedCipher(rawCipher) {
    if (!rawCipher || state.offline) return;
    const id = field(rawCipher, 'id');
    if (!id) return;
    try {
        const cache = await load('sync');
        if (!cache || !cache.body) return;
        const sync = JSON.parse(cache.body);
        const ciphers = list(sync, 'ciphers');
        const idx = ciphers.findIndex(x => field(x, 'id') === id);
        if (idx >= 0) ciphers[idx] = rawCipher;
        else ciphers.push(rawCipher);
        await save('sync', { url: cache.url, body: JSON.stringify(sync), at: Date.now() });
    } catch {}
}

export async function removeSavedCipher(id) {
    if (!id || state.offline) return;
    try {
        const cache = await load('sync');
        if (!cache || !cache.body) return;
        const sync = JSON.parse(cache.body);
        const ciphers = list(sync, 'ciphers');
        const idx = ciphers.findIndex(x => field(x, 'id') === id);
        if (idx >= 0) {
            ciphers.splice(idx, 1);
            await save('sync', { url: cache.url, body: JSON.stringify(sync), at: Date.now() });
        }
    } catch {}
}

export async function discardConflicts() {
    const box = await load('outbox');
    if (box) { box.conflicts = []; await save('outbox', box); }
    await refreshCounts();
}

export async function forgetOfflineData() {
    savedCopyOnce = false;
    savedCopyCache = null;
    writeOutboxHint(false);
    try { await idbDo('readwrite', s => s.clear()); } catch {}
    Object.assign(state, { offline: false, asOf: 0, pending: 0, conflicts: 0, keptInHistory: 0 });
    emit();
}
