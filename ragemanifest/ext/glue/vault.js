import * as crypto from './crypto.js';
import {
    saveSession, loadSession, readSessionState, clearSession, getDeviceId, lockSession, lockState, lockedEmail,
    touchSession, unlockSession, verifyLocalPassword, STORAGE_KEYS,
    currentDataKey, loadPasskeyUnlock, savePasskeyUnlock, unlockWithDataKey,
    loadTrustedKeys, saveTrustedKeys,
} from './storage.js';
import { defaultRpId, passkeyEnrollWithSoftwareKey } from './passkey.js';
import { b64FromHex, b64ToBytes, bytesToB64, hexFromB64, sha256Hex } from './b64.js';
import { cipherDecryptable, isInternalCipher } from './origin-match.js';
import {
    loadAllPasskeyRecipients,
    loadPasskeyRecipient,
    loadSoftwareIdentity,
    savePasskeyRecipient,
    saveSoftwareIdentity,
} from './passkey-store.js';
import { bumpCounter } from './tap-counters.js';
import { friendlyDecryptError, isUserDecline, openBatch, unlockCipherField, withSoftwareSecret } from './unlock.js';
import { probe as probeNativeHost } from './native-host.js';
import { localIdentityInventory } from './inventory.js';
import { algFromSpki, relayCredentialsFromRegistry } from './prf-relay.js';
import {
    mockTapAllowed,
    backendIsMock,
    backendLabel,
    performPrfEnroll,
    performPrfTap,
} from './hardware-tap.js';
import { testHooksEnabled, vmServerUrl } from './build-flags.js';
import { missingServerOrigin } from './host-permission.js';
import {
    cancelSavedCopy, forgetOfflineData, hasPendingOutbox, installOfflineFetch, patchSavedCipher,
    preloadEncryptedSyncBox, removeSavedCipher, setReplayHooks, useSavedCopyOnce, withOfflineQueue,
    withServerOnly,
} from './offline.js';

installOfflineFetch();
setReplayHooks({
    isHistoryCipher: (id) => {
        const c = ciphersById.get(id);
        return !!(c && c.internal && /^__ragewarden_history/.test(String(c.name || '')));
    },
    recordPrior: async (id, deleted) => (await ensureWasm()).wasm_record_prior_now(wasmSession(), id, deleted),
    keepSetAside: async (id, body) => (await ensureWasm()).wasm_keep_set_aside_change(wasmSession(), id, body),
});
import { loadKdfPin, saveKdfPinFromSession } from './kdf-pin.js';
import { writeClipboard, clearClipboard } from './clipboard.js';
import * as audit from './audit.js';
import {
    ITEM_KINDS, buildDraft, isTypedKind, multiFieldError, planEdit, primaryField, refusesSingleSecret,
} from './item-types.js';
import {
    createPubkeyAssembler, encodePairingUri, generatePairingNonce,
    isValidPqPubkey, parsePairingUri, shortSas, verifyPairingEntry,
} from './pairing.js';

function registryPublishRefusal(what) {
    if (mockTapAllowed()) {
        return `refusing to publish ${what} to the cross-device registry: this build can `
            + 'fabricate hardware taps (allowMockTap), so any recipient it registers would '
            + 'be indistinguishable from a genuine device to every other client. '
            + 'Rebuild without --allow-mock-tap.';
    }
    // Unreachable while `selectedBackend()` gates the mock on `mockTapAllowed()`,
    // and kept so it stays unreachable: if a mock backend is ever selectable
    // some other way, this refuses rather than inheriting the gap above.
    if (backendIsMock()) {
        return `refusing to publish ${what} to the cross-device registry: the active tap `
            + `backend is ${backendLabel()}.`;
    }
    return null;
}

function assertRegistryPublishAllowed(what) {
    const refusal = registryPublishRefusal(what);
    if (refusal) throw new Error(refusal);
}

function enrolmentPossible() {
    if (backendIsMock()) return true;
    return typeof navigator !== 'undefined'
        && !!navigator.credentials
        && typeof navigator.credentials.create === 'function';
}

const CEREMONY = Object.freeze({
    enroll: performPrfEnroll,
    prfTap: performPrfTap,
});

let sessionBlob = null;
let sessionHandle = null;

function setSessionSync(blob) {
    const mod = crypto.syncModule();
    if (sessionHandle !== null && mod) {
        try { mod.wasm_session_close(sessionHandle); } catch {}
    }
    sessionHandle = null;
    sessionBlob = blob || null;
    if (sessionBlob && mod) {
        sessionHandle = mod.wasm_session_open(sessionBlob);
    }
}

async function setSession(blob) {
    setSessionSync(blob);
    if (sessionBlob && sessionHandle === null) {
        const mod = await ensureWasm();
        if (sessionBlob && sessionHandle === null) {
            sessionHandle = mod.wasm_session_open(sessionBlob);
        }
    }
}

function wasmSession() {
    if (sessionHandle === null && sessionBlob) {
        const mod = crypto.syncModule();
        if (mod) sessionHandle = mod.wasm_session_open(sessionBlob);
    }
    return sessionHandle ?? sessionBlob;
}
let snapshot = null;
const ciphersById = new Map();
let bootstrapPromise = null;

async function passkeyRegistryEntryId(credentialIdB64) {
    const idDigest = await sha256Hex(credentialIdB64);
    return 'passkey-' + idDigest.slice(0, 32);
}

const PASSKEY_REGISTRY_KIND = 'PasskeyPrf';

const LEGACY_PASSKEY_REGISTRY_KIND = 'Fido2';

async function passkeyRecordToRegistryEntry(record, softwareIdentity = null) {
    assertRegistryPublishAllowed('a WebAuthn-PRF passkey recipient');
    return {
        id: await passkeyRegistryEntryId(record.credential_id_b64),
        kind: PASSKEY_REGISTRY_KIND,
        displayName: record.label || 'Browser passkey',
        deviceLabel: 'Browser extension',
        createdAt: Date.now(),
        defaultEncrypt: true,
        fido2CredentialId: hexFromB64(record.credential_id_b64),
        fido2RpId: record.rp_id,
        fido2Salt: hexFromB64(record.salt_b64),
        ...(softwareIdentity && softwareIdentity.armored_pubkey
            ? { recoveryArmoredPubkey: softwareIdentity.armored_pubkey }
            : {}),
        ...(record.public_key_spki_b64 ? { attestationPublicKey: record.public_key_spki_b64 } : {}),
    };
}

async function migrateOwnPasskeyEntriesToPasskeyPrf(wasm, entries) {
    const records = await loadAllPasskeyRecipients();
    if (records.length === 0) return [];

    if (registryPublishRefusal('a corrected passkey kind')) return [];

    const ours = new Map();
    for (const r of records) {
        if (!r || !r.credential_id_b64) continue;
        ours.set(
            await passkeyRegistryEntryId(r.credential_id_b64),
            hexFromB64(r.credential_id_b64).toLowerCase(),
        );
    }
    if (ours.size === 0) return [];

    const migrated = [];
    for (const entry of entries) {
        if (!entry || entry.kind !== LEGACY_PASSKEY_REGISTRY_KIND) continue;
        const expectedCredential = ours.get(String(entry.id));
        if (expectedCredential === undefined) continue;
        if (String(entry.fido2CredentialId || '').toLowerCase() !== expectedCredential) {
            console.warn(
                '[ragemanifest] leaving registry entry ' + entry.id + ' as '
                + LEGACY_PASSKEY_REGISTRY_KIND + ': its id matches a passkey enrolled in '
                + 'this profile but its credential id does not, so this browser cannot '
                + 'prove the entry is its own.',
            );
            continue;
        }
        await serialRegistry(async () => published(await withServerOnly(
            () => wasm.wasm_publish_recipient_to_registry(wasmSession(), { ...entry, kind: PASSKEY_REGISTRY_KIND }))));
        migrated.push(String(entry.id));
    }

    if (migrated.length > 0) {
        console.warn(
            '[ragemanifest] republished ' + migrated.join(', ') + ' as '
            + PASSKEY_REGISTRY_KIND + ' (was ' + LEGACY_PASSKEY_REGISTRY_KIND + '). Items '
            + 'written while the kind was wrong were wrapped into a fido2-hmac stanza this '
            + 'browser cannot open; re-save them to pick up the corrected recipient.',
        );
    }
    return migrated;
}

async function softwareIdentityToRegistryEntry(record, label) {
    assertRegistryPublishAllowed('a passkey-wrapped software recipient');
    const idDigest = await sha256Hex(record.armored_pubkey);
    return {
        id: 'browser-sw-' + idDigest.slice(0, 32),
        kind: 'Software',
        displayName: label ? `${label} (browser key)` : 'Browser software identity',
        deviceLabel: 'Browser extension',
        createdAt: Date.now(),
        defaultEncrypt: true,
        recoveryArmoredPubkey: record.armored_pubkey,
    };
}

function backgroundAvailable() {
    return typeof chrome !== 'undefined'
        && chrome.runtime
        && typeof chrome.runtime.sendMessage === 'function'
        && !!chrome.runtime.id;
}

function bgSend(message) {
    return new Promise((resolve, reject) => {
        try {
            chrome.runtime.sendMessage(message, r => {
                const err = chrome.runtime.lastError;
                if (err) reject(new Error(err.message));
                else resolve(r);
            });
        } catch (e) { reject(e); }
    });
}

async function ensureWasm() {
    return crypto.init();
}

async function ensureSession() {
    if (sessionBlob) return sessionBlob;
    await setSession(await loadSession());
    return sessionBlob;
}

function cipherRecipientCount(c) {
    return (c && typeof c.recipient_count === 'number') ? c.recipient_count : 0;
}

function trustStateEqual(a, b) {
    if (!a || !b) return !a && !b;
    if (!!a.initialized !== !!b.initialized) return false;
    const sameSet = (xs, ys) => {
        const sa = [...new Set(xs || [])].sort();
        const sb = [...new Set(ys || [])].sort();
        if (sa.length !== sb.length) return false;
        for (let i = 0; i < sa.length; i++) if (sa[i] !== sb[i]) return false;
        return true;
    };
    return sameSet(a.trusted, b.trusted) && sameSet(a.revoked, b.revoked);
}

async function fetchVault({ expectedGen = null } = {}) {
    const [mod, probe] = await Promise.all([
        ensureWasm(),
        probeNativeHost().catch(() => ({ capable: false })),
    ]);
    const nativeCapable = !!(probe && probe.capable);
    let entries = [];
    let registryDoc = null;
    const [result, prevTrust] = await Promise.all([
        mod.wasm_fetch_vault_and_registry(wasmSession(), (reg) => {
            registryDoc = reg || null;
            entries = (reg && reg.entries) || [];
            relayCredentials = relayCredentialsFromRegistry(entries);
            return localIdentityInventory(mod, wasmSession(), { nativeCapable, entries });
        }),
        trustState().catch(() => null),
    ]);
    if (expectedGen !== null && mutationGen !== expectedGen) {
        return result;
    }
    registryCache = entries;
    try {
        const review = mod.wasm_trust_review(registryDoc, prevTrust);
        if (review && review.trustState && !trustStateEqual(prevTrust, review.trustState)) {
            await storeTrust(review.trustState);
        }
        pending = (review && Array.isArray(review.pending)) ? review.pending : [];
    } catch (e) {
        console.warn('[ragewarden] key trust review failed:', e);
    }
    if (result && result.refreshed && sessionHandle !== null) {
        sessionBlob = mod.wasm_session_export(sessionHandle);
        try { await saveSession(sessionBlob); } catch (_) { /* best effort */ }
    } else if (result && result.refreshed_session) {
        await setSession(result.refreshed_session);
        try { await saveSession(sessionBlob); } catch (_) { /* best effort */ }
    }
    installSnapshot(result, mod);
    seedWorkerSnapshot(result);
    return result;
}

let view = { logins: [], byKind: [], folders: [] };
let registryCache = [];

let registryChain = Promise.resolve();

async function published(result) {
    const r = { refused: [], fingerprints: [], ...(result && typeof result === 'object' ? result : {}) };
    await trustOwn(r.fingerprints);
    if (r.refused.length) {
        console.warn('[ragewarden] not republishing ' + r.refused.join(', ')
            + ': the account revoked these keys. Remove them from this browser if they are no longer yours.');
    }
    return r;
}
function serialRegistry(fn) {
    const run = registryChain.then(fn, fn);
    registryChain = run.catch(() => {});
    return run;
}
let relayCredentials = [];

function buildView() {
    const ciphers = (snapshot && snapshot.ciphers) || [];
    const folders = (snapshot && snapshot.folders) || [];
    const folderNameById = new Map(folders.map(f => [f.id, f.name]));
    const folderCount = new Map();
    const logins = [];
    const byKind = [];
    for (const c of ciphers) {
        if (isInternalCipher(c)) continue;
        if (c.folder_id) folderCount.set(c.folder_id, (folderCount.get(c.folder_id) || 0) + 1);
        const item = {
            id: c.id,
            name: c.name,
            username: c.username || null,
            site: c.site || null,
            folder: folderNameById.get(c.folder_id) || null,
            folderId: c.folder_id || null,
            favorite: !!c.favorite,
            rage: !!c.rage,
            hasTotp: rawHasTotp(c),
            protectedFields: Array.isArray(c.protected_fields) ? c.protected_fields.slice() : [],
            decryptable: cipherDecryptable(c),
            recipientCount: cipherRecipientCount(c),
        };
        if (c.kind === 'login') logins.push(item);
        else byKind.push({ ...item, kind: c.kind || 'other' });
    }
    return {
        logins,
        byKind,
        folders: folders.map(f => ({ id: f.id, name: f.name, count: folderCount.get(f.id) || 0 })),
    };
}

function attachToWindow() {
    view = buildView();
    // test-hooks:begin
    if (typeof window === 'undefined' || !testHooksEnabled()) return;
    window.__ragewardenSession = sessionBlob;
    window.VAULT = view.logins;
    window.ITEMS_BY_KIND = view.byKind;
    window.FOLDERS = view.folders;
    // test-hooks:end
}

export function items() {
    return [...view.logins.map(i => ({ ...i, kind: 'login' })), ...view.byKind];
}

export function folders() {
    return view.folders.slice();
}

function notifyWorker() {
    if (!backgroundAvailable()) return;
    bgSend({ kind: 'vault.invalidate' }).catch(() => {});
}

function seedWorkerSnapshot(snap) {
    if (!backgroundAvailable() || !snap || !Array.isArray(snap.ciphers)) return;
    bgSend({ kind: 'vault.seedSnapshot', snapshot: snap }).catch(() => {});
}

async function requestCachedSnapshot() {
    if (!backgroundAvailable()) return null;
    try {
        const resp = await bgSend({ kind: 'vault.cached' });
        return resp && resp.ok && resp.hit && resp.snapshot ? resp : null;
    } catch {
        return null;
    }
}

function installSnapshot(result, mod = null) {
    snapshot = result;
    ciphersById.clear();
    for (const c of (result.ciphers || [])) {
        if (!Array.isArray(c.protected_fields)) {
            c.protected_fields = [];
            if (mod && c.rage && !c.internal) {
                try { c.protected_fields = mod.wasm_protected_field_names(wasmSession(), c) || []; } catch {}
            }
        }
        ciphersById.set(c.id, c);
    }
}

async function restoreOwnPasskeyRecords(entries) {
    let rpId;
    try { rpId = defaultRpId(); } catch { return 0; }
    const held = new Set((await loadAllPasskeyRecipients()).map(r => r.credential_id_b64));
    let restored = 0;
    for (const e of entries || []) {
        if (!e || e.kind !== PASSKEY_REGISTRY_KIND || e.fido2RpId !== rpId) continue;
        if (!e.fido2CredentialId || !e.fido2Salt) continue;
        const credential = b64FromHex(String(e.fido2CredentialId));
        if (held.has(credential)) continue;
        const spkiB64 = typeof e.attestationPublicKey === 'string' ? e.attestationPublicKey : '';
        const alg = spkiB64 ? algFromSpki(spkiB64) : null;
        if (!spkiB64 || alg === null) continue;
        await savePasskeyRecipient({
            kind: 'passkey_prf',
            credential_id_b64: credential,
            salt_b64: b64FromHex(String(e.fido2Salt)),
            rp_id: rpId,
            label: e.displayName || 'Browser passkey',
            public_key_spki_b64: spkiB64,
            public_key_alg: alg,
        });
        held.add(credential);
        restored++;
    }
    if (restored) console.info(`[ragewarden] restored ${restored} passkey record(s) from the registry`);
    return restored;
}

const isRecoveryEntry = e => e && e.kind === 'Recovery';

function phraseKey(mod, phrase) {
    const clean = String(phrase || '').trim().toLowerCase().split(/\s+/).join(' ');
    if (!clean) throw new Error('type your recovery phrase');
    let recovered;
    try {
        recovered = mod.wasm_recovery_key_from_phrase(clean);
    } catch (e) {
        throw new Error(`that is not a valid recovery phrase (${(e && e.message) || e})`);
    }
    const pubkey = recovered.armored_pubkey ?? recovered.armoredPubkey;
    const secret = recovered.secret;
    if (!pubkey || !(secret instanceof Uint8Array)) throw new Error('recovery_key_from_phrase returned unexpected shape');
    return { pubkey, secret };
}

async function recoveryEntryFor(mod, pubkey) {
    const reg = await mod.wasm_fetch_registry(wasmSession());
    return ((reg && reg.entries) || []).find(e => isRecoveryEntry(e) && e.recoveryArmoredPubkey === pubkey) || null;
}

export async function checkRecoveryPhrase(phrase) {
    if (!sessionBlob) throw new Error('Ragewarden is locked');
    const mod = await ensureWasm();
    const { pubkey, secret } = phraseKey(mod, phrase);
    secret.fill(0);
    const entry = await recoveryEntryFor(mod, pubkey);
    return { matches: !!entry, entryName: entry ? (entry.displayName || entry.id) : null };
}

export async function importRecoveryPhrase(phrase, onProgress = () => {}, { allowLost = false } = {}) {
    if (!sessionBlob) throw new Error('Ragewarden is locked');
    const mod = await ensureWasm();
    const { pubkey, secret } = phraseKey(mod, phrase);
    try {
        return await withServerOnly(async () => {
            await fetchVault();
            const entry = await recoveryEntryFor(mod, pubkey);
            let { recipients } = await encryptSelection();
            const own = await loadSoftwareIdentity();
            if (!own && (await loadAllPasskeyRecipients()).length === 0) {
                throw new Error('create a passkey for this browser first: importing re-wraps your items to it');
            }
            if (recipients.length === 0) throw new Error('no current recipients to re-wrap to -- enrol a passkey first');

            const targets = [...ciphersById.values()].filter(c => c && c.rage && !isInternalCipher(c));
            const result = {
                total: targets.length, rewrapped: 0, notWrappedToPhrase: 0, failed: [],
                wouldLoseKeys: [], changedElsewhere: [],
                entryName: entry ? (entry.displayName || entry.id) : null, restoredToRegistry: false,
            };
            let belongs = !!entry;
            for (let i = 0; i < targets.length; i++) {
                const c = targets[i];
                onProgress({ phase: 're-wrapping', current: i, total: targets.length });
                let bytes = null;
                try {
                    bytes = await mod.wasm_decrypt_cipher_field_with_secrets(wasmSession(), c, '*', null, [secret]);
                } catch (e) {
                    const msg = (e && e.message) || String(e);
                    if ((e && e.code === 'no_matching_identity') || /no supplied identity|no_matching_identity|no matching/i.test(msg)) {
                        result.notWrappedToPhrase++;
                    } else {
                        result.failed.push({ id: c.id, name: c.name, error: msg });
                    }
                    continue;
                }
                try {
                    if (!belongs) {
                        await publishRecovery(pubkey, 'Paper recovery (imported)');
                        belongs = true;
                        result.restoredToRegistry = true;
                        result.entryName = 'Paper recovery (imported)';
                        recipients = (await encryptSelection()).recipients;
                    }
                } catch (e) {
                    if (bytes && bytes.fill) bytes.fill(0);
                    throw e;
                }
                try {
                    await mod.wasm_rewrap_payload(wasmSession(), c.id, bytes, recipients, null,
                        rewriteOpts(c.id, { allowLost, ignoreLost: await twinCoveredDescriptors(recipients) }));
                    result.rewrapped++;
                } catch (e) {
                    if (e && e.code === 'would_drop') {
                        result.wouldLoseKeys.push({ id: c.id, name: c.name, lost: Array.isArray(e.lost) ? e.lost : [] });
                    } else if (e && e.code === 'conflict') {
                        result.changedElsewhere.push({ id: c.id, name: c.name });
                    } else {
                        result.failed.push({ id: c.id, name: c.name, error: (e && e.message) || String(e) });
                    }
                } finally {
                    if (bytes && bytes.fill) bytes.fill(0);
                }
            }
            if (!belongs) {
                throw new Error('this phrase is not one of this account\'s recovery keys: it is not in the '
                    + 'registry and opens none of its items. Nothing was changed.');
            }
            audit.record({
                kind: audit.KINDS.Recover, target: result.entryName || 'recovery phrase',
                detail: `imported: ${result.rewrapped} re-wrapped, ${result.notWrappedToPhrase} not on the phrase, `
                    + `${result.wouldLoseKeys.length} kept (would lose a key), `
                    + `${result.changedElsewhere.length} changed elsewhere, `
                    + `${result.failed.length} failed${result.restoredToRegistry ? ', entry restored' : ''}`,
                result: result.failed.length ? audit.RESULTS.failed : audit.RESULTS.ok,
            });
            await afterWrite();
            return result;
        });
    } finally {
        secret.fill(0);
    }
}

async function enrolFirstPasskey() {
    try {
        const existing = await loadPasskeyRecipient();
        if (existing || !enrolmentPossible()) return;
        let entries = [];
        try {
            const reg = await (await ensureWasm()).wasm_fetch_registry(wasmSession());
            entries = (reg && reg.entries) || [];
        } catch {}
        if (await restoreOwnPasskeyRecords(entries) > 0) return;
        const existingKeys = entries.filter(e => e && e.id).map(e => e.displayName || e.kind);
        const hasPhrase = entries.some(isRecoveryEntry);
        let combined = null;
        const combinedEnroll = async (opts) => {
            const wasm = await ensureWasm();
            combined = await passkeyEnrollWithSoftwareKey(opts, wasm, CEREMONY);
            return combined.passkeyRecord;
        };
        const saveAndPublish = async (record) => {
            await savePasskeyRecipient(record);
            if (combined) await saveSoftwareIdentity(combined.softwareIdentity);
            const started = performance.now();
            serialRegistry(async () => {
                const entries = [await passkeyRecordToRegistryEntry(record, combined ? combined.softwareIdentity : null)];
                const wasm = await ensureWasm();
                await published(await withServerOnly(() => wasm.wasm_publish_recipients_to_registry(wasmSession(), entries)));
                console.info(`[ragewarden] enrolment: registry published in ${Math.round(performance.now() - started)}ms`);
            }).catch((e) => {
                console.warn(
                    '[ragemanifest] passkey saved locally but not published to '
                    + 'cross-device registry:', e,
                );
            });
        };
        const { showProtectionWizard } = await import('./onboarding.js');
        await showProtectionWizard({
            existingKeys,
            hasPhrase,
            importRecoveryPhrase,
            ownPairingPayload,
            passkeyEnroll: combinedEnroll,
            savePasskeyRecipient: saveAndPublish,
            enrollBackupPasskey,
            generateRecovery,
            publishRecovery,
            defaultRpId: defaultRpId(),
        });
    } catch {}
}

function snapshotFingerprint(snap) {
    if (!snap || !Array.isArray(snap.ciphers)) return '';
    let out = `${snap.ciphers.length}|${(snap.folders || []).length}|`;
    for (const c of snap.ciphers) {
        const rev = (c.raw && (c.raw.RevisionDate ?? c.raw.revisionDate)) || '';
        out += `${c.id}:${rev}:${c.folder_id || ''}:${c.favorite ? 1 : 0};`;
    }
    return out;
}

async function runPostOpenRepairs() {
    try {
        const mod = await ensureWasm();
        if ((await migrateOwnPasskeyEntriesToPasskeyPrf(mod, registryCache)).length > 0) {
            await fetchVault();
            attachToWindow();
            notifyWorker();
            if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent('ragewarden:vault-updated'));
        }
    } catch (e) {
        console.warn(
            '[ragemanifest] could not correct the kind of this browser\'s published '
            + 'passkey entry; items wrapped to it may be unopenable here:', e,
        );
    }
    try { await restoreOwnPasskeyRecords(registryCache); } catch {}
}

let behindRefreshPromise = null;
let mutationGen = 0;

function scheduleRefreshBehind(fn = refreshBehind) {
    const p = new Promise((resolve) => {
        setTimeout(() => {
            Promise.resolve().then(fn).catch(() => {}).finally(resolve);
        }, 0);
    });
    behindRefreshPromise = p;
    return p;
}

export function whenSynced() {
    return behindRefreshPromise || Promise.resolve();
}

async function openVault(firstSignIn, { preloadedSavedCopy = null } = {}) {
    if (firstSignIn) {
        cancelSavedCopy();
        await enrolFirstPasskey();
    }
    let offline = null;
    const fromSavedCopy = !firstSignIn && (
        preloadedSavedCopy !== null
            ? preloadedSavedCopy
            : await useSavedCopyOnce().catch(() => false)
    );
    try {
        await fetchVault();
        // Only now: a refresh racing the first fetch could finish first and be
        // overwritten by the older copy.
        if (fromSavedCopy) scheduleRefreshBehind(refreshBehind);
    } catch (e) {
        if (firstSignIn) throw e;
        offline = (e && e.message) || String(e);
        console.warn('[ragewarden] unlocked, but the vault could not be fetched:', e);
    }
    attachToWindow();
    if (firstSignIn) notifyWorker();
    if (!offline && !fromSavedCopy) {
        behindRefreshPromise = runPostOpenRepairs().catch(() => {});
    }
    armPasskeyUnlock();
    return {
        locked: false,
        email: sessionBlob.email,
        ciphers: (snapshot && snapshot.ciphers && snapshot.ciphers.length) || 0,
        ...(offline ? { offline } : {}),
    };
}

async function refreshBehind() {
    const gen = mutationGen;
    try {
        const before = snapshotFingerprint(snapshot);
        await fetchVault({ expectedGen: gen });
        if (mutationGen !== gen) return;
        attachToWindow();
        if (snapshotFingerprint(snapshot) !== before) {
            notifyWorker();
            if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent('ragewarden:vault-updated'));
        }
        await runPostOpenRepairs();
    } catch (e) {
        console.warn('[ragewarden] background refresh failed; showing the saved copy:', e);
    }
}

export async function serverOriginNeedingPermission() {
    return missingServerOrigin(sessionBlob);
}

function inActionPopup() {
    try {
        return chrome.extension.getViews({ type: 'popup' }).includes(window);
    } catch {
        return false;
    }
}

async function openSignInTab() {
    let existing = [];
    try {
        existing = chrome.extension.getViews({ type: 'tab' })
            .filter(v => v !== window && v.location.pathname === location.pathname);
    } catch {}
    for (const view of existing) {
        const tab = await new Promise(r => {
            try { view.chrome.tabs.getCurrent(t => r(t || null)); } catch { r(null); }
        });
        if (!tab) continue;
        await chrome.tabs.update(tab.id, { active: true });
        try { await chrome.windows.update(tab.windowId, { focused: true }); } catch {}
        return;
    }
    await chrome.tabs.create({ url: chrome.runtime.getURL('popup/index.html') });
}

export function bootstrap({ preloadedWorkerCache = null } = {}) {
    if (bootstrapPromise) return bootstrapPromise;
    bootstrapPromise = (async () => {
        try { performance.mark('rw:boot:start'); } catch {}
        const [sessState, workerCache, pendingOutbox] = await Promise.all([
            readSessionState().then(v => { try { performance.mark('rw:boot:sess'); } catch {} return v; }),
            (preloadedWorkerCache ? Promise.resolve(preloadedWorkerCache) : requestCachedSnapshot())
                .then(v => { try { performance.mark('rw:boot:cache'); } catch {} return v; }),
            hasPendingOutbox().catch(() => false).then(v => { try { performance.mark('rw:boot:outbox'); } catch {} return v; }),
        ]);
        const { state, email } = sessState;
        if (state === 'locked' || state === 'legacy-locked') {
            cancelSavedCopy();
            return { locked: true, legacy: state === 'legacy-locked', email };
        }
        let s = state === 'unlocked' ? sessState.session : null;
        if (s && !pendingOutbox && workerCache && workerCache.snapshot) {
            cancelSavedCopy();
            setSessionSync(s);
            const entries = (workerCache.registry && workerCache.registry.entries) || [];
            registryCache = entries;
            relayCredentials = relayCredentialsFromRegistry(entries);
            installSnapshot(workerCache.snapshot);
            attachToWindow();
            scheduleRefreshBehind(async () => {
                const mod = await ensureWasm();
                if (sessionBlob && sessionHandle === null) {
                    sessionHandle = mod.wasm_session_open(sessionBlob);
                }
                await refreshBehind();
            });
            armPasskeyUnlock();
            return {
                locked: false,
                email: sessionBlob.email,
                ciphers: (snapshot && snapshot.ciphers && snapshot.ciphers.length) || 0,
            };
        }
        const [mod, preloadedSavedCopy] = await Promise.all([
            ensureWasm(),
            pendingOutbox ? Promise.resolve(false) : useSavedCopyOnce().catch(() => false),
        ]);
        let firstSignIn = false;
        if (!s && inActionPopup()) {
            cancelSavedCopy();
            await openSignInTab();
            return { signInTab: true };
        }
        if (!s) {
            cancelSavedCopy();
            let password = null;
            const { showOnboarding } = await import('./onboarding.js');
            s = await showOnboarding({
                wasmLogin: async (server, email, pw, deviceName, { allowLegacyKdf = false } = {}) => {
                    const pin = await loadKdfPin(server, email);
                    let session = await mod.wasm_login(server, email, pw, deviceName,
                        await getDeviceId(), pin, allowLegacyKdf);
                    if (allowLegacyKdf) {
                        session = await mod.wasm_upgrade_kdf(session, pw, deviceName, null);
                    }
                    await saveKdfPinFromSession(server, email, session);
                    audit.record({ kind: audit.KINDS.Login, target: email, detail: new URL(server).origin,
                        result: audit.RESULTS.ok });
                    password = pw;
                    return session;
                },
                wasmRegister: (server, email, name, pw, iters) =>
                    mod.wasm_register(server, email, name, pw, iters),
                ...(vmServerUrl() ? { defaultServerUrl: vmServerUrl() } : {}),
            });
            try {
                await saveSession(s, { password });
            } finally {
                password = null;
            }
            firstSignIn = true;
        }
        await setSession(s);
        return openVault(firstSignIn, { preloadedSavedCopy: firstSignIn ? false : preloadedSavedCopy });
    })();
    bootstrapPromise.catch(() => { bootstrapPromise = null; });
    return bootstrapPromise;
}

export async function unlock(password) {
    preloadEncryptedSyncBox();
    const state = await lockState();
    if (state === 'legacy-locked') {
        const legacy = await loadSession();
        if (!legacy) throw new Error('the session expired -- sign in again');
        await setSession(legacy);
        await verifyMasterPasswordRemote(password);
        await saveSession(legacy, { password });
    } else if (state === 'locked') {
        await setSession(await unlockSession(password));
    } else if (state === 'unlocked') {
        await setSession(await loadSession());
    } else {
        throw new Error('signed out -- sign in again');
    }
    bootstrapPromise = openVault(false);
    return bootstrapPromise;
}

async function armPasskeyUnlock() {
    try {
        const [software, existing] = await Promise.all([
            loadSoftwareIdentity(),
            loadPasskeyUnlock(),
        ]);
        if (!software || !software.armored_pubkey) return;
        if (existing && existing.v === 1 && existing.blob && existing.pubkey === software.armored_pubkey) {
            return;
        }
        const dk = await currentDataKey();
        if (!dk) return;
        try {
            const mod = await ensureWasm();
            const sealed = mod.wasm_encrypt_to_age(dk, software.armored_pubkey);
            await savePasskeyUnlock({ v: 1, blob: bytesToB64(sealed), pubkey: software.armored_pubkey });
        } finally {
            dk.fill(0);
        }
    } catch (e) {
        console.warn('[ragewarden] passkey unlock not armed:', e);
    }
}

export async function passkeyUnlockAvailable() {
    try {
        const sealed = await loadPasskeyUnlock();
        const software = await loadSoftwareIdentity();
        return !!(sealed && software && sealed.pubkey === software.armored_pubkey);
    } catch {
        return false;
    }
}

export async function unlockWithPasskey() {
    preloadEncryptedSyncBox();
    const [sealed, state, mod] = await Promise.all([
        loadPasskeyUnlock(),
        lockState(),
        ensureWasm(),
    ]);
    if (!sealed || !sealed.blob) {
        throw new Error('passkey unlock is not set up in this browser session -- use the master password');
    }
    if (state !== 'locked' && state !== 'unlocked') {
        throw new Error('this vault needs the master password once');
    }
    await withSoftwareSecret({
        action: 'unlock', destination: 'this vault',
        origin: (typeof location !== 'undefined' && location.origin) || '',
    }, async (secret) => {
        const dk = mod.wasm_decrypt_with_software(b64ToBytes(sealed.blob), secret);
        try {
            await setSession(await unlockWithDataKey(dk));
        } finally {
            dk.fill(0);
        }
    });
    audit.record({ kind: audit.KINDS.Login, target: 'passkey unlock', detail: 'this browser', result: audit.RESULTS.ok });
    bootstrapPromise = openVault(false);
    return bootstrapPromise;
}

function forgetUnlocked() {
    const closing = sessionHandle;
    sessionHandle = null;
    if (closing !== null) ensureWasm().then(m => m.wasm_session_close(closing)).catch(() => {});
    sessionBlob = null;
    snapshot = null;
    registryCache = [];
    ciphersById.clear();
    bootstrapPromise = null;
    view = { logins: [], byKind: [], folders: [] };
    // test-hooks:begin
    if (typeof window !== 'undefined' && testHooksEnabled()) {
        window.VAULT = [];
        window.ITEMS_BY_KIND = [];
        window.FOLDERS = [];
        window.__ragewardenSession = null;
    }
    // test-hooks:end
}

export async function lock() {
    forgetUnlocked();
    await lockSession();
    notifyWorker();
    if (typeof window !== 'undefined') {
        try { window.dispatchEvent(new CustomEvent('ragewarden:locked')); } catch {}
    }
}

if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
        if (area === 'session' && changes[STORAGE_KEYS.unlockKey]
            && !changes[STORAGE_KEYS.unlockKey].newValue && sessionBlob) {
            forgetUnlocked();
            try { window.dispatchEvent(new CustomEvent('ragewarden:locked')); } catch {}
        }
    });
}

function activity() {
    touchSession().catch(() => {});
}

async function afterWrite() {
    await fetchVault();
    attachToWindow();
    notifyWorker();
}

function notifyVaultUpdated() {
    if (typeof window !== 'undefined') {
        try { window.dispatchEvent(new CustomEvent('ragewarden:vault-updated')); } catch {}
    }
}

function applyOptimisticCipher(id, patch) {
    mutationGen += 1;
    if (!snapshot || !Array.isArray(snapshot.ciphers)) return () => {};
    const prev = ciphersById.get(id);
    if (!prev) return () => {};
    const idx = snapshot.ciphers.findIndex(c => c.id === id);
    if (patch === null) {
        if (idx >= 0) snapshot.ciphers.splice(idx, 1);
        ciphersById.delete(id);
    } else {
        const next = { ...prev, ...patch };
        if (idx >= 0) snapshot.ciphers[idx] = next;
        ciphersById.set(id, next);
    }
    attachToWindow();
    notifyVaultUpdated();
    return () => {
        if (!snapshot || !Array.isArray(snapshot.ciphers)) return;
        const curIdx = snapshot.ciphers.findIndex(c => c.id === id);
        if (curIdx >= 0) snapshot.ciphers[curIdx] = prev;
        else if (idx >= 0) snapshot.ciphers.splice(Math.min(idx, snapshot.ciphers.length), 0, prev);
        else snapshot.ciphers.push(prev);
        ciphersById.set(id, prev);
        attachToWindow();
        notifyVaultUpdated();
    };
}

function afterSingleCipherWrite(saved) {
    mutationGen += 1;
    if (!saved || !saved.id || !snapshot || !Array.isArray(snapshot.ciphers)) {
        return afterWrite();
    }
    const prev = ciphersById.get(saved.id);
    // Metadata/folder edits do not change the rage header, so preserve decryptable from prev.
    const merged = prev && saved.rage === prev.rage
        ? { ...saved, decryptable: prev.decryptable }
        : saved;
    const idx = snapshot.ciphers.findIndex(c => c.id === merged.id);
    if (idx >= 0) snapshot.ciphers[idx] = merged;
    else snapshot.ciphers.push(merged);
    ciphersById.set(merged.id, merged);
    attachToWindow();
    seedWorkerSnapshot(snapshot);
    if (merged.raw) patchSavedCipher(merged.raw).catch(() => {});
    return Promise.resolve();
}

function notOnThisDeviceError(cipher) {
    const n = cipherRecipientCount(cipher);
    const err = new Error(n > 0
        ? `this item is wrapped to ${n} recipient${n === 1 ? '' : 's'}, none on this `
          + 'device -- re-wrap it from a device that holds one of its keys. '
          + 'Nothing was decrypted.'
        : 'this item is not encrypted for this device -- re-wrap it from a device '
          + 'that holds one of its keys. Nothing was decrypted.');
    err.code = 'no_matching_identity';
    return err;
}

function receiptSummary(receipts) {
    const list = Array.isArray(receipts) ? receipts : [];
    return {
        backends: list.map(r => (r && (r.tapBackend || r.backend)) || 'unknown'),
        mock: list.some(r => r && r.mock === true),
    };
}

async function audited(kind, target, detail, fn) {
    activity();
    try {
        const out = await fn();
        audit.record({
            kind, target, detail, result: audit.RESULTS.ok,
            ...(out && out.receipts ? receiptSummary(out.receipts) : {}),
        });
        return out;
    } catch (err) {
        audit.record({
            kind, target, detail,
            result: isUserDecline(err) ? audit.RESULTS.declined : audit.RESULTS.failed,
            code: (err && err.code) || '',
            error: (err && err.message) || String(err),
        });
        throw err;
    }
}

async function unlockOnce(itemId, ctx) {
    if (!sessionBlob) throw new Error('Ragewarden is locked');
    const cipher = ciphersById.get(itemId);
    if (!cipher) throw new Error(`unknown item ${itemId}`);
    if (isInternalCipher(cipher)) {
        throw new Error('this entry is Ragewarden bookkeeping, not an item');
    }
    if (!cipherDecryptable(cipher)) throw notOnThisDeviceError(cipher);

    await ensureWasm();
    let out;
    try {
        out = await unlockCipherField({
            session: wasmSession(),
            cipher,
            fieldName: ctx.fieldName || 'password',
            asBytes: !!ctx.asBytes,
            relayCredentials: async () => relayCredentials,
            action: ctx.action,
            destination: ctx.destination || '',
            origin: ctx.origin || (typeof location !== 'undefined' && location.origin) || '',
        });
    } catch (err) {
        throw friendlyDecryptError(err, cipher);
    }
    bumpCounter('js_decrypt');
    return out;
}

export async function revealPassword(itemId, fieldName = 'password') {
    const cipher = ciphersById.get(itemId);
    const out = await audited(audit.KINDS.Reveal, itemId, (cipher && cipher.name) || '',
        () => unlockOnce(itemId, {
            action: 'reveal', destination: (cipher && cipher.site) || 'this window', fieldName,
        }));
    return out.value;
}

function rawHasTotp(c) {
    const login = c && c.raw && (c.raw.Login || c.raw.login);
    return !!(login && (login.Totp || login.totp));
}

export async function totpCode(itemId) {
    const cipher = ciphersById.get(itemId);
    const fieldName = cipher && ((!cipher.rage && rawHasTotp(cipher))
        || (cipher.protected_fields || []).includes('totp')) ? 'totp' : 'password';
    const out = await audited(audit.KINDS.Totp, itemId, (cipher && cipher.name) || '',
        () => unlockOnce(itemId, { action: 'totp', destination: 'this screen', fieldName }));
    let seed = out.value;
    try {
        const mod = await ensureWasm();
        const r = mod.wasm_totp_generate(String(seed).trim());
        return { code: r.code, secondsRemaining: r.seconds_remaining, period: r.period };
    } catch (err) {
        throw new Error(`this item does not hold a TOTP seed (${(err && err.message) || err})`);
    } finally {
        seed = '';
    }
}

export async function autofillPassword(itemId, destination) {
    if (!destination) throw new Error('autofill needs the destination origin');
    const cipher = ciphersById.get(itemId);
    const out = await audited(audit.KINDS.Autofill, itemId, destination,
        () => unlockOnce(itemId, { action: 'autofill', destination, fieldName: 'password' }));
    return out.value;
}

export const CLIPBOARD_CLEAR_SECONDS = 30;

export async function copySecret(value) {
    const via = await writeClipboard(value);
    let clearAt = null;
    if (backgroundAvailable()) {
        try {
            const r = await bgSend({ kind: 'clipboard.scheduleClear', seconds: CLIPBOARD_CLEAR_SECONDS });
            if (r && r.ok) clearAt = r.clearAt;
        } catch {}
    }
    return { via, clearAt };
}

export async function copyPassword(itemId, fieldName = 'password') {
    const cipher = ciphersById.get(itemId);
    const out = await audited(audit.KINDS.Copy, itemId, (cipher && cipher.name) || '',
        () => unlockOnce(itemId, {
            action: 'copy', destination: 'the clipboard', fieldName,
        }));
    let value = out.value;
    try {
        const { via, clearAt } = await copySecret(value);
        return { copied: true, chars: value.length, via, clearAt };
    } finally {
        value = '';
        out.value = '';
    }
}

export async function clearClipboardNow() {
    if (backgroundAvailable()) bgSend({ kind: 'clipboard.cancelClear' }).catch(() => {});
    return clearClipboard();
}

function serverBaseUrl(session) {
    const api = (session && session.api_url) || '';
    if (!api) {
        throw new Error('this session carries no api_url; cannot re-check the master password');
    }
    return api.replace(/\/api\/?$/, '');
}

async function verifyMasterPasswordRemote(password) {
    if (typeof password !== 'string' || password.length === 0) {
        throw new Error('enter your master password');
    }
    const mod = await ensureWasm();
    const device = 'ragemanifest-verify@'
        + ((typeof navigator !== 'undefined' && navigator.userAgent.split(' ')[0]) || 'browser');
    try {
        const server = serverBaseUrl(sessionBlob);
        await mod.wasm_login(server, sessionBlob.email, password, device,
            await getDeviceId(), await loadKdfPin(server, sessionBlob.email), false);
    } catch (err) {
        throw new Error((err && err.message) || String(err));
    }
    return true;
}

export async function verifyMasterPassword(password) {
    if (!sessionBlob) throw new Error('Ragewarden is locked');
    if (typeof password !== 'string' || password.length === 0) {
        throw new Error('enter your master password');
    }
    if ((await lockState()) === 'unlocked') {
        if (!await verifyLocalPassword(password)) throw new Error('wrong master password');
        return true;
    }
    return verifyMasterPasswordRemote(password);
}

async function localStandInRecipients() {
    if (!backendIsMock()) return [];
    const software = await loadSoftwareIdentity();
    if (!software || !software.armored_pubkey) return [];
    return [{ type: 'software_passphrase', armored_pubkey: software.armored_pubkey }];
}

async function withoutPairedPasskeyHoles(recipients, skipped) {
    if (!skipped.some(s => s && s.reason === 'no_local_authenticator')) return skipped;

    const software = await loadSoftwareIdentity();
    if (!software || !software.armored_pubkey || !software.wrap_credential_id_b64) return skipped;

    const twinIsWrappedTo = recipients.some(r => r
        && r.type === 'software_passphrase'
        && r.armored_pubkey === software.armored_pubkey);
    if (!twinIsWrappedTo) return skipped;

    const coveredId = await passkeyRegistryEntryId(software.wrap_credential_id_b64);
    return skipped.filter(s => !(s
        && s.reason === 'no_local_authenticator'
        && s.id === coveredId));
}

async function ownPasskeyEntryIds() {
    const ids = [];
    for (const r of await loadAllPasskeyRecipients()) {
        if (r && r.credential_id_b64) ids.push(await passkeyRegistryEntryId(r.credential_id_b64));
    }
    return ids;
}

let pending = [];

function trustAccount() {
    const s = sessionBlob || {};
    return `${serverBaseUrl(s) || ''}|${String(s.email || '').toLowerCase()}`;
}

async function trustState() {
    return (await loadTrustedKeys(trustAccount())) || null;
}

async function storeTrust(state) {
    if (state) await saveTrustedKeys(trustAccount(), state);
}

async function trustOwn(fingerprints) {
    if (!Array.isArray(fingerprints) || fingerprints.length === 0) return;
    const state = (await trustState()) || { initialized: false, trusted: [] };
    state.trusted = [...new Set([...(state.trusted || []), ...fingerprints])];
    await storeTrust(state);
}

export async function pendingKeys() {
    if (!sessionBlob) return [];
    await encryptSelection().catch(() => {});
    const mod = await ensureWasm();
    return pending.map(p => ({ ...p, shortFingerprint: mod.wasm_short_fingerprint(p.fingerprint) }));
}

export async function approveKey(fingerprint) {
    const key = pending.find(p => p.fingerprint === fingerprint);
    return audited(audit.KINDS.EnrollIdentity, String((key && key.displayName) || fingerprint),
        'approved on this browser', async () => {
            if (!key) throw new Error('that key is not waiting for approval');
            const state = (await trustState()) || { initialized: true, trusted: [] };
            state.trusted = [...new Set([...(state.trusted || []), fingerprint])];
            await storeTrust(state);
            pending = pending.filter(p => p.fingerprint !== fingerprint);
            return { approved: fingerprint };
        });
}

export async function rejectKey(entryId) {
    const out = await removeRecipient(entryId);
    pending = pending.filter(p => p.id !== entryId);
    return out;
}

async function encryptSelection({ withOwnPasskeys = false, previewOnly = false } = {}) {
    if (!previewOnly) {
        await registryChain;
        cancelSavedCopy();
    }
    const mod = await ensureWasm();
    const selection = await mod.wasm_select_encrypt_recipients(wasmSession(),
        withOwnPasskeys ? await ownPasskeyEntryIds() : null, previewOnly, await trustState());
    if (selection && selection.trustState) await storeTrust(selection.trustState);
    pending = (selection && Array.isArray(selection.pending)) ? selection.pending : [];
    const recipients = (selection && selection.recipients) ? selection.recipients.slice() : [];
    const rawSkipped = (selection && selection.skipped) ? selection.skipped : [];
    for (const standIn of await localStandInRecipients()) {
        const already = recipients.some(r => r
            && r.type === standIn.type
            && r.armored_pubkey === standIn.armored_pubkey);
        if (!already) recipients.push(standIn);
    }
    const skipped = await withoutPairedPasskeyHoles(recipients, rawSkipped);
    return { recipients, skipped };
}

async function selectEncryptRecipients() {
    const { recipients, skipped } = await encryptSelection();
    const unreachable = skipped.filter(s => s.reason === 'no_local_authenticator');
    if (unreachable.length > 0) {
        console.warn(
            'ragewarden: not wrapping to ' + unreachable.length + ' recipient(s) whose '
            + 'authenticator this browser cannot reach during a write: '
            + unreachable.map(s => s.id + ' (' + s.kind + ')').join(', '),
        );
    }
    return recipients;
}

async function buildEncryptRecipients() {
    return selectEncryptRecipients();
}

async function sealWithOwnPasskey(recipients, { action, destination, cipherId }) {
    const local = new Set((await loadAllPasskeyRecipients()).map(r => r.credential_id_b64));
    const credOf = r => bytesToB64(Uint8Array.from(r.credential_id || []));
    const mine = recipients.filter(r => r && r.type === 'passkey_prf' && local.has(credOf(r)));
    if (mine.length === 0) return { recipients, table: [] };
    const pairs = mine.map(r => ({
        credentialId: credOf(r),
        salt: bytesToB64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
        rpId: r.rp_id,
    }));
    const tap = await CEREMONY.prfTap({ pairs, rpId: pairs[0].rpId, action, destination, cipherId });
    const canon = v => (v instanceof Uint8Array ? bytesToB64(v) : String(v))
        .replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    const sameId = (a, b) => canon(a) === canon(b);
    const used = pairs.length === 1 ? pairs[0] : pairs.find(p => sameId(p.credentialId, tap.credentialId));
    if (!used) throw new Error('the authenticator answered for a passkey this write did not offer');
    const table = [{
        rp_id: used.rpId,
        credential_id_b64: used.credentialId,
        salt_b64: used.salt,
        prf_output_b64: bytesToB64(tap.prfOutput),
    }];
    if (tap.prfOutput && tap.prfOutput.fill) tap.prfOutput.fill(0);
    bumpCounter('prf');
    const kept = recipients.filter(r => !(mine.includes(r) && credOf(r) !== used.credentialId));
    return { recipients: kept, table };
}

async function writeRecipients() {
    const { recipients } = await encryptSelection({ withOwnPasskeys: true });
    if (recipients.length === 0) throw new Error('no recipients in registry -- enroll a passkey first');
    return recipients;
}

export async function previewEncryptRecipients() {
    if (!sessionBlob) throw new Error('not signed in');
    return encryptSelection({ previewOnly: true });
}

function buildPlaintextFields({ name, plaintext, type, username, site }) {
    const fields = { name, rage: plaintext };
    if (type === 'login') fields.cipher_type = 'login';
    if (username) fields.username = username;
    if (site) fields.site = site;
    return fields;
}

export async function setCipher(name, plaintext, opts = {}) {
    return withOfflineQueue(() => audited(audit.KINDS.Set, String(name), String(opts.type || 'note'), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        const mod = await ensureWasm();
        const sealed = await sealWithOwnPasskey(await writeRecipients(),
            { action: 'save', destination: 'this vault', cipherId: '' });
        const fields = buildPlaintextFields({
            name, plaintext, type: opts.type, username: opts.username, site: opts.site,
        });
        const saved = sealed.table.length > 0
            ? await mod.wasm_create_cipher_with_prf(wasmSession(), fields, sealed.recipients, sealed.table)
            : await mod.wasm_create_cipher(wasmSession(), fields, sealed.recipients);
        await afterWrite();
        return saved;
    }));
}

function revisionOf(id) {
    const raw = (ciphersById.get(id) || {}).raw || {};
    return raw.RevisionDate ?? raw.revisionDate ?? null;
}

function rewriteOpts(id, { allowLost = false, ignoreLost = [] } = {}) {
    return { expectedRevision: revisionOf(id), allowLost: !!allowLost, ignoreLost };
}

async function twinCoveredDescriptors(recipients) {
    const software = await loadSoftwareIdentity();
    if (!software || !software.armored_pubkey || !software.wrap_credential_id_b64) return [];
    const twin = recipients.some(r => r && r.type === 'software_passphrase' && r.armored_pubkey === software.armored_pubkey);
    if (!twin) return [];
    const url = String(software.wrap_credential_id_b64).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return [`webauthn-prf-v1:${url}`];
}

async function rewriteFailure(err) {
    if (err && err.code === 'conflict') {
        try { await afterWrite(); } catch {}
        const e = new Error('This item changed on another device. The vault was refreshed: '
            + 'open it again and make your change once more.');
        e.code = 'conflict';
        return e;
    }
    return err;
}

async function writeRewrapped(id, changed, secret, recipients, opts = {}) {
    const mod = await ensureWasm();
    const sealed = await sealWithOwnPasskey(recipients, { action: 'save', destination: 'this vault', cipherId: id });
    const fields = { ...changed, rage: secret };
    let saved;
    try {
        saved = sealed.table.length > 0
            ? await mod.wasm_update_cipher_with_prf(wasmSession(), id, fields, sealed.recipients, sealed.table,
                rewriteOpts(id, opts))
            : await mod.wasm_update_cipher(wasmSession(), id, fields, sealed.recipients, rewriteOpts(id, opts));
    } catch (err) {
        throw await rewriteFailure(err);
    }
    await afterWrite();
    return saved;
}

function changedFields(id, { name, username, site } = {}) {
    const cipher = ciphersById.get(id) || {};
    const out = {};
    if (typeof name === 'string' && name.trim() && name !== cipher.name) out.name = name;
    if (typeof username === 'string' && username !== (cipher.username || '')) out.username = username;
    if (typeof site === 'string' && site !== (cipher.site || '')) out.site = site;
    return out;
}

async function requireRecipients() {
    const recipients = await buildEncryptRecipients();
    if (recipients.length === 0) throw new Error('no recipients in registry');
    return recipients;
}

export async function editCipher(id, name, plaintext, opts = {}) {
    return withOfflineQueue(() => audited(audit.KINDS.Update, String(id), String(name), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!id) throw new Error('id required');
        if (!ciphersById.has(id)) throw new Error(`unknown cipher ${id}`);
        const changed = changedFields(id, { name, username: opts.username, site: opts.site });
        if (plaintext === null || plaintext === undefined) {
            if (Object.keys(changed).length === 0) return { id, unchanged: true };
            const rollback = applyOptimisticCipher(id, changed);
            const mod = await ensureWasm();
            let saved;
            try {
                saved = await mod.wasm_edit_cipher(wasmSession(), id, changed);
            } catch (err) {
                rollback();
                throw await rewriteFailure(err);
            }
            await afterSingleCipherWrite(saved);
            return saved;
        }
        const cipher = ciphersById.get(id);
        if (refusesSingleSecret(cipher.kind, cipher.protected_fields)) {
            throw multiFieldError(cipher.kind, cipher.protected_fields);
        }
        try {
            return await writeRewrapped(id, changed, plaintext, await writeRecipients(),
                { allowLost: opts.allowLost });
        } catch (err) {
            if (err && err.code === 'multi_field') throw multiFieldError(cipher.kind, cipher.protected_fields);
            throw err;
        }
    }));
}

export async function rotateCipher(id) {
    return withOfflineQueue(() => audited(audit.KINDS.Rotate, String(id), '', async () => {
        if (!sessionBlob) throw new Error('not signed in');
        const cipher = ciphersById.get(id);
        if (!cipher) throw new Error(`unknown cipher ${id}`);
        const recipients = await writeRecipients();
        if (!cipher.rage) {
            const { value } = await unlockOnce(id, {
                action: 'rotate', destination: cipher.site || cipher.name, fieldName: primaryField(cipher.kind),
            });
            return writeRewrapped(id, {}, value, recipients);
        }
        const { bytes } = await unlockOnce(id, {
            action: 'rotate', destination: cipher.site || cipher.name, fieldName: '*', asBytes: true,
        });
        try {
            const mod = await ensureWasm();
            const sealed = await sealWithOwnPasskey(recipients, { action: 'save', destination: 'this vault', cipherId: id });
            const saved = await mod.wasm_rewrap_payload(wasmSession(), id, bytes, sealed.recipients,
                sealed.table.length > 0 ? sealed.table : null, rewriteOpts(id));
            await afterWrite();
            return saved;
        } catch (err) {
            throw await rewriteFailure(err);
        } finally {
            if (bytes && bytes.fill) bytes.fill(0);
        }
    }));
}

export async function setFolder(id, folderId) {
    return withOfflineQueue(() => audited(audit.KINDS.Update, String(id), `folder:${folderId || ''}`, async () => {
        if (!sessionBlob) throw new Error('not signed in');
        const rollback = applyOptimisticCipher(id, { folder_id: folderId || null });
        const mod = await ensureWasm();
        let saved;
        try {
            saved = await mod.wasm_set_folder(wasmSession(), id, folderId || null);
        } catch (err) {
            rollback();
            throw err;
        }
        await afterSingleCipherWrite(saved);
        return saved;
    }));
}

export async function generatePassword({ length = 20, lowercase = true, uppercase = true,
    digits = true, symbols = true } = {}) {
    const mod = await ensureWasm();
    return mod.wasm_generate_password(length, lowercase, uppercase, digits, symbols);
}

export async function generatePassphrase({ words = 6, separator = '-', capitalize = false,
    includeNumber = false } = {}) {
    const mod = await ensureWasm();
    return mod.wasm_generate_passphrase_with(words, separator, capitalize, includeNumber);
}

async function typedValues(id, { includeSecrets = false } = {}) {
    const cipher = ciphersById.get(id);
    if (!cipher) throw new Error(`unknown cipher ${id}`);
    const spec = ITEM_KINDS[cipher.kind];
    if (!spec || !spec.block) return {};
    const mod = await ensureWasm();
    const out = {};
    for (const { name, secret } of spec.fields) {
        if ((secret && !includeSecrets) || (cipher.protected_fields || []).includes(name)) continue;
        try {
            const bytes = await mod.wasm_decrypt_cipher_field(wasmSession(), cipher, name, null);
            out[name] = new TextDecoder().decode(bytes);
            if (bytes && bytes.fill) bytes.fill(0);
        } catch {}
    }
    return out;
}

export async function itemDetails(id) {
    return typedValues(id);
}

export async function saveItem(id, { kind, name, values = {}, protect = [], folderId = null, allowLost = false }) {
    return withOfflineQueue(() => audited(id ? audit.KINDS.Update : audit.KINDS.Set, String(id || name), String(kind), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!isTypedKind(kind)) throw new Error(`saveItem edits cards, identities and SSH keys, not ${kind}`);
        const mod = await ensureWasm();
        const opts = cipherId => (cipherId ? rewriteOpts(cipherId, { allowLost }) : null);
        const sealedWrite = async (cipherId, item, fields) => {
            try {
                if (!fields) return await mod.wasm_save_item(wasmSession(), cipherId, item, null, [], null, opts(cipherId));
                const sealed = await sealWithOwnPasskey(await writeRecipients(),
                    { action: 'save', destination: 'this vault', cipherId: cipherId || '' });
                return await mod.wasm_save_item(wasmSession(), cipherId, item, fields, sealed.recipients,
                    sealed.table.length > 0 ? sealed.table : null, opts(cipherId));
            } catch (err) {
                throw await rewriteFailure(err);
            }
        };
        let saved;
        if (!id) {
            const { draft, protectedFields } = buildDraft(kind, { name, values, protect, folderId });
            saved = await sealedWrite(null, draft, protectedFields);
        } else {
            const cipher = ciphersById.get(id);
            if (!cipher) throw new Error(`unknown cipher ${id}`);
            const args = {
                name, previousName: cipher.name, values, protect,
                previous: await typedValues(id, { includeSecrets: true }),
                wasProtected: cipher.protected_fields || [],
            };
            let plan = planEdit(kind, args);
            if (plan.needsPayload) {
                let { value } = await unlockOnce(id, {
                    action: 'edit', destination: 'this vault', fieldName: '*',
                });
                try {
                    plan = planEdit(kind, { ...args, payload: mod.wasm_open_payload(cipher, value) });
                } finally {
                    value = '';
                }
            }
            if (!plan.protectedFields && Object.keys(plan.edit).length === 0) return { id, unchanged: true };
            saved = await sealedWrite(id, plan.edit, plan.protectedFields);
        }
        await afterWrite();
        return saved;
    }));
}

export async function stanzaSummary(id) {
    const cipher = ciphersById.get(id);
    if (!cipher) throw new Error(`unknown cipher ${id}`);
    const mod = await ensureWasm();
    return mod.wasm_rage_stanza_summary(wasmSession(), cipher, 'password');
}

export async function deleteCipher(id) {
    return withOfflineQueue(() => audited(audit.KINDS.Delete, String(id), String(''), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!id) throw new Error('id required');
        const rollback = applyOptimisticCipher(id, null);
        const mod = await ensureWasm();
        try {
            await mod.wasm_delete_cipher(wasmSession(), id);
        } catch (err) {
            rollback();
            throw err;
        }
        seedWorkerSnapshot(snapshot);
        removeSavedCipher(id).catch(() => {});
        return { deleted: id };
    }));
}

export async function createFolder(name) {
    return withOfflineQueue(() => audited(audit.KINDS.CreateFolder, String(name), String(''), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!name) throw new Error('name required');
        const mod = await ensureWasm();
        const f = await mod.wasm_create_folder(wasmSession(), name);
        await afterWrite();
        return f;
    }));
}

export async function renameFolder(folderId, name) {
    return withOfflineQueue(() => audited(audit.KINDS.RenameFolder, String(folderId), String(name), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!folderId) throw new Error('folderId required');
        if (!name) throw new Error('name required');
        const mod = await ensureWasm();
        const f = await mod.wasm_update_folder(wasmSession(), folderId, name);
        await afterWrite();
        return f;
    }));
}

export async function deleteFolder(folderId) {
    return withOfflineQueue(() => audited(audit.KINDS.DeleteFolder, String(folderId), String(''), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!folderId) throw new Error('folderId required');
        const mod = await ensureWasm();
        await mod.wasm_delete_folder(wasmSession(), folderId);
        await afterWrite();
        return { deleted: folderId };
    }));
}

export async function enrollBackupPasskey(opts = {}) {
    const label = opts.label || 'Backup passkey';
    return audited(audit.KINDS.EnrollIdentity, label, '', async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!enrolmentPossible()) throw new Error('WebAuthn unavailable in this context');
        const enrolled = await CEREMONY.enroll({ rpId: opts.rpId || defaultRpId(), label });
        await savePasskeyRecipient(enrolled.record);
        const refusal = registryPublishRefusal('this browser\'s backup passkey');
        if (refusal) return { passkeyRecord: enrolled.record, publishedToRegistry: false };
        const wasm = await ensureWasm();
        const entry = await passkeyRecordToRegistryEntry(enrolled.record);
        const r = await serialRegistry(async () => published(
            await withServerOnly(() => wasm.wasm_publish_recipient_to_registry(wasmSession(), entry))));
        return { passkeyRecord: enrolled.record, registryEntryId: entry.id, publishedToRegistry: !r.refused.length };
    });
}

export async function generateRecovery() {
    if (!sessionBlob) throw new Error('not signed in');
    const mod = await ensureWasm();
    const gen = mod.wasm_generate_recovery_phrase();
    const armoredPubkey = gen.armored_pubkey ?? gen.armoredPubkey;
    const phrase = gen.phrase;
    if (!armoredPubkey || !phrase) throw new Error('recovery generate returned unexpected shape');
    return { phrase, armoredPubkey };
}

export async function publishRecovery(armoredPubkey, label = 'Paper backup') {
    return audited(audit.KINDS.EnrollIdentity, String(label), '', async () => {
        if (!sessionBlob) throw new Error('not signed in');
        const clean = String(armoredPubkey || '').trim();
        if (!isValidPqPubkey(clean)) throw new Error('PQ backup key required');
        const mod = await ensureWasm();
        const digest = await globalThis.crypto.subtle.digest(
            'SHA-256', new TextEncoder().encode(clean));
        const idDigest = Array.from(new Uint8Array(digest))
            .map(b => b.toString(16).padStart(2, '0')).join('');
        const entry = {
            id: 'paper-recovery-' + idDigest.slice(0, 32),
            kind: 'Recovery',
            displayName: label,
            deviceLabel: 'Browser extension',
            createdAt: Date.now(),
            defaultEncrypt: true,
            recoveryArmoredPubkey: clean,
        };
        const r = await serialRegistry(async () => published(
            await withServerOnly(() => mod.wasm_publish_recipient_to_registry(wasmSession(), entry))));
        if (r.refused.length) {
            throw new Error('Recovery key revoked. Generate a new phrase.');
        }
        return { registryEntryId: entry.id, armoredPubkey: clean };
    });
}

export async function exportRecoveryPublicKey(phrase, { purpose = 'vault', index = 0 } = {}) {
    const clean = String(phrase || '').trim().toLowerCase().split(/\s+/).join(' ');
    if (!clean) throw new Error('Enter recovery phrase');
    const mod = await ensureWasm();
    const idx = Number.isInteger(index) && index >= 0 ? index : 0;
    const label = String(purpose || 'vault').trim() || 'vault';
    if (typeof mod.wasm_recovery_export_public_key === 'function') {
        const res = mod.wasm_recovery_export_public_key(clean, label, idx);
        const armoredPubkey = typeof res === 'string'
            ? res
            : (res && (res.armored_pubkey ?? res.armoredPubkey));
        if (!isValidPqPubkey(armoredPubkey)) throw new Error('PQ backup key required');
        return { armoredPubkey, purpose: label, index: idx, derived: true };
    }
    if (label !== 'vault' || idx !== 0) {
        throw new Error('Child derivation needs updated WASM');
    }
    const { pubkey, secret } = phraseKey(mod, clean);
    secret.fill(0);
    if (!isValidPqPubkey(pubkey)) throw new Error('PQ backup key required');
    return { armoredPubkey: pubkey, purpose: 'vault', index: 0, derived: false };
}

export async function importBackupPublicKey(input, label = 'Paper backup') {
    if (!sessionBlob) throw new Error('not signed in');
    const raw = String(input || '').trim();
    if (!raw) throw new Error('Paste backup public key');
    let pubkey = raw;
    if (raw.includes('rw-pub:')) {
        const asm = createPubkeyAssembler();
        const tokens = raw.split(/\s+/).filter(t => t.startsWith('rw-pub:'));
        if (tokens.length === 0) throw new Error('Invalid backup key frame');
        for (const frame of tokens) asm.push(frame);
        pubkey = await asm.finish();
    }
    if (!isValidPqPubkey(pubkey)) throw new Error('PQ backup key required');
    return publishRecovery(pubkey, String(label || 'Paper backup').trim() || 'Paper backup');
}

function localRevokedFromState(state) {
    return [...new Set(
        ((state && Array.isArray(state.revoked)) ? state.revoked : [])
            .map(r => String(r || '').trim().toLowerCase())
            .filter(Boolean),
    )];
}

async function fetchRegistryFresh(mod) {
    if (typeof mod.wasm_fetch_registry_fresh === 'function') {
        return withServerOnly(() => mod.wasm_fetch_registry_fresh(wasmSession()));
    }
    return withServerOnly(() => mod.wasm_fetch_registry(wasmSession()));
}

async function findOwnPublishedEntry(entries, mod, localRevoked = []) {
    const list = Array.isArray(entries) ? entries : [];
    const revokedSet = new Set(localRevoked);
    const passkeys = await loadAllPasskeyRecipients();
    if (passkeys.length > 0) {
        for (const pk of passkeys) {
            if (!pk || !pk.credential_id_b64) continue;
            const pkId = await passkeyRegistryEntryId(pk.credential_id_b64);
            const found = list.find(e => e && String(e.id) === pkId);
            if (found && !revokedSet.has(String(mod.wasm_registry_fingerprint(found) || '').toLowerCase())) {
                return found;
            }
        }
    }
    const software = await loadSoftwareIdentity();
    if (software && software.armored_pubkey) {
        const swId = 'browser-sw-' + (await sha256Hex(software.armored_pubkey)).slice(0, 32);
        const found = list.find(e => e && String(e.id) === swId);
        if (found && !revokedSet.has(String(mod.wasm_registry_fingerprint(found) || '').toLowerCase())) {
            return found;
        }
    }
    return null;
}

export async function ownPairingPayload({ withNonce = true } = {}) {
    if (!sessionBlob) throw new Error('not signed in');
    await registryChain;
    const mod = await ensureWasm();
    const state = await trustState().catch(() => null);
    const localRevoked = localRevokedFromState(state);
    const reg = await fetchRegistryFresh(mod).catch(() => null);
    const entries = (reg && Array.isArray(reg.entries)) ? reg.entries : [];
    const entry = await findOwnPublishedEntry(entries, mod, localRevoked);
    if (entry) {
        const fingerprint = mod.wasm_registry_fingerprint(entry);
        const deviceName = entry.displayName || 'This browser';
        const copyUri = encodePairingUri({ entryId: entry.id, fingerprint, deviceName });
        const nonce = withNonce ? generatePairingNonce() : null;
        const uri = nonce
            ? encodePairingUri({ entryId: entry.id, fingerprint, deviceName, nonce })
            : copyUri;
        const sas = await shortSas(entry.id, fingerprint);
        return {
            entryId: entry.id,
            fingerprint,
            deviceName,
            uri,
            copyUri,
            nonce,
            sas,
            kind: entry.kind,
            localOnly: false,
        };
    }
    const software = await loadSoftwareIdentity();
    if (software && software.armored_pubkey) {
        const idDigest = await sha256Hex(software.armored_pubkey);
        const entryId = 'browser-sw-' + idDigest.slice(0, 32);
        const deviceName = 'This browser';
        const copyUri = encodePairingUri({ entryId, fingerprint: idDigest, deviceName });
        const sas = await shortSas(entryId, idDigest);
        return {
            entryId,
            fingerprint: idDigest,
            deviceName,
            uri: copyUri,
            copyUri,
            nonce: null,
            sas,
            kind: 'Software',
            localOnly: true,
        };
    }
    throw new Error('Enroll a passkey first');
}

export async function verifyPairingCode(uriText) {
    if (!sessionBlob) throw new Error('not signed in');
    const payload = parsePairingUri(uriText);
    const mod = await ensureWasm();
    const reg = await fetchRegistryFresh(mod);
    const entries = (reg && Array.isArray(reg.entries)) ? reg.entries : [];
    const seenIds = new Set();
    for (const e of entries) {
        if (!e || typeof e.id !== 'string') continue;
        if (seenIds.has(e.id)) {
            throw new Error('Registry contains duplicate device IDs');
        }
        seenIds.add(e.id);
    }
    const docRevoked = new Set(
        ((reg && Array.isArray(reg.revoked)) ? reg.revoked : [])
            .map(r => String((r && r.fingerprint) || '').trim().toLowerCase())
            .filter(Boolean),
    );
    const docRevokedIds = new Set(
        ((reg && Array.isArray(reg.revoked)) ? reg.revoked : [])
            .map(r => String((r && r.id) || ''))
            .filter(Boolean),
    );
    const state = await trustState();
    const localRevoked = new Set(localRevokedFromState(state));
    const entry = entries.find(e => e && String(e.id) === payload.entryId);
    if (!entry) throw new Error('Device not in registry');
    const ok = await verifyPairingEntry(payload, entry, e => mod.wasm_registry_fingerprint(e));
    if (!ok) throw new Error('Key fingerprint mismatch');
    if (docRevoked.has(payload.fingerprint)
        || docRevokedIds.has(payload.entryId)
        || localRevoked.has(payload.fingerprint)) {
        throw new Error('Device key has been revoked');
    }
    const sas = await shortSas(payload.entryId, payload.fingerprint);
    const shortFingerprint = mod.wasm_short_fingerprint(payload.fingerprint);
    return {
        entry,
        entryId: payload.entryId,
        fingerprint: payload.fingerprint,
        shortFingerprint,
        sas,
        deviceName: payload.deviceName || entry.displayName || entry.id,
        kind: entry.kind,
        nonce: payload.nonce || null,
    };
}

export async function pairAndSync(fingerprint, { sync = true, targetId = null, nonce = null } = {}) {
    if (!sessionBlob) throw new Error('not signed in');
    const fp = String(fingerprint || '').trim().toLowerCase();
    if (!fp) throw new Error('Missing fingerprint');
    const prev = (await trustState()) || { initialized: true, trusted: [], revoked: [] };
    const localRevoked = localRevokedFromState(prev);
    if (localRevoked.includes(fp)) {
        throw new Error('Key fingerprint has been revoked');
    }
    const state = {
        initialized: true,
        trusted: [...new Set([...(prev.trusted || []), fp])],
        revoked: localRevoked,
    };
    await storeTrust(state);
    pending = pending.filter(p => String(p.fingerprint || '').toLowerCase() !== fp);
    audit.record({
        kind: audit.KINDS.EnrollIdentity,
        target: fp.slice(0, 16),
        detail: 'paired',
        result: audit.RESULTS.ok,
    });
    let synced = 0;
    let failed = 0;
    if (sync) {
        const ids = [...ciphersById.values()]
            .filter(c => c && c.rage && !isInternalCipher(c) && cipherDecryptable(c))
            .map(c => c.id);
        if (ids.length > 0) {
            const res = await bulkProtect([], ids);
            synced = res.protected || 0;
            failed = (res.failed || []).length;
        }
    }
    let ackPublished = false;
    if (nonce && targetId) {
        try {
            const mod = await ensureWasm();
            if (typeof mod.wasm_publish_pair_ack === 'function') {
                const reg = await fetchRegistryFresh(mod);
                const entries = (reg && Array.isArray(reg.entries)) ? reg.entries : [];
                const ownEntry = await findOwnPublishedEntry(entries, mod, localRevoked);
                if (ownEntry && String(ownEntry.id) !== String(targetId)) {
                    const ownFp = String(mod.wasm_registry_fingerprint(ownEntry) || '').trim().toLowerCase();
                    if (ownFp && ownFp !== fp && !localRevoked.includes(ownFp)) {
                        ackPublished = !!(await serialRegistry(() => withServerOnly(() => mod.wasm_publish_pair_ack(
                            wasmSession(),
                            String(targetId),
                            fp,
                            String(ownEntry.id),
                            ownFp,
                            String(nonce),
                            localRevoked,
                        ))));
                    }
                }
            }
        } catch (err) {
            console.warn('[ragewarden] publish pair ack failed:', err);
        }
    }
    return { approved: fp, synced, failed, ackPublished };
}

export async function pollPairingAck({ targetId, targetFp, nonce }) {
    if (!sessionBlob) throw new Error('not signed in');
    if (!targetId || !targetFp || !nonce) return null;
    const mod = await ensureWasm();
    if (typeof mod.wasm_poll_pair_ack !== 'function') return null;
    const prev = await trustState();
    const localRevoked = localRevokedFromState(prev);
    const normalizedTargetFp = String(targetFp).trim().toLowerCase();
    const entry = await withServerOnly(() => mod.wasm_poll_pair_ack(
        wasmSession(),
        String(targetId),
        normalizedTargetFp,
        String(nonce),
        localRevoked,
    ));
    if (!entry) return null;
    const fp = String(mod.wasm_registry_fingerprint(entry) || '').trim().toLowerCase();
    if (!fp || localRevoked.includes(fp)) return null;
    const state = {
        initialized: true,
        trusted: [...new Set([
            ...((prev && Array.isArray(prev.trusted)) ? prev.trusted : []),
            fp,
        ])],
        revoked: localRevoked,
    };
    await storeTrust(state);
    pending = pending.filter(p => String(p.fingerprint || '').toLowerCase() !== fp);
    audit.record({
        kind: audit.KINDS.EnrollIdentity,
        target: fp.slice(0, 16),
        detail: 'paired in 1 scan',
        result: audit.RESULTS.ok,
    });
    if (typeof mod.wasm_consume_pair_acks === 'function') {
        serialRegistry(() => withServerOnly(() => mod.wasm_consume_pair_acks(
            wasmSession(),
            String(targetId),
            normalizedTargetFp,
        ))).catch((err) => {
            console.warn('[ragewarden] consume pair acks failed:', err);
        });
    }
    const sas = await shortSas(entry.id, fp);
    const shortFingerprint = mod.wasm_short_fingerprint(fp);
    return {
        entry,
        entryId: entry.id,
        fingerprint: fp,
        shortFingerprint,
        deviceName: entry.displayName || entry.deviceLabel || entry.id,
        kind: entry.kind,
        sas,
    };
}

export async function syncItemsToPairedDevice(fingerprint) {
    return pairAndSync(fingerprint, { sync: true });
}

export function kdfInfo() {
    const s = sessionBlob || {};
    const kdf = s.kdf || s.kdf_params || null;
    if (!kdf) return 'Argon2id / PBKDF2-SHA256';
    if (kdf.type === 'Argon2id' || kdf.kdf === 1) {
        return `Argon2id (${kdf.memory ?? kdf.kdfMemory ?? 64} MiB, t=${kdf.iterations ?? kdf.kdfIterations ?? 3}, p=${kdf.parallelism ?? kdf.kdfParallelism ?? 4})`;
    }
    return `PBKDF2-SHA256 (${kdf.iterations ?? kdf.kdfIterations ?? 600000})`;
}

export async function enrollRecovery(label = 'Paper recovery') {
    const { phrase, armoredPubkey } = await generateRecovery();
    const { registryEntryId } = await publishRecovery(armoredPubkey, label);
    return { phrase, armoredPubkey, registryEntryId };
}

export async function validateRecoveryPhrase(phrase) {
    const mod = await ensureWasm();
    try {
        mod.wasm_recovery_identity_from_phrase(phrase);
        return { ok: true };
    } catch (e) {
        return { ok: false, error: String((e && e.message) || e) };
    }
}

export async function listRecipients() {
    if (!sessionBlob) throw new Error('not signed in');
    const mod = await ensureWasm();
    const reg = await mod.wasm_fetch_registry(wasmSession());
    return (reg && reg.entries) ? reg.entries : [];
}

export async function removeRecipient(entryId) {
    return audited(audit.KINDS.RemoveRecipient, String(entryId), String(''), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!entryId) throw new Error('entryId required');
        const mod = await ensureWasm();
        const fingerprint = await serialRegistry(
            () => withServerOnly(() => mod.wasm_unpublish_from_registry(wasmSession(), entryId)));
        if (fingerprint) {
            const state = await trustState();
            if (state) {
                state.trusted = (state.trusted || []).filter(f => f !== fingerprint);
                await storeTrust(state);
            }
        }
        return { removed: entryId };
    });
}

export async function enrollPasskey(opts = {}) {
    return audited(audit.KINDS.EnrollIdentity, String(opts.label || 'Browser passkey'), String(''), async () => {
        if (!sessionBlob) throw new Error('not signed in');
        if (!enrolmentPossible()) {
            throw new Error('WebAuthn unavailable in this context');
        }
        const label = opts.label || 'Browser passkey';
        const rpId = opts.rpId || defaultRpId();

        const wasm = await ensureWasm();
        const combined = await passkeyEnrollWithSoftwareKey({ rpId, label }, wasm, CEREMONY);

        await savePasskeyRecipient(combined.passkeyRecord);
        await saveSoftwareIdentity(combined.softwareIdentity);

        const refusal = registryPublishRefusal('this browser\'s recipients');
        if (refusal) {
            console.warn(`[ragemanifest] enrolled locally only: ${refusal}`);
            await afterWrite();
            return {
                passkeyRecord: combined.passkeyRecord,
                softwareIdentity: combined.softwareIdentity,
                registryEntryIds: { passkey: '', software: '' },
                publishedToRegistry: false,
                notPublishedReason: refusal,
            };
        }

        const passkeyEntry = await passkeyRecordToRegistryEntry(
            combined.passkeyRecord,
            combined.softwareIdentity,
        );
        await serialRegistry(async () => published(await withServerOnly(
            () => wasm.wasm_publish_recipients_to_registry(wasmSession(), [passkeyEntry]))));
        const passkeyId = passkeyEntry.id;

        await afterWrite();

        return {
            passkeyRecord: combined.passkeyRecord,
            softwareIdentity: combined.softwareIdentity,
            registryEntryIds: {
                passkey: typeof passkeyId === 'string' ? passkeyId : (passkeyId && passkeyId.toString) ? passkeyId.toString() : '',
                software: typeof passkeyId === 'string' ? passkeyId : (passkeyId && passkeyId.toString) ? passkeyId.toString() : '',
            },
            publishedToRegistry: true,
        };
    });
}

export async function refresh() {
    if (!sessionBlob) throw new Error('not signed in');
    await afterWrite();
    return { ciphers: snapshot?.ciphers?.length ?? 0 };
}

export function tapCountersSnapshot() {
    const slot = (typeof globalThis !== 'undefined') && globalThis.__ragewardenTapCounters;
    return slot ? { ...slot } : {
        prf_eval: 0, presence_tap: 0, js_decrypt: 0, wasm_decrypt: 0, recovery_decrypt: 0,
    };
}

export async function logout() {
    const email = (sessionBlob && sessionBlob.email) || (await lockedEmail());
    audit.record({ kind: audit.KINDS.Logout, target: '', detail: email });
    forgetUnlocked();
    await clearSession();
    await forgetOfflineData();
    notifyWorker();
}

export { audit };

export async function loadHistory(cipherId) {
    if (!sessionBlob) return [];
    if (!cipherId) return [];
    const mod = await ensureWasm();
    if (typeof mod.wasm_load_history !== 'function') return [];
    try {
        const json = await mod.wasm_load_history(wasmSession(), cipherId);
        if (!json) return [];
        return JSON.parse(json);
    } catch (e) {
        // eslint-disable-next-line no-console
        console.warn('[ragewarden] loadHistory failed:', e);
        return [];
    }
}

export async function recordHistoryRevision(cipherId, priorPayloadArmored, recipientsSummary) {
    if (!sessionBlob || !cipherId) return;
    const mod = await ensureWasm();
    if (typeof mod.wasm_record_history_revision !== 'function') return;
    try {
        await mod.wasm_record_history_revision(
            wasmSession(), cipherId, priorPayloadArmored || '', recipientsSummary || [],
        );
    } catch (e) {
        console.warn('[ragewarden] recordHistoryRevision failed:', e);
    }
}

export async function bulkProtect(recipientIds, cipherIds) {
    if (!sessionBlob) throw new Error('Ragewarden is locked');
    activity();
    if (!Array.isArray(cipherIds) || cipherIds.length === 0) {
        throw new Error('bulkProtect: no items selected');
    }

    const expected = (Array.isArray(recipientIds) ? recipientIds : [])
        .filter(id => typeof id === 'string' && id.length > 0);

    const { recipients, skipped } = await previewEncryptRecipients();
    const covered = await twinCoveredDescriptors(recipients);
    if (recipients.length === 0) {
        throw new Error(
            'refusing to bulk-protect: policy selects no recipients, so every item would '
            + 'be rewritten with nothing able to open it. Enrol a passkey or a paper '
            + 'recovery identity first.',
        );
    }

    const registry = await listRecipients();
    const registryIds = new Set(registry.map(e => String(e && e.id)));
    const skippedById = new Map(skipped.map(s => [String(s && s.id), s]));

    const unknown = expected.filter(id => !registryIds.has(id));
    if (unknown.length > 0) {
        throw new Error(
            `refusing to bulk-protect: ${unknown.join(', ')} `
            + `${unknown.length === 1 ? 'is' : 'are'} not in the recipient registry.`,
        );
    }
    const dropped = expected.filter(id => skippedById.has(id));
    if (dropped.length > 0) {
        const detail = dropped
            .map(id => `${id} (${skippedById.get(id).reason})`)
            .join(', ');
        throw new Error(
            `refusing to bulk-protect: the encrypt policy will not wrap to ${detail}. `
            + 'Nothing was rewritten. Ragewarden wraps every item to the whole '
            + 'default-encrypt set and cannot wrap to a chosen subset, so continuing '
            + 'would silently leave those recipients unable to open these items.',
        );
    }

    const alsoWrappedTo = registry
        .filter(e => e && registryIds.has(String(e.id))
            && !skippedById.has(String(e.id))
            && !expected.includes(String(e.id)))
        .map(e => ({ id: String(e.id), kind: e.kind, displayName: e.displayName }));

    // A mock build's stand-in is deliberately absent from the registry
    // (`localStandInRecipients`), so it cannot come out of `registry` above --
    // but it *is* wrapped to, and this list is what the UI uses to say so out
    // loud. Omitting it would understate coverage in exactly the build whose
    // recipient anyone holding this source can open.
    if ((await localStandInRecipients()).length > 0) {
        alsoWrappedTo.push({
            id: '(not in registry: local stand-in)',
            kind: 'Software',
            displayName: 'Local stand-in identity (MOCK -- NOT REAL HARDWARE)',
        });
    }

    const skippedNotOnDevice = [];
    const targets = cipherIds.filter(id => {
        const c = ciphersById.get(id);
        if (c && (isInternalCipher(c) || !cipherDecryptable(c))) {
            skippedNotOnDevice.push(id);
            return false;
        }
        return true;
    });
    if (targets.length === 0) {
        throw new Error(
            'bulk-protect: none of the selected items can be opened on this device, '
            + 'so none can be re-wrapped here. Re-wrap them from a device that holds '
            + 'one of their keys.',
        );
    }

    const total = targets.length;
    const destination = `${total} item${total === 1 ? '' : 's'} (re-wrap)`;
    let protectedCount = 0;
    const failed = [];
    const progress = (detail) => {
        try {
            window.dispatchEvent(new CustomEvent('ragewarden:bulk-progress', { detail }));
        } catch {}
    };

    const mod = await ensureWasm();
    const origin = (typeof location !== 'undefined' && location.origin) || '';
    const hasPrfRecipient = recipients.some(r => {
        const t = r && (r.type || r.kind);
        return t === 'passkey_prf' || t === 'fido2_hmac_secret';
    });
    const canBatchRewrap = typeof mod.wasm_batch_rewrap === 'function' && !hasPrfRecipient;

    let batch = null;
    let usedBatch = false;
    let remaining = targets;
    let fallbackAttempts = 0;

    if (canBatchRewrap) {
        const batchItems = [];
        for (const cipherId of targets) {
            const cipher = ciphersById.get(cipherId);
            if (!cipher) {
                const msg = `unknown cipher ${cipherId}`;
                failed.push({ id: cipherId, error: msg });
                progress({ current: protectedCount + failed.length - 1, total, cipherId, status: 'failed', error: msg });
                continue;
            }
            batchItems.push({
                id: cipherId,
                expectedRevision: revisionOf(cipherId),
                isRage: !!cipher.rage,
                primaryField: cipher.rage ? null : primaryField(cipher.kind),
            });
        }
        if (batchItems.length === 0) {
            remaining = [];
        } else {
            let batchRes = null;
            try {
                batchRes = await withSoftwareSecret({
                    action: 'bulk-rewrap',
                    destination,
                    origin,
                }, async (secret) => {
                    usedBatch = true;
                    progress({ current: 0, total, cipherId: batchItems[0].id, status: 'encrypting' });
                    return mod.wasm_batch_rewrap(
                        wasmSession(),
                        batchItems,
                        secret,
                        recipients,
                        { ignoreLost: covered },
                    );
                });
            } catch (err) {
                if (isUserDecline(err)) {
                    audit.record({
                        kind: audit.KINDS.BulkProtect, target: destination, result: audit.RESULTS.declined,
                    });
                    throw err;
                }
                if (usedBatch) throw err;
                console.warn('[ragewarden] bulk-protect: no batch identity, tapping per item:', err);
            }
            if (batchRes) {
                const updatedIds = Array.isArray(batchRes.updated) ? batchRes.updated : [];
                const failedEntries = Array.isArray(batchRes.failed) ? batchRes.failed : [];
                const skippedIds = Array.isArray(batchRes.skippedNotSoftware) ? batchRes.skippedNotSoftware : [];
                for (const id of updatedIds) {
                    protectedCount++;
                    progress({ current: protectedCount + failed.length - 1, total, cipherId: id, status: 'done' });
                }
                for (const f of failedEntries) {
                    const id = (f && f.id) || '';
                    const msg = (f && f.error) || String(f);
                    failed.push({ id, error: msg });
                    progress({ current: protectedCount + failed.length - 1, total, cipherId: id, status: 'failed', error: msg });
                }
                remaining = skippedIds;
            } else {
                remaining = batchItems.map(b => b.id);
            }
        }
    } else {
        try {
            batch = await openBatch({
                action: 'bulk-rewrap',
                destination,
                origin,
            });
            usedBatch = true;
        } catch (err) {
            if (isUserDecline(err)) {
                audit.record({
                    kind: audit.KINDS.BulkProtect, target: destination, result: audit.RESULTS.declined,
                });
                throw err;
            }
            console.warn('[ragewarden] bulk-protect: no batch identity, tapping per item:', err);
        }
    }

    try {
        for (let i = 0; i < remaining.length; i++) {
            const cipherId = remaining[i];
            const progressIdx = protectedCount + failed.length;
            progress({ current: progressIdx, total, cipherId, status: 'encrypting' });
            if (usedBatch && !batch) fallbackAttempts++;
            try {
                const cipher = ciphersById.get(cipherId);
                if (!cipher) throw new Error(`unknown cipher ${cipherId}`);
                const fieldName = cipher.rage ? '*' : primaryField(cipher.kind);
                let value = null;
                if (batch) {
                    try {
                        value = await batch.decrypt(wasmSession(), cipher, fieldName);
                    } catch (e) {
                        if (!(e && e.code === 'no_matching_identity')) throw e;
                    }
                }
                if (value === null) {
                    value = (await unlockOnce(cipherId, {
                        action: 'rotate', destination: cipher.site || cipher.name, fieldName,
                    })).value;
                }
                try {
                    if (cipher.rage) {
                        await mod.wasm_update_cipher(wasmSession(), cipherId, { rage: value }, recipients,
                            rewriteOpts(cipherId, { ignoreLost: covered }));
                    } else {
                        await mod.wasm_save_item(wasmSession(), cipherId, {},
                            { [fieldName]: value }, recipients, null, rewriteOpts(cipherId, { ignoreLost: covered }));
                    }
                } finally {
                    value = '';
                }
                protectedCount++;
                progress({ current: progressIdx, total, cipherId, status: 'done' });
            } catch (err) {
                const msg = (err && err.message) || String(err);
                failed.push({ id: cipherId, error: msg });
                progress({ current: progressIdx, total, cipherId, status: 'failed', error: msg });
            }
        }
    } finally {
        if (batch) batch.close();
    }

    audit.record({
        kind: audit.KINDS.BulkProtect,
        target: destination,
        detail: `${protectedCount} re-wrapped, ${failed.length} failed`,
        result: failed.length === 0 ? audit.RESULTS.ok : audit.RESULTS.failed,
        ...(batch ? receiptSummary([batch.receipt]) : {}),
    });
    await afterWrite();
    return {
        protected: protectedCount,
        failed,
        skippedNotOnDevice,
        recipientsUsed: recipients.length,
        requestedRecipients: expected,
        alsoWrappedTo,
        ceremonies: usedBatch ? (1 + fallbackAttempts) : (protectedCount + failed.length),
    };
}

export async function staleBrowserRecipients() {
    if (!sessionBlob) return [];
    const registry = await listRecipients();
    const ours = new Set();
    for (const r of await loadAllPasskeyRecipients()) {
        if (r && r.credential_id_b64) ours.add(await passkeyRegistryEntryId(r.credential_id_b64));
    }
    const software = await loadSoftwareIdentity();
    if (software && software.armored_pubkey) {
        ours.add('browser-sw-' + (await sha256Hex(software.armored_pubkey)).slice(0, 32));
    }
    return registry
        .filter(e => e && e.deviceLabel === 'Browser extension'
            && e.kind !== 'Recovery' && !ours.has(String(e.id)))
        .map(e => ({
            id: String(e.id), kind: e.kind, displayName: e.displayName || e.id, createdAt: e.createdAt || 0,
        }));
}

export function status() {
    return {
        wasmReady: crypto.isReady(),
        signedIn: !!sessionBlob,
        unlocked: !!sessionBlob,
        ciphers: ciphersById.size,
        email: (sessionBlob && sessionBlob.email) || null,
    };
}
