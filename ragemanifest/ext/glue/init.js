import { BUILD_FLAGS, assertReleaseSafe } from './build-flags.js';
import { cipherDecryptable, isInternalCipher } from './origin-match.js';

function publishInitState(state) {
    window.RagewardenInit = state;
    try {
        window.dispatchEvent(new CustomEvent('ragewarden:init', { detail: state }));
    } catch {}
}

function requestWarmWorkerCache() {
    try {
        if (typeof localStorage !== 'undefined' && localStorage.getItem('ragewarden:outboxDirty') === '1') {
            return Promise.resolve(null);
        }
    } catch {}
    if (typeof chrome === 'undefined' || !chrome.runtime || typeof chrome.runtime.sendMessage !== 'function' || !chrome.runtime.id) {
        return Promise.resolve(null);
    }
    return new Promise((resolve) => {
        try {
            chrome.runtime.sendMessage({ kind: 'vault.cached' }, (r) => {
                if (chrome.runtime.lastError || !r || !r.ok || !r.hit || !r.snapshot) resolve(null);
                else resolve(r);
            });
        } catch {
            resolve(null);
        }
    });
}

function buildPreviewView(snapshot) {
    const ciphers = (snapshot && snapshot.ciphers) || [];
    const folders = (snapshot && snapshot.folders) || [];
    const folderNameById = new Map(folders.map(f => [f.id, f.name]));
    const folderCount = new Map();
    const items = [];
    for (const c of ciphers) {
        if (isInternalCipher(c)) continue;
        if (c.folder_id) folderCount.set(c.folder_id, (folderCount.get(c.folder_id) || 0) + 1);
        const raw = c && c.raw;
        const login = raw && (raw.login || raw.Login);
        items.push({
            id: c.id,
            name: c.name,
            username: c.username || null,
            site: c.site || null,
            folder: folderNameById.get(c.folder_id) || null,
            folderId: c.folder_id || null,
            favorite: !!c.favorite,
            rage: !!c.rage,
            hasTotp: !!(login && (login.totp || login.Totp)),
            protectedFields: Array.isArray(c.protected_fields) ? c.protected_fields.slice() : [],
            decryptable: cipherDecryptable(c),
            recipientCount: (c && typeof c.recipient_count === 'number') ? c.recipient_count : 0,
            kind: c.kind || 'login',
        });
    }
    return {
        items,
        folders: folders.map(f => ({ id: f.id, name: f.name, count: folderCount.get(f.id) || 0 })),
    };
}

function makeProvisionalBridge(preview, email, fullReady) {
    const base = {
        items: () => preview.items.slice(),
        folders: () => preview.folders.slice(),
        status: () => ({ signedIn: true, email: email || null, ciphers: preview.items.length }),
        pendingKeys: () => fullReady.then(b => b.pendingKeys()),
        staleBrowserRecipients: () => [],
        offline: {
            status: () => ({ offline: false, asOf: 0, pending: 0, conflicts: 0, keptInHistory: 0 }),
            discardConflicts: async () => (await fullReady).offline.discardConflicts(),
        },
        bootstrapResult: null,
    };
    return new Proxy(base, {
        get(target, prop) {
            if (prop in target) return target[prop];
            if (typeof prop !== 'string') return undefined;
            return async (...args) => {
                const full = await fullReady;
                const fn = full && full[prop];
                if (typeof fn !== 'function') throw new Error(`the vault bridge does not expose ${prop}()`);
                return fn.apply(full, args);
            };
        },
    });
}

async function main() {
    try { performance.mark('rw:init:start'); } catch {}
    publishInitState({ phase: 'starting', error: null, result: null });
    let resolveFull;
    const fullReady = new Promise((r) => { resolveFull = r; });
    try {
        assertReleaseSafe();
        // Ask the warm background worker for its cached metadata snapshot first.
        // On a hit we paint #vault-list immediately without contending with the
        // 20-module vault.js graph, then load vault.js on the next macrotask.
        const cached = await requestWarmWorkerCache();
        let paintedPreview = false;
        if (cached && cached.snapshot) {
            try { performance.mark('rw:preview:hit'); } catch {}
            const preview = buildPreviewView(cached.snapshot);
            window.RagewardenVault = makeProvisionalBridge(preview, cached.email, fullReady);
            publishInitState({
                phase: 'ready',
                error: null,
                result: null,
                hostPermissionMissing: cached.hostPermissionMissing ?? null,
                locked: false,
                mockTap: BUILD_FLAGS.forceMockTap === true,
                backendLabel: '',
                preview: true,
            });
            paintedPreview = true;
            await new Promise(r => setTimeout(r, 0));
        }

        const modsPromise = Promise.all([
            import('./vault.js'),
            import('./crypto.js'),
            import('./hardware-tap.js'),
            import('./unlock.js'),
            import('./offline.js'),
            import('./storage.js'),
        ]);

        const [
            vault,
            crypto,
            { backendIsMock, backendLabel, selectedBackend, webauthnAvailable },
            { hardwareInventory },
            offline,
            { autoLockMinutes, generatorOptions, setAutoLockMinutes, setGeneratorOptions },
        ] = await modsPromise;

        if (backendIsMock()) {
            console.warn(`[ragewarden] ${backendLabel()}`);
        }
        const result = await vault.bootstrap({ preloadedWorkerCache: cached });
        try { performance.mark('rw:boot:done'); } catch {}
        if (result && result.signInTab) {
            publishInitState({ phase: 'sign-in-tab', error: null, result: null });
            window.close();
            return;
        }

        const fullBridge = {
            status: vault.status,
            importRecoveryPhrase: vault.importRecoveryPhrase,
            checkRecoveryPhrase: vault.checkRecoveryPhrase,
            passkeyUnlockAvailable: vault.passkeyUnlockAvailable,
            unlockWithPasskey: async () => {
                const r = await vault.unlockWithPasskey();
                triggerDesignReload();
                return r;
            },
            unlock: async (password) => {
                const r = await vault.unlock(password);
                triggerDesignReload();
                return r;
            },
            lock: vault.lock,
            items: vault.items,
            folders: vault.folders,
            copySecret: vault.copySecret,
            staleBrowserRecipients: vault.staleBrowserRecipients,
            autoLock: { get: autoLockMinutes, set: setAutoLockMinutes },
            generatorOptions: { get: generatorOptions, set: setGeneratorOptions },
            offline: { status: offline.status, discardConflicts: offline.discardConflicts },
            revealPassword: vault.revealPassword,
            autofillPassword: vault.autofillPassword,
            copyPassword: vault.copyPassword,
            setCipher: vault.setCipher,
            editCipher: vault.editCipher,
            rotateCipher: vault.rotateCipher,
            clearClipboard: vault.clearClipboardNow,
            verifyMasterPassword: vault.verifyMasterPassword,
            previewEncryptRecipients: vault.previewEncryptRecipients,
            bulkProtect: vault.bulkProtect,
            deleteCipher: vault.deleteCipher,
            createFolder: vault.createFolder,
            renameFolder: vault.renameFolder,
            deleteFolder: vault.deleteFolder,
            enrollRecovery: vault.enrollRecovery,
            generateRecovery: vault.generateRecovery,
            exportRecoveryPublicKey: vault.exportRecoveryPublicKey,
            importBackupPublicKey: vault.importBackupPublicKey,
            ownPairingPayload: vault.ownPairingPayload,
            verifyPairingCode: vault.verifyPairingCode,
            pairAndSync: vault.pairAndSync,
            pollPairingAck: vault.pollPairingAck,
            syncItemsToPairedDevice: vault.syncItemsToPairedDevice,
            kdfInfo: vault.kdfInfo,
            totpCode: vault.totpCode,
            setFolder: vault.setFolder,
            saveItem: vault.saveItem,
            itemDetails: vault.itemDetails,
            stanzaSummary: vault.stanzaSummary,
            generatePassword: vault.generatePassword,
            generatePassphrase: vault.generatePassphrase,
            enrollBackupPasskey: vault.enrollBackupPasskey,
            publishRecovery: vault.publishRecovery,
            enrollPasskey: vault.enrollPasskey,
            validateRecoveryPhrase: vault.validateRecoveryPhrase,
            listRecipients: vault.listRecipients,
            removeRecipient: vault.removeRecipient,
            pendingKeys: vault.pendingKeys,
            approveKey: vault.approveKey,
            rejectKey: vault.rejectKey,
            refresh: vault.refresh,
            whenSynced: vault.whenSynced,
            logout: vault.logout,
            hardware: {
                backend: selectedBackend,
                label: backendLabel,
                isMock: backendIsMock,
                webauthnAvailable,
                inventory: async () => {
                    const { recipients, software } = await hardwareInventory();
                    return {
                        passkeys: recipients.map(r => ({
                            label: r.label || '', rpId: r.rp_id || '',
                        })),
                        hasSoftwareIdentity: !!software,
                    };
                },
            },
            crypto,
            bootstrapResult: result,
            tapCounters: vault.tapCountersSnapshot,
            audit: {
                tail: (limit) => vault.audit.tail(limit),
            },
            history: {
                load: (cipherId) => vault.loadHistory(cipherId),
                record: (cipherId, prior, recipients) =>
                    vault.recordHistoryRevision(cipherId, prior, recipients),
            },
        };
        window.RagewardenVault = fullBridge;
        resolveFull(fullBridge);

        let hostPermissionMissing = cached && 'hostPermissionMissing' in cached
            ? cached.hostPermissionMissing
            : null;
        if (!(cached && 'hostPermissionMissing' in cached)) {
            try {
                hostPermissionMissing = await vault.serverOriginNeedingPermission();
            } catch {}
        }
        try { performance.mark('rw:perm:done'); } catch {}
        publishInitState({
            phase: 'ready',
            error: null,
            result,
            hostPermissionMissing,
            locked: !!(result && result.locked),
            mockTap: backendIsMock(),
            backendLabel: backendLabel(),
        });
        if (!paintedPreview) triggerDesignReload();
        // Log the WASM tag once the initial screen has painted so eager WASM
        // compilation never competes with first paint on the warm fast path.
        const logWasm = () => {
            crypto.moduleTag().then(tag => {
                // eslint-disable-next-line no-console
                console.info('[ragewarden] WASM loaded:', tag);
            }).catch(() => {});
        };
        setTimeout(logWasm, 0);
    } catch (err) {
        const cancelled = !!(err && err.message === 'cancelled');
        const message = cancelled
            ? 'sign-in cancelled'
            : ((err && err.message) || String(err));
        // eslint-disable-next-line no-console
        if (cancelled) console.warn('[ragewarden] onboarding cancelled');
        else console.error('[ragewarden] init failed:', err);
        publishInitState({
            phase: cancelled ? 'cancelled' : 'failed',
            error: message,
            result: null,
        });
    }
}

function triggerDesignReload() {
    try {
        const root = document.getElementById('root');
        if (root && root._ragewardenRefresh) {
            root._ragewardenRefresh();
        }
    } catch {}
    window.dispatchEvent(new CustomEvent('ragewarden:vault-updated'));
}

main();
