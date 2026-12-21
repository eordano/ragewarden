import { b64FromHex } from './b64.js';
import { loadHardwareCredentials } from './passkey-store.js';
import { relayCredentialsFromRegistry } from './prf-relay.js';

export async function attestationEntriesFromRegistry(mod, session) {
    try {
        const reg = await mod.wasm_fetch_registry(session);
        return ((reg && reg.entries) || [])
            .filter(e => e && (e.kind === 'Fido2' || e.pivPubkey) && typeof e.attestationPublicKey === 'string')
            .map(e => ({
                pivPubkey: e.pivPubkey || null,
                fido2CredentialId: e.fido2CredentialId || null,
                attestationPublicKey: e.attestationPublicKey,
            }));
    } catch {
        return [];
    }
}

export async function registryEntries(mod, session) {
    try {
        const reg = await mod.wasm_fetch_registry(session);
        return (reg && reg.entries) || [];
    } catch {
        return [];
    }
}

export async function localIdentityInventory(mod, session, { nativeCapable = false, entries = null } = {}) {
    const inventory = {
        software_armored_pubkeys: [],
        passkey_credential_ids_b64: [],
        fido2_credential_ids_b64: [],
        piv_pubkeys_hex: [],
        keystore_handles: [],
    };
    try {
        const { recipients, software } = await loadHardwareCredentials();
        if (software && software.armored_pubkey && software.wrap_credential_id_b64) {
            inventory.software_armored_pubkeys.push(software.armored_pubkey);
        }
        for (const r of recipients) {
            if (r && r.credential_id_b64) inventory.passkey_credential_ids_b64.push(r.credential_id_b64);
        }
    } catch (e) {
        console.warn('[ragewarden] could not read local identities for the snapshot:', e);
    }
    const registry = entries || await registryEntries(mod, session);
    for (const c of relayCredentialsFromRegistry(registry)) {
        inventory.passkey_credential_ids_b64.push(c.credentialIdB64);
    }
    if (nativeCapable) {
        for (const e of registry) {
            if (!e) continue;
            if (e.pivPubkey) inventory.piv_pubkeys_hex.push(String(e.pivPubkey));
            if (e.kind === 'Fido2' && e.fido2CredentialId) {
                inventory.fido2_credential_ids_b64.push(b64FromHex(String(e.fido2CredentialId)));
            }
        }
    }
    return inventory;
}
