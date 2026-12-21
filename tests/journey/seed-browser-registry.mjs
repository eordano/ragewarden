
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '..', '..');
const wasmDir = join(repoRoot, 'ragemanifest', 'ext', 'wasm');

const MARKER = '__ragedroid_recipients_v1__';

const wasm = await import(join(wasmDir, 'ragemanifest.js'));
wasm.initSync({ module: readFileSync(join(wasmDir, 'ragemanifest_bg.wasm')) });

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const b64 = (u8) => Buffer.from(u8).toString('base64');
const sha256Hex = async (s) => hex(new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)),
));
const say = (...m) => console.log('[seed]', ...m);

async function seed(server, statePath) {
    const rand = hex(crypto.getRandomValues(new Uint8Array(4)));
    const email = `browser-${rand}@ragewarden.test`;
    const password = `browser-correct-horse-battery-staple-${rand}`;
    const item = `browser-item-${rand}`;
    const secret = `browser-plaintext-${rand}`;

    say('module tag:', wasm.wasm_module_tag());
    say(`registering ${email} in the BROWSER (wasm_register)`);
    // 600000, not a smaller number chosen to keep the emulator's PBKDF2 quick:
    // the client refuses anything lower ("a server that lowers this is trying to
    // weaken your master password"), and lowering it here would only be
    // discovered as a register-time error anyway.
    await wasm.wasm_register(server, email, 'Browser', password, 600_000);
    const deviceId = crypto.randomUUID();
    const session = await wasm.wasm_login(server, email, password, 'ragemanifest-seed', deviceId, null, false);

    const sw = wasm.wasm_software_keygen();
    const swSecret = new TextDecoder().decode(sw.secret);
    const swEntryId = 'browser-sw-' + (await sha256Hex(sw.armored_pubkey)).slice(0, 32);
    const swEntry = {
        id: swEntryId,
        kind: 'Software',
        displayName: 'Browser software identity',
        deviceLabel: 'Browser extension',
        createdAt: Date.now(),
        defaultEncrypt: true,
        recoveryArmoredPubkey: sw.armored_pubkey,
    };

    const credentialId = crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const pkEntryId = 'browser-passkey-' + (await sha256Hex(b64(credentialId))).slice(0, 32);
    const pkEntry = {
        id: pkEntryId,
        kind: 'PasskeyPrf',
        displayName: 'Browser passkey',
        deviceLabel: 'Browser extension',
        createdAt: Date.now(),
        defaultEncrypt: true,
        fido2CredentialId: hex(credentialId),
        fido2RpId: 'ragewarden.test',
        fido2Salt: hex(salt),
    };

    const swMarker = await wasm.wasm_publish_recipient_to_registry(session, swEntry);
    const pkMarker = await wasm.wasm_publish_recipient_to_registry(session, pkEntry);
    say(`published Software   ${swEntryId} -> marker cipher ${swMarker}`);
    say(`published PasskeyPrf ${pkEntryId} -> marker cipher ${pkMarker}`);

    const selection = await wasm.wasm_select_encrypt_recipients(session, null);
    say('policy selection at seed time:', JSON.stringify(selection));
    const created = await wasm.wasm_create_cipher(
        session,
        { name: item, rage: secret },
        selection.recipients,
    );

    const vault = await wasm.wasm_fetch_vault(session);
    const markers = vault.ciphers.filter((c) => c.name === MARKER);
    if (markers.length !== 1) {
        throw new Error(
            `seeding produced ${markers.length} ${MARKER} ciphers, expected exactly 1 -- ` +
            'the phone cannot be tested against a precondition that is already broken',
        );
    }

    writeFileSync(statePath, JSON.stringify({
        deviceId,
        server, email, password,
        item, secret, itemId: created.id,
        swEntryId, swArmoredPubkey: sw.armored_pubkey, swSecret,
        pkEntryId,
        markerCipherId: markers[0].id,
    }, null, 2));
    say(`seeded: 1 marker cipher (${markers[0].id}), 2 browser entries, 1 browser item`);
}

async function audit(statePath) {
    const state = JSON.parse(readFileSync(statePath, 'utf8'));
    const session = await wasm.wasm_login(
        state.server, state.email, state.password, 'ragemanifest-audit', state.deviceId ?? crypto.randomUUID(),
        null, false,
    );

    const vault = await wasm.wasm_fetch_vault(session);
    const markers = vault.ciphers.filter((c) => c.name === MARKER);
    say(`marker ciphers on the server: ${markers.length}`);
    for (const m of markers) {
        const notes = new TextDecoder().decode(
            await wasm.wasm_decrypt_cipher_field(session, m, 'notes'),
        );
        let described;
        try {
            described = JSON.parse(notes).entries.map((e) => `${e.id}(${e.kind})`).join(', ');
        } catch (e) {
            described = `<unparseable: ${e.message}>`;
        }
        say(`  ${m.id}: ${described}`);
    }

    const registry = await wasm.wasm_fetch_registry(session);
    const entries = registry?.entries ?? [];
    say(`the browser reads ${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}:`);
    for (const e of entries) say(`  ${e.id} kind=${e.kind} device=${e.deviceLabel}`);

    const problems = [];
    if (markers.length !== 1) {
        problems.push(
            `${markers.length} \`${MARKER}\` ciphers exist; there must be exactly 1. ` +
            'find_marker_cipher takes whichever the server returns first, so a second ' +
            'marker hands different clients different registries.',
        );
    }
    for (const [label, id] of [['Software', state.swEntryId], ['PasskeyPrf', state.pkEntryId]]) {
        if (!entries.some((e) => e.id === id)) {
            problems.push(
                `the browser's own ${label} entry ${id} is no longer in the registry the ` +
                'browser reads -- it can no longer be wrapped to, and the browser can no ' +
                'longer open its own writes.',
            );
        }
    }
    if (problems.length > 0) {
        for (const p of problems) console.error('[seed] FAIL:', p);
        process.exit(1);
    }
    say('audit OK: exactly one marker, both browser entries intact');
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd === 'seed' && rest.length === 2) {
    await seed(rest[0], rest[1]);
} else if (cmd === 'audit' && rest.length === 1) {
    await audit(rest[0]);
} else {
    console.error('usage: seed-browser-registry.mjs seed <server> <state.json>');
    console.error('       seed-browser-registry.mjs audit <state.json>');
    process.exit(2);
}
