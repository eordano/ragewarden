import test from 'node:test';
import assert from 'node:assert/strict';
import { installFakeChrome } from './fake-chrome.mjs';
import { makeCredential, rawToDer } from './webauthn-fixture.mjs';
import { b64ToBytes, bytesToB64Url } from '../../ext/glue/b64.js';

installFakeChrome();
globalThis.__RAGEWARDEN_BUILD_FLAGS = { allowMockTap: false, forceMockTap: false };

const { passkeyEnroll, passkeyEnrollWithSoftwareKey } = await import('../../ext/glue/passkey.js');
const { performPrfTap } = await import('../../ext/glue/hardware-tap.js');

function withFakeCredentials(credentials, fn) {
    const prev = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    Object.defineProperty(globalThis, 'navigator', {
        value: { credentials },
        configurable: true,
        writable: true,
    });
    return Promise.resolve().then(fn).finally(() => {
        if (prev) Object.defineProperty(globalThis, 'navigator', prev);
        else delete globalThis.navigator;
    });
}

async function buildAssertion(cred, challenge, prfOutput) {
    const clientData = new TextEncoder().encode(JSON.stringify({
        type: 'webauthn.get',
        challenge: bytesToB64Url(new Uint8Array(challenge)),
        origin: 'chrome-extension://test-extension-id',
    }));
    const authData = new Uint8Array(37);
    authData.set(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('test-extension-id'))), 0);
    authData[32] = 0x05;
    const cdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientData));
    const signed = new Uint8Array(authData.length + 32);
    signed.set(authData, 0);
    signed.set(cdHash, authData.length);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, cred.pair.privateKey, signed));
    return {
        rawId: b64ToBytes(cred.credentialIdB64).buffer,
        response: {
            clientDataJSON: clientData.buffer,
            authenticatorData: authData.buffer,
            signature: rawToDer(raw).buffer,
        },
        getClientExtensionResults: () => ({ prf: { results: { first: prfOutput.buffer } } }),
    };
}

test('passkeyEnroll refuses enrolment when getPublicKey() is missing or returns null', async () => {
    const rawId = crypto.getRandomValues(new Uint8Array(16)).buffer;
    await withFakeCredentials({
        async create() {
            return {
                rawId,
                response: {},
                getClientExtensionResults: () => ({ prf: { enabled: true } }),
            };
        },
    }, async () => {
        await assert.rejects(
            passkeyEnroll({ rpId: 'test-extension-id', label: 'No SPKI' }),
            /getPublicKey\(\) unavailable/,
        );
    });

    await withFakeCredentials({
        async create() {
            return {
                rawId,
                response: { getPublicKey: () => null, getPublicKeyAlgorithm: () => -7 },
                getClientExtensionResults: () => ({ prf: { enabled: true } }),
            };
        },
    }, async () => {
        await assert.rejects(
            passkeyEnroll({ rpId: 'test-extension-id', label: 'Null SPKI' }),
            /getPublicKey\(\) unavailable/,
        );
    });
});

test('passkeyEnrollWithSoftwareKey passes extraPublicKeys for the second tap and verifies before storage', async () => {
    const cred = await makeCredential();
    const spkiBytes = b64ToBytes(cred.spkiB64);
    const prfOutput = crypto.getRandomValues(new Uint8Array(32));

    let capturedTapOpts = null;
    const wasm = {
        wasm_software_keygen: () => ({
            armored_pubkey: 'age1testpubkey',
            armored_secret: 'AGE-SECRET-KEY-1TEST',
        }),
    };

    await withFakeCredentials({
        async create() {
            return {
                rawId: b64ToBytes(cred.credentialIdB64).buffer,
                response: {
                    getPublicKey: () => spkiBytes.buffer,
                    getPublicKeyAlgorithm: () => cred.alg,
                },
                getClientExtensionResults: () => ({ prf: { enabled: true } }),
            };
        },
        async get({ publicKey }) {
            return buildAssertion(cred, publicKey.challenge, prfOutput);
        },
    }, async () => {
        const ceremony = {
            enroll: (opts) => passkeyEnroll(opts),
            prfTap: async (tapOpts) => {
                capturedTapOpts = tapOpts;
                return performPrfTap(tapOpts);
            },
        };

        const out = await passkeyEnrollWithSoftwareKey(
            { rpId: 'test-extension-id', label: 'Primary passkey' },
            wasm,
            ceremony,
        );
        assert.equal(out.passkeyRecord.credential_id_b64, cred.credentialIdB64);
        assert.equal(out.passkeyRecord.public_key_spki_b64, cred.spkiB64);
        assert.equal(out.passkeyRecord.public_key_alg, cred.alg);
        assert.deepEqual(capturedTapOpts.extraPublicKeys, {
            [cred.credentialIdB64]: {
                spkiB64: cred.spkiB64,
                alg: cred.alg,
            },
        });

        const { extraPublicKeys: _omitted, ...withoutExtra } = capturedTapOpts;
        await assert.rejects(performPrfTap(withoutExtra), /unknown/);
    });
});
