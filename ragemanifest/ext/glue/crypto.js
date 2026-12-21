let wasmModule = null;
let wasmInitPromise = null;

export async function init() {
    if (wasmModule) return wasmModule;
    if (wasmInitPromise) return wasmInitPromise;

    wasmInitPromise = (async () => {
        const jsUrl = new URL('../wasm/ragemanifest.js', import.meta.url);
        const wasmUrl = new URL('../wasm/ragemanifest_bg.wasm', import.meta.url);
        const wasmRespPromise = typeof fetch === 'function' ? fetch(wasmUrl).catch(() => null) : null;
        const mod = await import(jsUrl.href);
        if (typeof mod.default === 'function') {
            const resp = wasmRespPromise ? await wasmRespPromise : null;
            await mod.default(resp && resp.ok ? { module_or_path: resp } : { module_or_path: wasmUrl });
        }
        wasmModule = mod;
        return mod;
    })();

    return wasmInitPromise;
}

export async function encrypt(plaintext, recipientPubkey) {
    const mod = await init();
    const ptBytes = typeof plaintext === 'string'
        ? new TextEncoder().encode(plaintext)
        : plaintext;
    return mod.wasm_encrypt(ptBytes, recipientPubkey);
}

export async function moduleTag() {
    const mod = await init();
    return mod.wasm_module_tag();
}

export function isReady() {
    return wasmModule !== null;
}

export function syncModule() {
    return wasmModule;
}
