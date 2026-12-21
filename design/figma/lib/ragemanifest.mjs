import { createServer } from 'node:http';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, extname } from 'node:path';
import { spawn } from 'node:child_process';
import { artboard, escapeHtml, scopeCss, section, wrapDocument } from './board-shell.mjs';

const MIME = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.woff2': 'font/woff2',
    '.png': 'image/png',
    '.json': 'application/json',
};

const DEMO_PHRASE = [
    'amber', 'harbor', 'velvet', 'quartz', 'meadow', 'cipher',
    'lantern', 'summit', 'cobalt', 'orchid', 'timber', 'beacon',
    'garnet', 'willow', 'prism', 'copper', 'canyon', 'falcon',
    'breeze', 'marble', 'nectar', 'signal', 'spruce', 'horizon',
].join(' ');

const DEMO_PUBKEY = 'age1mlkem1024x255191' + 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.repeat(80);
const DEMO_FP = '98a7bc41de2309f84412c09f77e12a3498a7bc41de2309f84412c09f77e12a34';
const DEMO_NONCE = 'QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI';

function mockVaultScript() {
    return `
window.chrome = {
  runtime: { id: 'ragewarden-figma-extract', getURL: p => p },
  storage: {
    local: { get: async () => ({}), set: async () => {} },
    session: { get: async () => ({}), set: async () => {} },
  },
  tabs: {
    query: async () => [{ id: 1, url: 'https://dashboard.stripe.com/login' }],
    sendMessage: async () => ({ ok: true, host: 'dashboard.stripe.com' }),
    create: async () => ({}),
  },
};

const NOW = 1765028400000;
const ITEMS = [
  {
    id: 'i-1', name: 'Stripe Dashboard', username: 'maya@feldspar.fm', site: 'dashboard.stripe.com',
    folder: 'Work', folderId: 'f-work', kind: 'login', rage: true, decryptable: true,
    recipientCount: 3, protectedFields: ['password', 'totp'], hasTotp: true, favorite: true,
  },
  {
    id: 'i-2', name: 'GitHub', username: 'maya-voss', site: 'github.com',
    folder: 'Work', folderId: 'f-work', kind: 'login', rage: true, decryptable: true,
    recipientCount: 3, protectedFields: ['password'], hasTotp: true, favorite: false,
  },
  {
    id: 'i-3', name: 'Amex Corporate', username: '', site: '',
    folder: 'Finance', folderId: 'f-fin', kind: 'card', rage: true, decryptable: true,
    recipientCount: 2, protectedFields: ['number', 'code'], hasTotp: false, favorite: false,
  },
  {
    id: 'i-4', name: 'prod-ed25519', username: '', site: '',
    folder: 'Infra', folderId: 'f-infra', kind: 'ssh_key', rage: true, decryptable: true,
    recipientCount: 2, protectedFields: ['privateKey'], hasTotp: false, favorite: false,
  },
  {
    id: 'i-5', name: 'Legacy Forum', username: 'mvoss', site: 'forum.example.org',
    folder: '', folderId: null, kind: 'login', rage: false, decryptable: true,
    recipientCount: 0, protectedFields: [], hasTotp: false, favorite: false,
  },
  {
    id: 'i-6', name: 'Cold Storage Seed', username: '', site: '',
    folder: 'Finance', folderId: 'f-fin', kind: 'note', rage: true, decryptable: false,
    recipientCount: 1, protectedFields: ['notes'], hasTotp: false, favorite: false,
  },
];

const FOLDERS = [
  { id: 'f-work', name: 'Work', count: 2 },
  { id: 'f-fin', name: 'Finance', count: 2 },
  { id: 'f-infra', name: 'Infra', count: 1 },
];

const RECIPIENTS = [
  { id: 'r-browser', label: 'This browser', kind: 'Software', fingerprint: '${DEMO_FP}', defaultEncrypt: true, addedAt: NOW - 86400000 * 14 },
  { id: 'r-passkey', label: 'Chrome Passkey (PRF)', kind: 'PasskeyPrf', fingerprint: '4f9a8c1201ab33cd4f9a8c1201ab33cd4f9a8c1201ab33cd4f9a8c1201ab33cd', defaultEncrypt: true, addedAt: NOW - 86400000 * 14 },
  { id: 'r-phone', label: 'Pixel 10 Pro · StrongBox', kind: 'DevicePq', fingerprint: '7b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d2', defaultEncrypt: true, addedAt: NOW - 86400000 * 5 },
  { id: 'r-paper', label: 'Paper backup (24 words)', kind: 'Recovery', fingerprint: 'e10344ab91cd20f5e10344ab91cd20f5e10344ab91cd20f5e10344ab91cd20f5', defaultEncrypt: true, addedAt: NOW - 86400000 * 14 },
];

const PENDING = [
  {
    id: 'r-new',
    displayName: 'ThinkPad · rageterm',
    deviceLabel: 'ThinkPad X1',
    label: 'ThinkPad · rageterm',
    kind: 'Software',
    fingerprint: 'c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110',
    shortFingerprint: 'C31F · 99A2',
  },
];

const AUDIT = [
  { kind: 'autofill', target: 'Stripe Dashboard', detail: 'dashboard.stripe.com · Passkey', ok: true, at: NOW - 120000 },
  { kind: 'copy', target: 'GitHub', detail: 'password · cleared after 30s', ok: true, at: NOW - 1800000 },
  { kind: 'totp', target: 'Stripe Dashboard', detail: 'TOTP seed · tap verified', ok: true, at: NOW - 3600000 },
  { kind: 'recipient_add', target: 'Pixel 10 Pro · StrongBox', detail: 'QR paired · SAS 4F9A · 8C12', ok: true, at: NOW - 86400000 },
];

const q = new URLSearchParams(location.search);
const isLocked = q.get('locked') === '1';
const isBoot = q.get('boot') === '1';
const isOffline = q.get('offline') === '1';
const showPending = q.get('pending') !== '0';
const pairAck = q.get('pairAck') === '1';
if (pairAck) {
  const realSetTimeout = window.setTimeout.bind(window);
  window.setTimeout = (fn, ms, ...args) => realSetTimeout(fn, ms === 2500 ? 20 : ms, ...args);
}

window.RagewardenVault = {
  items: () => ITEMS,
  folders: () => FOLDERS,
  status: () => ({
    account: 'maya@feldspar.fm',
    server: 'https://vault.feldspar.fm',
    unlocked: !isLocked,
    locked: isLocked,
  }),
  kdfInfo: () => ({ type: 'Argon2id', iterations: 3, memoryMb: 64, parallelism: 4 }),
  hardware: () => ({ label: 'ML-KEM-1024 + X25519 · WebAuthn PRF', nativeAvailable: true }),
  offline: {
    status: () => isOffline
      ? { offline: true, asOf: NOW - 3600000, pending: 2, conflicts: 0, keptInHistory: 0 }
      : { offline: false, asOf: NOW, pending: 0, conflicts: 0, keptInHistory: 0 },
    discardConflicts: async () => {},
  },
  generatorOptions: {
    get: async () => ({
      password: { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true },
      passphrase: { words: 6, separator: '-', capitalize: false, includeNumber: false },
    }),
    set: async () => {},
  },
  passkeyUnlockAvailable: async () => true,
  pendingKeys: async () => (showPending ? PENDING : []),
  listRecipients: async () => RECIPIENTS,
  staleBrowserRecipients: async () => [],
  previewEncryptRecipients: async () => ({
    recipients: RECIPIENTS.map(r => ({ label: r.label, kind: r.kind })),
    skipped: [],
  }),
  stanzaSummary: async () => [{ tag: 'mlkem1024x25519-sha512' }, { tag: 'webauthn-prf-v1' }],
  itemDetails: async (id) => {
    if (id === 'i-3') return { cardholderName: 'Maya Voss', brand: 'Amex', expMonth: '09', expYear: '2029' };
    if (id === 'i-4') return { publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMayaFeldsparProdKey', keyFingerprint: 'SHA256:k8vQ2pL9xN4mR7wT1zY6bF3cD5hJ0sA' };
    return {};
  },
  history: {
    load: async () => [
      { at: NOW - 86400000 * 3, recipients: ['This browser', 'Pixel 10 Pro', 'Paper backup'] },
      { at: NOW - 86400000 * 21, recipients: ['This browser', 'Paper backup'] },
    ],
  },
  audit: {
    list: async () => AUDIT,
    clear: async () => {},
  },
  revealPassword: async () => 'k9!vQ2#pL8$mR4@wT7&z',
  copyPassword: async () => ({ clearAt: Date.now() + 28000 }),
  copySecret: async () => {},
  clearClipboard: async () => {},
  autofillPassword: async () => 'k9!vQ2#pL8$mR4@wT7&z',
  totpCode: async () => ({ code: '482 917', secondsRemaining: 23, period: 30 }),
  generatePassword: async () => 'Tr7!kP9#mQ2$vL4@wX8z',
  generatePassphrase: async () => 'harbor-velvet-quartz-meadow-cipher-lantern',
  generateRecovery: async () => ({ phrase: '${DEMO_PHRASE}', armoredPubkey: '${DEMO_PUBKEY}' }),
  exportRecoveryPublicKey: async (_p, { purpose = 'vault', index = 0 } = {}) => ({
    armoredPubkey: '${DEMO_PUBKEY}', purpose, index,
  }),
  publishRecovery: async () => {},
  checkRecoveryPhrase: async () => ({ matches: true, label: 'Paper backup (24 words)' }),
  importRecoveryPhrase: async () => ({ synced: 5, skipped: 0 }),
  ownPairingPayload: async () => ({
    entryId: 'r-browser',
    fingerprint: '${DEMO_FP}',
    deviceName: 'Chrome · Linux',
    copyUri: 'rw-pair://v1?id=r-browser&fp=${DEMO_FP}&name=Chrome%20%C2%B7%20Linux',
    uri: 'rw-pair://v1?id=r-browser&fp=${DEMO_FP}&name=Chrome%20%C2%B7%20Linux&n=${DEMO_NONCE}',
    sas: '4F9A · 8C12',
    nonce: '${DEMO_NONCE}',
  }),
  pollPairingAck: async () => (pairAck ? {
    entryId: 'r-new',
    deviceName: 'ThinkPad · rageterm',
    kind: 'Software',
    fingerprint: 'c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110',
    shortFingerprint: 'c31f 99a2 0b48 e110 c31f',
    sas: 'C31F · 99A2',
  } : null),
  verifyPairingCode: async () => ({
    entryId: 'r-new',
    deviceName: 'ThinkPad · rageterm',
    fingerprint: 'c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110',
    shortFingerprint: 'c31f 99a2 0b48 e110 c31f',
    sas: 'C31F · 99A2',
    nonce: '${DEMO_NONCE}',
    matched: true,
  }),
  pairAndSync: async () => ({ done: 5 }),
  bulkProtect: async () => ({ done: 1 }),
  refresh: async () => {},
  lock: async () => {},
  unlock: async () => {},
  unlockWithPasskey: async () => {},
  verifyMasterPassword: async () => true,
  setCipher: async () => ({ id: 'i-new' }),
  editCipher: async () => ({ id: 'i-1' }),
  saveItem: async () => ({ id: 'i-3' }),
  setFolder: async () => {},
  deleteCipher: async () => {},
  createFolder: async () => {},
  renameFolder: async () => {},
  deleteFolder: async () => {},
  enrollPasskey: async () => {},
  removeRecipient: async () => {},
  importBackupPublicKey: async () => {},
  rejectKey: async () => {},
  logout: async () => {},
  crypto: { init: async () => ({ wasm_totp_generate: () => ({ code: '482 917', seconds_remaining: 23 }) }) },
};

window.RagewardenInit = isBoot
  ? { phase: 'starting', locked: true }
  : { phase: 'ready', locked: isLocked, mockTap: false, hostPermissionMissing: false };
`;
}

function harnessHtml() {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Ragewarden Harness</title>
<link rel="stylesheet" href="/ext/popup/tokens.css">
<link rel="stylesheet" href="/ext/popup/popup.css">
</head>
<body>
  <div class="phone">
    <div class="screen" id="screen"></div>
    <div class="toast-host" id="toasts"></div>
  </div>
  <script>${mockVaultScript()}</script>
  <script type="module" src="/ext/popup/app.js"></script>
</body>
</html>`;
}

function onboardingHarnessHtml() {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="stylesheet" href="/ext/popup/tokens.css">
<link rel="stylesheet" href="/ext/popup/popup.css">
</head>
<body>
  <script type="module">
    import { showOnboarding, showProtectionWizard } from '/ext/glue/onboarding.js';
    const q = new URLSearchParams(location.search);
    const mode = q.get('mode') || 'signin';
    if (mode === 'signin') {
      showOnboarding({
        defaultServer: 'https://vault.feldspar.fm',
        signIn: async () => {},
        register: async () => {},
      });
    } else if (mode === 'wizard-passkey') {
      showProtectionWizard({
        defaultRpId: 'ragewarden.decent.foundation',
        passkeyEnroll: async () => ({}),
        savePasskeyRecipient: async () => {},
        generateRecovery: async () => ({ phrase: '${DEMO_PHRASE}', armoredPubkey: '${DEMO_PUBKEY}' }),
        publishRecovery: async () => {},
      });
    } else if (mode === 'wizard-paper') {
      showProtectionWizard({
        defaultRpId: 'ragewarden.decent.foundation',
        passkeyEnroll: async () => ({}),
        savePasskeyRecipient: async () => {},
        generateRecovery: async () => ({ phrase: '${DEMO_PHRASE}', armoredPubkey: '${DEMO_PUBKEY}' }),
        publishRecovery: async () => {},
      });
      setTimeout(() => {
        const skip = [...document.querySelectorAll('button')].find(b => /skip|later/i.test(b.textContent));
        if (skip) skip.click();
      }, 60);
    }
  </script>
</body>
</html>`;
}

function tapHarnessHtml(repoRoot) {
    const rawTap = readFileSync(join(repoRoot, 'ragemanifest/ext/tap.html'), 'utf8');
    // Extract inner <style> and <body> contents cleanly
    const styleM = rawTap.match(/<style>([\s\S]*?)<\/style>/);
    const bodyM = rawTap.match(/<body>([\s\S]*?)<script/);
    return {
        css: styleM ? styleM[1] : '',
        body: bodyM ? bodyM[1] : '',
    };
}

function contentChipHtml(repoRoot) {
    const raw = readFileSync(join(repoRoot, 'ragemanifest/ext/content.js'), 'utf8');
    const cssM = raw.match(/const SHADOW_CSS = `([\s\S]*?)`;/);
    return cssM ? cssM[1] : '';
}

function scopePopupCss(rawCss) {
    return scopeCss(rawCss, '.rw-ext', {
        dropMedia: /min-width:\s*520px/,
        unwrapMedia: /min-width:\s*760px/,
    });
}

class CdpClient {
    constructor(ws) {
        this.ws = ws;
        this.seq = 0;
        this.pending = new Map();
        ws.addEventListener('message', (ev) => {
            const msg = JSON.parse(ev.data);
            if (msg.id && this.pending.has(msg.id)) {
                const { resolve, reject } = this.pending.get(msg.id);
                this.pending.delete(msg.id);
                if (msg.error) reject(new Error(msg.error.message));
                else resolve(msg.result);
            }
        });
    }
    send(method, params = {}) {
        const id = ++this.seq;
        return new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
            this.ws.send(JSON.stringify({ id, method, params }));
        });
    }
    async evalJs(expression) {
        const res = await this.send('Runtime.evaluate', {
            expression,
            awaitPromise: true,
            returnByValue: true,
        });
        if (res.exceptionDetails) {
            throw new Error(`CDP eval error: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`);
        }
        return res.result?.value;
    }
    close() { this.ws.close(); }
}

async function launchChromium() {
    const port = 19222 + Math.floor(Math.random() * 1000);
    const proc = spawn('chromium', [
        '--headless=new',
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        `--remote-debugging-port=${port}`,
        'about:blank',
    ], { stdio: ['ignore', 'pipe', 'pipe'] });

    const deadline = Date.now() + 15_000;
    let wsUrl = null;
    while (Date.now() < deadline) {
        try {
            const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
            const page = list.find(t => t.type === 'page' && t.webSocketDebuggerUrl);
            if (page) { wsUrl = page.webSocketDebuggerUrl; break; }
        } catch {}
        await new Promise(r => setTimeout(r, 150));
    }
    if (!wsUrl) {
        proc.kill('SIGKILL');
        throw new Error('Chromium did not expose CDP WebSocket in time');
    }
    const ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => {
        ws.addEventListener('open', res, { once: true });
        ws.addEventListener('error', rej, { once: true });
    });
    const cdp = new CdpClient(ws);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    return { proc, cdp };
}

async function waitMs(ms) { return new Promise(r => setTimeout(r, ms)); }

export async function generateRagemanifest(repoRoot, outDir, tokens) {
    const extDir = join(repoRoot, 'ragemanifest/ext');
    const tokensCssPath = join(repoRoot, 'design/colors_and_type.css');
    const fontsDir = join(repoRoot, 'design/fonts');

    const server = createServer((req, res) => {
        const u = new URL(req.url, 'http://127.0.0.1');
        if (u.pathname === '/harness.html') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(harnessHtml());
            return;
        }
        if (u.pathname === '/onboarding-harness.html') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(onboardingHarnessHtml());
            return;
        }
        if (u.pathname === '/ext/popup/tokens.css') {
            res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' });
            res.end(tokens.embeddedCss);
            return;
        }
        if (u.pathname === '/board/ragemanifest.html') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(readFileSync(join(outDir, 'ragemanifest.html')));
            return;
        }
        if (u.pathname.startsWith('/ext/popup/fonts/')) {
            const fp = join(fontsDir, u.pathname.slice('/ext/popup/fonts/'.length));
            if (existsSync(fp)) {
                res.writeHead(200, { 'Content-Type': 'font/woff2' });
                res.end(readFileSync(fp));
                return;
            }
        }
        if (u.pathname.startsWith('/ext/')) {
            const fp = join(extDir, u.pathname.slice('/ext/'.length));
            if (existsSync(fp)) {
                res.writeHead(200, { 'Content-Type': MIME[extname(fp)] || 'application/octet-stream' });
                res.end(readFileSync(fp));
                return;
            }
        }
        res.writeHead(404);
        res.end('Not found');
    });

    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${server.address().port}`;
    const { proc, cdp } = await launchChromium();

    const captured = [];

    async function waitDomSettled(quietMs = 120, maxMs = 1500) {
        await cdp.evalJs(`new Promise((resolve) => {
            let timer = null;
            const done = () => { obs.disconnect(); clearTimeout(cap); clearTimeout(timer); resolve(); };
            const bump = () => { clearTimeout(timer); timer = setTimeout(done, ${quietMs}); };
            const obs = new MutationObserver(bump);
            obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true, characterData: true });
            const cap = setTimeout(done, ${maxMs});
            bump();
        })`);
    }

    async function capturePopup(spec) {
        await cdp.send('Emulation.setDeviceMetricsOverride', {
            width: spec.w, height: spec.h, deviceScaleFactor: 1, mobile: false,
        });
        await cdp.send('Page.navigate', { url: `${base}${spec.url}` });
        await waitMs(spec.wait || 280);
        await cdp.evalJs('document.fonts.ready');
        await waitDomSettled(120);
        if (spec.script) {
            await cdp.evalJs(`(async () => { ${spec.script} })()`);
            await waitMs(spec.afterWait || 180);
            await waitDomSettled(120);
        }
        // Freeze timers & transitions before snapshotting DOM so standalone truth matches static DOM 1:1
        await cdp.evalJs(`(() => {
            for (let id = 1; id < 10000; id++) { clearInterval(id); clearTimeout(id); }
            const s = document.createElement('style');
            s.textContent = '*, *::before, *::after { transition: none !important; animation: none !important; }';
            document.head.appendChild(s);
            if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur();
        })()`);
        const html = await cdp.evalJs(`(() => {
            for (const el of document.querySelectorAll('input, textarea')) {
                if (el.type === 'checkbox' || el.type === 'radio') {
                    if (el.checked) el.setAttribute('checked', '');
                    else el.removeAttribute('checked');
                } else {
                    el.setAttribute('value', el.value);
                    if (el.tagName === 'TEXTAREA') el.textContent = el.value;
                }
            }
            for (const opt of document.querySelectorAll('select option')) {
                if (opt.selected) opt.setAttribute('selected', '');
                else opt.removeAttribute('selected');
            }
            return document.querySelector('.phone')?.outerHTML || document.body.innerHTML;
        })()`);

        // Capture ground-truth standalone PNGs for pixel-diff verification (compact 400x600 popups)
        const truth = {};
        if (!spec.expanded) {
            for (const theme of ['light', 'dark']) {
                await cdp.evalJs(`(() => {
                    document.documentElement.dataset.theme = '${theme}';
                    if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur();
                    void document.documentElement.offsetHeight;
                    return new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                })()`);
                await waitMs(60);
                const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
                truth[theme] = shot.data;
            }
        }
        captured.push({ ...spec, html, truth });
    }

    const POPUP_SPECS = [
        { group: 'Core Vault & Lock (400×600)', name: 'Boot / Opening', url: '/harness.html?boot=1', w: 400, h: 600 },
        { group: 'Core Vault & Lock (400×600)', name: 'Lock Screen', url: '/harness.html?locked=1', w: 400, h: 600 },
        { group: 'Core Vault & Lock (400×600)', name: 'Vault List', url: '/harness.html?route=vault', w: 400, h: 600 },
        { group: 'Core Vault & Lock (400×600)', name: 'Vault List (Offline)', url: '/harness.html?route=vault&offline=1&pending=0', w: 400, h: 600 },

        { group: 'Item Detail & Delivery Ceremonies (400×600)', name: 'Detail · Login (Idle)', url: '/harness.html?route=detail&id=i-1', w: 400, h: 600 },
        {
            group: 'Item Detail & Delivery Ceremonies (400×600)',
            name: 'Detail · Login (Revealed + TOTP + Audit)',
            url: '/harness.html?route=detail&id=i-1',
            w: 400, h: 600,
            script: `
              const reveal = [...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Reveal');
              if (reveal) reveal.click();
              const code = [...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Code');
              if (code) code.click();
              const audit = document.querySelector('.audit-toggle');
              if (audit) audit.click();
            `,
            afterWait: 250,
        },
        { group: 'Item Detail & Delivery Ceremonies (400×600)', name: 'Detail · Card (Multi-field)', url: '/harness.html?route=detail&id=i-3', w: 400, h: 600 },
        { group: 'Item Detail & Delivery Ceremonies (400×600)', name: 'Detail · On Another Device', url: '/harness.html?route=detail&id=i-6', w: 400, h: 600 },

        { group: 'Create & Edit Items (400×600)', name: 'New Login (+ Generator)', url: '/harness.html?route=edit', w: 400, h: 600,
          script: `
            const det = document.querySelector('details.generator-options');
            if (det) det.open = true;
          `,
        },
        { group: 'Create & Edit Items (400×600)', name: 'Edit Card (Per-field)', url: '/harness.html?route=edit&id=i-3', w: 400, h: 600 },

        { group: 'Pairing, Keys & Paper Backup (400×600)', name: 'Pairing Sheet · 1-Scan Show QR', url: '/harness.html?route=vault&pair=show&pending=0', w: 400, h: 600, wait: 350 },
        { group: 'Pairing, Keys & Paper Backup (400×600)', name: 'Pairing Sheet · Paired in 1 Scan!', url: '/harness.html?route=vault&pair=show&pending=0&pairAck=1', w: 400, h: 600, wait: 350 },
        {
            group: 'Pairing, Keys & Paper Backup (400×600)',
            name: 'Pairing Sheet · Verify SAS Bridge',
            url: '/harness.html?route=vault&pair=pair',
            w: 400, h: 600,
            script: `
              const ta = document.querySelector('.sheet textarea');
              if (ta) { ta.value = 'rw-pair://v1?id=r-new&fp=c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110&name=ThinkPad&n=${DEMO_NONCE}'; }
              const btn = [...document.querySelectorAll('.sheet button')].find(b => /verify/i.test(b.textContent));
              if (btn) btn.click();
            `,
            afterWait: 250,
        },
        { group: 'Pairing, Keys & Paper Backup (400×600)', name: 'Recipients & Coverage', url: '/harness.html?route=recipients', w: 400, h: 600 },
        { group: 'Pairing, Keys & Paper Backup (400×600)', name: 'Paper Backup · Hub', url: '/harness.html?route=recovery', w: 400, h: 600 },
        {
            group: 'Pairing, Keys & Paper Backup (400×600)',
            name: 'Paper Backup · 24 Words + 3-Frame QR',
            url: '/harness.html?route=recovery-new',
            w: 400, h: 740,
            wait: 350,
            script: `
              const btn = [...document.querySelectorAll('button')].find(b => /export key/i.test(b.textContent));
              if (btn) btn.click();
            `,
            afterWait: 250,
        },
        { group: 'Pairing, Keys & Paper Backup (400×600)', name: 'Paper Backup · Recover Phrase', url: '/harness.html?route=recovery-use', w: 400, h: 600 },

        { group: 'Settings, Folders, Bulk & Audit (400×600)', name: 'Settings', url: '/harness.html?route=settings', w: 400, h: 600 },
        { group: 'Settings, Folders, Bulk & Audit (400×600)', name: 'Folders', url: '/harness.html?route=folders', w: 400, h: 600 },
        { group: 'Settings, Folders, Bulk & Audit (400×600)', name: 'Bulk Protect', url: '/harness.html?route=bulk', w: 400, h: 600 },
        { group: 'Settings, Folders, Bulk & Audit (400×600)', name: 'Activity Log', url: '/harness.html?route=audit', w: 400, h: 600 },

        { group: 'Expanded Full-Tab Workspace (840×720)', name: 'Vault · Expanded Tab', url: '/harness.html?expanded=1&route=vault', w: 840, h: 720, expanded: true },
        { group: 'Expanded Full-Tab Workspace (840×720)', name: 'Detail · Expanded Tab', url: '/harness.html?expanded=1&route=detail&id=i-1', w: 840, h: 720, expanded: true },
        { group: 'Expanded Full-Tab Workspace (840×720)', name: 'Paper Backup · Expanded (4-col Grid)', url: '/harness.html?expanded=1&route=recovery-new', w: 840, h: 720, expanded: true, wait: 350 },
    ];

    for (const spec of POPUP_SPECS) {
        await capturePopup(spec);
    }

    // Capture real onboarding.js screens
    const ONB_SPECS = [
        { name: 'Onboarding · Sign In', url: '/onboarding-harness.html?mode=signin', w: 440, h: 560 },
        { name: 'Onboarding · Add Passkey', url: '/onboarding-harness.html?mode=wizard-passkey', w: 440, h: 520 },
        { name: 'Onboarding · Paper Backup', url: '/onboarding-harness.html?mode=wizard-paper', w: 440, h: 620, wait: 350 },
    ];
    let onboardingStyleCss = '';
    const onbCaptured = [];
    for (const spec of ONB_SPECS) {
        await cdp.send('Emulation.setDeviceMetricsOverride', { width: spec.w, height: spec.h, deviceScaleFactor: 1, mobile: false });
        await cdp.send('Page.navigate', { url: `${base}${spec.url}` });
        await waitMs(spec.wait || 250);
        await cdp.evalJs('document.fonts.ready');
        const res = await cdp.evalJs(`(() => {
            const st = document.getElementById('ragewarden-onboarding-style');
            const root = document.querySelector('.ragewarden-onb-root');
            return { css: st ? st.textContent : '', html: root ? root.outerHTML : '' };
        })()`);
        if (res.css && !onboardingStyleCss) onboardingStyleCss = res.css;
        onbCaptured.push({ ...spec, html: res.html });
    }

    // Tap window HTML (from real tap.html)
    const tap = tapHarnessHtml(repoRoot);
    const tapPopulated = tap.body
        .replace('<span id="action-icon" aria-hidden="true"></span>',
            '<span id="action-icon" aria-hidden="true"><svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 8h8.5"/><path d="M8 4.8L11.2 8 8 11.2"/><path d="M13.5 3.5v9"/></svg></span>')
        .replace('<h1 id="headline">Authorize</h1>', '<h1 id="headline">Autofill</h1>')
        .replace('<span id="destination">--</span>', '<span id="destination">dashboard.stripe.com</span>')
        .replace('<span id="item">--</span>', '<span id="item">Stripe Dashboard</span>')
        .replace('<span id="protection">--</span>', '<span id="protection" class="hard">Passkey</span>')
        .replace('disabled>Touch passkey', '>Touch passkey')
        .replace('aria-live="polite"></div>', 'aria-live="polite">Waiting for passkey verification…</div>');

    // Content-script floating chip + multi-login picker HTML (from real SHADOW_CSS)
    const rawShadowCss = contentChipHtml(repoRoot)
        .replace(/@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:host\s*\{([\s\S]*?)\}\s*\}/g, ':host[data-theme="dark"] {$1}')
        .replace(/position:\s*fixed;/g, 'position: absolute;');
    const shadowCss = scopeCss(rawShadowCss, '.rw-content-scope');

    const chipInner = `<div class="rw-fake-page">
      <div class="rw-fake-form">
        <div class="rw-fake-title">Sign in to Stripe</div>
        <div class="rw-fake-label">Email</div>
        <div class="rw-fake-input">maya@feldspar.fm</div>
        <div class="rw-fake-label">Password</div>
        <div class="rw-fake-input rw-fake-input-focus">••••••••••••</div>
        <div class="chip" style="right:28px;top:116px;">
          <span class="chip-dot"></span>
          <span class="chip-label">ragewarden</span>
          <span class="chip-meta">Stripe Dashboard</span>
        </div>
      </div>
    </div>`;

    const pickerInner = `<div class="rw-fake-page">
      <div class="picker-backdrop" style="inset:0;">
        <div class="picker-card">
          <div class="picker-title">Choose a login for github.com</div>
          <div class="picker-list">
            <button class="picker-btn" type="button">GitHub · Work (maya-voss)</button>
            <button class="picker-btn" type="button">GitHub · Personal (mvoss-oss)</button>
          </div>
          <button class="picker-btn" type="button" style="width:100%;text-align:center;">Cancel</button>
        </div>
      </div>
    </div>`;

    // Assemble groups in Light & Dark pairs
    const groups = new Map();
    for (const item of captured) {
        if (!groups.has(item.group)) groups.set(item.group, []);
        groups.get(item.group).push(item);
    }

    const sectionsHtml = [];
    for (const [groupName, items] of groups) {
        const cards = items.map(it => {
            const expAttr = it.expanded ? 'data-expanded="1"' : '';
            const pair = ['light', 'dark'].map(theme =>
                artboard(`ragemanifest / ${it.name} · ${theme === 'light' ? 'Light' : 'Dark'}`, it.w, it.h, theme, it.html, 'rw-ext', expAttr)
            ).join('\n');
            return `<div class="figma-pair">${pair}</div>`;
        }).join('\n');
        sectionsHtml.push(section(groupName, cards));
    }

    // Dedicated surfaces: Tap Window, Onboarding, Content Script Chip & Picker
    const tapPair = `<div class="figma-pair">${['light', 'dark'].map(theme =>
        artboard(`ragemanifest / Tap Consent Window · ${theme === 'light' ? 'Light' : 'Dark'}`, 400, 236, theme, `<div class="rw-tap-body">${tapPopulated}</div>`, 'rw-tap')
    ).join('\n')}</div>`;

    const onbPairs = onbCaptured.map(it => `<div class="figma-pair">${['light', 'dark'].map(theme =>
        artboard(`ragemanifest / ${it.name} · ${theme === 'light' ? 'Light' : 'Dark'}`, it.w, it.h, theme, it.html, 'rw-onb')
    ).join('\n')}</div>`).join('\n');

    const contentPairs = [
        `<div class="figma-pair">${['light', 'dark'].map(theme =>
            artboard(`ragemanifest / In-Page Autofill Chip · ${theme === 'light' ? 'Light' : 'Dark'}`, 400, 260, theme, chipInner, 'rw-content-scope')
        ).join('\n')}</div>`,
        `<div class="figma-pair">${['light', 'dark'].map(theme =>
            artboard(`ragemanifest / In-Page Multi-Login Picker · ${theme === 'light' ? 'Light' : 'Dark'}`, 400, 260, theme, pickerInner, 'rw-content-scope')
        ).join('\n')}</div>`,
    ].join('\n');

    sectionsHtml.push(section('Dedicated Extension Surfaces (Tap Window, Onboarding, In-Page Autofill)', `${tapPair}\n${onbPairs}\n${contentPairs}`));

    const rawPopupCss = readFileSync(join(extDir, 'popup/popup.css'), 'utf8');
    const scopedTokensCss = tokens.embeddedCss;
    const scopedPopupCss = scopePopupCss(rawPopupCss);
    const scopedTapCss = scopeCss(tap.css.replace(/^\s*body\s*\{/gm, '.rw-tap-body {'), '.rw-tap');
    const scopedOnbCss = scopeCss(onboardingStyleCss.replace(/position:\s*fixed;/g, 'position: absolute;'), '.rw-onb');

    const extraCss = `
${scopedTokensCss}
${scopedPopupCss}
.rw-ext {
  display: flex;
  flex-direction: column;
  background: var(--color-background);
  color: var(--color-fg-primary);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.45;
}
.rw-ext .phone {
  width: 100%;
  height: 100%;
  border: none;
  border-radius: 0;
  box-shadow: none;
}
.rw-ext[data-expanded="1"] .phone {
  width: 100%;
  height: 100%;
  border-radius: 0;
}
${scopedTapCss}
.rw-tap { background: var(--color-background); }
.rw-tap-body { height: 100%; }
${scopedOnbCss}
.rw-onb { background: var(--color-background); }
${shadowCss}
.rw-fake-page {
  width: 100%; height: 100%; position: relative;
  background: #F7F7F5; color: #1A1A1A; padding: 24px;
  font-family: system-ui, -apple-system, sans-serif;
}
.rw-content-scope[data-theme="dark"] .rw-fake-page { background: #141414; color: #EAEAEA; }
.rw-fake-form { display: flex; flex-direction: column; gap: 8px; }
.rw-fake-title { font-weight: 700; font-size: 16px; margin-bottom: 6px; }
.rw-fake-label { font-size: 12px; opacity: 0.7; }
.rw-fake-input {
  padding: 9px 12px; border-radius: 8px; border: 1px solid rgba(128,128,128,0.3);
  background: rgba(128,128,128,0.08); font-size: 13px;
}
.rw-fake-input-focus { border-color: var(--rw-accent); box-shadow: 0 0 0 2px rgba(110,90,60,0.2); }
`;

    const doc = wrapDocument({
        title: 'Ragewarden — Browser Extension (ragemanifest)',
        subtitle: `${captured.length + onbCaptured.length + 3} distinct screens/states × Light & Dark (${(captured.length + onbCaptured.length + 3) * 2} artboards). Captured live from the production ragemanifest popup, tap window, onboarding wizard, and content-script shadow DOM.`,
        styles: extraCss,
        bodyHtml: sectionsHtml.join('\n'),
    });

    writeFileSync(join(outDir, 'ragemanifest.html'), doc);

    // Pixel-diff verification: scroll each compact artboard into the live viewport and compare against standalone capture
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1200, height: 900, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: `${base}/board/ragemanifest.html` });
    await waitMs(400);
    await cdp.evalJs('document.fonts.ready');

    let checked = 0;
    let maxDiffPct = 0;
    const diffs = [];
    for (const it of captured) {
        if (it.expanded) continue;
        for (const theme of ['light', 'dark']) {
            const label = `ragemanifest / ${it.name} · ${theme === 'light' ? 'Light' : 'Dark'}`;
            const r = await cdp.evalJs(`(async () => {
                const f = document.querySelector('.figma-frame[data-figma-frame=' + ${JSON.stringify(JSON.stringify(label))} + ']');
                if (!f) return null;
                f.scrollIntoView({ block: 'center', inline: 'nearest' });
                await new Promise(res => requestAnimationFrame(() => requestAnimationFrame(res)));
                const b = f.getBoundingClientRect();
                return { x: b.x + window.scrollX, y: b.y + window.scrollY, w: b.width, h: b.height };
            })()`);
            if (!r) throw new Error(`Pixel-diff: missing frame "${label}" in ragemanifest.html`);
            const boardShot = await cdp.send('Page.captureScreenshot', {
                format: 'png',
                clip: { x: r.x, y: r.y, width: r.w, height: r.h, scale: 1 },
            });
            const diffPct = await cdp.evalJs(`(async () => {
                const load = (b64) => new Promise((res, rej) => {
                    const img = new Image();
                    img.onload = () => res(img);
                    img.onerror = rej;
                    img.src = 'data:image/png;base64,' + b64;
                });
                const [a, b] = await Promise.all([load(${JSON.stringify(it.truth[theme])}), load(${JSON.stringify(boardShot.data)})]);
                if (a.width !== b.width || a.height !== b.height) return 100;
                const c = document.createElement('canvas');
                c.width = a.width; c.height = a.height;
                const ctx = c.getContext('2d', { willReadFrequently: true });
                ctx.drawImage(a, 0, 0);
                const da = ctx.getImageData(0, 0, a.width, a.height).data;
                ctx.clearRect(0, 0, a.width, a.height);
                ctx.drawImage(b, 0, 0);
                const db = ctx.getImageData(0, 0, a.width, a.height).data;
                const pad = 14;
                let mismatch = 0, total = 0;
                for (let y = pad; y < a.height - pad; y++) {
                    for (let x = pad; x < a.width - pad; x++) {
                        total++;
                        const idx = (y * a.width + x) * 4;
                        if (Math.abs(da[idx] - db[idx]) > 24 || Math.abs(da[idx+1] - db[idx+1]) > 24 || Math.abs(da[idx+2] - db[idx+2]) > 24) {
                            mismatch++;
                        }
                    }
                }
                return +(mismatch * 100 / total).toFixed(4);
            })()`);
            checked++;
            if (diffPct > maxDiffPct) maxDiffPct = diffPct;
            if (diffPct > 0.1) diffs.push({ label, diffPct });
        }
    }

    cdp.close();
    proc.kill('SIGTERM');
    server.close();

    console.log(`   Pixel-diff verified ${checked} live ragemanifest frames (max diff: ${maxDiffPct.toFixed(4)}%)`);
    if (diffs.length) {
        for (const d of diffs) console.log(`   ! ${d.label}: ${d.diffPct.toFixed(4)}%`);
    }
    if (maxDiffPct > 0.25) {
        throw new Error(`ragemanifest pixel-diff exceeded 0.25% (max=${maxDiffPct}%)`);
    }

    return { count: (captured.length + onbCaptured.length + 3) * 2, pixelDiffMax: maxDiffPct, pixelDiffCount: checked };
}
