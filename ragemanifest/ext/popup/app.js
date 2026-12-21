
import {
    auditDrawer, banner, button, clear, createToaster, errorText, field, h,
    icon, iconButton, initials, pairingBridge, relTime, row, sectionHeading,
    sheet, textInput,
} from './ui.js';
import { writeClipboard } from '../glue/clipboard.js';
import { siteMatchesOrigin } from '../glue/origin-match.js';
import { pickDistinct } from './random.js';
import { requestServerPermission } from '../glue/host-permission.js';
import { ITEM_KINDS, fieldLabel, isTypedKind, primaryField } from '../glue/item-types.js';
import { qrSvg } from '../glue/qr.js';
import { PAIR_SESSION_TTL_MS, encodePubkeyFrames, shortSas } from '../glue/pairing.js';

const PQ_ALG = 'mlkem1024x25519-sha512';
const screenEl = document.getElementById('screen');
const toast = createToaster(document.getElementById('toasts'));

const EXPANDED_PREF_KEY = 'ragewarden.expanded';

function isInToolbarPopup() {
    try {
        if (typeof chrome !== 'undefined' && chrome.extension && typeof chrome.extension.getViews === 'function') {
            return chrome.extension.getViews({ type: 'popup' }).includes(window);
        }
    } catch {}
    return false;
}

function readInitialExpanded() {
    try {
        const q = new URLSearchParams(location.search).get('expanded');
        if (q === '1') return true;
        if (q === '0') return false;
    } catch {}
    if (isInToolbarPopup()) return false;
    try {
        const saved = localStorage.getItem(EXPANDED_PREF_KEY);
        if (saved === '0') return false;
        if (saved === '1') return true;
    } catch {}
    return true;
}

function applyExpandedAttr(on) {
    try {
        document.documentElement.dataset.expanded = on ? '1' : '0';
    } catch {}
}

let pendingDeepLink = (() => {
    try {
        const p = new URLSearchParams(location.search);
        const route = p.get('route');
        const id = p.get('id');
        const pair = p.get('pair');
        if (!route && !pair) return null;
        return { route, id, pair };
    } catch {
        return null;
    }
})();

const app = {
    route: 'boot',
    payload: null,
    unlocked: false,
    expanded: readInitialExpanded(),
    init: { phase: 'starting', error: null, result: null },
    query: '',
    folder: null,
};
applyExpandedAttr(app.expanded);

function setExpanded(on) {
    app.expanded = !!on;
    applyExpandedAttr(app.expanded);
    try { localStorage.setItem(EXPANDED_PREF_KEY, app.expanded ? '1' : '0'); } catch {}
    render();
}

function buildExpandedUrl(opts = {}) {
    const base = (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.getURL === 'function')
        ? chrome.runtime.getURL('popup/index.html')
        : `${location.origin}${location.pathname}`;
    const u = new URL(base);
    u.searchParams.set('expanded', '1');
    const route = opts.route ?? (app.route && app.route !== 'boot' && app.route !== 'lock' ? app.route : 'vault');
    if (route && route !== 'vault') u.searchParams.set('route', route);
    const id = opts.id ?? (app.payload && app.payload.id ? app.payload.id : null);
    if (id) u.searchParams.set('id', String(id));
    if (opts.pair) u.searchParams.set('pair', String(opts.pair));
    return u.toString();
}

async function openExpandedView(opts = {}) {
    if (!isInToolbarPopup()) {
        setExpanded(!app.expanded);
        return;
    }
    const url = buildExpandedUrl(opts);
    try {
        if (typeof chrome !== 'undefined' && chrome.tabs && typeof chrome.tabs.create === 'function') {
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
                await chrome.tabs.update(tab.id, { url, active: true });
                try { await chrome.windows.update(tab.windowId, { focused: true }); } catch {}
                window.close();
                return;
            }
            await chrome.tabs.create({ url, active: true });
            window.close();
            return;
        }
    } catch (err) {
        toast.error(`Expand: ${errorText(err)}`);
    }
    setExpanded(!app.expanded);
}

function expandActionButton(opts = {}) {
    const inPopup = isInToolbarPopup();
    const glyph = (!inPopup && app.expanded) ? 'collapse' : 'expand';
    const label = inPopup
        ? 'Open expanded view'
        : (app.expanded ? 'Compact view' : 'Expanded view');
    return iconButton(glyph, label, () => openExpandedView(opts), { testId: 'expand-btn' });
}

const routeCleanups = new Set();
function onCleanup(fn) { routeCleanups.add(fn); }
function runCleanups() {
    for (const fn of routeCleanups) { try { fn(); } catch {} }
    routeCleanups.clear();
}

function bridge() {
    return (typeof window !== 'undefined' && window.RagewardenVault) || null;
}

function need(name) {
    const b = bridge();
    const fn = b && b[name];
    if (typeof fn !== 'function') throw new Error(`Missing bridge: ${name}`);
    return fn.bind(b);
}

async function guard(label, promise) {
    try {
        return await promise;
    } catch (err) {
        toast.error(`${label}: ${errorText(err)}`);
        throw err;
    }
}

function go(route, payload = null) {
    runCleanups();
    if (route !== app.route) toast.clear();
    app.route = route;
    app.payload = payload;
    render();
}

function allItems() {
    const b = bridge();
    return (b && typeof b.items === 'function') ? b.items() : [];
}
function folders() {
    const b = bridge();
    return (b && typeof b.folders === 'function') ? b.folders() : [];
}
function itemById(id) {
    return allItems().find(i => i.id === id) || null;
}

function appBar(title, subtitle, opts = {}) {
    return h('div', { class: 'appbar' },
        opts.back ? iconButton('back', 'Back', opts.back) : null,
        h('div', { class: 'appbar-titles' },
            h('div', { class: 'appbar-title', text: title }),
            subtitle ? h('div', { class: 'appbar-sub', text: subtitle }) : null),
        h('div', { class: 'appbar-actions' }, ...(opts.actions || [])));
}

function body(...kids) { return h('div', { class: 'body' }, ...kids); }
function footer(...kids) { return h('div', { class: 'footer' }, ...kids); }

function requireMasterPassword({ title, body: prose, action = 'Confirm' }) {
    return new Promise((resolve) => {
        const input = textInput({ type: 'password', placeholder: 'Master password', mono: true });
        const status = h('div', { class: 'hint hint-danger' });
        let settled = false;
        const finish = (v) => { if (!settled) { settled = true; resolve(v); } };

        const confirmBtn = button(action, async () => {
            status.textContent = '';
            let verify;
            try { verify = need('verifyMasterPassword'); }
            catch (err) { status.textContent = errorText(err); return; }
            confirmBtn.disabled = true;
            confirmBtn.textContent = 'Checking…';
            try {
                if (await verify(input.value) !== true) throw new Error('Wrong password');
                finish(true);
                s.close();
            } catch (err) {
                status.textContent = errorText(err);
                confirmBtn.disabled = false;
                confirmBtn.textContent = action;
            }
        }, { variant: 'danger', full: true });

        input.addEventListener('keydown', e => { if (e.key === 'Enter') confirmBtn.click(); });

        const s = sheet({
            title: title || 'Confirm password',
            body: h('div', { class: 'stack' },
                prose ? h('p', { class: 'prose', text: prose }) : null,
                field('Master password', input),
                status),
            actions: [
                button('Cancel', () => { finish(false); s.close(); }, { variant: 'ghost' }),
                confirmBtn,
            ],
            onClose: () => finish(false),
        });
        document.querySelector('.phone').appendChild(s.el);
        input.focus();
    });
}

function confirmAction({ title, body: prose, action = 'Confirm', variant = 'danger' }) {
    return new Promise((resolve) => {
        let settled = false;
        const finish = (v) => { if (!settled) { settled = true; resolve(v); } };
        const s = sheet({
            title,
            body: h('div', {}, prose ? h('p', { class: 'prose', text: prose }) : null),
            actions: [
                button('Cancel', () => { finish(false); s.close(); }, { variant: 'ghost' }),
                button(action, () => { finish(true); s.close(); }, { variant, full: true }),
            ],
            onClose: () => finish(false),
        });
        document.querySelector('.phone').appendChild(s.el);
    });
}

async function withLossCheck(label, run) {
    try {
        return await run(false);
    } catch (err) {
        if (!err || err.code !== 'would_drop') {
            toast.error(`${label}: ${errorText(err)}`);
            throw err;
        }
        const names = Array.isArray(err.lost) && err.lost.length ? err.lost.join(', ') : 'other keys';
        const ok = await confirmAction({
            title: 'Keys would lose access',
            body: `Drops access for ${names}.`,
            action: 'Save anyway',
        });
        if (!ok) throw err;
        return guard(label, run(true));
    }
}

const PAIR_POLL_INTERVAL_MS = 2500;

function openPairingSheet({ initialTab = 'show', pendingKey = null } = {}) {
    let tab = pendingKey ? 'pair' : initialTab;
    let sheetClosed = false;
    let pollTimer = null;
    let activeShowToken = 0;
    let activePayload = null;
    const content = h('div', { class: 'stack' });
    const tabShow = h('button', { class: 'tab', type: 'button', onclick: () => setTab('show') }, 'Show QR');
    const tabPair = h('button', { class: 'tab', type: 'button', onclick: () => setTab('pair') }, 'Pair another');

    function stopPolling() {
        activeShowToken += 1;
        if (pollTimer !== null) {
            clearTimeout(pollTimer);
            pollTimer = null;
        }
        if (activePayload) {
            activePayload.nonce = null;
            activePayload = null;
        }
    }

    function setTab(next) {
        stopPolling();
        tab = next;
        tabShow.className = `tab${tab === 'show' ? ' tab-on' : ''}`;
        tabPair.className = `tab${tab === 'pair' ? ' tab-on' : ''}`;
        clear(content);
        if (tab === 'show') renderShowQr();
        else renderPairOther();
    }

    function renderPairedInOneScan(matched) {
        clear(content);
        const deviceName = matched.deviceName || matched.entryId || 'Other device';
        const shortFp = matched.shortFingerprint || '';
        const readableCount = allItems().filter(i => i && i.rage && i.decryptable).length;
        const audit = auditDrawer([
            ['Device', deviceName],
            ['ID', matched.entryId],
            ['Kind', matched.kind || 'Device'],
            ['Short fingerprint', shortFp],
            ['Fingerprint', matched.fingerprint],
            ['Algorithm', PQ_ALG],
        ]);
        const detailText = readableCount === 0
            ? `${deviceName} (${shortFp}) · Paired — ready to sync`
            : `${deviceName} (${shortFp}) is now trusted.`;
        const actions = [];
        if (readableCount > 0) {
            const syncBtn = button('Sync items back', async () => {
                syncBtn.disabled = true;
                syncBtn.textContent = 'Syncing…';
                try {
                    const res = await guard('Sync', need('pairAndSync')(matched.fingerprint, { sync: true }));
                    toast.ok(res.synced > 0 ? `Paired · ${res.synced} synced.` : 'Paired — ready to sync.');
                    s.close();
                    render();
                } catch {
                    syncBtn.disabled = false;
                    syncBtn.textContent = 'Sync items back';
                }
            }, { variant: 'primary', icon: 'check', full: true });
            actions.push(syncBtn);
        } else {
            bridge()?.refresh?.().catch(() => {});
        }
        content.appendChild(h('div', { class: 'stack' },
            pairingBridge({ leftLabel: 'This browser', rightLabel: deviceName, sas: matched.sas || '' }),
            banner('success', 'Paired in 1 scan!', detailText),
            h('div', { class: 'row-between' },
                h('span', { class: 'hint mono', text: shortFp }),
                audit.toggle),
            audit.panel,
            ...actions));
    }

    async function renderShowQr() {
        const token = ++activeShowToken;
        content.appendChild(h('div', { class: 'muted', text: 'Loading…' }));
        let p;
        try {
            p = await need('ownPairingPayload')();
        } catch (err) {
            if (sheetClosed || tab !== 'show' || token !== activeShowToken) return;
            clear(content);
            content.appendChild(banner('warning', 'Not ready', errorText(err)));
            return;
        }
        if (sheetClosed || tab !== 'show' || token !== activeShowToken) {
            if (p) p.nonce = null;
            return;
        }
        activePayload = p;
        clear(content);
        const audit = auditDrawer([
            ['ID', p.entryId],
            ['Fingerprint', p.fingerprint],
            ['Algorithm', PQ_ALG],
            ['KDF', bridge()?.kdfInfo?.() || ''],
        ]);
        const waitingHost = h('div', { class: 'stack' });
        if (p.nonce) {
            waitingHost.appendChild(h('div', {
                class: 'hint',
                text: 'Scan with another device to pair both ways in 1 scan.',
            }));
        }
        content.appendChild(h('div', { class: 'qr-stage' },
            h('div', { class: 'qr-box' }, qrSvg(p.uri, { size: 176, label: 'Device pairing QR' })),
            row(h('span', { class: 'sas-code mono', text: p.sas }), audit.toggle),
            audit.panel,
            button('Copy code', async () => {
                try {
                    await writeClipboard(p.copyUri || p.uri);
                    toast.ok('Pairing code copied.');
                } catch (err) { toast.error(`Copy: ${errorText(err)}`); }
            }, { icon: 'copy', full: true })),
            waitingHost);

        if (p.nonce) {
            const startedAt = performance.now();
            const showExpired = () => {
                stopPolling();
                if (sheetClosed || tab !== 'show') return;
                clear(waitingHost);
                waitingHost.appendChild(banner(
                    'warning',
                    'QR pairing code expired',
                    'Generate a fresh code to pair in 1 scan.',
                    { label: 'Refresh QR', onClick: () => setTab('show') },
                ));
            };
            const scheduleNext = () => {
                if (sheetClosed || tab !== 'show' || token !== activeShowToken || !p.nonce) return;
                const elapsed = performance.now() - startedAt;
                if (elapsed >= PAIR_SESSION_TTL_MS) {
                    showExpired();
                    return;
                }
                const delay = Math.min(PAIR_POLL_INTERVAL_MS, Math.max(0, PAIR_SESSION_TTL_MS - elapsed));
                pollTimer = setTimeout(runPoll, delay);
            };
            const runPoll = async () => {
                pollTimer = null;
                if (sheetClosed || tab !== 'show' || token !== activeShowToken || !p.nonce) return;
                if (performance.now() - startedAt >= PAIR_SESSION_TTL_MS) {
                    showExpired();
                    return;
                }
                let matched = null;
                try {
                    const pollFn = need('pollPairingAck');
                    matched = await pollFn({
                        targetId: p.entryId,
                        targetFp: p.fingerprint,
                        nonce: p.nonce,
                    });
                } catch {
                    // Transient network/offline error — retry until TTL.
                }
                if (sheetClosed || tab !== 'show' || token !== activeShowToken || !p.nonce) return;
                if (matched) {
                    stopPolling();
                    renderPairedInOneScan(matched);
                    return;
                }
                if (performance.now() - startedAt >= PAIR_SESSION_TTL_MS) {
                    showExpired();
                    return;
                }
                scheduleNext();
            };
            scheduleNext();
        }

        bridge()?.pendingKeys?.().then((keys) => {
            if (sheetClosed || tab !== 'show' || token !== activeShowToken || !keys || keys.length === 0) return;
            const first = keys[0];
            clear(waitingHost);
            waitingHost.appendChild(h('div', { class: 'stack' },
                banner('info', `${first.displayName || first.id} is waiting`, 'Pair now to sync items both ways.'),
                button('Pair & Sync waiting device', () => {
                    pendingKey = first;
                    setTab('pair');
                }, { variant: 'primary', icon: 'check', full: true })));
        }).catch(() => {});
    }

    function renderVerifiedBridge(host, info) {
        clear(host);
        const audit = auditDrawer([
            ['Device', info.deviceName],
            ['ID', info.entryId],
            ['Kind', info.kind || 'Device'],
            ['Short fingerprint', info.shortFingerprint || ''],
            ['Fingerprint', info.fingerprint],
            ['Algorithm', PQ_ALG],
        ]);
        const pairBtn = button('Pair & Sync', async () => {
            pairBtn.disabled = true;
            pairBtn.textContent = 'Syncing…';
            try {
                const res = await guard('Pair', need('pairAndSync')(info.fingerprint, {
                    sync: true,
                    targetId: info.entryId || null,
                    nonce: info.nonce || null,
                }));
                if (res.ackPublished) {
                    toast.ok(`Paired both ways · ${res.synced || 0} synced.`);
                } else {
                    toast.ok(res.synced > 0 ? `Paired · ${res.synced} synced.` : 'Paired.');
                }
                s.close();
                render();
            } catch {
                pairBtn.disabled = false;
                pairBtn.textContent = 'Pair & Sync';
            }
        }, { variant: 'primary', icon: 'check', full: true });
        const blockBtn = button('Block', async () => {
            if (!await confirmAction({
                title: 'Block this device?',
                body: `Revokes ${info.deviceName}. Change master password if unknown.`,
                action: 'Block',
            })) return;
            try {
                await guard('Block', need('rejectKey')(info.entryId));
                toast.ok('Blocked.');
                s.close();
                render();
            } catch {}
        }, { variant: 'danger', icon: 'block' });

        host.appendChild(h('div', { class: 'stack' },
            pairingBridge({ leftLabel: 'This browser', rightLabel: info.deviceName, sas: info.sas }),
            h('div', { class: 'row-between' },
                h('span', { class: 'hint', text: 'Match code on both devices.' }),
                audit.toggle),
            audit.panel,
            h('div', { class: 'row-actions' }, blockBtn, pairBtn)));
    }

    function renderPairOther() {
        const uriInput = textInput({ mono: true, placeholder: 'rw-pair://v1?...' });
        const verifiedHost = h('div', { class: 'stack' });
        const pendingHost = h('div', { class: 'list-sub' });

        const verifyBtn = button('Verify', async () => {
            if (!uriInput.value.trim()) { toast.error('Paste pairing code.'); return; }
            verifyBtn.disabled = true;
            try {
                const info = await need('verifyPairingCode')(uriInput.value);
                renderVerifiedBridge(verifiedHost, info);
            } catch (err) {
                clear(verifiedHost);
                verifiedHost.appendChild(banner('danger', 'Verification failed', errorText(err)));
            } finally {
                verifyBtn.disabled = false;
            }
        }, { variant: 'primary', full: true });

        uriInput.addEventListener('keydown', e => { if (e.key === 'Enter') verifyBtn.click(); });

        content.appendChild(field('Pairing code', uriInput));
        content.appendChild(verifyBtn);
        content.appendChild(verifiedHost);
        content.appendChild(pendingHost);

        if (pendingKey) {
            shortSas(pendingKey.id, pendingKey.fingerprint).then((sas) => {
                renderVerifiedBridge(verifiedHost, {
                    entryId: pendingKey.id,
                    fingerprint: pendingKey.fingerprint,
                    shortFingerprint: pendingKey.shortFingerprint || '',
                    deviceName: pendingKey.displayName || pendingKey.id,
                    kind: pendingKey.kind,
                    sas,
                });
            }).catch(() => {});
        } else {
            (bridge()?.refresh?.().catch(() => {}) ?? Promise.resolve())
                .then(() => bridge()?.pendingKeys?.())
                .then((keys) => {
                    if (sheetClosed || tab !== 'pair' || !keys || keys.length === 0) return;
                    clear(pendingHost);
                    pendingHost.appendChild(sectionHeading('Waiting devices'));
                    for (const k of keys) {
                        pendingHost.appendChild(h('button', {
                            class: 'vrow', type: 'button',
                            onclick: async () => {
                                const sas = await shortSas(k.id, k.fingerprint);
                                renderVerifiedBridge(verifiedHost, {
                                    entryId: k.id,
                                    fingerprint: k.fingerprint,
                                    shortFingerprint: k.shortFingerprint || '',
                                    deviceName: k.displayName || k.id,
                                    kind: k.kind,
                                    sas,
                                });
                            },
                        },
                            h('span', { class: 'vrow-glyph tone-warning' }, icon('phone', 16)),
                            h('div', { class: 'vrow-main' },
                                h('div', { class: 'vrow-name', text: k.displayName || k.id }),
                                h('div', { class: 'vrow-sub mono', text: k.shortFingerprint || '' })),
                            h('span', { class: 'chev' }, icon('chev', 16))));
                    }
                }).catch(() => {});
        }
    }

    const sheetActions = isInToolbarPopup()
        ? [
            button('Open in tab', () => {
                stopPolling();
                openExpandedView({ pair: tab });
            }, { variant: 'ghost', icon: 'expand' }),
            button('Close', () => s.close(), { variant: 'ghost', full: true }),
        ]
        : [button('Close', () => s.close(), { variant: 'ghost', full: true })];

    const s = sheet({
        title: 'Pair device',
        body: h('div', { class: 'stack' },
            h('div', { class: 'tabs', role: 'tablist' }, tabShow, tabPair),
            content),
        actions: sheetActions,
        onClose: () => {
            sheetClosed = true;
            stopPolling();
        },
    });
    onCleanup(() => {
        sheetClosed = true;
        stopPolling();
    });
    document.querySelector('.phone').appendChild(s.el);
    setTab(tab);
}

function pendingKeysCard() {
    const host = h('div', { class: 'pad-x', id: 'pending-keys' });
    const b = bridge();
    if (!b || typeof b.pendingKeys !== 'function') return host;
    b.pendingKeys().then(async (keys) => {
        clear(host);
        for (const k of keys || []) {
            const sas = await shortSas(k.id, k.fingerprint).catch(() => k.shortFingerprint || '');
            const audit = auditDrawer([
                ['ID', k.id],
                ['Kind', k.kind],
                ['Fingerprint', k.fingerprint],
                ['Added', k.createdAt ? new Date(k.createdAt).toLocaleDateString() : ''],
            ]);
            const pairBtn = button('Pair & Sync', () => openPairingSheet({ pendingKey: k }),
                { variant: 'primary', icon: 'check', compact: true });
            const blockBtn = button('Block', async () => {
                if (!await confirmAction({
                    title: 'Block this key?',
                    body: `Revokes ${k.displayName}. Change master password if unknown.`,
                    action: 'Block',
                })) return;
                try {
                    await guard('Block', need('rejectKey')(k.id));
                    toast.ok('Blocked.');
                    render();
                } catch {}
            }, { variant: 'danger', icon: 'block', compact: true });

            host.appendChild(h('div', { class: 'pending-key', 'data-fingerprint': k.fingerprint },
                pairingBridge({ leftLabel: 'This browser', rightLabel: k.displayName || k.id, sas }),
                h('div', { class: 'row-between' },
                    audit.toggle,
                    h('div', { class: 'row-actions' }, blockBtn, pairBtn)),
                audit.panel));
        }
    }).catch(() => {});
    return host;
}

const CEREMONY_ICON = {
    Fill: 'fill',
    Copy: 'copy',
    Reveal: 'eye',
    Code: 'eye',
};

function ceremonyBlock(verb, item, destination) {
    const mock = !!bridge()?.hardware?.isMock?.();
    return h('div', { class: 'ceremony', role: 'status', 'aria-live': 'polite' },
        h('div', { class: 'ceremony-head' },
            h('span', { class: 'tone-info' }, icon(CEREMONY_ICON[verb] || 'eye', 16)),
            h('span', { class: 'ceremony-verb', text: verb }),
            h('span', { class: 'domain-pill', text: destination })),
        h('div', { class: 'row-between' },
            h('span', { class: 'small', text: item.name || '(unnamed)' }),
            h('span', { class: `factor-badge${mock ? ' factor-badge-danger' : ''}` },
                icon(mock ? 'block' : 'passkey', 14),
                mock ? 'MOCK TAP' : 'Touch passkey')));
}

function bootScreen() {
    if (app.init.phase === 'failed' || app.init.phase === 'cancelled') {
        return h('div', { class: 'centered' },
            h('div', { class: 'brand', text: 'Ragewarden' }),
            banner('danger', app.init.phase === 'cancelled' ? 'Cancelled' : 'Startup failed',
                app.init.error || 'Error'),
            button('Retry', () => location.reload(), { variant: 'primary', full: true }));
    }
    return h('div', { class: 'centered' },
        h('div', { class: 'brand', text: 'Ragewarden' }),
        h('div', { class: 'muted', text: app.init.phase === 'sign-in-tab' ? 'Finish sign-in in tab.' : 'Loading…' }));
}

function lockScreen() {
    const email = app.init.result?.email || bridge()?.status?.().email || '';
    const input = textInput({ type: 'password', placeholder: 'Master password', mono: true });
    const status = h('div', { class: 'hint hint-danger' });

    const unlock = button('Unlock', async () => {
        status.textContent = '';
        let doUnlock;
        try { doUnlock = need('unlock'); }
        catch (err) { status.textContent = errorText(err); return; }
        if (!input.value) { status.textContent = 'Enter password.'; return; }
        unlock.disabled = true;
        unlock.textContent = 'Unlocking…';
        try {
            const r = await doUnlock(input.value);
            input.value = '';
            app.unlocked = true;
            if (r && r.offline) toast.warn(`Offline: ${r.offline}`);
            go('vault');
        } catch (err) {
            status.textContent = errorText(err);
        } finally {
            unlock.disabled = false;
            unlock.textContent = 'Unlock';
        }
    }, { variant: 'primary', full: true });

    input.addEventListener('keydown', e => { if (e.key === 'Enter') unlock.click(); });

    const mock = app.init.mockTap
        ? banner('danger', 'MOCK TAP', app.init.backendLabel || 'No hardware device.')
        : null;

    const passkeyHost = h('div', {});
    bridge()?.passkeyUnlockAvailable?.().then((ok) => {
        if (!ok) return;
        const viaPasskey = button('Unlock with passkey', async () => {
            status.textContent = '';
            viaPasskey.disabled = true;
            viaPasskey.textContent = 'Touch passkey…';
            try {
                const r = await need('unlockWithPasskey')();
                app.unlocked = true;
                if (r && r.offline) toast.warn(`Offline: ${r.offline}`);
                go('vault');
            } catch (err) {
                status.textContent = errorText(err);
                viaPasskey.disabled = false;
                viaPasskey.textContent = 'Unlock with passkey';
            }
        }, { variant: 'primary', icon: 'passkey', full: true });
        passkeyHost.appendChild(viaPasskey);
    }).catch(() => {});

    const node = h('div', { class: 'centered' },
        mock,
        h('div', { class: 'brand', text: 'Ragewarden' }),
        h('div', { class: 'muted', text: email || 'Locked' }),
        passkeyHost,
        field('Master password', input),
        status,
        unlock,
        button('Sign out', async () => {
            try {
                await guard('Sign out', need('logout')());
                location.reload();
            } catch {}
        }, { variant: 'ghost', full: true }));
    setTimeout(() => input.focus(), 0);
    return node;
}

function vaultScreen() {
    const items = allItems();
    const unprotected = items.filter(i => !i.rage);

    const search = textInput({ placeholder: 'Search vault', value: app.query, ariaLabel: 'Search vault' });
    search.addEventListener('input', () => {
        app.query = search.value;
        const list = document.getElementById('vault-list');
        if (list) renderList(list);
    });

    function renderList(host) {
        clear(host);
        const qq = app.query.trim().toLowerCase();
        const rows = items.filter(it => {
            if (app.folder && (it.folder || null) !== app.folder) return false;
            if (!qq) return true;
            return [it.name, it.username, it.site, it.folder]
                .some(v => typeof v === 'string' && v.toLowerCase().includes(qq));
        });
        if (rows.length === 0) {
            host.appendChild(h('div', {
                class: 'empty',
                text: items.length === 0 ? 'No items yet.' : 'No matches.',
            }));
            return;
        }
        const scoped = !qq && !app.folder && app.tabOrigin
            ? rows.filter(it => siteMatchesOrigin(it.site, app.tabOrigin)) : [];
        if (scoped.length > 0) {
            host.appendChild(sectionHeading(app.tabHost));
            for (const it of scoped) host.appendChild(vaultRow(it));
            host.appendChild(sectionHeading('All items'));
        }
        for (const it of rows) if (!scoped.includes(it)) host.appendChild(vaultRow(it));
    }

    const list = h('div', { class: 'list', id: 'vault-list' });
    renderList(list);
    if (app.tabOrigin === undefined) {
        app.tabOrigin = null;
        activeTab().then((tab) => {
            if (!tab || !/^https?:/.test(tab.url || '')) return;
            const url = new URL(tab.url);
            app.tabOrigin = url.origin;
            app.tabHost = url.hostname;
            const host = document.getElementById('vault-list');
            if (host) renderList(host);
        }).catch(() => {});
    }

    const chips = h('div', { class: 'chips' },
        chip('All', app.folder === null, () => { app.folder = null; render(); }),
        ...folders().map(f => chip(typeof f.count === 'number' ? `${f.name} (${f.count})` : f.name, app.folder === f.name,
            () => { app.folder = f.name; render(); })));

    return h('div', { class: 'col' },
        appBar('Vault', null, {
            actions: [
                iconButton('qr', 'Pair device', () => openPairingSheet(), { testId: 'pair-btn' }),
                iconButton('refresh', 'Sync', async () => {
                    try {
                        await guard('Sync', need('refresh')());
                        toast.ok('Synced.');
                        render();
                    } catch {}
                }),
                iconButton('plus', 'Add item', () => go('edit', { create: true })),
                expandActionButton(),
                iconButton('settings', 'Settings', () => go('settings')),
            ],
        }),
        app.init.hostPermissionMissing
            ? h('div', { class: 'pad-x' }, banner('warning', 'Grant server access', app.init.hostPermissionMissing, {
                label: 'Allow',
                onClick: () => requestServerPermission(app.init.hostPermissionMissing)
                    .then(() => location.reload())
                    .catch(err => toast.error(errorText(err))),
            }))
            : null,
        offlineBanner(),
        pendingKeysCard(),
        h('div', { class: 'pad-x' },
            h('div', { class: 'search-wrap' }, icon('search', 15), search)),
        chips,
        unprotected.length > 0
            ? h('div', { class: 'pad-x' }, banner('warning',
                `${unprotected.length} unprotected`, null,
                { label: 'Protect', onClick: () => go('bulk', { from: 'vault' }) }))
            : null,
        body(list));
}

function offlineBanner() {
    const st = bridge()?.offline?.status();
    if (!st) return null;
    const parts = [];
    if (st.offline) {
        parts.push(banner('info', 'Offline', st.pending ? `${st.pending} queued.` : 'Saved snapshot.'));
    } else if (st.pending) {
        parts.push(banner('info', 'Syncing', `${st.pending} queued.`));
    }
    if (st.conflicts) {
        parts.push(banner('warning', `${st.conflicts} conflict${st.conflicts === 1 ? '' : 's'}`,
            st.keptInHistory ? 'Saved in history.' : 'Server copy kept.',
            {
                label: 'Dismiss',
                onClick: async () => {
                    try { await bridge().offline.discardConflicts(); } catch {}
                    render();
                },
            }));
    }
    return parts.length ? h('div', { class: 'pad-x' }, ...parts) : null;
}

function chip(label, active, onClick) {
    return h('button', {
        class: `chip${active ? ' chip-on' : ''}`, type: 'button', onclick: onClick,
    }, label);
}

function openLockedDevicePrompt(it) {
    const s = sheet({
        title: it.name || 'Locked item',
        body: h('div', { class: 'stack' },
            banner('info', 'On another device', 'Pair this browser or import paper phrase.')),
        actions: [
            button('Import phrase', () => { s.close(); go('recovery-use'); }, { variant: 'ghost' }),
            button('Pair device', () => { s.close(); openPairingSheet({ initialTab: 'show' }); },
                { variant: 'primary', icon: 'qr', full: true }),
        ],
    });
    document.querySelector('.phone').appendChild(s.el);
}

function vaultRow(it) {
    const lockedElsewhere = it.rage && it.decryptable === false;
    const glyph = !it.rage
        ? h('span', { class: 'vrow-glyph tone-warning', title: 'Password only' }, icon('unprotected', 16))
        : lockedElsewhere
        ? h('span', {
            class: 'vrow-glyph tone-muted',
            title: 'Locked on another device',
            onclick: (e) => { e.stopPropagation(); openLockedDevicePrompt(it); },
        }, icon('deviceLock', 16))
        : h('span', { class: 'vrow-glyph tone-success', title: 'Protected' }, icon('pqShield', 16));

    return h('button', { class: 'vrow', type: 'button', onclick: () => go('detail', it.id) },
        h('div', { class: 'avatar', text: initials(it.name) }),
        h('div', { class: 'vrow-main' },
            h('div', { class: 'vrow-name', text: it.name || '(unnamed)' }),
            h('div', { class: 'vrow-sub', text: [it.username, it.site].filter(Boolean).join(' · ')
                || ((ITEM_KINDS[it.kind] && ITEM_KINDS[it.kind].label) || it.kind || '') })),
        glyph);
}

function detailScreen(id) {
    const item = itemById(id);
    const notHere = !!(item && item.rage && item.decryptable === false);
    if (!item) {
        return h('div', { class: 'col' },
            appBar('Item', null, { back: () => go('vault') }),
            body(banner('danger', 'Not found', null)));
    }

    const itemAudit = auditDrawer(async () => {
        const rows = [
            ['Algorithm', item.rage ? PQ_ALG : 'Master password'],
            ['Recipients', String(item.recipientCount || 0)],
            ['Fields', (item.protectedFields || []).join(', ') || primaryField(item.kind)],
        ];
        if (item.rage) {
            try {
                const stanzas = await need('stanzaSummary')(item.id);
                if (Array.isArray(stanzas) && stanzas.length) {
                    rows.push(['Stanzas', stanzas.map(s => s.tag || s).join(', ')]);
                }
            } catch {}
        }
        return rows;
    }, 'Item crypto details');

    function secretField(fieldName, label, opts = {}) {
        const secretHost = h('div', { class: 'secret-host' });
        let tickTimer = null;

        function stopTicker() {
            if (tickTimer) { clearInterval(tickTimer); tickTimer = null; }
        }
        onCleanup(stopTicker);

        function idleSecret() {
            stopTicker();
            clear(secretHost);
            secretHost.appendChild(h('div', { class: 'secret-idle' },
                h('span', { class: 'mono dim', text: '••••••••••••' })));
        }

        async function doReveal() {
            clear(secretHost);
            secretHost.appendChild(ceremonyBlock('Reveal', item, 'This screen'));
            let value;
            try {
                value = await need('revealPassword')(item.id, fieldName);
            } catch (err) {
                toast.error(`Reveal: ${errorText(err)}`);
                idleSecret();
                return;
            }
            if (opts.onRevealed) opts.onRevealed(value);
            let left = 10;
            const countdown = h('span', { class: 'mono dim', text: `${left}s` });
            const shown = h('div', { class: 'secret-value mono', text: value });
            clear(secretHost);
            secretHost.appendChild(h('div', { class: 'secret-open' },
                shown,
                row(
                    button('Copy', async () => {
                        try {
                            await need('copySecret')(value);
                            toast.ok('Copied · clears in 30s.');
                        } catch (err) { toast.error(`Copy: ${errorText(err)}`); }
                    }, { icon: 'copy', compact: true }),
                    button('Hide', () => { value = ''; idleSecret(); }, { variant: 'ghost', compact: true }),
                    countdown)));
            tickTimer = setInterval(() => {
                left -= 1;
                countdown.textContent = `${left}s`;
                if (left <= 0) { value = ''; idleSecret(); }
            }, 1000);
        }

        async function doCopy() {
            clear(secretHost);
            secretHost.appendChild(ceremonyBlock('Copy', item, 'Clipboard'));
            let res;
            try {
                res = await need('copyPassword')(item.id, fieldName);
            } catch (err) {
                toast.error(`Copy: ${errorText(err)}`);
                idleSecret();
                return;
            }
            toast.ok('Copied · clears in 30s.');
            const clearAt = (res && res.clearAt) || (Date.now() + 30_000);
            const timerLabel = h('span', { class: 'mono dim' });
            const paint = () => {
                const left = Math.max(0, Math.round((clearAt - Date.now()) / 1000));
                timerLabel.textContent = left > 0 ? `Clears in ${left}s` : 'Cleared';
                if (left <= 0) idleSecret();
            };
            clear(secretHost);
            secretHost.appendChild(h('div', { class: 'secret-open' },
                row(button('Clear', async () => {
                    stopTicker();
                    await bridge()?.clearClipboard?.();
                    toast.info('Clipboard cleared.');
                    idleSecret();
                }, { compact: true }), timerLabel)));
            paint();
            tickTimer = setInterval(paint, 1000);
        }

        async function doAutofill() {
            let tab = null;
            try { tab = await activeTab(); }
            catch (err) { toast.error(`Fill: ${errorText(err)}`); return; }
            let origin = '';
            try { origin = new URL(tab && tab.url).origin; } catch { origin = ''; }
            if (!tab || !origin || origin === 'null') {
                toast.error('Fill: no web page.');
                return;
            }
            const host = new URL(origin).host;
            if (!siteMatchesOrigin(item.site, origin)) {
                const ok = await confirmAction({
                    title: `Fill ${host}?`,
                    body: item.site ? `Saved for ${item.site}.` : 'No site saved.',
                    action: `Fill ${host}`,
                });
                if (!ok) return;
            }
            clear(secretHost);
            secretHost.appendChild(ceremonyBlock('Fill', item, host));
            let value;
            try {
                value = await need('autofillPassword')(item.id, origin);
            } catch (err) {
                toast.error(`Fill: ${errorText(err)}`);
                idleSecret();
                return;
            }
            try {
                const resp = await sendToTab(tab.id, {
                    kind: 'ragewarden.fill',
                    expectedOrigin: origin,
                    username: item.username || '',
                    password: value,
                });
                if (!resp || !resp.ok) throw new Error((resp && resp.error) || 'Page refused fill');
                toast.ok(`Filled ${resp.host || host}.`);
            } catch (err) {
                toast.error(`Fill: ${errorText(err)}`);
            } finally {
                value = '';
                idleSecret();
            }
        }

        idleSecret();
        return field(label, h('div', { 'data-field': fieldName },
            secretHost,
            row(
                opts.autofill ? button('Fill', doAutofill, { variant: 'primary', icon: 'fill', disabled: notHere }) : null,
                button('Copy', doCopy, { icon: 'copy', disabled: notHere }),
                button('Reveal', doReveal, { icon: 'eye', disabled: notHere }))));
    }

    function plainReadout(label, value, opts = {}) {
        return field(label, h('div', { class: 'readout' },
            h('span', { class: opts.wrap ? 'mono wrap' : 'mono', text: value }),
            iconButton('copy', `Copy ${label}`, async () => {
                try {
                    await writeClipboard(value);
                    toast.ok('Copied.');
                } catch (err) { toast.error(`Copy: ${errorText(err)}`); }
            })));
    }

    function typedFields() {
        const spec = ITEM_KINDS[item.kind];
        const host = h('div', { class: 'stack' });
        const plainHosts = new Map();
        for (const f of spec.fields) {
            if (f.secret || item.protectedFields.includes(f.name)) {
                host.appendChild(secretField(f.name, f.label));
            } else {
                const slot = h('div', {});
                plainHosts.set(f.name, slot);
                host.appendChild(slot);
            }
        }
        need('itemDetails')(item.id).then((values) => {
            for (const f of spec.fields) {
                const slot = plainHosts.get(f.name);
                if (slot && values && values[f.name]) {
                    slot.appendChild(plainReadout(f.label, values[f.name], { wrap: !!f.multiline }));
                }
            }
        }).catch(err => toast.error(`Details: ${errorText(err)}`));
        return host;
    }

    function otherProtected(shown) {
        return item.protectedFields
            .filter(n => !shown.includes(n))
            .map(n => secretField(n, fieldLabel(item.kind, n)));
    }

    const historyHost = h('div', { class: 'list-sub' });
    loadHistory(item.id, historyHost);

    const totpHost = h('div', {});
    let totpTimer = null;
    const idleTotp = () => {
        if (totpTimer) { clearInterval(totpTimer); totpTimer = null; }
        clear(totpHost);
    };
    onCleanup(idleTotp);

    async function doTotp() {
        idleTotp();
        totpHost.appendChild(ceremonyBlock('Code', item, 'This screen'));
        let res;
        try { res = await need('totpCode')(item.id); }
        catch (err) { toast.error(`TOTP: ${errorText(err)}`); idleTotp(); return; }
        showTotp(res);
    }
    function showTotp(res) {
        idleTotp();
        totpRow.style.display = '';
        let left = Math.max(1, Math.round(res.secondsRemaining || 0));
        const countdown = h('span', { class: 'mono dim', text: `${left}s` });
        clear(totpHost);
        totpHost.appendChild(h('div', { class: 'secret-open' },
            h('div', { class: 'row-between' },
                h('div', { class: 'secret-value mono totp-code', text: res.code }),
                countdown)));
        totpTimer = setInterval(() => {
            left -= 1;
            countdown.textContent = `${left}s`;
            if (left <= 0) idleTotp();
        }, 1000);
    }

    const hasTotpField = item.hasTotp || (item.protectedFields || []).includes('totp');
    const totpRow = field('TOTP', h('div', {},
        totpHost,
        hasTotpField ? row(button('Code', doTotp, { variant: 'primary', icon: 'eye', disabled: notHere })) : null));
    if (!hasTotpField) totpRow.style.display = 'none';

    async function totpFromRevealed(value) {
        const v = String(value || '').trim();
        if (!looksLikeTotpSeed(v)) return;
        try {
            const wasm = await bridge().crypto.init();
            const r = wasm.wasm_totp_generate(v);
            showTotp({ code: r.code, secondsRemaining: r.secondsRemaining ?? r.seconds_remaining });
        } catch {}
    }

    return h('div', { class: 'col' },
        appBar(item.name || '(unnamed)', item.site || item.folder || '', {
            back: () => go('vault'),
            actions: [
                itemAudit.toggle,
                iconButton('edit', 'Edit', () => go('edit', { id: item.id })),
            ],
        }),
        body(
            itemAudit.panel,
            notHere
                ? banner('warning', 'On another device', `${item.recipientCount || 1} key(s) elsewhere.`,
                    { label: 'Pair', onClick: () => openPairingSheet({ initialTab: 'show' }) })
                : !item.rage
                ? banner('warning', 'Password only', null,
                    { label: 'Protect', onClick: () => go('bulk', { only: item.id, from: 'detail' }) })
                : null,
            item.username ? plainReadout('Username', item.username) : null,
            ...(isTypedKind(item.kind)
                ? [typedFields(), ...otherProtected(ITEM_KINDS[item.kind].fields.map(f => f.name))]
                : [
                    secretField(primaryField(item.kind), 'Password',
                        { autofill: true, onRevealed: hasTotpField ? null : totpFromRevealed }),
                    ...otherProtected([primaryField(item.kind), 'totp']),
                    totpRow,
                ]),
            item.site ? plainReadout('Site', item.site) : null,
            sectionHeading('History'),
            historyHost,
            h('div', { class: 'spacer' }),
            button('Delete', async () => {
                if (!await requireMasterPassword({
                    title: `Delete "${item.name}"?`,
                    body: 'Permanent on server.',
                    action: 'Delete',
                })) return;
                try {
                    await guard('Delete', need('deleteCipher')(item.id));
                    toast.ok('Deleted.');
                    go('vault');
                } catch {}
            }, { variant: 'danger', full: true })));
}

async function loadHistory(id, host) {
    clear(host);
    const b = bridge();
    if (!b || !b.history || typeof b.history.load !== 'function') return;
    let entries = [];
    try { entries = await b.history.load(id); }
    catch (err) { host.appendChild(banner('danger', 'History failed', errorText(err))); return; }
    clear(host);
    if (!Array.isArray(entries) || entries.length === 0) {
        host.appendChild(h('div', { class: 'muted', text: 'None.' }));
        return;
    }
    for (const e of entries.slice(0, 20)) {
        host.appendChild(h('div', { class: 'srow', 'data-history': e.deleted ? 'deletion' : 'revision' },
            h('span', { class: 'mono dim', text: relTime(e.recordedAt) }),
            h('span', { text: e.deleted ? 'Deleted' : 'Revision' })));
    }
}

function editScreen(payload) {
    const creating = !payload || payload.create;
    const existing = creating ? null : itemById(payload.id);
    if (!creating && !existing) {
        return h('div', { class: 'col' },
            appBar('Edit', null, { back: () => go('vault') }),
            body(banner('danger', 'Not found', null)));
    }

    const name = textInput({ value: existing ? existing.name : '', placeholder: 'GitHub' });
    const secret = h('textarea', {
        class: 'input mono textarea', rows: '4',
        placeholder: creating ? 'Secret' : 'Leave blank to keep',
    });
    const type = h('select', { class: 'input' },
        ...Object.entries(ITEM_KINDS).map(([k, spec]) => h('option', { value: k, text: spec.label })));
    if (existing) type.value = ITEM_KINDS[existing.kind] ? existing.kind : 'note';
    const username = textInput({ value: existing ? (existing.username || '') : '', placeholder: 'you@example.com' });
    const site = textInput({ value: existing ? (existing.site || '') : '', placeholder: 'https://example.com' });
    const folder = h('select', { class: 'input' },
        h('option', { value: '', text: 'No folder' }),
        ...folders().filter(f => f.id).map(f => h('option', { value: f.id, text: f.name })));
    folder.value = (existing && existing.folderId) || '';
    const kind = () => type.value;
    const isLogin = () => kind() === 'login';

    const typedInputs = new Map();
    function typedForm(k) {
        typedInputs.clear();
        const wasProtected = existing ? existing.protectedFields : null;
        const rows = ITEM_KINDS[k].fields.map((f) => {
            const sealed = wasProtected ? wasProtected.includes(f.name) : !!f.protect;
            const keep = !creating && (f.secret || sealed);
            const input = f.multiline
                ? h('textarea', { class: 'input mono textarea', rows: '4' })
                : textInput({ mono: !!f.secret });
            input.placeholder = keep ? 'Leave blank to keep' : '';
            const protect = h('input', { type: 'checkbox', checked: sealed, 'aria-label': `Protect ${f.label}` });
            typedInputs.set(f.name, { input, protect });
            return h('div', { class: 'field', 'data-edit-field': f.name },
                h('span', { class: 'field-label', text: f.label }),
                input,
                h('label', { class: 'row hint' }, protect, h('span', { text: 'Protect' })));
        });
        if (existing) {
            need('itemDetails')(existing.id).then((values) => {
                for (const [n, { input }] of typedInputs) {
                    if (values && typeof values[n] === 'string' && !input.value) input.value = values[n];
                }
            }).catch(err => toast.error(`Details: ${errorText(err)}`));
        }
        return rows;
    }

    const generators = generatorControls(v => { secret.value = v; });
    const multiField = existing && !isTypedKind(existing.kind)
        && existing.protectedFields.some(n => n !== (existing.kind === 'note' ? 'notes' : 'password'));

    const kindHost = h('div', { class: 'stack' });
    function renderKind() {
        clear(kindHost);
        if (isTypedKind(kind())) {
            for (const r of typedForm(kind())) kindHost.appendChild(r);
            return;
        }
        if (isLogin()) {
            kindHost.appendChild(field('Username', username));
            kindHost.appendChild(field('Site', site));
        }
        if (multiField) {
            kindHost.appendChild(banner('info', 'Multi-field item', existing.protectedFields.join(', ')));
            return;
        }
        kindHost.appendChild(generators);
        kindHost.appendChild(field('Secret', secret));
    }
    type.addEventListener('change', renderKind);
    renderKind();

    const coverage = h('div', { class: 'list-sub' });
    renderCoverage(coverage);

    async function saveTyped() {
        const values = {};
        const protect = [];
        for (const [n, { input, protect: box }] of typedInputs) {
            values[n] = input.value;
            if (box.checked) protect.push(n);
        }
        const saved = await withLossCheck('Save', allowLost => need('saveItem')(existing ? existing.id : null, {
            kind: kind(), name: name.value.trim(), values, protect,
            folderId: creating ? (folder.value || null) : null, allowLost,
        }));
        for (const { input } of typedInputs.values()) input.value = '';
        return saved;
    }

    const save = button(creating ? 'Create' : 'Save', async () => {
        if (!name.value.trim()) { toast.error('Name required.'); return; }
        if (creating && !isTypedKind(kind()) && !secret.value) { toast.error('Secret required.'); return; }
        save.disabled = true;
        save.textContent = 'Encrypting…';
        try {
            let targetId;
            if (isTypedKind(kind())) {
                const saved = await saveTyped();
                targetId = existing ? existing.id : (saved && (saved.id || saved.Id));
            } else if (creating) {
                const saved = await guard('Create', need('setCipher')(
                    name.value.trim(), secret.value, {
                        type: kind(),
                        ...(isLogin() ? { username: username.value.trim(), site: site.value.trim() } : {}),
                    }));
                secret.value = '';
                targetId = saved && (saved.id || saved.Id);
            } else {
                const replacement = secret.value.length > 0 ? secret.value : null;
                await withLossCheck('Save', allowLost => need('editCipher')(existing.id, name.value.trim(), replacement,
                    { ...(isLogin() ? { username: username.value.trim(), site: site.value.trim() } : {}), allowLost }));
                secret.value = '';
                targetId = existing.id;
            }
            const nextFolder = folder.value || null;
            if (existing && nextFolder !== (existing.folderId || null)) {
                await guard('Folder', need('setFolder')(existing.id, nextFolder));
            } else if (creating && !isTypedKind(kind()) && targetId && nextFolder) {
                await guard('Folder', need('setFolder')(targetId, nextFolder));
            }
            toast.ok(creating ? 'Created.' : 'Saved.');
            go('detail', targetId);
        } catch {
            save.disabled = false;
            save.textContent = creating ? 'Create' : 'Save';
        }
    }, { variant: 'primary', full: true });

    return h('div', { class: 'col' },
        appBar(creating ? 'New item' : 'Edit item', existing ? existing.name : null, {
            back: () => (existing ? go('detail', existing.id) : go('vault')),
        }),
        body(
            field('Name', name),
            creating ? field('Type', type) : null,
            kindHost,
            field('Folder', folder),
            sectionHeading('Recipients'),
            coverage),
        footer(save));
}

function generatorControls(setValue) {
    const store = bridge()?.generatorOptions;
    let opts = {
        password: { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true },
        passphrase: { words: 6, separator: '-', capitalize: false, includeNumber: false },
    };
    let last = null;
    async function generate(kind) {
        last = kind;
        try {
            setValue(kind === 'password'
                ? await need('generatePassword')(opts.password)
                : await need('generatePassphrase')(opts.passphrase));
        } catch (err) {
            toast.error(`Generate: ${errorText(err)}`);
        }
    }
    function changed() {
        store?.set(opts).catch(() => {});
        if (last) generate(last);
    }
    const num = (min, max, get, set) => {
        const el = h('input', { class: 'input', type: 'number', min: String(min), max: String(max), value: String(get()) });
        el.addEventListener('change', () => {
            const n = Math.round(Number(el.value));
            if (!Number.isFinite(n)) { el.value = String(get()); return; }
            set(Math.min(max, Math.max(min, n)));
            el.value = String(get());
            changed();
        });
        return el;
    };
    const check = (label, get, set, keepGuard) => {
        const box = h('input', { type: 'checkbox', checked: get() });
        box.addEventListener('change', () => {
            if (keepGuard && !keepGuard(box.checked)) { box.checked = true; return; }
            set(box.checked);
            changed();
        });
        return h('label', { class: 'row hint' }, box, h('span', { text: label }));
    };
    const pw = () => opts.password;
    const pp = () => opts.passphrase;
    const keepOneClass = (on) => on || ['lowercase', 'uppercase', 'digits', 'symbols']
        .filter(k => pw()[k]).length > 1;
    const sep = h('input', { class: 'input mono', type: 'text', maxlength: '3', value: pp().separator });
    sep.addEventListener('change', () => { pp().separator = sep.value; changed(); });

    const panel = h('details', { class: 'generator-options' },
        h('summary', { class: 'hint', text: 'Options' }));
    function fill() {
        while (panel.childNodes.length > 1) panel.lastChild.remove();
        sep.value = pp().separator;
        panel.append(
            field('Length', num(8, 128, () => pw().length, v => { pw().length = v; })),
            row(
                check('a-z', () => pw().lowercase, v => { pw().lowercase = v; }, keepOneClass),
                check('A-Z', () => pw().uppercase, v => { pw().uppercase = v; }, keepOneClass),
                check('0-9', () => pw().digits, v => { pw().digits = v; }, keepOneClass),
                check('!@#', () => pw().symbols, v => { pw().symbols = v; }, keepOneClass)),
            field('Words', num(4, 24, () => pp().words, v => { pp().words = v; })),
            field('Separator', sep),
            row(
                check('Caps', () => pp().capitalize, v => { pp().capitalize = v; }),
                check('Digit', () => pp().includeNumber, v => { pp().includeNumber = v; })));
    }
    fill();
    store?.get().then(o => { if (o) { opts = o; fill(); } }).catch(() => {});

    return h('div', { class: 'generator' },
        row(
            button('Password', () => generate('password'), { variant: 'ghost', compact: true }),
            button('Passphrase', () => generate('passphrase'), { variant: 'ghost', compact: true })),
        panel);
}

export function looksLikeTotpSeed(value) {
    const v = String(value || '').trim();
    if (/^otpauth:\/\/totp\//i.test(v)) return true;
    const compact = /^[A-Za-z2-7]{4}( [A-Za-z2-7]{4})+$/.test(v) ? v.replace(/ /g, '') : v;
    return compact.length >= 16
        && (/^[A-Z2-7]+=*$/.test(compact) || /^[a-z2-7]+=*$/.test(compact))
        && /[2-7]/.test(compact);
}

async function renderCoverage(host) {
    clear(host);
    let preview;
    let registry;
    try {
        [preview, registry] = await Promise.all([
            need('previewEncryptRecipients')(),
            need('listRecipients')(),
        ]);
    } catch (err) {
        clear(host);
        host.appendChild(banner('danger', 'Policy error', errorText(err)));
        return;
    }
    clear(host);
    if (preview.recipients.length === 0) {
        host.appendChild(h('div', { class: 'hint hint-danger', text: 'Enroll a passkey first.' }));
        return;
    }
    const skipped = new Set(preview.skipped.map(s => String(s.id)));
    const names = registry
        .filter(e => !skipped.has(String(e.id)))
        .map(e => e.displayName || e.id);
    host.appendChild(h('div', {
        class: 'hint',
        text: names.length > 0 ? names.join(', ') : `${preview.recipients.length} local key(s)`,
    }));
}

function settingsScreen() {
    const email = app.init.result?.email || bridge()?.status?.().email || '';
    const inPopup = isInToolbarPopup();
    return h('div', { class: 'col' },
        appBar('Settings', email, {
            back: () => go('vault'),
            actions: [expandActionButton({ route: 'settings' })],
        }),
        body(
            navRow('qr', 'Pair device', 'QR sync', () => openPairingSheet()),
            navRow('pqShield', 'Recipients', 'Devices & keys', () => go('recipients')),
            navRow('paper', 'Paper backup', '24-word recovery key', () => go('recovery')),
            navRow('settings', 'Folders', 'Organize items', () => go('folders')),
            navRow('passkey', 'Bulk protect', 'Wrap plain items', () => go('bulk', { from: 'settings' })),
            navRow('info', 'Audit log', 'Local activity', () => go('audit')),
            inPopup
                ? navRow('expand', 'Expanded mode', 'Open in full browser tab', () => openExpandedView({ route: 'settings' }))
                : navRow(app.expanded ? 'collapse' : 'expand', app.expanded ? 'Compact layout' : 'Expanded layout', 'Toggle workspace width', () => setExpanded(!app.expanded)),
            h('div', { class: 'spacer' }),
            button('Lock', async () => {
                try { await need('lock')(); } catch (err) { toast.error(`Lock: ${errorText(err)}`); }
                app.unlocked = false;
                go('lock');
            }, { variant: 'secondary', icon: 'lock', full: true }),
            button('Sign out', async () => {
                if (!await confirmAction({ title: 'Sign out?', action: 'Sign out' })) return;
                try {
                    await guard('Sign out', need('logout')());
                    location.reload();
                } catch {}
            }, { variant: 'danger', full: true })));
}

function navRow(glyph, title, sub, onClick) {
    return h('button', { class: 'navrow', type: 'button', onclick: onClick },
        h('span', { class: 'navrow-ico' }, icon(glyph, 16)),
        h('div', { class: 'navrow-main' },
            h('div', { class: 'navrow-title', text: title }),
            h('div', { class: 'navrow-sub', text: sub })),
        h('span', { class: 'chev' }, icon('chev', 16)));
}

function openImportBackupPubkeySheet(onAdded) {
    const labelInput = textInput({ value: 'Paper backup', placeholder: 'Label' });
    const keyInput = h('textarea', {
        class: 'input mono textarea', rows: '4',
        placeholder: 'age1mlkem1024x255191... or rw-pub: frames',
        autocomplete: 'off', spellcheck: 'false',
    });
    const status = h('div', { class: 'hint hint-danger' });
    const addBtn = button('Add key', async () => {
        status.textContent = '';
        addBtn.disabled = true;
        try {
            await need('importBackupPublicKey')(keyInput.value, labelInput.value);
            toast.ok('Backup key added.');
            s.close();
            onAdded?.();
        } catch (err) {
            status.textContent = errorText(err);
            addBtn.disabled = false;
        }
    }, { variant: 'primary', full: true });

    const s = sheet({
        title: 'Add backup public key',
        body: h('div', { class: 'stack' },
            field('Label', labelInput),
            field('Public key', keyInput, 'Write-only backup key. Never enter 24 words here.'),
            status),
        actions: [
            button('Cancel', () => s.close(), { variant: 'ghost' }),
            addBtn,
        ],
    });
    document.querySelector('.phone').appendChild(s.el);
    keyInput.focus();
}

function recipientGlyph(entry, isStale) {
    if (isStale) return h('span', { class: 'tone-muted' }, icon('deviceLock', 16));
    if (entry.kind === 'Recovery') return h('span', { class: 'tone-info' }, icon('paper', 16));
    if (entry.kind === 'PasskeyPrf' || entry.kind === 'Fido2') return h('span', { class: 'tone-success' }, icon('passkey', 16));
    return h('span', { class: 'tone-success' }, icon('pqShield', 16));
}

function recipientsScreen() {
    const host = h('div', { class: 'list-sub' });
    const coverage = h('div', { class: 'list-sub' });
    const refreshView = () => { reloadRecipients(host); renderCoverage(coverage); };
    refreshView();

    return h('div', { class: 'col' },
        appBar('Recipients', null, {
            back: () => go('settings'),
            actions: [iconButton('qr', 'Pair device', () => openPairingSheet())],
        }),
        body(
            host,
            sectionHeading('Active targets'),
            coverage,
            h('div', { class: 'spacer' }),
            button('Enroll passkey', async () => {
                try {
                    await guard('Enroll', need('enrollPasskey')({}));
                    toast.ok('Passkey enrolled.');
                    refreshView();
                } catch {}
            }, { variant: 'primary', icon: 'passkey', full: true }),
            button('Add backup public key', () => openImportBackupPubkeySheet(refreshView),
                { variant: 'secondary', icon: 'paper', full: true })));
}

function openRecoveryPubkeySheet(entry) {
    const pubkey = entry && entry.recoveryArmoredPubkey;
    if (!pubkey) return;
    const ctrl = pubkeyExportPanel(null, pubkey);
    const s = sheet({
        title: entry.displayName || 'Paper backup',
        body: h('div', { class: 'stack' },
            h('p', { class: 'hint', text: 'Public key only — scan or copy to add this backup to another vault.' }),
            ctrl.el),
        actions: [button('Close', () => s.close(), { variant: 'ghost', full: true })],
        onClose: () => ctrl.stop(),
    });
    document.querySelector('.phone').appendChild(s.el);
}

async function reloadRecipients(host) {
    clear(host);
    let entries;
    try { entries = await need('listRecipients')(); }
    catch (err) { host.appendChild(banner('danger', 'Registry error', errorText(err))); return; }
    clear(host);
    if (!entries.length) {
        host.appendChild(h('div', { class: 'muted', text: 'No recipients yet.' }));
        return;
    }
    let stale = new Set();
    try { stale = new Set((await need('staleBrowserRecipients')()).map(e => e.id)); } catch {}
    if (stale.size > 0) {
        host.appendChild(banner('warning', `${stale.size} key(s) not in this browser`, 'Remove old installs if unused.'));
    }
    for (const e of entries) {
        const isStale = stale.has(String(e.id));
        const audit = auditDrawer([
            ['ID', e.id],
            ['Kind', e.kind],
            ['Algorithm', PQ_ALG],
            ['Default', e.defaultEncrypt === false ? 'Off' : 'On'],
        ]);
        const exportQrBtn = (e.kind === 'Recovery' && e.recoveryArmoredPubkey)
            ? iconButton('qr', 'Export public QR', () => openRecoveryPubkeySheet(e), { testId: 'export-recovery-qr' })
            : null;
        host.appendChild(h('div', { class: 'stack' },
            h('div', { class: 'srow' },
                recipientGlyph(e, isStale),
                h('div', { class: 'srow-main' },
                    h('div', { text: e.displayName || e.id }),
                    h('div', { class: 'mono dim small', text: e.kind })),
                exportQrBtn,
                audit.toggle,
                button('Remove', async () => {
                    if (!await confirmAction({
                        title: 'Remove recipient?',
                        body: `Stops wrapping new items to ${e.displayName || e.id}.`,
                        action: 'Remove',
                    })) return;
                    try {
                        await guard('Remove', need('removeRecipient')(e.id));
                        toast.ok('Removed.');
                        reloadRecipients(host);
                    } catch {}
                }, { variant: 'danger', compact: true })),
            audit.panel));
    }
}

function recoveryScreen() {
    return h('div', { class: 'col' },
        appBar('Paper backup', null, {
            back: () => go('settings'),
            actions: isInToolbarPopup() ? [expandActionButton({ route: 'recovery' })] : [],
        }),
        body(
            button('Create backup phrase', () => go('recovery-new'), { variant: 'primary', icon: 'paper', full: true }),
            button('Import recovery phrase', () => go('recovery-use'), { variant: 'secondary', full: true }),
            button('Check paper copy', () => go('recovery-use', { test: true }), { variant: 'ghost', full: true }),
            button('Add backup public key', () => openImportBackupPubkeySheet(() => go('recipients')),
                { variant: 'ghost', full: true })));
}

function recoveryNewScreen() {
    const host = h('div', { class: 'stack' });
    const bar = h('div', {}, appBar('Paper backup', null, { back: () => go('recovery') }));
    const start = button('Generate phrase', async () => {
        start.disabled = true;
        start.textContent = 'Generating…';
        let res;
        try { res = await need('generateRecovery')(); }
        catch (err) {
            toast.error(`Generate: ${errorText(err)}`);
            start.disabled = false;
            start.textContent = 'Generate phrase';
            return;
        }
        if (!res || typeof res.phrase !== 'string' || !res.phrase.trim()) {
            toast.error('Generation failed.');
            start.disabled = false;
            start.textContent = 'Generate phrase';
            return;
        }
        clear(bar);
        bar.appendChild(appBar('Paper backup', null, {}));
        clear(host);
        host.appendChild(phrasePanel(res));
    }, { variant: 'primary', full: true });

    host.appendChild(h('div', { class: 'stack' },
        banner('info', 'Offline backup', 'Confirm 3 words before publishing.'),
        start));
    return h('div', { class: 'col' }, bar, body(host));
}

function pubkeyExportPanel(phrase, initialPubkey) {
    let activePubkey = initialPubkey;
    let activePurpose = 'vault';
    let activeIndex = 0;
    let frames = [];
    let frameSvgs = [];
    let pillBtns = [];
    let frameIdx = 0;
    let playing = true;
    let timer = null;

    const qrBox = h('div', { class: 'qr-box' });
    const pillsHost = h('div', { class: 'frame-pills' });
    const playBtn = iconButton('pause', 'Pause', togglePlay);
    const stepBtn = iconButton('step', 'Next frame', () => stepFrame(1));
    const status = h('div', { class: 'hint hint-danger' });
    const metaHost = h('div', {});

    function stopTimer() {
        if (timer) { clearInterval(timer); timer = null; }
    }
    onCleanup(stopTimer);

    function startTimer() {
        stopTimer();
        if (!playing || frames.length <= 1) return;
        timer = setInterval(() => stepFrame(1), 900);
    }

    function togglePlay() {
        playing = !playing;
        playBtn.replaceChildren(icon(playing ? 'pause' : 'play', 16));
        playBtn.setAttribute('aria-label', playing ? 'Pause' : 'Play');
        if (playing) startTimer(); else stopTimer();
    }

    function stepFrame(delta) {
        if (!frames.length) return;
        frameIdx = (frameIdx + delta + frames.length) % frames.length;
        paintFrame();
    }

    function paintFrame() {
        if (!frameSvgs.length) return;
        qrBox.replaceChildren(frameSvgs[frameIdx]);
        for (let idx = 0; idx < pillBtns.length; idx++) {
            pillBtns[idx].classList.toggle('frame-pill-on', idx === frameIdx);
        }
    }

    async function loadPubkey(pubkey, purpose, index) {
        status.textContent = '';
        activePubkey = pubkey;
        activePurpose = purpose;
        activeIndex = index;
        try {
            frames = await encodePubkeyFrames(pubkey, 3);
            frameSvgs = frames.map((f, idx) => qrSvg(f, {
                size: 184,
                label: `Public key QR frame ${idx + 1} of ${frames.length}`,
            }));
            clear(pillsHost);
            pillBtns = frames.map((_, idx) => {
                const btn = h('button', {
                    type: 'button',
                    class: 'frame-pill',
                    onclick: () => { frameIdx = idx; paintFrame(); },
                    text: `${idx + 1} / ${frames.length}`,
                });
                pillsHost.appendChild(btn);
                return btn;
            });
            frameIdx = 0;
            paintFrame();
            startTimer();
            const audit = auditDrawer([
                ['Algorithm', PQ_ALG],
                ['Slot', `${activePurpose} #${activeIndex}`],
                ['Prefix', `${activePubkey.slice(0, 28)}…`],
            ]);
            clear(metaHost);
            metaHost.appendChild(h('div', { class: 'stack' },
                h('div', { class: 'row-between' },
                    h('span', { class: 'mono dim small', text: `${activePurpose} #${activeIndex}` }),
                    audit.toggle),
                audit.panel));
        } catch (err) {
            stopTimer();
            status.textContent = errorText(err);
        }
    }

    const purposeInput = textInput({ value: 'vault', placeholder: 'vault' });
    const indexInput = h('input', { class: 'input mono', type: 'number', min: '0', max: '99', value: '0' });
    const deriveBtn = button('Derive', async () => {
        status.textContent = '';
        deriveBtn.disabled = true;
        try {
            const p = purposeInput.value.trim() || 'vault';
            const idx = Math.max(0, Math.round(Number(indexInput.value) || 0));
            const res = await need('exportRecoveryPublicKey')(phrase, { purpose: p, index: idx });
            await loadPubkey(res.armoredPubkey, res.purpose, res.index);
            toast.ok(`Derived ${res.purpose} #${res.index}.`);
        } catch (err) {
            status.textContent = errorText(err);
        } finally {
            deriveBtn.disabled = false;
        }
    }, { compact: true });

    const deriveDrawer = phrase
        ? h('details', { class: 'drawer-details' },
            h('summary', { text: 'Derive key' }),
            field('Purpose', purposeInput),
            field('Index', indexInput),
            deriveBtn)
        : null;

    const panel = h('div', { class: 'stack' },
        h('div', { class: 'qr-stage' },
            qrBox,
            row(pillsHost, playBtn, stepBtn)),
        button('Copy public key', async () => {
            try {
                await writeClipboard(activePubkey);
                toast.ok('Public key copied.');
            } catch (err) { toast.error(`Copy: ${errorText(err)}`); }
        }, { icon: 'copy', full: true }),
        metaHost,
        deriveDrawer,
        status);

    loadPubkey(initialPubkey, 'vault', 0);
    return { el: panel, stop: stopTimer };
}

function phrasePanel(res) {
    const words = res.phrase.trim().split(/\s+/);
    const panel = h('div', { class: 'stack' });
    let exportCtrl = null;

    const stopExport = () => { if (exportCtrl) { exportCtrl.stop(); exportCtrl = null; } };
    onCleanup(stopExport);

    const discard = () => button('Discard', async () => {
        if (!await confirmAction({ title: 'Discard phrase?', action: 'Discard' })) return;
        go('recovery');
    }, { variant: 'ghost', full: true });

    function showWords() {
        stopExport();
        const grid = h('div', { class: 'phrase-grid' });
        words.forEach((w, i) => {
            grid.appendChild(h('div', { class: 'phrase-word' },
                h('span', { class: 'phrase-idx', text: String(i + 1) }),
                h('span', { class: 'mono', text: w })));
        });
        const pubHost = h('div', {});
        let pubOpen = false;
        const pubToggle = button('Export key', () => {
            pubOpen = !pubOpen;
            if (pubOpen) {
                exportCtrl = pubkeyExportPanel(res.phrase, res.armoredPubkey);
                pubHost.replaceChildren(exportCtrl.el);
            } else {
                stopExport();
                clear(pubHost);
            }
        }, { variant: 'secondary', icon: 'qr', full: true });

        clear(panel);
        panel.appendChild(h('div', { class: 'stack' },
            banner('warning', 'Write on paper', 'Never copy or screenshot words.'),
            grid,
            pubToggle,
            pubHost,
            button('Saved on paper', showCheck, { variant: 'primary', full: true }),
            discard()));
    }

    function showCheck() {
        stopExport();
        const checkIdx = pickDistinct(words.length, Math.min(3, words.length));
        const inputs = checkIdx.map(() => textInput({ mono: true, placeholder: 'word' }));
        const status = h('div', { class: 'hint hint-danger' });

        const done = button('Confirm & publish', async () => {
            const wrong = checkIdx.filter((idx, n) =>
                inputs[n].value.trim().toLowerCase() !== words[idx].toLowerCase());
            if (wrong.length > 0) {
                status.textContent = `Word ${wrong.map(i => i + 1).join(', ')} mismatch.`;
                return;
            }
            status.textContent = '';
            done.disabled = true;
            done.textContent = 'Publishing…';
            try {
                await need('publishRecovery')(res.armoredPubkey, 'Paper backup');
            } catch (err) {
                toast.error(`Publish: ${errorText(err)}`);
                done.disabled = false;
                done.textContent = 'Confirm & publish';
                return;
            }
            clear(panel);
            panel.appendChild(h('div', { class: 'stack' },
                banner('success', 'Backup active', 'New items wrap to this key.'),
                button('Check paper copy', () => go('recovery-use', { test: true }), { variant: 'primary', full: true }),
                button('Done', () => go('settings'), { variant: 'ghost', full: true })));
            toast.ok('Backup key published.');
        }, { variant: 'primary', full: true });

        for (const inp of inputs) inp.addEventListener('keydown', e => { if (e.key === 'Enter') done.click(); });
        clear(panel);
        panel.appendChild(h('div', { class: 'stack' },
            sectionHeading('Verify 3 words'),
            ...checkIdx.map((idx, n) => field(`Word ${idx + 1}`, inputs[n])),
            status,
            done,
            button('Show words', showWords, { variant: 'ghost', full: true }),
            discard()));
        setTimeout(() => inputs[0]?.focus(), 0);
    }

    showWords();
    return panel;
}

function recoveryUseScreen(payload) {
    const checking = !!(payload && payload.test);
    const phrase = h('textarea', {
        class: 'input mono textarea', rows: '3', placeholder: '24 words',
        autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off', spellcheck: 'false',
    });
    const allowLost = h('input', { type: 'checkbox', id: 'import-allow-lost' });
    const out = h('div', {});
    const label = checking ? 'Check' : 'Import';
    const run = button(label, async () => {
        if (!phrase.value.trim()) { toast.error('Enter recovery phrase.'); return; }
        run.disabled = true;
        clear(out);
        try {
            if (checking) {
                const r = await need('checkRecoveryPhrase')(phrase.value);
                out.appendChild(r.matches
                    ? banner('success', 'Match confirmed', r.entryName)
                    : banner('danger', 'No match', 'Check spelling against paper.'));
            } else {
                const r = await need('importRecoveryPhrase')(phrase.value, ({ current, total }) => {
                    run.textContent = `${current + 1} / ${total}…`;
                }, { allowLost: allowLost.checked });
                phrase.value = '';
                const issues = (r.failed?.length || 0) + (r.wouldLoseKeys?.length || 0) + (r.changedElsewhere?.length || 0);
                out.appendChild(banner(issues ? 'warning' : 'success',
                    `${r.rewrapped} / ${r.total} ready`,
                    r.failed?.length ? r.failed[0].error : (issues ? 'Some items skipped.' : null)));
            }
        } catch (err) {
            phrase.value = '';
            out.appendChild(banner('danger', 'Failed', errorText(err)));
        } finally {
            run.disabled = false;
            run.textContent = label;
        }
    }, { variant: 'primary', full: true });

    return h('div', { class: 'col' },
        appBar(checking ? 'Check copy' : 'Import phrase', null, { back: () => go('recovery') }),
        body(
            field('Recovery phrase', phrase),
            checking ? null : h('label', { class: 'check-row' }, allowLost, ' Allow dropping unreachable keys'),
            run,
            out));
}

function foldersScreen() {
    const name = textInput({ placeholder: 'Folder name' });
    const list = h('div', { class: 'list-sub' });
    for (const f of folders()) {
        const rename = textInput({ value: f.name });
        list.appendChild(h('div', { class: 'srow srow-tall' },
            h('div', { class: 'srow-main' }, rename,
                h('div', { class: 'mono dim small', text: `${f.count}` })),
            button('Rename', async () => {
                if (!rename.value.trim()) { toast.error('Name required.'); return; }
                try {
                    await guard('Rename', need('renameFolder')(f.id, rename.value.trim()));
                    toast.ok('Renamed.');
                    render();
                } catch {}
            }, { compact: true }),
            button('Delete', async () => {
                if (!await confirmAction({
                    title: `Delete "${f.name}"?`,
                    body: 'Items stay in vault.',
                    action: 'Delete',
                })) return;
                try {
                    await guard('Delete', need('deleteFolder')(f.id));
                    toast.ok('Deleted.');
                    render();
                } catch {}
            }, { variant: 'danger', compact: true })));
    }
    if (folders().length === 0) list.appendChild(h('div', { class: 'muted', text: 'No folders.' }));

    return h('div', { class: 'col' },
        appBar('Folders', null, { back: () => go('settings') }),
        body(
            field('New folder', name),
            button('Create', async () => {
                if (!name.value.trim()) { toast.error('Name required.'); return; }
                try {
                    await guard('Create', need('createFolder')(name.value.trim()));
                    toast.ok('Created.');
                    render();
                } catch {}
            }, { variant: 'primary', full: true }),
            h('div', { class: 'spacer' }),
            list));
}

function bulkBack(payload) {
    const only = payload && payload.only;
    const from = payload && payload.from;
    if (from === 'detail' && only) return () => go('detail', only);
    if (from === 'vault') return () => go('vault');
    if (from === 'settings') return () => go('settings');
    return only ? () => go('detail', only) : () => go('settings');
}

function bulkScreen(payload) {
    const only = payload && payload.only;
    const targets = allItems().filter(i => (only ? i.id === only : !i.rage));
    const coverage = h('div', { class: 'list-sub' });
    const progress = h('div', { class: 'list-sub' });
    let coveredIds = null;

    (async () => {
        try {
            const [preview, registry] = await Promise.all([
                need('previewEncryptRecipients')(),
                need('listRecipients')(),
            ]);
            const skipped = new Set(preview.skipped.map(s => String(s.id)));
            coveredIds = registry.map(e => String(e.id)).filter(id => !skipped.has(id));
            clear(coverage);
            for (const e of registry) {
                const drop = preview.skipped.find(s => String(s.id) === String(e.id));
                coverage.appendChild(h('div', { class: 'srow' },
                    h('span', { class: `pip ${drop ? 'pip-off' : 'pip-on'}` }),
                    h('span', { class: 'srow-main', text: e.displayName || e.id }),
                    h('span', { class: 'mono dim', text: drop ? drop.reason : 'ready' })));
            }
        } catch (err) {
            clear(coverage);
            coverage.appendChild(banner('danger', 'Policy error', errorText(err)));
        }
    })();

    const onProgress = (ev) => {
        const d = ev.detail || {};
        progress.appendChild(h('div', { class: 'srow' },
            h('span', { class: 'mono dim', text: `${(d.current ?? 0) + 1}/${d.total ?? '?'}` }),
            h('span', { class: 'srow-main', text: itemById(d.cipherId)?.name || d.cipherId || '' }),
            h('span', {
                class: d.status === 'failed' ? 'mono danger' : 'mono dim',
                text: d.status === 'failed' ? (d.error || 'failed') : d.status,
            })));
        progress.scrollTop = progress.scrollHeight;
    };

    const run = button(`Protect ${targets.length}`, async () => {
        if (targets.length === 0) { toast.error('Nothing to protect.'); return; }
        run.disabled = true;
        run.textContent = 'Protecting…';
        clear(progress);
        window.addEventListener('ragewarden:bulk-progress', onProgress);
        try {
            const res = await need('bulkProtect')(coveredIds, targets.map(i => i.id));
            const failed = (res.failed || []).length;
            if (failed > 0) {
                toast.warn(`${res.protected} ok, ${failed} failed.`);
                for (const f of res.failed) {
                    progress.appendChild(h('div', { class: 'srow' },
                        h('span', { class: 'mono danger', text: 'failed' }),
                        h('span', { class: 'srow-main', text: itemById(f.id)?.name || f.id }),
                        h('span', { class: 'mono dim', text: f.error })));
                }
            } else {
                toast.ok(`Protected ${res.protected}.`);
            }
            render();
        } catch (err) {
            toast.error(`Protect: ${errorText(err)}`);
        } finally {
            window.removeEventListener('ragewarden:bulk-progress', onProgress);
            run.disabled = false;
            run.textContent = `Protect ${targets.length}`;
        }
    }, { variant: 'primary', icon: 'pqShield', full: true });

    return h('div', { class: 'col' },
        appBar('Bulk protect', `${targets.length}`, { back: bulkBack(payload) }),
        body(
            sectionHeading('Recipients'),
            coverage,
            sectionHeading('Items'),
            h('div', { class: 'list-sub' },
                ...targets.map(i => h('div', { class: 'srow' },
                    h('span', { class: 'srow-main', text: i.name || i.id }),
                    h('span', { class: 'mono dim', text: i.folder || '' })))),
            progress),
        footer(run));
}

function auditScreen() {
    const list = h('div', { class: 'list-sub' });
    (async () => {
        const b = bridge();
        if (!b || !b.audit || typeof b.audit.tail !== 'function') return;
        let entries = [];
        try { entries = await b.audit.tail(200); }
        catch (err) { list.appendChild(banner('danger', 'Audit error', errorText(err))); return; }
        clear(list);
        if (!entries.length) {
            list.appendChild(h('div', { class: 'muted', text: 'Empty.' }));
            return;
        }
        for (const e of entries) {
            list.appendChild(h('div', { class: 'srow' },
                h('span', { class: 'mono dim', text: relTime(e.recordedAt) }),
                h('span', { class: 'srow-main', text: e.kind }),
                h('span', { class: 'mono dim', text: e.detail || e.target || '' })));
        }
    })();

    return h('div', { class: 'col' },
        appBar('Audit log', null, { back: () => go('settings') }),
        body(list));
}

function activeTab() {
    return new Promise((resolve, reject) => {
        if (typeof chrome === 'undefined' || !chrome.tabs || !chrome.tabs.query) {
            reject(new Error('Open from toolbar'));
            return;
        }
        try {
            chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
                const err = chrome.runtime && chrome.runtime.lastError;
                if (err) reject(new Error(err.message));
                else resolve((tabs && tabs[0]) || null);
            });
        } catch (e) { reject(e); }
    });
}

function sendToTab(tabId, message) {
    return new Promise((resolve, reject) => {
        try {
            chrome.tabs.sendMessage(tabId, message, { frameId: 0 }, (resp) => {
                const err = chrome.runtime && chrome.runtime.lastError;
                if (err) reject(new Error(err.message));
                else resolve(resp);
            });
        } catch (e) { reject(e); }
    });
}

const ROUTES = {
    boot: bootScreen,
    lock: lockScreen,
    vault: vaultScreen,
    detail: () => detailScreen(app.payload),
    edit: () => editScreen(app.payload),
    settings: settingsScreen,
    recipients: recipientsScreen,
    recovery: recoveryScreen,
    'recovery-new': recoveryNewScreen,
    'recovery-use': () => recoveryUseScreen(app.payload),
    folders: foldersScreen,
    bulk: () => bulkScreen(app.payload),
    audit: auditScreen,
};

function render() {
    runCleanups();
    let node;
    try {
        const fn = ROUTES[app.route] || bootScreen;
        node = fn();
    } catch (err) {
        toast.error(errorText(err));
        node = h('div', { class: 'centered' },
            banner('danger', 'Render error', errorText(err)),
            button('Vault', () => go('vault'), { variant: 'primary', full: true }));
    }
    clear(screenEl);
    screenEl.appendChild(node);
    if (app.route === 'vault') {
        try { performance.mark('rw:render:vault'); } catch {}
    }
}

function applyInit(state) {
    if (!state) return;
    const prev = app.init;
    const wasPreview = !!(prev && prev.preview);
    app.init = state;
    if (app.init.phase === 'ready') {
        if (app.init.mockTap && !state.preview) {
            toast.error(app.init.backendLabel || 'MOCK TAP — no hardware.');
        }
        app.unlocked = !state.locked;
        if (app.route === 'boot' || (!app.unlocked && app.route !== 'lock')) {
            if (app.unlocked && pendingDeepLink) {
                const dl = pendingDeepLink;
                pendingDeepLink = null;
                try {
                    const clean = new URL(location.href);
                    clean.searchParams.delete('route');
                    clean.searchParams.delete('id');
                    clean.searchParams.delete('pair');
                    history.replaceState(null, '', clean.toString());
                } catch {}
                const target = (dl.route && ROUTES[dl.route]) ? dl.route : 'vault';
                const payload = dl.id ? (target === 'detail' ? dl.id : { id: dl.id }) : null;
                go(target, payload);
                if (dl.pair) openPairingSheet({ initialTab: dl.pair === 'pair' ? 'pair' : 'show' });
            } else {
                go(app.unlocked ? 'vault' : 'lock');
            }
        }
        else if (!wasPreview || state.locked || prev.hostPermissionMissing !== state.hostPermissionMissing) render();
    } else {
        go('boot');
    }
}

window.addEventListener('ragewarden:init', ev => applyInit(ev.detail));
window.addEventListener('ragewarden:locked', () => {
    app.unlocked = false;
    if (app.route !== 'lock') go('lock');
});

const initPoll = setInterval(() => {
    const state = window.RagewardenInit;
    if (!state) return;
    if (state === app.init && app.init.phase !== 'starting') { clearInterval(initPoll); return; }
    if (state.phase !== 'starting') {
        clearInterval(initPoll);
        applyInit(state);
    }
}, 200);
setTimeout(() => clearInterval(initPoll), 120_000);

let offlineShown = '';
window.addEventListener('ragewarden:offline-changed', (ev) => {
    const d = ev.detail || {};
    const key = `${!!d.offline}/${d.pending || 0}/${d.conflicts || 0}`;
    if (key === offlineShown) return;
    offlineShown = key;
    if (app.route === 'vault') render();
});

window.addEventListener('ragewarden:vault-updated', () => {
    if (app.route === 'vault') render();
});

const AUTO_SYNC_ROUTES = new Set(['vault', 'recipients']);
const AUTO_SYNC_DEBOUNCE_MS = 4000;
let autoSyncInFlight = false;
let lastAutoSyncAt = 0;

async function autoSyncIfUnlocked() {
    if (!app.unlocked || autoSyncInFlight) return;
    if (!AUTO_SYNC_ROUTES.has(app.route)) return;
    if (document.querySelector('.sheet-backdrop')) return;
    const now = Date.now();
    if (now - lastAutoSyncAt < AUTO_SYNC_DEBOUNCE_MS) return;
    const b = bridge();
    if (!b || typeof b.refresh !== 'function') return;
    autoSyncInFlight = true;
    lastAutoSyncAt = now;
    try {
        await b.refresh();
        if (AUTO_SYNC_ROUTES.has(app.route) && !document.querySelector('.sheet-backdrop')) {
            render();
        }
    } catch {
        // Offline or locked — keep current view untouched.
    } finally {
        autoSyncInFlight = false;
    }
}

document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') autoSyncIfUnlocked();
});
window.addEventListener('focus', () => { autoSyncIfUnlocked(); });
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg) => {
        if (msg && msg.kind === 'vault.backgroundSynced') autoSyncIfUnlocked();
    });
}

window.addEventListener('unhandledrejection', (ev) => {
    console.error('ragewarden popup: unhandled rejection', ev.reason);
});
window.addEventListener('error', (ev) => {
    console.error('ragewarden popup: script error', ev.message, ev.error);
});

if (window.RagewardenInit) applyInit(window.RagewardenInit);
else render();

export { app };
