
const SVG_NS = 'http://www.w3.org/2000/svg';

export const ICONS = Object.freeze({
    pqShield: [
        ['path', { d: 'M8 1.5L2.5 3.8v4.1c0 3.4 2.3 5.8 5.5 6.6 3.2-.8 5.5-3.2 5.5-6.6V3.8L8 1.5z' }],
        ['path', { d: 'M5.7 8.1l1.6 1.6 3.1-3.3' }],
    ],
    passkey: [
        ['circle', { cx: '5.5', cy: '7.5', r: '3' }],
        ['path', { d: 'M8.5 7.5h6' }],
        ['path', { d: 'M12.5 7.5v2.2' }],
        ['path', { d: 'M14.5 7.5v1.6' }],
    ],
    paper: [
        ['path', { d: 'M4 2h6l3 3v9H4V2z' }],
        ['path', { d: 'M10 2v3h3' }],
        ['path', { d: 'M6.2 8h3.6M6.2 10.8h4.6' }],
    ],
    deviceLock: [
        ['rect', { x: '4', y: '1.8', width: '8', height: '12.4', rx: '1.6' }],
        ['path', { d: 'M7 11.8h2' }],
        ['path', { d: 'M6.4 6.8V5.6a1.6 1.6 0 0 1 3.2 0v1.2' }],
        ['rect', { x: '5.8', y: '6.8', width: '4.4', height: '3', rx: '0.6' }],
    ],
    unprotected: [
        ['rect', { x: '3.2', y: '7.2', width: '9.6', height: '6.8', rx: '1.4' }],
        ['path', { d: 'M5.5 7.2V5.2a2.5 2.5 0 0 1 4.7-1.2' }],
    ],
    qr: [
        ['rect', { x: '2', y: '2', width: '4.5', height: '4.5', rx: '0.6' }],
        ['rect', { x: '9.5', y: '2', width: '4.5', height: '4.5', rx: '0.6' }],
        ['rect', { x: '2', y: '9.5', width: '4.5', height: '4.5', rx: '0.6' }],
        ['path', { d: 'M9.5 9.5h2v2h-2zM13.5 9.5v2M11.5 13.5h2.5v-1' }],
    ],
    fill: [
        ['path', { d: 'M2.5 8h8.5' }],
        ['path', { d: 'M8 4.8L11.2 8 8 11.2' }],
        ['path', { d: 'M13.5 3.5v9' }],
    ],
    copy: [
        ['rect', { x: '5.5', y: '5.5', width: '8', height: '8', rx: '1.2' }],
        ['path', { d: 'M10.5 5.5V3.7A1.2 1.2 0 0 0 9.3 2.5H3.7A1.2 1.2 0 0 0 2.5 3.7v5.6a1.2 1.2 0 0 0 1.2 1.2h1.8' }],
    ],
    eye: [
        ['path', { d: 'M1.8 8s2.4-4 6.2-4 6.2 4 6.2 4-2.4 4-6.2 4-6.2-4-6.2-4z' }],
        ['circle', { cx: '8', cy: '8', r: '1.8' }],
    ],
    check: [
        ['path', { d: 'M3 8.5l3.2 3.2L13 4.8' }],
    ],
    block: [
        ['circle', { cx: '8', cy: '8', r: '5.8' }],
        ['path', { d: 'M4.2 4.2l7.6 7.6' }],
    ],
    info: [
        ['circle', { cx: '8', cy: '8', r: '6' }],
        ['path', { d: 'M6.3 6.3a1.8 1.8 0 0 1 3.4.6c0 1.2-1.7 1.4-1.7 2.4' }],
        ['path', { d: 'M8 11.6h.01' }],
    ],
    plus: [
        ['path', { d: 'M8 3v10M3 8h10' }],
    ],
    back: [
        ['path', { d: 'M10 3.2L5.2 8 10 12.8' }],
    ],
    chev: [
        ['path', { d: 'M6 3.2L10.8 8 6 12.8' }],
    ],
    lock: [
        ['rect', { x: '3.2', y: '7.2', width: '9.6', height: '6.8', rx: '1.4' }],
        ['path', { d: 'M5.5 7.2V5.2a2.5 2.5 0 0 1 5 0v2' }],
    ],
    search: [
        ['circle', { cx: '7', cy: '7', r: '4.5' }],
        ['path', { d: 'M10.4 10.4L13.8 13.8' }],
    ],
    settings: [
        ['path', { d: 'M2.5 4.5h11M2.5 8h11M2.5 11.5h11' }],
        ['circle', { cx: '5.5', cy: '4.5', r: '1.3', fill: 'var(--color-background)' }],
        ['circle', { cx: '10.5', cy: '8', r: '1.3', fill: 'var(--color-background)' }],
        ['circle', { cx: '6.5', cy: '11.5', r: '1.3', fill: 'var(--color-background)' }],
    ],
    refresh: [
        ['path', { d: 'M13.2 8a5.2 5.2 0 1 1-1.3-3.4' }],
        ['path', { d: 'M13.4 2.6v2.8h-2.8' }],
    ],
    edit: [
        ['path', { d: 'M11.2 2.4l2.4 2.4-7.8 7.8-3 .6.6-3 7.8-7.8z' }],
    ],
    expand: [
        ['path', { d: 'M9.5 2.5h4v4' }],
        ['path', { d: 'M13.5 2.5L8.8 7.2' }],
        ['path', { d: 'M6.5 13.5h-4v-4' }],
        ['path', { d: 'M2.5 13.5l4.7-4.7' }],
    ],
    collapse: [
        ['path', { d: 'M9.2 6.8h3.8M9.2 6.8V3' }],
        ['path', { d: 'M13.5 2.5L9.2 6.8' }],
        ['path', { d: 'M6.8 9.2H3M6.8 9.2V13' }],
        ['path', { d: 'M2.5 13.5l4.3-4.3' }],
    ],
    laptop: [
        ['rect', { x: '3', y: '3.2', width: '10', height: '7', rx: '1' }],
        ['path', { d: 'M1.8 12.5h12.4' }],
    ],
    phone: [
        ['rect', { x: '4.5', y: '2', width: '7', height: '12', rx: '1.4' }],
        ['path', { d: 'M7.2 11.5h1.6' }],
    ],
    pause: [
        ['path', { d: 'M5.5 3.5v9M10.5 3.5v9' }],
    ],
    play: [
        ['path', { d: 'M4.8 3.2L12.5 8l-7.7 4.8V3.2z' }],
    ],
    step: [
        ['path', { d: 'M3.8 3.5L9.5 8l-5.7 4.5V3.5z' }],
        ['path', { d: 'M12 3.5v9' }],
    ],
});

export function icon(name, size = 16, cls = '') {
    const shapes = ICONS[name] || ICONS.info;
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.6');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', cls ? `ico ${cls}` : 'ico');
    for (const [tag, attrs] of shapes) {
        const node = document.createElementNS(SVG_NS, tag);
        for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
        svg.appendChild(node);
    }
    return svg;
}

export function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    if (props) {
        for (const [k, v] of Object.entries(props)) {
            if (v === null || v === undefined || v === false) continue;
            if (k === 'class') el.className = v;
            else if (k === 'text') el.textContent = String(v);
            else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
            else if (k === 'dataset') Object.assign(el.dataset, v);
            else if (k.startsWith('on') && typeof v === 'function') {
                el.addEventListener(k.slice(2).toLowerCase(), v);
            } else if (k === 'value') el.value = v;
            else if (k === 'disabled' || k === 'checked' || k === 'autofocus' || k === 'readOnly') {
                el[k] = !!v;
            } else el.setAttribute(k, String(v));
        }
    }
    append(el, kids);
    return el;
}

export function append(el, kids) {
    for (const kid of kids.flat(4)) {
        if (kid === null || kid === undefined || kid === false || kid === true) continue;
        el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
}

export function clear(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
    return el;
}

export function button(label, onClick, opts = {}) {
    const kids = [];
    if (opts.icon) kids.push(icon(opts.icon, opts.iconSize || 15));
    if (label) kids.push(label);
    return h('button', {
        class: `btn btn-${opts.variant || 'secondary'}${opts.full ? ' btn-full' : ''}${opts.compact ? ' btn-compact' : ''}`,
        type: 'button',
        disabled: !!opts.disabled,
        title: opts.title || null,
        'aria-label': opts.ariaLabel || null,
        'data-testid': opts.testId || null,
        onclick: onClick,
    }, ...kids);
}

export function iconButton(iconName, label, onClick, opts = {}) {
    return h('button', {
        class: `btn btn-icon${opts.tone ? ` tone-${opts.tone}` : ''}`,
        type: 'button',
        disabled: !!opts.disabled,
        title: label,
        'aria-label': label,
        'data-testid': opts.testId || null,
        onclick: onClick,
    }, icon(iconName, opts.size || 16));
}

export function sectionHeading(text) {
    return h('h2', { class: 'section-heading', text });
}

let fieldSeq = 0;

/**
 * A labelled control. Single input/select/textarea wraps in <label>; composite
 * controls become a named group so nested buttons keep their accessible names.
 */
export function field(label, control, hint) {
    const single = control instanceof HTMLInputElement || control instanceof HTMLSelectElement
        || control instanceof HTMLTextAreaElement;
    if (single) {
        return h('label', { class: 'field' },
            h('span', { class: 'field-label', text: label }),
            control,
            hint ? h('div', { class: 'hint', text: hint }) : null);
    }
    const id = `field-label-${++fieldSeq}`;
    return h('div', { class: 'field', role: 'group', 'aria-labelledby': id },
        h('span', { class: 'field-label', id, text: label }),
        control,
        hint ? h('div', { class: 'hint', text: hint }) : null);
}

export function textInput(opts = {}) {
    return h('input', {
        class: `input${opts.mono ? ' mono' : ''}`,
        type: opts.type || 'text',
        value: opts.value || '',
        placeholder: opts.placeholder || '',
        autocomplete: opts.autocomplete || 'off',
        spellcheck: 'false',
        readOnly: !!opts.readOnly,
        'aria-label': opts.ariaLabel || null,
    });
}

export function row(...kids) {
    return h('div', { class: 'row' }, ...kids);
}

const TONE_ICON = {
    success: 'pqShield',
    warning: 'unprotected',
    danger: 'block',
    info: 'info',
};

export function banner(tone, title, body, action) {
    const glyph = TONE_ICON[tone] || 'info';
    return h('div', { class: `banner banner-${tone}` },
        h('span', { class: `banner-ico tone-${tone}` }, icon(glyph, 16)),
        h('div', { class: 'banner-body' },
            title ? h('div', { class: 'banner-title', text: title }) : null,
            body ? h('div', { class: 'banner-text', text: body }) : null),
        action ? button(action.label, action.onClick, { variant: 'ghost', compact: true }) : null);
}

export function auditDrawer(entries, label = 'Audit details') {
    let open = false;
    let loaded = false;
    const panel = h('dl', { class: 'audit-drawer', hidden: true });
    const toggle = h('button', {
        class: 'btn btn-icon audit-toggle',
        type: 'button',
        title: label,
        'aria-label': label,
        'aria-expanded': 'false',
        onclick: async () => {
            open = !open;
            toggle.setAttribute('aria-expanded', String(open));
            panel.hidden = !open;
            if (open && !loaded) {
                loaded = true;
                clear(panel);
                const list = typeof entries === 'function' ? await entries().catch(() => []) : entries;
                for (const [k, v] of (list || [])) {
                    if (v === null || v === undefined || v === '') continue;
                    panel.appendChild(h('dt', { text: k }));
                    panel.appendChild(h('dd', { class: 'mono', text: String(v) }));
                }
            }
        },
    }, icon('info', 15));
    return { toggle, panel };
}

export function pairingBridge({
    leftLabel = 'This browser',
    rightLabel = 'Other device',
    sas = '',
    leftIcon = 'laptop',
    rightIcon = 'phone',
}) {
    return h('div', { class: 'pair-bridge', role: 'group', 'aria-label': `Verify code ${sas}` },
        h('div', { class: 'pair-node' },
            h('span', { class: 'pair-node-ico' }, icon(leftIcon, 18)),
            h('span', { class: 'pair-node-label', text: leftLabel })),
        h('div', { class: 'pair-link' },
            h('span', { class: 'pair-line' }),
            h('span', { class: 'sas-code mono', text: sas }),
            h('span', { class: 'pair-line' })),
        h('div', { class: 'pair-node' },
            h('span', { class: 'pair-node-ico' }, icon(rightIcon, 18)),
            h('span', { class: 'pair-node-label', text: rightLabel })));
}

export function createToaster(host) {
    host.setAttribute('aria-live', 'polite');
    const LIFETIME = { info: 3200, ok: 3200, warn: 6000, error: 8000 };
    const ICON_MAP = { ok: 'check', info: 'info', warn: 'unprotected', error: 'block' };
    function push(message, tone) {
        const el = h('button', {
            class: `toast toast-${tone}`, type: 'button', title: 'Dismiss',
            onclick: () => el.remove(),
        },
            h('span', { class: 'toast-ico' }, icon(ICON_MAP[tone] || 'info', 15)),
            h('div', { class: 'toast-text', text: String(message) }));
        el._born = Date.now();
        host.appendChild(el);
        while (host.childElementCount > 4) host.firstElementChild.remove();
        setTimeout(() => el.remove(), LIFETIME[tone] || 3200);
        return el;
    }
    return {
        info: (m) => push(m, 'info'),
        ok: (m) => push(m, 'ok'),
        warn: (m) => push(m, 'warn'),
        error: (m) => push(m, 'error'),
        clear: () => {
            const cutoff = Date.now() - 1000;
            for (const el of [...host.children]) if ((el._born || 0) < cutoff) el.remove();
        },
    };
}

export function errorText(err) {
    if (!err) return 'Error';
    if (typeof err === 'string') return err;
    return err.message || String(err);
}

let sheetSeq = 0;
const FOCUSABLE = 'button:not([disabled]), input:not([disabled]), select:not([disabled]), '
    + 'textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

export function sheet({ title, body, actions, onClose }) {
    const titleId = `sheet-title-${++sheetSeq}`;
    const opener = document.activeElement;
    const card = h('div', {
        class: 'sheet-card', role: 'dialog', 'aria-modal': 'true',
        ...(title ? { 'aria-labelledby': titleId } : {}),
        onclick: e => e.stopPropagation(),
    },
        h('div', { class: 'sheet-grab' }),
        title ? h('div', { class: 'sheet-title', id: titleId, text: title }) : null,
        body,
        h('div', { class: 'sheet-actions' }, ...(actions || [])));
    let closed = false;
    const close = () => {
        if (closed) return;
        closed = true;
        root.remove();
        onClose?.();
        if (opener && typeof opener.focus === 'function' && opener.isConnected) opener.focus();
    };
    const root = h('div', { class: 'sheet', onclick: close }, card);
    root.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            e.preventDefault();
            close();
            return;
        }
        if (e.key !== 'Tab') return;
        const items = [...card.querySelectorAll(FOCUSABLE)];
        if (items.length === 0) { e.preventDefault(); return; }
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    });
    setTimeout(() => {
        if (closed || card.contains(document.activeElement)) return;
        const target = card.querySelector(FOCUSABLE);
        if (target) target.focus();
    }, 0);
    return { el: root, close };
}

export function relTime(ms) {
    if (!ms) return '';
    const d = Date.now() - ms;
    if (d < 45_000) return 'now';
    if (d < 3_600_000) return `${Math.round(d / 60_000)}m`;
    if (d < 86_400_000) return `${Math.round(d / 3_600_000)}h`;
    return new Date(ms).toISOString().slice(0, 10);
}

export function initials(name) {
    const letters = String(name || '').replace(/[^a-zA-Z0-9]/g, '');
    return (letters.slice(0, 2) || 'XX').toUpperCase();
}
