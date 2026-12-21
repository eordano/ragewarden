import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { artboard, escapeHtml, section, wrapDocument } from './board-shell.mjs';

const ROBORAZZI_SCREENS = [
    ['Onboarding & Lock', '01-welcome', 'First Run · Welcome'],
    ['Onboarding & Lock', '02-lock', 'Lock Screen'],
    ['Onboarding & Lock', '03-token-expired', 'Session Expired'],
    ['Vault & Search', '04-vault-list', 'Vault List'],
    ['Vault & Search', '05-vault-empty', 'Vault List · Empty'],
    ['Vault & Search', '06-search', 'Search & Filter'],
    ['Item Detail & History', '07-detail-login', 'Detail · Login'],
    ['Item Detail & History', '08-detail-actions-sheet', 'Detail · Actions Sheet'],
    ['Item Detail & History', '09-detail-card', 'Detail · Card'],
    ['Item Detail & History', '10-detail-ssh', 'Detail · SSH Key'],
    ['Item Detail & History', '11-detail-note', 'Detail · Secure Note'],
    ['Item Detail & History', '12-item-history', 'Item History'],
    ['Create & Edit Items', '13-add-type-picker', 'New Item · Type Picker'],
    ['Create & Edit Items', '14-add-login', 'Add Login'],
    ['Create & Edit Items', '15-edit-login', 'Edit Login'],
    ['Pairing, Keys & Backup', '16-pair-scan', 'Pair Device · Scan & Pending'],
    ['Pairing, Keys & Backup', '17-pair-show-qr', 'Pair Device · 1-Scan Show QR'],
    ['Pairing, Keys & Backup', '17b-pair-1scan-verified', 'Pair Device · 1-Scan Verified'],
    ['Pairing, Keys & Backup', '18-key-approval', 'Pending Key Approval'],
    ['Pairing, Keys & Backup', '19-recipients', 'Keys & Coverage'],
    ['Pairing, Keys & Backup', '20-import-backup-pubkey', 'Import Backup Public Key'],
    ['Pairing, Keys & Backup', '21-recover-phrase', 'Recover from 24 Words'],
    ['Settings, Folders & Activity', '22-settings', 'Settings'],
    ['Settings, Folders & Activity', '23-account', 'Account & Sync'],
    ['Settings, Folders & Activity', '24-folders', 'Folders'],
    ['Settings, Folders & Activity', '25-folder-edit', 'Edit Folder'],
    ['Settings, Folders & Activity', '26-audit-log', 'Activity Log'],
    ['Settings, Folders & Activity', '27-tap-failure', 'Tap Failure'],
];

const ICO = {
    back: '<path d="M19 12H5M12 19l-7-7 7-7"/>',
    close: '<path d="M18 6L6 18M6 6l12 12"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    more: '<circle cx="12" cy="5" r="1.5" fill="currentColor"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/><circle cx="12" cy="19" r="1.5" fill="currentColor"/>',
    chev: '<path d="M9 18l6-6-6-6"/>',
    shield: '<path d="M12 2L4 5v6c0 5.5 3.4 9.7 8 11 4.6-1.3 8-5.5 8-11V5l-8-3z"/><path d="M9 12l2 2 4-4"/>',
    fingerprint: '<path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .13-5.35 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/>',
    nfc: '<path d="M6 8.32a7.43 7.43 0 0 1 0 7.36"/><path d="M9.46 6.21a11.76 11.76 0 0 1 0 11.58"/><path d="M12.91 4.1a15.91 15.91 0 0 1 .01 15.8"/><path d="M16.37 2a20.16 20.16 0 0 1 0 20"/>',
    usb: '<circle cx="10" cy="7" r="1"/><circle cx="4" cy="20" r="1"/><path d="M4.7 19.3L19 5"/><path d="M21 3l-3 1 2 2 1-3z"/><path d="M9.26 7.68L5 12l2 5"/><path d="M10 14l5 2 3.5-3.5"/><path d="M18 12l1-1 1 1-1 1-1-1z"/>',
    qr: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v3M17 20h4"/>',
    lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    lockOpen: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.4-2"/>',
    phone: '<rect x="6" y="2" width="12" height="20" rx="2"/><path d="M10 18h4"/>',
    card: '<rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20"/>',
    note: '<path d="M6 2h9l5 5v15H6V2z"/><path d="M15 2v5h5"/><path d="M9 13h6M9 17h6"/>',
    person: '<circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 4-6 8-6s8 2 8 6"/>',
    terminal: '<path d="M4 17l6-6-6-6"/><path d="M12 19h8"/>',
    folder: '<path d="M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z"/>',
    copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    eye: '<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6z"/><circle cx="12" cy="12" r="3"/>',
    fill: '<path d="M4 12h12"/><path d="M12 7l5 5-5 5"/><path d="M20 5v14"/>',
    keyboard: '<rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M8 14h8"/>',
    check: '<path d="M5 13l4 4L19 7"/>',
    warn: '<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L1.8 18.4A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.6L13.7 3.9a2 2 0 0 0-3.4 0z"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    star: '<path d="M12 2l3.1 6.3 6.9 1-5 4.9 1.2 6.8L12 17.8 5.8 21l1.2-6.8-5-4.9 6.9-1z"/>',
    edit: '<path d="M17 3l4 4L7 21H3v-4L17 3z"/>',
    refresh: '<path d="M21 12a9 9 0 1 1-2.6-6.3"/><path d="M21 3v6h-6"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 0 1 5 .8c0 1.7-2.5 2-2.5 3.4"/><path d="M12 17h.01"/>',
};

function ico(name, size = 18, color = 'currentColor') {
    return `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;">${ICO[name] || ICO.info}</svg>`;
}

const statusBar = () => `<div class="ad-status">
  <span>11:32</span>
  <div class="ad-status-r"><span>5G</span><span>84%</span></div>
</div>`;

const appBar = ({ title, subtitle = '', back = true, large = false, trailing = '' }) => `<div class="ad-appbar${large ? ' ad-appbar-lg' : ''}">
  <div class="ad-appbar-l">
    ${back ? `<div class="ad-iconbtn">${ico('back', 20)}</div>` : ''}
    <div class="ad-appbar-titles">
      <div class="${large ? 'ad-h1' : 'ad-rowtitle'}">${escapeHtml(title)}</div>
      ${subtitle ? `<div class="ad-meta">${escapeHtml(subtitle)}</div>` : ''}
    </div>
  </div>
  ${trailing ? `<div class="ad-appbar-r">${trailing}</div>` : ''}
</div>`;

const iconBtn = (name, tint = '') => `<div class="ad-iconbtn"${tint ? ` style="color:${tint};"` : ''}>${ico(name, 20)}</div>`;

const btn = (label, { variant = 'primary', sm = false, full = false, icon = null } = {}) =>
    `<div class="ad-btn ad-btn-${variant}${sm ? ' ad-btn-sm' : ''}${full ? ' ad-btn-full' : ''}">${icon ? ico(icon, 16) : ''}<span>${escapeHtml(label)}</span></div>`;

const field = (label, inner, hint = '') => `<div class="ad-field">
  <div class="ad-eyebrow">${escapeHtml(label)}</div>
  ${inner}
  ${hint ? `<div class="ad-caption" style="margin-top:4px;">${escapeHtml(hint)}</div>` : ''}
</div>`;

const input = (value, { placeholder = '', mono = false, lines = 1 } = {}) => {
    const empty = !value;
    const h = lines > 1 ? `min-height:${lines * 22 + 16}px;align-items:flex-start;` : '';
    return `<div class="ad-input${mono ? ' ad-mono' : ''}" style="${h}"><span class="${empty ? 'ad-dim' : ''}">${escapeHtml(empty ? placeholder : value)}</span></div>`;
};

const rageChip = (count = null) => `<span class="ad-ragechip">${ico('link', 11, 'var(--color-accent)')}<span>Protected</span>${count ? `<span style="opacity:.6;">· ${count}</span>` : ''}</span>`;

const vaultRow = ({ initials, kindIcon = null, name, sub, rage = true, notHere = false, passkey = false, count = 0, fav = false }) => `<div class="ad-vrow">
  <div class="ad-avatar${rage ? ' ad-avatar-rage' : ''}">${kindIcon ? ico(kindIcon, 16, rage ? 'var(--color-accent)' : 'var(--color-fg-secondary)') : escapeHtml(initials)}</div>
  <div class="ad-vrow-main">
    <div class="ad-vrow-top"><span class="ad-rowtitle">${escapeHtml(name)}</span>${fav ? ico('star', 12, 'var(--color-warning)') : ''}</div>
    <div class="ad-caption">${escapeHtml(sub)}</div>
  </div>
  <div class="ad-vrow-right">
    ${notHere ? ico('phone', 18, 'var(--color-fg-secondary)')
      : rage ? `${ico('shield', 17, 'var(--color-success)')}${passkey ? ico('fingerprint', 17, 'var(--color-accent)') : ''}${count > 1 ? `<span class="ad-meta">${count}</span>` : ''}`
      : ico('lockOpen', 17, 'var(--color-warning)')}
  </div>
</div>`;

const navRow = ({ icon, title, sub, badge = '' }) => `<div class="ad-navrow">
  <div class="ad-navrow-ico">${ico(icon, 18, 'var(--color-accent)')}</div>
  <div class="ad-vrow-main">
    <div class="ad-rowtitle">${escapeHtml(title)}</div>
    ${sub ? `<div class="ad-caption">${escapeHtml(sub)}</div>` : ''}
  </div>
  ${badge ? `<span class="ad-pill">${escapeHtml(badge)}</span>` : ''}
  ${ico('chev', 16, 'var(--color-fg-secondary)')}
</div>`;

const banner = (tone, icon, title, text, action = '') => `<div class="ad-banner ad-banner-${tone}">
  ${ico(icon, 18, `var(--color-${tone === 'info' ? 'accent' : tone === 'danger' ? 'danger-strong' : tone})`)}
  <div class="ad-vrow-main">
    <div class="ad-rowtitle" style="font-size:13.5px;">${escapeHtml(title)}</div>
    ${text ? `<div class="ad-caption">${escapeHtml(text)}</div>` : ''}
  </div>
  ${action ? `<span class="ad-link">${escapeHtml(action)}</span>` : ''}
</div>`;

const WORDS_24 = [
    'amber', 'harbor', 'velvet', 'quartz', 'meadow', 'cipher',
    'lantern', 'summit', 'cobalt', 'orchid', 'timber', 'beacon',
    'garnet', 'willow', 'prism', 'copper', 'canyon', 'falcon',
    'breeze', 'marble', 'nectar', 'signal', 'spruce', 'horizon',
];

export async function generateRagedroid(repoRoot, outDir, tokens) {
    const { qrSvgString } = await import(join(repoRoot, 'ragemanifest/ext/glue/qr.js'));
    const pairQr = qrSvgString('rw-pair://v1?id=r-phone&fp=7b2e19fa88c301d27b2e19fa88c301d2&name=Pixel%2010%20Pro', { size: 184 });
    const pubQr = qrSvgString('rw-pub:1/3:98a7bc41:age1mlkem1024x255191qpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54khce6mua7l', { size: 176 });
    const fpColors = tokens.folderColors;

    const SCREENS = [
        // 1. First Run & Onboarding
        {
            group: 'Onboarding & Unlock (411×891)',
            name: 'FirstRun · Welcome',
            html: `<div class="ad-center">
              <div class="ad-logo">${ico('shield', 34, 'var(--color-accent)')}</div>
              <div class="ad-h1" style="text-align:center;">RageDroid</div>
              <div class="ad-body" style="text-align:center;color:var(--color-fg-secondary);">Hardware-key secrets on top of your Bitwarden vault.</div>
              <div class="ad-card" style="width:100%;margin-top:8px;">
                <div class="ad-rowtitle" style="font-size:14px;">Every secret stays opaque</div>
                <div class="ad-caption">Even if your master password or server leaks, each autofill or copy needs your physical tap.</div>
              </div>
              <div style="width:100%;margin-top:16px;">${btn('Get started', { full: true, icon: 'chev' })}</div>
            </div>`,
        },
        {
            group: 'Onboarding & Unlock (411×891)',
            name: 'FirstRun · Sign In',
            html: `<div class="ad-pad">
              <div class="ad-eyebrow" style="color:var(--color-accent);">STEP 1 OF 3</div>
              <div class="ad-h1" style="margin-top:6px;">Sign in to your vault</div>
              <div class="ad-body" style="color:var(--color-fg-secondary);margin-top:4px;margin-bottom:20px;">Connect your Bitwarden or self-hosted Vaultwarden account.</div>
              ${field('Server', input('https://vault.feldspar.fm', { mono: true }))}
              ${field('Email', input('maya@feldspar.fm'))}
              ${field('Master password', input('••••••••••••••••••••'))}
              <div class="ad-row" style="margin-top:8px;">
                ${btn('Back', { variant: 'ghost' })}
                <div style="flex:1;">${btn('Sign in', { full: true })}</div>
              </div>
            </div>`,
        },
        {
            group: 'Onboarding & Unlock (411×891)',
            name: 'FirstRun · Enroll First Key',
            html: `<div class="ad-pad">
              <div class="ad-eyebrow" style="color:var(--color-accent);">STEP 2 OF 3</div>
              <div class="ad-h1" style="margin-top:6px;">Add your first key</div>
              <div class="ad-body" style="color:var(--color-fg-secondary);margin-top:4px;margin-bottom:20px;">Pick how you want to authorize unlocks on this phone.</div>
              <div class="ad-optcard ad-optcard-rec">
                <div class="ad-opt-ico">${ico('fingerprint', 20, 'var(--color-accent)')}</div>
                <div class="ad-vrow-main">
                  <div class="ad-rowtitle">This phone · StrongBox <span class="ad-pill">Recommended</span></div>
                  <div class="ad-caption">Hardware-sealed device key behind biometric prompt.</div>
                </div>
                ${ico('chev', 16, 'var(--color-fg-secondary)')}
              </div>
              <div class="ad-optcard">
                <div class="ad-opt-ico">${ico('nfc', 20, 'var(--color-accent)')}</div>
                <div class="ad-vrow-main">
                  <div class="ad-rowtitle">YubiKey · PIV (NFC / USB-C)</div>
                  <div class="ad-caption">Hardware P-256 key with TouchPolicy.ALWAYS.</div>
                </div>
                ${ico('chev', 16, 'var(--color-fg-secondary)')}
              </div>
              <div class="ad-optcard">
                <div class="ad-opt-ico">${ico('shield', 20, 'var(--color-accent)')}</div>
                <div class="ad-vrow-main">
                  <div class="ad-rowtitle">Passkey (WebAuthn PRF)</div>
                  <div class="ad-caption">Synced or roaming FIDO2 passkey authenticator.</div>
                </div>
                ${ico('chev', 16, 'var(--color-fg-secondary)')}
              </div>
              <div class="ad-caption" style="text-align:center;margin-top:16px;">Skip · set up later</div>
            </div>`,
        },
        {
            group: 'Onboarding & Unlock (411×891)',
            name: 'FirstRun · Backup & Done',
            html: `<div class="ad-center">
              <div class="ad-circle-ok">${ico('check', 32, 'var(--color-on-filled)')}</div>
              <div class="ad-h1" style="text-align:center;">Vault ready</div>
              <div class="ad-body" style="text-align:center;color:var(--color-fg-secondary);">This phone’s StrongBox key and 24-word paper backup are active.</div>
              <div class="ad-card" style="width:100%;">
                <div class="ad-srow"><span>Primary key</span><span class="ad-mono">ML-KEM-1024 · StrongBox</span></div>
                <div class="ad-srow"><span>Paper backup</span><span class="ad-mono" style="color:var(--color-success);">Confirmed</span></div>
                <div class="ad-srow"><span>KDF</span><span class="ad-mono">Argon2id · 64 MB</span></div>
              </div>
              <div style="width:100%;margin-top:12px;">${btn('Open vault', { full: true })}</div>
            </div>`,
        },
        {
            group: 'Onboarding & Unlock (411×891)',
            name: 'LockScreen',
            html: `<div class="ad-center">
              <div class="ad-logo">${ico('lock', 28, 'var(--color-accent)')}</div>
              <div class="ad-h1">Vault locked</div>
              <div class="ad-caption">maya@feldspar.fm · vault.feldspar.fm</div>
              <div style="width:100%;margin-top:12px;">
                ${btn('Unlock with fingerprint', { full: true, icon: 'fingerprint' })}
              </div>
              <div style="width:100%;margin-top:12px;">
                ${field('Master password', input('', { placeholder: '••••••••••••' }))}
                ${btn('Unlock', { variant: 'secondary', full: true })}
              </div>
            </div>`,
        },

        // 2. Vault, Search & Item Detail
        {
            group: 'Vault, Search & Item Detail (411×891)',
            name: 'VaultListScreen',
            html: `${appBar({ title: 'Vault', back: false, large: true, trailing: `${iconBtn('qr')}${iconBtn('settings')}` })}
            <div class="ad-pad-x">
              <div class="ad-search">${ico('search', 16, 'var(--color-fg-secondary)')}<span>Search vault</span></div>
              <div class="ad-chips">
                <span class="ad-chip ad-chip-on">All</span>
                <span class="ad-chip">Work</span>
                <span class="ad-chip">Finance</span>
                <span class="ad-chip">Infra</span>
              </div>
              <div style="margin-top:10px;">
                ${banner('warning', 'warn', '1 new key pending review', 'ThinkPad · rageterm (C31F · 99A2)', 'Review')}
              </div>
            </div>
            <div style="margin-top:8px;flex:1;">
              ${vaultRow({ initials: 'ST', name: 'Stripe Dashboard', sub: 'maya@feldspar.fm · dashboard.stripe.com', rage: true, passkey: true, count: 3, fav: true })}
              ${vaultRow({ initials: 'GH', name: 'GitHub', sub: 'maya-voss · github.com', rage: true, count: 3 })}
              ${vaultRow({ kindIcon: 'card', name: 'Amex Corporate', sub: 'Maya Voss · •••• 4019', rage: true, count: 2 })}
              ${vaultRow({ kindIcon: 'terminal', name: 'prod-ed25519', sub: 'SHA256:k8vQ2pL9…', rage: true, count: 2 })}
              ${vaultRow({ initials: 'LF', name: 'Legacy Forum', sub: 'mvoss · forum.example.org', rage: false })}
              ${vaultRow({ kindIcon: 'note', name: 'Cold Storage Seed', sub: 'Finance', rage: true, notHere: true })}
            </div>
            <div class="ad-fab">${ico('plus', 22, 'var(--color-background)')}</div>`,
        },
        {
            group: 'Vault, Search & Item Detail (411×891)',
            name: 'SearchScreen',
            html: `<div class="ad-pad">
              <div class="ad-row" style="gap:8px;">
                ${iconBtn('back')}
                <div class="ad-search" style="flex:1;margin:0;">${ico('search', 16, 'var(--color-accent)')}<span style="color:var(--color-fg-emphasis);">stripe</span></div>
              </div>
              <div class="ad-chips" style="margin-top:12px;">
                <span class="ad-chip ad-chip-on">Protected</span>
                <span class="ad-chip">Key</span>
                <span class="ad-chip">Folder: Work</span>
              </div>
              <div class="ad-eyebrow" style="margin-top:16px;">MATCHED 1</div>
            </div>
            ${vaultRow({ initials: 'ST', name: 'Stripe Dashboard', sub: 'maya@feldspar.fm · dashboard.stripe.com', rage: true, passkey: true, count: 3, fav: true })}`,
        },
        {
            group: 'Vault, Search & Item Detail (411×891)',
            name: 'ItemDetailScreen · Idle',
            html: `${appBar({ title: 'Stripe Dashboard', subtitle: 'dashboard.stripe.com', trailing: `${iconBtn('info')}${iconBtn('edit')}${iconBtn('more')}` })}
            <div class="ad-pad">
              <div class="ad-row" style="justify-content:space-between;margin-bottom:14px;">
                ${rageChip(3)}
                <span class="ad-meta">Work · used 5m ago</span>
              </div>
              ${field('Username', `<div class="ad-readout"><span class="ad-mono">maya@feldspar.fm</span>${btn('Copy', { variant: 'secondary', sm: true, icon: 'copy' })}</div>`)}
              ${field('Password', `<div class="ad-card">
                <div class="ad-mono ad-dim" style="letter-spacing:4px;font-size:15px;">••••••••••••</div>
                <div class="ad-caption" style="margin-top:4px;">Protected · choose a destination before tapping.</div>
                <div class="ad-row" style="margin-top:12px;">
                  ${btn('Copy', { sm: true, icon: 'copy' })}
                  ${btn('Keyboard', { variant: 'secondary', sm: true, icon: 'keyboard' })}
                  ${btn('Reveal', { variant: 'ghost', sm: true, icon: 'eye' })}
                </div>
              </div>`)}
              ${field('TOTP', `<div class="ad-card">
                <div class="ad-row" style="justify-content:space-between;">
                  <span class="ad-mono" style="font-size:22px;font-weight:700;letter-spacing:0.14em;color:var(--color-fg-emphasis);">482 917</span>
                  <span class="ad-mono ad-dim">23s</span>
                </div>
              </div>`)}
            </div>`,
        },
        {
            group: 'Vault, Search & Item Detail (411×891)',
            name: 'ItemDetailScreen · Revealed + Sheet',
            html: `${appBar({ title: 'Stripe Dashboard', subtitle: 'dashboard.stripe.com', trailing: `${iconBtn('edit')}${iconBtn('more')}` })}
            <div class="ad-pad" style="opacity:0.45;">
              <div class="ad-card" style="border-color:var(--color-success);">
                <div class="ad-mono" style="font-size:15px;color:var(--color-fg-emphasis);">k9!vQ2#pL8$mR4@wT7&amp;z</div>
                <div class="ad-meta" style="margin-top:6px;">Hides in 8s</div>
              </div>
            </div>
            <div class="ad-sheet-backdrop">
              <div class="ad-sheet">
                <div class="ad-grab"></div>
                <div class="ad-h2" style="margin-bottom:8px;">Stripe Dashboard</div>
                ${navRow({ icon: 'fill', title: 'Launch website', sub: 'dashboard.stripe.com' })}
                ${navRow({ icon: 'shield', title: 'Choose key', sub: '3 keys can open this item' })}
                ${navRow({ icon: 'folder', title: 'Move to folder', sub: 'Currently in Work' })}
                ${navRow({ icon: 'refresh', title: 'Rotate secret', sub: 'Re-encrypt to current keys' })}
                ${navRow({ icon: 'clock', title: 'History', sub: '7 saved revisions' })}
                <div class="ad-navrow" style="color:var(--color-danger-strong);border-bottom:none;">
                  ${ico('close', 18, 'var(--color-danger-strong)')}
                  <div class="ad-rowtitle" style="color:var(--color-danger-strong);">Delete item</div>
                </div>
              </div>
            </div>`,
        },
        {
            group: 'Vault, Search & Item Detail (411×891)',
            name: 'KindDetailScreen · Card & SSH',
            html: `${appBar({ title: 'Amex Corporate', subtitle: 'Card · Finance', trailing: `${iconBtn('edit')}${iconBtn('more')}` })}
            <div class="ad-pad">
              <div class="ad-creditcard">
                <div class="ad-row" style="justify-content:space-between;">
                  <span class="ad-eyebrow" style="color:var(--color-accent);">AMEX CORPORATE</span>
                  ${rageChip(2)}
                </div>
                <div class="ad-mono" style="font-size:18px;letter-spacing:0.16em;margin:20px 0 14px;color:var(--color-fg-emphasis);">•••• •••• •••• 4019</div>
                <div class="ad-row" style="justify-content:space-between;">
                  <div><div class="ad-meta">CARDHOLDER</div><div class="ad-rowtitle" style="font-size:13.5px;">Maya Voss</div></div>
                  <div><div class="ad-meta">EXPIRES</div><div class="ad-mono">09 / 2029</div></div>
                  <div><div class="ad-meta">CVV</div><div class="ad-mono">•••</div></div>
                </div>
              </div>
              <div style="margin-top:16px;">
                ${field('Protected number & CVV', `<div class="ad-row">${btn('Copy number', { sm: true, icon: 'copy' })}${btn('Reveal CVV', { variant: 'secondary', sm: true, icon: 'eye' })}</div>`)}
              </div>
              <div class="ad-card" style="margin-top:16px;">
                <div class="ad-eyebrow">SSH KEY PREVIEW · prod-ed25519</div>
                <div class="ad-mono" style="font-size:11.5px;margin-top:6px;word-break:break-all;">SHA256:k8vQ2pL9xN4mR7wT1zY6bF3cD5hJ0sA</div>
                <div class="ad-caption" style="margin-top:6px;">Public key readable · private key tap-gated</div>
              </div>
            </div>`,
        },
        {
            group: 'Vault, Search & Item Detail (411×891)',
            name: 'ItemHistoryScreen',
            html: `${appBar({ title: 'History', subtitle: 'Stripe Dashboard · 3 revisions' })}
            <div class="ad-pad">
              ${[
                ['Today, 09:14', '3 keys · StrongBox, Chrome, Paper backup', true],
                ['Nov 28, 18:40', '2 keys · Chrome, Paper backup', false],
                ['Nov 12, 11:02', '2 keys · Chrome, Paper backup', false],
              ].map(([when, who, latest]) => `<div class="ad-card" style="margin-bottom:10px;">
                <div class="ad-row" style="justify-content:space-between;">
                  <span class="ad-rowtitle">${when}</span>
                  ${latest ? '<span class="ad-pill">Latest</span>' : ''}
                </div>
                <div class="ad-caption" style="margin-top:4px;">${who}</div>
                <div class="ad-row" style="margin-top:10px;">
                  ${btn('Copy', { variant: 'secondary', sm: true, icon: 'copy' })}
                  ${btn('Reveal', { variant: 'ghost', sm: true, icon: 'eye' })}
                </div>
              </div>`).join('')}
            </div>`,
        },

        // 3. Create & Edit Items
        {
            group: 'Create & Edit Items (411×891)',
            name: 'AddItemTypePickerScreen',
            html: `${appBar({ title: 'New item' })}
            <div class="ad-pad">
              ${navRow({ icon: 'lock', title: 'Login', sub: 'Username, password, optional TOTP.' })}
              ${navRow({ icon: 'card', title: 'Card', sub: 'Number & CVV protected.' })}
              ${navRow({ icon: 'note', title: 'Note', sub: 'Encrypted note.' })}
              ${navRow({ icon: 'person', title: 'Identity', sub: 'Personal info & ID numbers.' })}
              ${navRow({ icon: 'terminal', title: 'SSH key', sub: 'Private key protected, public key readable.' })}
            </div>`,
        },
        {
            group: 'Create & Edit Items (411×891)',
            name: 'AddItemScreen · New Login',
            html: `${appBar({ title: 'New login', trailing: btn('Save', { sm: true }) })}
            <div class="ad-pad">
              <div class="ad-protect-row">
                <div class="ad-opt-ico">${ico('link', 18, 'var(--color-accent)')}</div>
                <div class="ad-vrow-main">
                  <div class="ad-rowtitle">Protect with RageDroid</div>
                  <div class="ad-caption">Each reveal will require a physical tap.</div>
                </div>
                <div class="ad-switch ad-switch-on"><div class="ad-knob"></div></div>
              </div>
              <div class="ad-chips" style="margin:10px 0 16px;">
                <span class="ad-chip ad-chip-on">This phone</span>
                <span class="ad-chip">Chrome</span>
                <span class="ad-chip">Paper backup</span>
              </div>
              ${field('Name', input('Linear Workspace'))}
              ${field('Site', input('linear.app', { mono: true }))}
              ${field('Username', input('maya@feldspar.fm'))}
              ${field('Password', `<div class="ad-row" style="gap:8px;"><div style="flex:1;">${input('Tr7!kP9#mQ2$vL4@wX8z', { mono: true })}</div>${btn('Gen', { variant: 'secondary', sm: true, icon: 'refresh' })}</div>`)}
              ${field('Notes', input('', { placeholder: 'Optional notes', lines: 3 }))}
            </div>`,
        },
        {
            group: 'Create & Edit Items (411×891)',
            name: 'EditItemScreen',
            html: `${appBar({ title: 'Edit', subtitle: 'Stripe Dashboard', trailing: btn('Save', { sm: true }) })}
            <div class="ad-pad">
              ${field('Name', input('Stripe Dashboard'))}
              ${field('Username', input('maya@feldspar.fm'))}
              ${field('New password', `<div class="ad-row" style="gap:8px;"><div style="flex:1;">${input('', { placeholder: 'type or generate…' })}</div>${btn('Gen', { variant: 'secondary', sm: true, icon: 'refresh' })}</div>`, 'Blank keeps current.')}
              ${field('New TOTP seed (protected)', input('', { placeholder: 'JBSWY3DPEHPK3PXP', mono: true }))}
              <div class="ad-checkrow"><div class="ad-checkbox ad-checkbox-on">${ico('check', 13, 'var(--color-background)')}</div><span class="ad-caption" style="color:var(--color-fg-primary);">Protect the TOTP seed</span></div>
              ${field('Notes', input('Production billing console', { lines: 3 }))}
              <div class="ad-checkrow"><div class="ad-checkbox"></div><span class="ad-caption" style="color:var(--color-fg-primary);">Protect the notes</span></div>
            </div>`,
        },

        // 4. Keys, Pairing & Paper Recovery
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'RecipientsScreen',
            html: `${appBar({ title: 'Keys', subtitle: '4 keys · all synced', trailing: iconBtn('plus') })}
            <div class="ad-pad">
              <div class="ad-eyebrow" style="margin-bottom:8px;">ENROLLED ON THIS ACCOUNT</div>
              ${[
                ['fingerprint', 'This phone · StrongBox', 'ML-KEM-1024 · here', '5/5'],
                ['shield', 'Chrome Passkey (PRF)', 'WebAuthn PRF · remote', '5/5'],
                ['nfc', 'YubiKey 5C NFC', 'PIV P-256 · slot 9a', '4/5'],
                ['note', 'Paper backup (24 words)', 'ML-KEM-1024 · offline', '5/5'],
              ].map(([ic, title, sub, cov]) => navRow({ icon: ic, title, sub, badge: cov })).join('')}
            </div>`,
        },
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'RecipientDetailScreen',
            html: `${appBar({ title: 'YubiKey 5C NFC', subtitle: 'YubiKey · PIV' })}
            <div class="ad-pad">
              <div class="ad-card" style="margin-bottom:16px;">
                <div class="ad-eyebrow">COVERAGE</div>
                <div class="ad-row" style="align-items:baseline;gap:6px;margin-top:6px;">
                  <span class="ad-h1">4</span><span class="ad-caption">of 5 protected items</span>
                </div>
              </div>
              <div class="ad-card" style="margin-bottom:16px;">
                <div class="ad-srow"><span>Kind</span><span class="ad-mono">piv-p256</span></div>
                <div class="ad-srow"><span>Slot</span><span class="ad-mono">PIV 9a · Touch ALWAYS</span></div>
                <div class="ad-srow"><span>Serial</span><span class="ad-mono">13371337</span></div>
                <div class="ad-srow"><span>Fingerprint</span><span class="ad-mono">ab:cd:ef:01:23:45</span></div>
              </div>
              ${btn('Remove key', { variant: 'danger', full: true })}
            </div>`,
        },
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'AddRecipientScreen',
            html: `${appBar({ title: 'Add key' })}
            <div class="ad-pad">
              <div class="ad-eyebrow" style="margin-bottom:8px;">RECOMMENDED</div>
              ${navRow({ icon: 'nfc', title: 'YubiKey · PIV (NFC / USB-C)', sub: 'Hardware-rooted protection.' })}
              ${navRow({ icon: 'note', title: '24-word paper backup', sub: 'Survives losing every device.' })}
              <div class="ad-eyebrow" style="margin:18px 0 8px;">OTHER OPTIONS</div>
              ${navRow({ icon: 'fingerprint', title: 'Passkey (Credential Manager)', sub: 'WebAuthn PRF authenticator.' })}
              ${navRow({ icon: 'qr', title: 'Import backup public key (QR)', sub: 'Write-only 3-frame rw-pub: scan.' })}
            </div>`,
        },
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'KeyApprovalScreen',
            html: `${appBar({ title: 'Review new key' })}
            <div class="ad-pad">
              ${banner('warning', 'warn', 'New key added to account', 'Compare the code on the other device before approving.')}
              <div class="ad-card" style="margin:16px 0;">
                <div class="ad-rowtitle">ThinkPad · rageterm</div>
                <div class="ad-caption" style="margin-top:2px;">Software (ML-KEM-1024 + X25519)</div>
                <div class="ad-sas-bridge" style="margin-top:14px;">
                  <span>This phone</span>
                  <span class="ad-sas">C31F · 99A2</span>
                  <span>ThinkPad</span>
                </div>
              </div>
              <div class="ad-row" style="gap:10px;">
                <div style="flex:1;">${btn('Not mine', { variant: 'danger', full: true })}</div>
                <div style="flex:1;">${btn('Approve & sync', { full: true, icon: 'check' })}</div>
              </div>
            </div>`,
        },
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'PairDeviceScreen',
            html: `${appBar({ title: 'Pair device', subtitle: 'Bidirectional QR · SHA-512 SAS' })}
            <div class="ad-pad">
              <div class="ad-tabs">
                <div class="ad-tab ad-tab-on">Show my QR</div>
                <div class="ad-tab">Scan other device</div>
              </div>
              <div class="ad-center" style="padding:20px 0;">
                <div class="ad-qrbox">${pairQr}</div>
                <div class="ad-sas" style="margin-top:14px;">4F9A · 8C12</div>
                <div class="ad-caption" style="text-align:center;margin-top:8px;">Scan from browser extension or rageterm, then confirm the code matches.</div>
              </div>
              ${btn('Copy pairing URI', { variant: 'secondary', full: true, icon: 'copy' })}
            </div>`,
        },
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'PaperRecoveryWizardScreen',
            html: `${appBar({ title: 'Paper backup', subtitle: 'Step 1 of 2 · Write 24 words' })}
            <div class="ad-pad">
              ${banner('warning', 'warn', 'No screenshots · keep offline', 'These 24 words unlock every protected secret.')}
              <div class="ad-phrase-grid" style="margin:14px 0;">
                ${WORDS_24.map((w, i) => `<div class="ad-pword"><span class="ad-meta" style="width:16px;text-align:right;">${i + 1}</span><span class="ad-mono">${w}</span></div>`).join('')}
              </div>
              <div class="ad-card" style="align-items:center;margin-bottom:14px;">
                <div class="ad-eyebrow" style="margin-bottom:8px;">WRITE-ONLY PUBKEY QR · FRAME 1 / 3</div>
                <div class="ad-qrbox" style="padding:8px;">${pubQr}</div>
              </div>
              ${btn('I wrote them down', { full: true })}
            </div>`,
        },
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'RecoverFromPhraseScreen',
            html: `${appBar({ title: 'Import paper backup' })}
            <div class="ad-pad">
              <div class="ad-body" style="color:var(--color-fg-secondary);margin-bottom:16px;">Enter your 24 recovery words to re-wrap protected items to this phone’s key.</div>
              ${field('24-word recovery phrase', input('amber harbor velvet quartz meadow cipher…', { mono: true, lines: 5 }))}
              ${btn('Import & re-wrap items', { full: true })}
            </div>`,
        },
        {
            group: 'Keys, Pairing & Recovery (411×891)',
            name: 'BackfillWizardScreen & BulkProtectScreen',
            html: `${appBar({ title: 'Protect items', subtitle: '2 of 3 selected' })}
            <div class="ad-pad">
              ${banner('info', 'shield', 'Re-encrypt to current keys', 'Wraps selected items under This phone, Chrome, and Paper backup.')}
              <div style="margin:14px 0;">
                <div class="ad-checkrow"><div class="ad-checkbox ad-checkbox-on">${ico('check', 13, 'var(--color-background)')}</div><div class="ad-vrow-main"><div class="ad-rowtitle">Legacy Forum</div><div class="ad-caption">mvoss · forum.example.org</div></div></div>
                <div class="ad-checkrow"><div class="ad-checkbox ad-checkbox-on">${ico('check', 13, 'var(--color-background)')}</div><div class="ad-vrow-main"><div class="ad-rowtitle">Router Admin</div><div class="ad-caption">admin · 192.168.1.1</div></div></div>
                <div class="ad-checkrow"><div class="ad-checkbox"></div><div class="ad-vrow-main"><div class="ad-rowtitle">Library Card</div><div class="ad-caption">Note</div></div></div>
              </div>
              ${btn('Protect 2 items', { full: true })}
            </div>`,
        },

        // 5. Settings, Folders, Account, Audit & Errors
        {
            group: 'Settings, Folders, Account & Audit (411×891)',
            name: 'SettingsScreen',
            html: `${appBar({ title: 'Settings', large: true })}
            <div class="ad-pad">
              <div class="ad-eyebrow" style="margin-bottom:6px;">IDENTITIES</div>
              ${navRow({ icon: 'qr', title: 'Pair device', sub: 'Scan or show pairing QR' })}
              ${navRow({ icon: 'shield', title: 'Manage keys', sub: '4 keys enrolled · all synced' })}
              ${navRow({ icon: 'note', title: 'New paper backup', sub: 'Generate 24-word recovery phrase' })}
              <div class="ad-eyebrow" style="margin:18px 0 6px;">VAULT</div>
              ${navRow({ icon: 'folder', title: 'Folders', sub: '3 folders' })}
              ${navRow({ icon: 'lock', title: 'Protect unprotected items', sub: '1 password-only item' })}
              ${navRow({ icon: 'clock', title: 'Activity', sub: 'Device-only audit log' })}
              ${navRow({ icon: 'person', title: 'Account', sub: 'maya@feldspar.fm · Argon2id' })}
            </div>`,
        },
        {
            group: 'Settings, Folders, Account & Audit (411×891)',
            name: 'AccountScreen',
            html: `${appBar({ title: 'Account' })}
            <div class="ad-pad">
              <div class="ad-card" style="margin-bottom:14px;">
                <div class="ad-eyebrow">IDENTITY</div>
                <div class="ad-srow"><span>Email</span><span class="ad-mono">maya@feldspar.fm</span></div>
                <div class="ad-srow"><span>Server</span><span class="ad-mono">vault.feldspar.fm</span></div>
                <div class="ad-srow"><span>KDF</span><span class="ad-mono">Argon2id · 64 MB · t=3</span></div>
                <div class="ad-srow"><span>Device</span><span class="ad-mono">Pixel 10 Pro</span></div>
              </div>
              ${btn('Sync now', { full: true, icon: 'refresh' })}
              <div style="margin-top:10px;">${btn('Sign out', { variant: 'danger', full: true })}</div>
            </div>`,
        },
        {
            group: 'Settings, Folders, Account & Audit (411×891)',
            name: 'FoldersScreen',
            html: `${appBar({ title: 'Folders', trailing: iconBtn('plus') })}
            <div class="ad-pad">
              ${[
                ['Work', '2 items', fpColors[0]],
                ['Finance', '2 items', fpColors[1]],
                ['Infra', '1 item', fpColors[2]],
              ].map(([name, count, col]) => `<div class="ad-navrow">
                <div class="ad-fbadge" style="background:${col};">${ico('folder', 18, 'var(--color-on-filled)')}</div>
                <div class="ad-vrow-main"><div class="ad-rowtitle">${name}</div><div class="ad-caption">${count}</div></div>
                ${ico('chev', 16, 'var(--color-fg-secondary)')}
              </div>`).join('')}
            </div>`,
        },
        {
            group: 'Settings, Folders, Account & Audit (411×891)',
            name: 'FolderEditScreen',
            html: `${appBar({ title: 'Edit folder', trailing: btn('Save', { sm: true }) })}
            <div class="ad-pad">
              <div class="ad-center" style="padding:18px 0 24px;">
                <div style="width:80px;height:80px;border-radius:18px;background:${fpColors[0]};display:flex;align-items:center;justify-content:center;box-shadow:0 8px 20px rgba(0,0,0,0.18);">
                  ${ico('folder', 36, 'var(--color-on-filled)')}
                </div>
              </div>
              ${field('Name', input('Infrastructure'))}
              ${field('Colour', `<div class="ad-swatches">${fpColors.map((c, i) => `<div class="ad-swatch${i === 0 ? ' ad-swatch-on' : ''}" style="background:${c};"></div>`).join('')}</div>`)}
            </div>`,
        },
        {
            group: 'Settings, Folders, Account & Audit (411×891)',
            name: 'AuditLogScreen',
            html: `${appBar({ title: 'Activity', subtitle: 'This device', trailing: iconBtn('more') })}
            <div class="ad-pad">
              <div class="ad-chips" style="margin-bottom:14px;">
                <span class="ad-chip ad-chip-on">All</span>
                <span class="ad-chip">Unlocks</span>
                <span class="ad-chip">Failures</span>
                <span class="ad-chip">Keys</span>
              </div>
              ${[
                ['Autofill · Stripe Dashboard', 'dashboard.stripe.com · StrongBox', '2m', true],
                ['Copy · GitHub', 'password · cleared', '30m', true],
                ['Pair · Chrome Linux', 'SAS 4F9A · 8C12 approved', '1d', true],
                ['Tap cancelled · Amex', 'User dismissed prompt', '2d', false],
              ].map(([t, s, age, ok]) => `<div class="ad-srow" style="padding:12px 0;align-items:flex-start;">
                <div class="ad-dot" style="background:var(--color-${ok ? 'success' : 'danger-strong'});margin-top:5px;"></div>
                <div class="ad-vrow-main"><div class="ad-rowtitle" style="font-size:14px;">${t}</div><div class="ad-caption">${s}</div></div>
                <span class="ad-meta">${age}</span>
              </div>`).join('')}
            </div>`,
        },

        // 6. System Surfaces & Error States
        {
            group: 'System Surfaces & Error States (411×891)',
            name: 'TapFailureScreen',
            html: `${appBar({ title: 'Reveal' })}
            <div class="ad-center">
              <div class="ad-circle-err">${ico('warn', 32, 'var(--color-on-filled)')}</div>
              <div class="ad-h1" style="text-align:center;">Key not on item</div>
              <div class="ad-body" style="text-align:center;color:var(--color-fg-secondary);">The key you tapped is registered on this account, but wasn’t included on this item.</div>
              <div style="width:100%;margin-top:16px;display:flex;flex-direction:column;gap:10px;">
                ${btn('Try again', { full: true })}
                ${btn('Try another key', { variant: 'secondary', full: true })}
              </div>
            </div>`,
        },
        {
            group: 'System Surfaces & Error States (411×891)',
            name: 'TokenExpiredScreen',
            html: `${appBar({ title: 'Close' })}
            <div class="ad-center">
              <div class="ad-circle-warn">${ico('clock', 32, 'var(--color-on-warning)')}</div>
              <div class="ad-h1" style="text-align:center;">Session expired.</div>
              <div class="ad-body" style="text-align:center;color:var(--color-fg-secondary);">Sign in again to sync changes. Your local hardware keys and offline vault remain intact.</div>
              <div style="width:100%;margin-top:16px;display:flex;flex-direction:column;gap:10px;">
                ${btn('Sign in again', { full: true })}
                ${btn('Work offline', { variant: 'secondary', full: true })}
              </div>
            </div>`,
        },
        {
            group: 'System Surfaces & Error States (411×891)',
            name: 'SystemAutofillPickerScreen',
            html: `<div class="ad-pad" style="opacity:0.35;">
              <div class="ad-meta">https://dashboard.stripe.com/sign_in</div>
              <div class="ad-h2" style="margin:12px 0;">Sign in</div>
              ${field('Email', input('maya@feldspar.fm'))}
              ${field('Password', input(''))}
            </div>
            <div class="ad-sheet-backdrop">
              <div class="ad-sheet">
                <div class="ad-grab"></div>
                <div class="ad-row" style="justify-content:space-between;margin-bottom:10px;">
                  <div>
                    <div class="ad-h2">RageDroid</div>
                    <div class="ad-caption">autofill · dashboard.stripe.com</div>
                  </div>
                  ${rageChip()}
                </div>
                <div class="ad-card" style="margin-bottom:10px;">
                  <div class="ad-row" style="justify-content:space-between;">
                    <div>
                      <div class="ad-rowtitle">Stripe Dashboard</div>
                      <div class="ad-caption">maya@feldspar.fm</div>
                    </div>
                    ${btn('Fill', { sm: true, icon: 'fingerprint' })}
                  </div>
                </div>
                <div class="ad-caption" style="text-align:center;">Biometric tap required before credentials leave RageDroid.</div>
              </div>
            </div>`,
        },
        {
            group: 'System Surfaces & Error States (411×891)',
            name: 'CustomImeScreen (Secure Keyboard)',
            html: `<div class="ad-pad" style="flex:1;">
              <div class="ad-eyebrow">PREVIEW MODE</div>
              <div class="ad-h2" style="margin:6px 0 14px;">Target app login form</div>
              ${field('Email', input('maya@feldspar.fm'))}
              ${field('Password', input('••••••••'))}
            </div>
            <div class="ad-ime">
              <div class="ad-ime-bar">
                <span class="ad-rowtitle" style="font-size:13px;">RageDroid Keyboard</span>
                ${rageChip()}
              </div>
              <div class="ad-ime-strip">
                <div class="ad-ime-chip">${ico('fingerprint', 14, 'var(--color-accent)')}<span>Stripe · Password</span></div>
                <div class="ad-ime-chip">${ico('clock', 14, 'var(--color-accent)')}<span>482 917</span></div>
              </div>
              <div class="ad-ime-rows">
                ${['Q W E R T Y U I O P', 'A S D F G H J K L', 'Z X C V B N M ⌫'].map(r =>
                    `<div class="ad-ime-row">${r.split(' ').map(k => `<div class="ad-key">${k}</div>`).join('')}</div>`
                ).join('')}
                <div class="ad-ime-row">
                  <div class="ad-key" style="flex:1.4;">123</div>
                  <div class="ad-key" style="flex:4;">space</div>
                  <div class="ad-key" style="flex:1.6;background:var(--color-accent);color:var(--color-background);">↵</div>
                </div>
              </div>
            </div>`,
        },
    ];

    const groups = new Map();
    for (const s of SCREENS) {
        if (!groups.has(s.group)) groups.set(s.group, []);
        groups.get(s.group).push(s);
    }

    const sectionsHtml = [];
    for (const [groupName, items] of groups) {
        const pairs = items.map(it => `<div class="figma-pair">${['light', 'dark'].map(theme =>
            artboard(`ragedroid / ${it.name} · ${theme === 'light' ? 'Light' : 'Dark'}`, 411, 891, theme, `<div class="ad-screen">${statusBar()}${it.html}</div>`, 'ad-root')
        ).join('\n')}</div>`).join('\n');
        sectionsHtml.push(section(groupName, pairs));
    }

    const extraCss = `
${tokens.embeddedCss}
[data-theme="light"] { --color-on-filled: #FAF6EE; --color-on-warning: #1A140A; }
[data-theme="dark"]  { --color-on-filled: #FAF6EE; --color-on-warning: #1A140A; }
.ad-root, .ad-root * { box-sizing: border-box; }
.ad-root {
  background: var(--color-background);
  color: var(--color-fg-primary);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 20px;
}
.ad-screen {
  position: relative;
  width: 100%;
  height: 100%;
  display: flex;
  flex-direction: column;
  background: var(--color-background);
  overflow: hidden;
}
.ad-status {
  height: 32px;
  padding: 0 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  font-weight: 600;
  color: var(--color-fg-primary);
  flex-shrink: 0;
}
.ad-status-r { display: flex; gap: 8px; font-variant-numeric: tabular-nums; }
.ad-appbar {
  min-height: 52px;
  padding: 10px 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--color-divider);
  flex-shrink: 0;
}
.ad-appbar-lg { min-height: 64px; padding: 14px 18px; align-items: flex-end; }
.ad-appbar-l { display: flex; align-items: center; gap: 6px; min-width: 0; flex: 1; }
.ad-appbar-titles { display: flex; flex-direction: column; min-width: 0; }
.ad-appbar-r { display: flex; align-items: center; gap: 4px; }
.ad-iconbtn {
  width: 40px; height: 40px; border-radius: 10px;
  display: flex; align-items: center; justify-content: center;
  color: var(--color-fg-primary);
}
.ad-h1 { font-family: var(--font-serif); font-weight: 700; font-size: 26px; line-height: 30px; letter-spacing: -0.01em; color: var(--color-fg-emphasis); }
.ad-h2 { font-family: var(--font-serif); font-weight: 700; font-size: 20px; line-height: 24px; color: var(--color-fg-emphasis); }
.ad-rowtitle { font-family: var(--font-serif); font-weight: 700; font-size: 15.5px; line-height: 19px; color: var(--color-fg-emphasis); }
.ad-body { font-family: var(--font-serif); font-size: 14.5px; line-height: 22px; color: var(--color-fg-primary); }
.ad-caption { font-family: var(--font-sans); font-size: 12px; line-height: 16px; color: var(--color-fg-secondary); }
.ad-meta { font-family: var(--font-sans); font-size: 11px; line-height: 14px; color: var(--color-fg-secondary); }
.ad-eyebrow { font-family: var(--font-sans); font-weight: 600; font-size: 11px; line-height: 14px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--color-fg-secondary); }
.ad-mono { font-family: var(--font-mono); font-size: 13px; line-height: 18px; letter-spacing: -0.01em; font-variant-numeric: tabular-nums; }
.ad-dim { color: var(--color-fg-secondary); }
.ad-pad { padding: 16px; display: flex; flex-direction: column; }
.ad-pad-x { padding: 12px 16px 0; display: flex; flex-direction: column; }
.ad-center { flex: 1; padding: 28px 24px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 12px; }
.ad-logo {
  width: 68px; height: 68px; border-radius: 18px;
  background: var(--color-tile); border: 1px solid var(--color-border);
  display: flex; align-items: center; justify-content: center;
}
.ad-circle-ok { width: 64px; height: 64px; border-radius: 32px; background: var(--color-success); display: flex; align-items: center; justify-content: center; }
.ad-circle-err { width: 64px; height: 64px; border-radius: 32px; background: var(--color-danger-strong); display: flex; align-items: center; justify-content: center; }
.ad-circle-warn { width: 64px; height: 64px; border-radius: 32px; background: var(--color-warning); display: flex; align-items: center; justify-content: center; }
.ad-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ad-btn {
  min-height: 48px; padding: 11px 18px; border-radius: 8px;
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  font-family: var(--font-sans); font-weight: 600; font-size: 14.5px; line-height: 16px;
  border: 1px solid transparent;
}
.ad-btn-sm { min-height: 40px; padding: 7px 12px; font-size: 13px; }
.ad-btn-full { width: 100%; display: flex; }
.ad-btn-primary { background: var(--color-accent); color: var(--color-background); border-color: var(--color-accent); }
.ad-btn-secondary { background: var(--color-surface-elevated); color: var(--color-fg-primary); border-color: var(--color-border); }
.ad-btn-ghost { background: transparent; color: var(--color-fg-primary); }
.ad-btn-danger { background: var(--color-danger); color: var(--color-background); border-color: var(--color-danger); }
.ad-field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 16px; }
.ad-input {
  width: 100%; background: var(--color-surface-sunken);
  border: 1px solid var(--color-border); border-radius: 8px;
  padding: 10px 12px; color: var(--color-fg-primary);
  display: flex; align-items: center;
}
.ad-card {
  background: var(--color-surface-elevated);
  border: 1px solid var(--color-border);
  border-radius: 12px; padding: 14px;
  display: flex; flex-direction: column;
}
.ad-creditcard {
  background: var(--color-tile);
  border: 1px solid var(--color-border);
  border-radius: 14px; padding: 18px;
  display: flex; flex-direction: column;
}
.ad-readout {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  background: var(--color-surface-sunken); border: 1px solid var(--color-border);
  border-radius: 8px; padding: 6px 8px 6px 12px;
}
.ad-search {
  display: flex; align-items: center; gap: 10px;
  background: var(--color-surface-sunken); border: 1px solid var(--color-border);
  border-radius: 10px; padding: 10px 12px; color: var(--color-fg-secondary);
}
.ad-chips { display: flex; gap: 8px; margin-top: 10px; flex-wrap: wrap; }
.ad-chip {
  padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 500;
  background: var(--color-surface-elevated); border: 1px solid var(--color-border);
  color: var(--color-fg-primary);
}
.ad-chip-on { background: var(--color-fg-emphasis); color: var(--color-background); border-color: var(--color-fg-emphasis); }
.ad-ragechip {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 2px 7px 2px 6px; border-radius: 999px;
  background: var(--color-tile); color: var(--color-accent);
  font-size: 10.5px; font-weight: 600; letter-spacing: 0.04em;
}
.ad-pill {
  padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600;
  background: var(--color-tile); color: var(--color-accent); border: 1px solid var(--color-border);
}
.ad-vrow {
  display: flex; align-items: center; gap: 12px;
  padding: 12px 16px; border-bottom: 1px solid var(--color-divider);
}
.ad-avatar {
  width: 36px; height: 36px; border-radius: 8px; flex-shrink: 0;
  display: flex; align-items: center; justify-content: center;
  background: var(--color-surface-elevated); border: 1px solid var(--color-border);
  font-family: var(--font-serif); font-weight: 700; font-size: 13px; color: var(--color-fg-secondary);
}
.ad-avatar-rage { background: var(--color-tile); color: var(--color-accent); }
.ad-vrow-main { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
.ad-vrow-top { display: flex; align-items: center; gap: 6px; }
.ad-vrow-right { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }
.ad-navrow {
  display: flex; align-items: center; gap: 12px;
  padding: 13px 0; border-bottom: 1px solid var(--color-divider);
}
.ad-navrow-ico, .ad-opt-ico {
  width: 36px; height: 36px; border-radius: 8px; flex-shrink: 0;
  background: var(--color-surface-elevated); border: 1px solid var(--color-border);
  display: flex; align-items: center; justify-content: center;
}
.ad-fbadge {
  width: 36px; height: 36px; border-radius: 10px; flex-shrink: 0;
  display: flex; align-items: center; justify-content: center;
}
.ad-optcard {
  display: flex; align-items: center; gap: 12px;
  padding: 14px; border-radius: 12px; margin-bottom: 10px;
  background: var(--color-surface-elevated); border: 1px solid var(--color-border);
}
.ad-optcard-rec { border-color: var(--color-accent); background: var(--color-tile); }
.ad-banner {
  display: flex; align-items: flex-start; gap: 10px;
  padding: 12px 14px; border-radius: 10px;
  background: var(--color-surface-sunken); border: 1px solid var(--color-border);
}
.ad-banner-warning { border-color: var(--color-warning); }
.ad-banner-info { border-color: var(--color-accent); }
.ad-link { font-size: 12.5px; font-weight: 600; color: var(--color-accent); }
.ad-srow {
  display: flex; justify-content: space-between; align-items: center; gap: 12px;
  padding: 9px 0; border-bottom: 1px solid var(--color-divider); font-size: 13px;
}
.ad-srow:last-child { border-bottom: none; }
.ad-fab {
  position: absolute; right: 20px; bottom: 24px;
  width: 56px; height: 56px; border-radius: 16px;
  background: var(--color-accent); box-shadow: var(--shadow-raised);
  display: flex; align-items: center; justify-content: center;
}
.ad-protect-row {
  display: flex; align-items: center; gap: 12px;
  padding: 12px 14px; border-radius: 10px;
  background: var(--color-tile); border: 1px solid var(--color-accent);
}
.ad-switch { width: 40px; height: 24px; border-radius: 12px; background: var(--color-border); padding: 2px; display: flex; }
.ad-switch-on { background: var(--color-accent); justify-content: flex-end; }
.ad-knob { width: 20px; height: 20px; border-radius: 10px; background: var(--color-on-filled); }
.ad-checkrow { display: flex; align-items: center; gap: 12px; min-height: 44px; }
.ad-checkbox {
  width: 20px; height: 20px; border-radius: 5px; flex-shrink: 0;
  border: 1.5px solid var(--color-border); display: flex; align-items: center; justify-content: center;
}
.ad-checkbox-on { background: var(--color-accent); border-color: var(--color-accent); }
.ad-tabs {
  display: grid; grid-template-columns: 1fr 1fr; gap: 4px; padding: 4px;
  border-radius: 10px; background: var(--color-surface-sunken); border: 1px solid var(--color-border);
}
.ad-tab { text-align: center; padding: 8px; border-radius: 7px; font-size: 13px; font-weight: 600; color: var(--color-fg-secondary); }
.ad-tab-on { background: var(--color-surface-elevated); color: var(--color-fg-emphasis); border: 1px solid var(--color-border); }
.ad-qrbox { padding: 12px; border-radius: 12px; background: #FFFFFF; border: 1px solid var(--color-border); line-height: 0; }
.ad-sas-bridge {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 10px 12px; border-radius: 10px; background: var(--color-surface-sunken); border: 1px solid var(--color-border);
  font-size: 12px; color: var(--color-fg-secondary);
}
.ad-sas {
  font-family: var(--font-mono); font-weight: 700; font-size: 14px; letter-spacing: 0.08em;
  padding: 4px 10px; border-radius: 6px;
  background: var(--color-surface-elevated); border: 1px solid var(--color-border);
  color: var(--color-fg-emphasis);
}
.ad-phrase-grid {
  display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px;
  padding: 12px; border-radius: 10px; background: var(--color-surface-sunken); border: 1px solid var(--color-border);
}
.ad-pword { display: flex; align-items: baseline; gap: 5px; }
.ad-swatches { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
.ad-swatch { height: 48px; border-radius: 12px; }
.ad-swatch-on { outline: 3px solid var(--color-fg-emphasis); outline-offset: 2px; }
.ad-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.ad-sheet-backdrop {
  position: absolute; inset: 0; background: var(--color-backdrop);
  display: flex; flex-direction: column; justify-content: flex-end;
}
.ad-sheet {
  background: var(--color-surface-elevated);
  border-top: 1px solid var(--color-border);
  border-top-left-radius: 20px; border-top-right-radius: 20px;
  padding: 12px 18px 24px; display: flex; flex-direction: column;
}
.ad-grab { width: 36px; height: 4px; border-radius: 2px; background: var(--color-border); margin: 0 auto 12px; }
.ad-ime {
  background: var(--color-surface-sunken);
  border-top: 1px solid var(--color-border);
  padding: 10px 8px 18px; display: flex; flex-direction: column; gap: 8px;
}
.ad-ime-bar { display: flex; align-items: center; justify-content: space-between; padding: 0 6px; }
.ad-ime-strip { display: flex; gap: 8px; padding: 0 6px; }
.ad-ime-chip {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 6px 10px; border-radius: 8px;
  background: var(--color-surface-elevated); border: 1px solid var(--color-accent);
  font-size: 12px; font-weight: 600; color: var(--color-fg-emphasis);
}
.ad-ime-rows { display: flex; flex-direction: column; gap: 6px; }
.ad-ime-row { display: flex; gap: 4px; }
.ad-key {
  flex: 1; height: 38px; border-radius: 6px;
  background: var(--color-surface-elevated); border: 1px solid var(--color-border);
  display: flex; align-items: center; justify-content: center;
  font-size: 13px; font-weight: 600; color: var(--color-fg-primary);
}
`;

    const editableDoc = wrapDocument({
        title: 'Ragewarden — Android App (Editable Auto-Layout)',
        subtitle: `${SCREENS.length} Android Compose screens × Light & Dark (${SCREENS.length * 2} editable HTML artboards at 411×891 dp). Token-linked Auto Layout mirror for Figma editing.`,
        styles: extraCss,
        bodyHtml: sectionsHtml.join('\n'),
    });
    writeFileSync(join(outDir, 'ragedroid-editable.html'), editableDoc);

    const shotsDir = join(outDir, 'shots/ragedroid');
    const roboGroups = new Map();
    let roboFound = 0;
    for (const [group, slug, name] of ROBORAZZI_SCREENS) {
        const lightFile = `${slug}-light.png`;
        const darkFile = `${slug}-dark.png`;
        if (!existsSync(join(shotsDir, lightFile)) || !existsSync(join(shotsDir, darkFile))) {
            throw new Error(`Missing Roborazzi snapshot for ${slug} in ${shotsDir}. Run FIGMA_EXPORT=1 gradle :app:recordRoborazziStandardDebug --tests ragewarden.ragedroid.FigmaBoardSnapshots first.`);
        }
        roboFound += 2;
        if (!roboGroups.has(group)) roboGroups.set(group, []);
        roboGroups.get(group).push({ slug, name, lightFile, darkFile });
    }

    const roboSections = [];
    for (const [groupName, items] of roboGroups) {
        const pairs = items.map(it => `<div class="figma-pair">${[
            ['light', 'Light', it.lightFile],
            ['dark', 'Dark', it.darkFile],
        ].map(([theme, label, file]) =>
            artboard(
                `ragedroid / ${it.name} · ${label}`,
                411,
                891,
                theme,
                `<img class="ad-shot" src="shots/ragedroid/${escapeHtml(file)}" alt="${escapeHtml(it.name)} (${label})" width="411" height="891"/>`,
                'ad-shot-frame',
            ),
        ).join('\n')}</div>`).join('\n');
        roboSections.push(section(groupName, pairs));
    }

    const roboCss = `
${tokens.embeddedCss}
.ad-shot-frame { background: var(--color-background); }
.ad-shot { display: block; width: 411px; height: 891px; object-fit: cover; }
`;
    const roboDoc = wrapDocument({
        title: 'Ragewarden — Android App (Real Jetpack Compose)',
        subtitle: `${ROBORAZZI_SCREENS.length} real Jetpack Compose screens × Light & Dark (${roboFound} pixel-exact artboards at 411×891 dp @ 2× Retina), rendered directly by Robolectric + Compose via Roborazzi.`,
        styles: roboCss,
        bodyHtml: roboSections.join('\n'),
    });
    writeFileSync(join(outDir, 'ragedroid.html'), roboDoc);

    return { count: roboFound, editableCount: SCREENS.length * 2 };
}
