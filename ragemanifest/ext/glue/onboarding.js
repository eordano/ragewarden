import { defaultRpId } from './passkey.js';
import { requestServerPermission } from './host-permission.js';
import { qrSvg } from './qr.js';
import { pickDistinct } from '../popup/random.js';

const STYLE = `
  .ragewarden-onb-root {
    position: fixed; inset: 0; z-index: 10000;
    background: var(--color-backdrop);
    color: var(--color-fg-primary);
    font-family: var(--font-sans);
    display: flex; align-items: center; justify-content: center;
    padding: 16px;
    box-sizing: border-box;
  }
  .ragewarden-onb-card {
    width: min(400px, 100%);
    max-height: calc(100dvh - 32px);
    overflow-y: auto;
    box-sizing: border-box;
    background: var(--color-surface-elevated);
    border: 1px solid var(--color-border);
    border-radius: 14px;
    padding: 24px 20px 20px;
    box-shadow: 0 18px 44px rgba(0, 0, 0, 0.28);
  }
  .ragewarden-onb-card h1, .ragewarden-onb-card h2 {
    font-family: var(--font-serif);
    font-size: 21px; line-height: 1.25; margin: 0 0 8px; font-weight: 700; color: var(--color-fg-emphasis);
  }
  .ragewarden-onb-card h2 { font-size: 17px; margin-top: 16px; }
  .ragewarden-onb-sub {
    font-size: 13px; color: var(--color-fg-secondary); margin-bottom: 16px; line-height: 1.45;
  }
  .ragewarden-onb-dots {
    display: flex; gap: 6px; margin-bottom: 14px;
  }
  .ragewarden-onb-dot {
    width: 24px; height: 3px; border-radius: 2px; background: var(--color-border);
  }
  .ragewarden-onb-dot.on { background: var(--color-accent); }
  .ragewarden-onb-field {
    display: block; margin-bottom: 14px;
  }
  .ragewarden-onb-field span {
    display: block; font-size: 12px; font-weight: 600;
    color: var(--color-fg-secondary); margin-bottom: 6px;
  }
  .ragewarden-onb-field input, .ragewarden-onb-field textarea {
    width: 100%; box-sizing: border-box;
    background: var(--color-surface-sunken); color: var(--color-fg-primary);
    border: 1px solid var(--color-border); border-radius: 8px;
    padding: 10px 12px; font-size: 14px;
    caret-color: var(--color-accent);
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }
  .ragewarden-onb-field input:focus, .ragewarden-onb-field textarea:focus {
    outline: 2px solid var(--color-accent); outline-offset: 1px; border-color: var(--color-accent);
  }
  .ragewarden-onb-row { display: flex; gap: 10px; margin-top: 16px; }
  .ragewarden-onb-btn {
    flex: 1; min-height: 40px; padding: 10px 14px; border-radius: 8px;
    border: 1px solid var(--color-border); cursor: pointer;
    font-family: inherit; font-size: 13px; font-weight: 600;
  }
  .ragewarden-onb-btn:focus-visible { outline: 2px solid var(--color-accent); outline-offset: 2px; }
  .ragewarden-onb-primary {
    background: var(--color-accent); color: var(--color-background); border-color: var(--color-accent);
  }
  .ragewarden-onb-primary:hover:not([disabled]) { background: var(--color-accent-hover); }
  .ragewarden-onb-primary[disabled] { opacity: 0.5; cursor: progress; }
  .ragewarden-onb-secondary { background: transparent; color: var(--color-fg-primary); }
  .ragewarden-onb-toggle {
    margin-top: 16px; text-align: center; font-size: 12.5px; color: var(--color-fg-secondary);
  }
  .ragewarden-onb-link {
    color: var(--color-accent); cursor: pointer; text-decoration: underline;
    background: none; border: 0; padding: 0; font: inherit; font-weight: 600;
  }
  .ragewarden-onb-phrase {
    columns: 3; column-gap: 12px;
    margin: 0 0 16px; padding: 12px 12px 12px 30px;
    background: var(--color-surface-sunken);
    border: 1px solid var(--color-border);
    border-radius: 10px;
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 12px; line-height: 1.75;
  }
  .ragewarden-onb-qr {
    display: flex; flex-direction: column; align-items: center; gap: 12px; margin: 12px 0;
  }
  .ragewarden-onb-qr-box {
    padding: 12px; background: #fff; border: 1px solid var(--color-border);
    border-radius: 12px; line-height: 0;
  }
  .ragewarden-onb-sas {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-weight: 700; font-size: 14px; letter-spacing: 0.06em;
    padding: 4px 12px; border-radius: 6px;
    background: var(--color-surface-sunken); border: 1px solid var(--color-border);
  }
  .ragewarden-onb-error {
    margin-top: 12px; padding: 10px 12px;
    background: var(--color-danger); color: var(--color-background);
    border-radius: 8px; font-size: 12.5px; line-height: 1.4; word-break: break-word;
  }
  .ragewarden-onb-error:empty { display: none; }
`;

function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
        if (k === 'class') node.className = v;
        else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
        else if (k === 'value') node.value = v;
        else node.setAttribute(k, v);
    }
    for (const c of children) {
        if (c == null) continue;
        node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return node;
}

const PICK_WORDS = 3;

function ensureStyle() {
    if (!document.getElementById('ragewarden-onboarding-style')) {
        const style = document.createElement('style');
        style.id = 'ragewarden-onboarding-style';
        style.textContent = STYLE;
        document.head.appendChild(style);
    }
}

function stepDots(active, total = 3) {
    return el('div', { class: 'ragewarden-onb-dots', 'aria-hidden': 'true' },
        Array.from({ length: total }, (_, i) =>
            el('span', { class: `ragewarden-onb-dot${i < active ? ' on' : ''}` })));
}

export function showProtectionWizard(args) {
    const {
        passkeyEnroll, savePasskeyRecipient, enrollBackupPasskey,
        generateRecovery, publishRecovery, importRecoveryPhrase, ownPairingPayload,
    } = args;
    const existingKeys = Array.isArray(args.existingKeys) ? args.existingKeys : [];
    const rescuing = existingKeys.length > 0 && (!!args.hasPhrase || typeof ownPairingPayload === 'function');
    const rpId = args.defaultRpId || defaultRpId();
    const label = args.defaultLabel || 'Primary passkey';
    const result = { enrolled: false, backup: false, recovery: false, protected: false };

    return new Promise((resolve) => {
        ensureStyle();
        const root = el('div', { class: 'ragewarden-onb-root' });
        const card = el('div', {
            class: 'ragewarden-onb-card', role: 'dialog', 'aria-modal': 'true',
            'aria-labelledby': 'ragewarden-onb-title',
        });
        root.appendChild(card);
        document.body.appendChild(root);

        const finish = () => {
            if (root.parentNode) root.parentNode.removeChild(root);
            result.protected = result.enrolled || result.recovery;
            resolve(result);
        };

        let step = 1;
        function screen(titleText, subText, ...rest) {
            while (card.firstChild) card.removeChild(card.firstChild);
            card.appendChild(stepDots(step, rescuing ? 2 : 3));
            card.appendChild(el('h1', { id: 'ragewarden-onb-title' }, [titleText]));
            if (subText) card.appendChild(el('div', { class: 'ragewarden-onb-sub' }, [subText]));
            const errorBox = el('div', { class: 'ragewarden-onb-error' });
            errorBox.style.display = 'none';
            card.appendChild(errorBox);
            for (const r of rest) if (r) card.appendChild(r);
            const first = card.querySelector('.ragewarden-onb-primary') || card.querySelector('button');
            if (first) first.focus();
            return (msg) => { errorBox.textContent = msg; errorBox.style.display = 'block'; };
        }

        function busy(buttons, on) { for (const b of buttons) b.disabled = on; }

        function passkeyStep() {
            step = 1;
            const create = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Create passkey']);
            const skip = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Skip']);
            const showError = screen(
                'Enroll passkey',
                existingKeys.length
                    ? 'Create a passkey here, then pair or import.'
                    : 'Require a hardware tap for each secret.',
                el('div', { class: 'ragewarden-onb-row' }, [create, skip]),
            );
            skip.addEventListener('click', unprotectedStep);
            create.addEventListener('click', async () => {
                busy([create, skip], true);
                const stage = (text) => { create.textContent = text; };
                try {
                    const recipient = await passkeyEnroll({ rpId, label, onStage: stage });
                    stage('Saving…');
                    await savePasskeyRecipient(recipient);
                    result.enrolled = true;
                    result.recipient = recipient;
                    if (rescuing) syncExistingStep();
                    else backupStep();
                } catch (err) {
                    showError((err && err.message) || String(err));
                    stage('Create passkey');
                    busy([create, skip], false);
                }
            });
        }

        function unprotectedStep() {
            const back = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Create passkey']);
            const go = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Continue unprotected']);
            screen('Master password only', 'No hardware tap until you enroll.',
                el('div', { class: 'ragewarden-onb-row' }, [back, go]));
            back.addEventListener('click', passkeyStep);
            go.addEventListener('click', finish);
        }

        function syncExistingStep() {
            step = 2;
            const qrHost = el('div', { class: 'ragewarden-onb-qr' });
            const pairBtn = typeof ownPairingPayload === 'function'
                ? el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Show pairing QR'])
                : null;
            const phraseBtn = args.hasPhrase && typeof importRecoveryPhrase === 'function'
                ? el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Import phrase'])
                : null;
            const done = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Done']);
            const showError = screen('Pair this browser', 'Scan from an existing device or import phrase.',
                qrHost,
                el('div', { class: 'ragewarden-onb-row' }, [pairBtn, phraseBtn, done].filter(Boolean)));

            if (pairBtn) {
                pairBtn.addEventListener('click', async () => {
                    pairBtn.disabled = true;
                    try {
                        const p = await ownPairingPayload();
                        while (qrHost.firstChild) qrHost.removeChild(qrHost.firstChild);
                        qrHost.appendChild(el('div', { class: 'ragewarden-onb-qr-box' }, [
                            qrSvg(p.uri, { size: 170, label: 'Pairing QR' }),
                        ]));
                        qrHost.appendChild(el('div', { class: 'ragewarden-onb-sas' }, [p.sas]));
                    } catch (err) {
                        showError((err && err.message) || String(err));
                    } finally {
                        pairBtn.disabled = false;
                    }
                });
            }
            if (phraseBtn) phraseBtn.addEventListener('click', rescueStep);
            done.addEventListener('click', finish);
        }

        function rescueStep() {
            step = 2;
            const phrase = el('textarea', {
                rows: '3', autocomplete: 'off', spellcheck: 'false',
                placeholder: '24 words', class: 'ragewarden-onb-textarea',
            });
            const go = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Import']);
            const skip = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Skip']);
            const showError = screen('Import recovery phrase', 'Re-encrypts items to this browser.',
                el('label', { class: 'ragewarden-onb-field' }, [el('span', {}, ['Recovery phrase']), phrase]),
                el('div', { class: 'ragewarden-onb-row' }, [go, skip]));
            phrase.focus();
            skip.addEventListener('click', finish);
            go.addEventListener('click', async () => {
                if (!phrase.value.trim()) { showError('Enter recovery phrase.'); return; }
                busy([go, skip], true);
                go.textContent = 'Importing…';
                try {
                    const r = await importRecoveryPhrase(phrase.value, ({ current, total }) => {
                        go.textContent = `${current + 1} / ${total}…`;
                    });
                    phrase.value = '';
                    result.recovery = true;
                    const done = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Continue']);
                    screen('Phrase imported', `${r.rewrapped} / ${r.total} items ready here.`,
                        el('div', { class: 'ragewarden-onb-row' }, [done]));
                    done.addEventListener('click', finish);
                } catch (err) {
                    phrase.value = '';
                    showError((err && err.message) || String(err));
                    go.textContent = 'Import';
                    busy([go, skip], false);
                }
            });
        }

        function backupStep() {
            step = 2;
            const add = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Add backup passkey']);
            const skip = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Use paper backup']);
            const showError = screen('Backup key', 'Add a second passkey or write 24 words.',
                el('div', { class: 'ragewarden-onb-row' }, [add, skip]));
            skip.addEventListener('click', () => recoveryStep(true));
            add.addEventListener('click', async () => {
                busy([add, skip], true);
                add.textContent = 'Touch passkey…';
                try {
                    await enrollBackupPasskey({ rpId, label: 'Backup passkey' });
                    result.backup = true;
                    recoveryStep(false);
                } catch (err) {
                    showError((err && err.message) || String(err));
                    add.textContent = 'Add backup passkey';
                    busy([add, skip], false);
                }
            });
        }

        async function recoveryStep(mandatory) {
            step = 3;
            if (!mandatory) {
                const write = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Create phrase']);
                const done = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Finish']);
                screen('Paper backup', 'Optional offline 24-word backup.',
                    el('div', { class: 'ragewarden-onb-row' }, [write, done]));
                write.addEventListener('click', () => phraseStep(false));
                done.addEventListener('click', finish);
                return;
            }
            phraseStep(true);
        }

        async function phraseStep(mandatory) {
            let gen;
            try {
                gen = await generateRecovery();
            } catch (err) {
                const retry = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Retry']);
                const showError = screen('Paper backup', 'Generation failed.',
                    el('div', { class: 'ragewarden-onb-row' }, [retry]));
                showError((err && err.message) || String(err));
                retry.addEventListener('click', () => phraseStep(mandatory));
                return;
            }
            const words = gen.phrase.trim().split(/\s+/);

            function showWords() {
                const grid = el('ol', { class: 'ragewarden-onb-phrase' },
                    words.map(w => el('li', {}, [el('span', { class: 'ragewarden-onb-word' }, [w])])));
                const written = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Saved on paper']);
                const back = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' },
                    [mandatory ? 'Back' : 'Skip']);
                screen('Write on paper', 'Never copy or screenshot.',
                    grid, el('div', { class: 'ragewarden-onb-row' }, [written, back]));
                back.addEventListener('click', mandatory ? backupStep : finish);
                written.addEventListener('click', showCheck);
            }

            function showCheck() {
                const idx = pickDistinct(words.length, Math.min(PICK_WORDS, words.length));
                const inputs = idx.map(() => el('input', { type: 'text', autocomplete: 'off', spellcheck: 'false' }));
                const fields = idx.map((i, n) => el('label', { class: 'ragewarden-onb-field' }, [
                    el('span', {}, [`Word ${i + 1}`]), inputs[n]]));
                const confirm = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Confirm']);
                const back = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Show words']);
                const showError = screen('Verify paper copy', 'Enter these three words.',
                    ...fields, el('div', { class: 'ragewarden-onb-row' }, [confirm, back]));
                inputs[0]?.focus();
                for (const inp of inputs) {
                    inp.addEventListener('keydown', e => { if (e.key === 'Enter') confirm.click(); });
                }
                back.addEventListener('click', showWords);
                confirm.addEventListener('click', async () => {
                    const wrong = idx.filter((i, n) => inputs[n].value.trim().toLowerCase() !== words[i].toLowerCase());
                    if (wrong.length > 0) {
                        showError(`Word ${wrong.map(i => i + 1).join(', ')} mismatch.`);
                        return;
                    }
                    busy([confirm, back], true);
                    try {
                        await publishRecovery(gen.armoredPubkey, 'Paper backup');
                        result.recovery = true;
                        finish();
                    } catch (err) {
                        showError((err && err.message) || String(err));
                        busy([confirm, back], false);
                    }
                });
            }

            showWords();
        }

        passkeyStep();
    });
}

export function showOnboarding({ wasmLogin, wasmRegister, defaultServerUrl = 'https://vault.bitwarden.com' }) {
    return new Promise((resolve, reject) => {
        ensureStyle();

        let mode = 'login';
        const root = el('div', { class: 'ragewarden-onb-root' });
        const card = el('div', { class: 'ragewarden-onb-card' });

        const title = el('h1', {}, ['Sign in']);
        const sub = el('div', { class: 'ragewarden-onb-sub' }, ['Connect your Bitwarden server.']);

        const serverInput = el('input', {
            type: 'url', value: defaultServerUrl, placeholder: 'https://vault.bitwarden.com',
        });
        const emailInput = el('input', { type: 'email', placeholder: 'you@example.com' });
        const passwordInput = el('input', { type: 'password', placeholder: 'Master password' });
        const nameInput = el('input', { type: 'text', placeholder: 'Display name' });
        const nameField = el('label', { class: 'ragewarden-onb-field' }, [
            el('span', {}, ['Name']),
            nameInput,
        ]);
        nameField.style.display = 'none';

        const errorBox = el('div', { class: 'ragewarden-onb-error' });
        errorBox.style.display = 'none';

        const submitBtn = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' });
        const cancelBtn = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Cancel']);

        for (const inp of [serverInput, emailInput, passwordInput, nameInput]) {
            inp.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && !submitBtn.disabled) {
                    e.preventDefault();
                    submitBtn.click();
                }
            });
        }
        const toggleLink = el('button', { type: 'button', class: 'ragewarden-onb-link' });
        const toggleRow = el('div', { class: 'ragewarden-onb-toggle' }, [
            el('span', {}, ['']),
            toggleLink,
        ]);

        function applyMode() {
            if (mode === 'login') {
                title.textContent = 'Sign in';
                submitBtn.textContent = 'Sign in';
                nameField.style.display = 'none';
                toggleRow.firstChild.textContent = 'New here? ';
                toggleLink.textContent = 'Create account';
            } else {
                title.textContent = 'Create account';
                submitBtn.textContent = 'Create account';
                nameField.style.display = 'block';
                toggleRow.firstChild.textContent = 'Have an account? ';
                toggleLink.textContent = 'Sign in';
            }
        }
        toggleLink.addEventListener('click', () => {
            mode = (mode === 'login') ? 'register' : 'login';
            errorBox.style.display = 'none';
            applyMode();
        });

        cancelBtn.addEventListener('click', () => {
            cleanup();
            reject(new Error('cancelled'));
        });

        submitBtn.addEventListener('click', async () => {
            const serverUrl = serverInput.value.trim();
            const email = emailInput.value.trim();
            const password = passwordInput.value;
            const name = nameInput.value.trim();
            if (!serverUrl || !email || !password) {
                showError('Fill all fields.');
                return;
            }
            const permission = requestServerPermission(serverUrl);
            errorBox.style.display = 'none';
            submitBtn.disabled = true;
            try {
                await permission;
                if (mode === 'register') {
                    await wasmRegister(serverUrl, email, name || email, password, 600000);
                }
                const device = 'ragemanifest@' + (navigator.userAgent.split(' ')[0] || 'browser');
                let session;
                try {
                    session = await wasmLogin(serverUrl, email, password, device);
                } catch (err) {
                    if (!err || err.code !== 'legacy_kdf_needs_consent') throw err;
                    if (!await confirmLegacyKdf(err.got, err.min)) {
                        throw new Error('KDF upgrade cancelled.');
                    }
                    session = await wasmLogin(serverUrl, email, password, device, { allowLegacyKdf: true });
                }
                cleanup();
                resolve(session);
            } catch (err) {
                showError((err && err.message) || String(err));
                submitBtn.disabled = false;
            }
        });

        function showError(msg) {
            errorBox.textContent = msg;
            errorBox.style.display = 'block';
        }

        function confirmLegacyKdf(got, min) {
            return new Promise((done) => {
                const box = el('div', {
                    class: 'ragewarden-onb-consent', role: 'alertdialog',
                    'aria-labelledby': 'ragewarden-kdf-title',
                }, [
                    el('h2', { id: 'ragewarden-kdf-title' }, ['Upgrade KDF?']),
                    el('div', { class: 'ragewarden-onb-sub' }, [
                        `PBKDF2 ${Number(got).toLocaleString('en')} → ${Number(min).toLocaleString('en')}.`,
                    ]),
                ]);
                const yes = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-primary' }, ['Upgrade']);
                const no = el('button', { class: 'ragewarden-onb-btn ragewarden-onb-secondary' }, ['Cancel']);
                box.appendChild(el('div', { class: 'ragewarden-onb-row' }, [yes, no]));
                card.appendChild(box);
                yes.focus();
                const finish = (v) => { box.remove(); done(v); };
                yes.addEventListener('click', () => finish(true));
                no.addEventListener('click', () => finish(false));
            });
        }

        card.appendChild(title);
        card.appendChild(sub);
        card.appendChild(el('label', { class: 'ragewarden-onb-field' }, [el('span', {}, ['Server']), serverInput]));
        card.appendChild(el('label', { class: 'ragewarden-onb-field' }, [el('span', {}, ['Email']), emailInput]));
        card.appendChild(el('label', { class: 'ragewarden-onb-field' }, [el('span', {}, ['Password']), passwordInput]));
        card.appendChild(nameField);
        card.appendChild(errorBox);
        card.appendChild(el('div', { class: 'ragewarden-onb-row' }, [submitBtn, cancelBtn]));
        card.appendChild(toggleRow);

        root.appendChild(card);
        document.body.appendChild(root);
        applyMode();

        function cleanup() {
            if (root.parentNode) root.parentNode.removeChild(root);
        }
    });
}
