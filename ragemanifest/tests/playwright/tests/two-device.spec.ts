import { test, expect, attachAuthenticator, fillOnboarding, finishWizardWithPaper, waitForBootstrap, type Vault } from './fixtures';
import type { Page } from '@playwright/test';
import { readFileSync, watch } from 'node:fs';
import { dirname } from 'node:path';

const email = process.env.TWO_DEVICE_EMAIL ?? '';
const password = process.env.TWO_DEVICE_PASSWORD ?? '';
test.skip(!email || !password, 'run by tests/journey/two-device.sh');

const BROWSER_ITEM = 'Router admin';
const BROWSER_SECRET = 'router-admin-hunter2';
const PHONE_ITEM = 'Home Wi-Fi';
const PHONE_SECRET = 'correct-horse-wifi-2026';
const UNKNOWN_KEY = 'Unknown laptop';
const WORK_KEY = 'Work laptop';

const say = (s: string) => console.log(`[browser] ${s}`);

const phoneEvents = process.env.TWO_DEVICE_PHONE_EVENTS ?? '';
const announce = (name: string) => console.log(`[event] ${name}`);

function awaitPhone(name: string, timeout = 600_000): Promise<void> {
  say(`waiting for the phone: ${name}`);
  const done = () => { try { return readFileSync(phoneEvents, 'utf8').split('\n').includes(name); } catch { return false; } };
  return new Promise((resolve, reject) => {
    const watcher = watch(dirname(phoneEvents), () => { if (done()) finish(); });
    const timer = setTimeout(() => { watcher.close(); reject(new Error(`the phone never announced '${name}'`)); }, timeout);
    const finish = () => { clearTimeout(timer); watcher.close(); resolve(); };
    if (done()) finish();
  });
}

async function reopen(page: Page) {
  await page.reload();
  await waitForBootstrap(page);
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
}

async function save(page: Page, name: string, secret: string) {
  await page.evaluate(([n, s]) => (window as unknown as Vault).RagewardenVault.setCipher(n, s), [name, secret] as const);
  await reopen(page);
}

async function publishKey(page: Page, name: string): Promise<string> {
  return page.evaluate(async (displayName) => {
    const mod = await (await import('/glue/crypto.js')).init();
    const session = (window as unknown as { __ragewardenSession: unknown }).__ragewardenSession;
    const key = mod.wasm_software_keygen();
    const id = crypto.randomUUID();
    await mod.wasm_publish_recipient_to_registry(session, {
      id, kind: 'Software', displayName, deviceLabel: 'not this browser',
      createdAt: Date.now(), defaultEncrypt: true, recoveryArmoredPubkey: key.armored_pubkey,
    });
    return id;
  }, name);
}

const registry = (page: Page) => page.evaluate(async () => {
  const mod = await (await import('/glue/crypto.js')).init();
  const session = (window as unknown as { __ragewardenSession: unknown }).__ragewardenSession;
  const reg = await mod.wasm_fetch_registry(session);
  return { entries: (reg.entries ?? []).map((e: { id: string }) => e.id) as string[], revoked: (reg.revoked ?? []).map((e: { id: string }) => e.id) as string[] };
});

const banner = (page: Page, name: string) => page.locator('.pending-key', { hasText: name });

test('the browser and the phone answer each other on one account', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(1_200_000);
  const page = context.pages()[0] ?? await context.newPage();
  await attachAuthenticator(page);
  await page.goto(popupUrl);

  say('creating the account: a passkey and a paper phrase');
  await fillOnboarding(page, { server: vaultwardenUrl, email, password, mode: 'register', dismissProtectionWizard: false });
  await expect(page.locator('.ragewarden-onb-card h1')).toHaveText('Enroll passkey', { timeout: 30_000 });
  await page.click('.ragewarden-onb-primary');
  await finishWizardWithPaper(page);
  await waitForBootstrap(page);
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });

  announce('account-ready');

  say(`saving "${BROWSER_ITEM}" -- watch it arrive on the phone`);
  await save(page, BROWSER_ITEM, BROWSER_SECRET);
  announce('router-saved');

  await awaitPhone('wifi-saved');
  await reopen(page);
  await expect(page.locator('.vrow', { hasText: PHONE_ITEM }), 'the phone saved it; one reload shows it').toHaveCount(1);
  say(`opening the phone's item with this browser's passkey`);
  await page.locator('.vrow-name', { hasText: PHONE_ITEM }).click();
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await expect(page.locator('.secret-value:not(.totp-code)')).toHaveText(PHONE_SECRET, { timeout: 30_000 });
  await page.getByTitle('Back').click();

  say(`a key nobody here made is added to the account: "${UNKNOWN_KEY}"`);
  const unknown = await publishKey(page, UNKNOWN_KEY);
  await reopen(page);
  await expect(banner(page, UNKNOWN_KEY)).toBeVisible();
  announce('unknown-key-published');
  await awaitPhone('unknown-rejected');
  await reopen(page);
  expect((await registry(page)).revoked, 'the phone answered Not mine: revoked for the account').toContain(unknown);
  await expect(banner(page, UNKNOWN_KEY), 'revoked on the phone, gone here too').toHaveCount(0);
  say('the phone revoked it: gone here too, and never encrypted to');

  say(`a second key: "${WORK_KEY}"`);
  const work = await publishKey(page, WORK_KEY);
  await reopen(page);
  await expect(banner(page, WORK_KEY)).toBeVisible();
  announce('work-key-published');
  await awaitPhone('work-approved');
  await reopen(page);
  await expect(banner(page, WORK_KEY), 'approving on the phone trusts it on the phone only').toBeVisible();
  say('approved on the phone, still pending here: trust is per device. Approving here too.');
  await banner(page, WORK_KEY).getByRole('button', { name: 'Pair & Sync' }).click();
  await page.getByRole('dialog', { name: 'Pair device' }).getByRole('button', { name: 'Pair & Sync' }).click();
  await expect(banner(page, WORK_KEY)).toHaveCount(0);
  expect((await registry(page)).entries).toContain(work);
  say('done');
  announce('done');
});
