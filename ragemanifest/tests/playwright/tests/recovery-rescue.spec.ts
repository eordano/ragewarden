import {
  test, expect, attachAuthenticator, fillOnboarding, finishWizardWithPaper, randomSuffix,
  waitForBootstrap, type Vault,
} from './fixtures';
import type { BrowserContext, Page } from '@playwright/test';

type W = { RagewardenVault: Record<string, (...a: unknown[]) => Promise<unknown>> & { items: () => { id: string; name: string }[] } };

async function firstAccount(context: BrowserContext, popupUrl: string, server: string) {
  const page = await context.newPage();
  await attachAuthenticator(page);
  await page.goto(popupUrl);
  const email = `rescue-${randomSuffix()}@ragewarden.test`;
  const password = `rescue-${randomSuffix()}-correct-horse`;
  await fillOnboarding(page, { server, email, password, mode: 'register', dismissProtectionWizard: false });
  await expect(page.locator('.ragewarden-onb-card h1')).toHaveText('Enroll passkey');
  await page.click('.ragewarden-onb-primary');
  const phrase = await finishWizardWithPaper(page);
  await waitForBootstrap(page);
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
  return { page, email, password, phrase };
}

async function loseLocalState(page: Page) {
  await page.evaluate(async () => {
    await (window as unknown as W).RagewardenVault.logout();
    await chrome.storage.local.remove(['ragewarden:passkey-recipient', 'ragewarden:software-identity']);
  });
}

async function signInAgain(page: Page, server: string, email: string, password: string) {
  await page.reload();
  await fillOnboarding(page, { server, email, password, mode: 'login', dismissProtectionWizard: false });
}

async function reveal(page: Page, name: string, value: string) {
  await page.locator('.vrow-name', { hasText: name }).click();
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await expect(page.locator('.secret-value:not(.totp-code)')).toHaveText(value, { timeout: 30_000 });
  await page.getByTitle('Back').click();
}

test('lost storage under the same extension id: sign-in restores the passkey records, no re-enrolment', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(150_000);
  const { page, email, password } = await firstAccount(context, popupUrl, vaultwardenUrl);
  const name = `kept-${randomSuffix()}`;
  await page.evaluate(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 'kept-secret'), name);
  await loseLocalState(page);
  await signInAgain(page, vaultwardenUrl, email, password);
  await waitForBootstrap(page);
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('Enroll passkey'), 'no wizard: the passkey came back from the registry').toHaveCount(0);
  await reveal(page, name, 'kept-secret');
  await page.close();
});

test('a new browser key: the wizard enrols a passkey, then the paper phrase brings every item over', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(180_000);
  const { page, email, password, phrase } = await firstAccount(context, popupUrl, vaultwardenUrl);
  const otherPhrase = await page.evaluate(async () => {
    const V = (window as unknown as { RagewardenVault: { generateRecovery?: () => Promise<{ phrase: string }> } }).RagewardenVault;
    return (await V.generateRecovery!()).phrase;
  });
  const names = [`old-a-${randomSuffix()}`, `old-b-${randomSuffix()}`];
  for (const n of names) await page.evaluate(([x]) => (window as unknown as Vault).RagewardenVault.setCipher(x, `${x}-secret`), [n]);
  await page.evaluate(async () => {
    const V = (window as unknown as W).RagewardenVault;
    const entries = await V.listRecipients() as { id: string; kind: string }[];
    for (const e of entries) if (e.kind === 'PasskeyPrf' || e.kind === 'Software') await V.removeRecipient(e.id);
  });
  await loseLocalState(page);
  await page.close();

  const fresh = await context.newPage();
  await attachAuthenticator(fresh);
  await fresh.goto(popupUrl);
  await fillOnboarding(fresh, { server: vaultwardenUrl, email, password, mode: 'login', dismissProtectionWizard: false });
  await expect(fresh.locator('.ragewarden-onb-card h1')).toHaveText('Enroll passkey', { timeout: 30_000 });
  await expect(fresh.locator('.ragewarden-onb-card')).toContainText('Create a passkey here, then pair or import.');
  await fresh.click('.ragewarden-onb-primary');
  await expect(fresh.locator('.ragewarden-onb-card h1')).toHaveText('Pair this browser', { timeout: 30_000 });
  await fresh.getByRole('button', { name: 'Import phrase' }).click();
  await expect(fresh.locator('.ragewarden-onb-card h1')).toHaveText('Import recovery phrase', { timeout: 30_000 });
  await fresh.locator('.ragewarden-onb-card textarea').fill(otherPhrase);
  await fresh.click('.ragewarden-onb-primary');
  await expect(fresh.locator('.ragewarden-onb-error'), 'a phrase that is not this account\'s is refused')
    .toContainText("not one of this account's recovery keys", { timeout: 60_000 });
  await fresh.locator('.ragewarden-onb-card textarea').fill(phrase);
  await fresh.click('.ragewarden-onb-primary');
  await expect(fresh.locator('.ragewarden-onb-card h1')).toHaveText('Phrase imported', { timeout: 60_000 });
  await expect(fresh.locator('.ragewarden-onb-card')).toContainText(`${names.length} / ${names.length} items ready here.`);
  await fresh.click('.ragewarden-onb-primary');
  await waitForBootstrap(fresh);
  await expect(fresh.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
  for (const n of names) await reveal(fresh, n, `${n}-secret`);
  await fresh.close();
});

test('unlock with a passkey or the master password', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(150_000);
  const { page, password } = await firstAccount(context, popupUrl, vaultwardenUrl);
  await page.evaluate(() => (window as unknown as W).RagewardenVault.lock());
  await page.reload();
  await expect(page.getByRole('button', { name: 'Unlock with passkey' })).toBeVisible({ timeout: 15_000 });
  await page.getByRole('button', { name: 'Unlock with passkey' }).click();
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });

  await page.evaluate(() => (window as unknown as W).RagewardenVault.lock());
  await page.reload();
  await page.locator('input[type=password]').fill(password);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
  await page.close();
});

test('importing a phrase that was removed from the account does not add it back', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(150_000);
  const { page, phrase } = await firstAccount(context, popupUrl, vaultwardenUrl);
  const name = `paper-only-${randomSuffix()}`;
  await page.evaluate(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 'paper-secret'), name);
  const recoveries = () => page.evaluate(async () =>
    ((await (window as unknown as W).RagewardenVault.listRecipients()) as { id: string; kind: string }[])
      .filter(e => e.kind === 'Recovery'));
  for (const e of await recoveries()) {
    await page.evaluate(id => (window as unknown as W).RagewardenVault.removeRecipient(id), e.id);
  }
  expect(await recoveries()).toHaveLength(0);
  await page.getByTitle('Settings').click();
  await page.getByText('Paper backup', { exact: true }).click();
  await page.getByRole('button', { name: 'Import recovery phrase' }).click();
  await page.locator('textarea').fill(phrase);
  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await expect(page.getByText('Failed', { exact: true })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText(/Recovery key revoked/)).toBeVisible();
  await expect(page.locator('textarea'), 'the phrase is cleared after a failure too').toHaveValue('');
  expect(await recoveries(), 'the revoked phrase stays off the account').toHaveLength(0);
  await page.close();
});

test('an item no key here can open says so before any tap', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(150_000);
  const { page, email, password } = await firstAccount(context, popupUrl, vaultwardenUrl);
  const name = `elsewhere-${randomSuffix()}`;
  await page.evaluate(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 'elsewhere-secret'), name);
  await page.evaluate(async () => {
    const V = (window as unknown as W).RagewardenVault;
    const entries = await V.listRecipients() as { id: string; kind: string }[];
    for (const e of entries) if (e.kind === 'PasskeyPrf' || e.kind === 'Software') await V.removeRecipient(e.id);
  });
  await loseLocalState(page);
  await signInAgain(page, vaultwardenUrl, email, password);
  await expect(page.locator('.ragewarden-onb-card h1')).toHaveText('Enroll passkey', { timeout: 30_000 });
  await page.click('.ragewarden-onb-secondary');
  await page.click('.ragewarden-onb-secondary');
  await waitForBootstrap(page);
  await expect(page.locator('.vrow', { hasText: name }).locator('[title="Locked on another device"]')).toBeVisible({ timeout: 30_000 });
  await page.locator('.vrow-name', { hasText: name }).click();
  await expect(page.getByText('On another device')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Reveal', exact: true })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Pair', exact: true })).toBeVisible();
  await page.close();
});
