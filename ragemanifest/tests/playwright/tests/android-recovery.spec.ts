import { test, expect, attachAuthenticator, fillOnboarding, waitForBootstrap } from './fixtures';
import type { Page } from '@playwright/test';

const env = (name: string) => process.env[name] ?? '';
const journey = {
  email: env('JOURNEY_EMAIL'),
  password: env('JOURNEY_PASSWORD'),
  phrase: env('JOURNEY_PHRASE'),
  decoy: env('JOURNEY_DECOY_PHRASE'),
  item: env('JOURNEY_ITEM'),
  secret: env('JOURNEY_SECRET'),
  androidItem: env('JOURNEY_ANDROID_ITEM'),
  androidSecret: env('JOURNEY_ANDROID_SECRET'),
};

test.skip(!journey.phrase, 'needs the account tests/journey/run.sh seeds (JOURNEY_*)');

async function reveal(page: Page, name: string, value: string) {
  await page.locator('.vrow-name', { hasText: name }).click();
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await expect(page.locator('.secret-value:not(.totp-code)')).toHaveText(value, { timeout: 30_000 });
  await page.getByTitle('Back').click();
}

test('the browser opens an item protected on Android with the paper phrase', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(150_000);
  for (const [k, v] of Object.entries(journey)) expect(v, `JOURNEY_* is missing ${k}`).not.toBe('');

  const page = await context.newPage();
  await attachAuthenticator(page);
  await page.goto(popupUrl);
  await fillOnboarding(page, {
    server: vaultwardenUrl, email: journey.email, password: journey.password, mode: 'login',
    dismissProtectionWizard: false,
  });
  await expect(page.locator('.ragewarden-onb-card h1')).toHaveText('Enroll passkey', { timeout: 30_000 });
  await expect(page.locator('.ragewarden-onb-card')).toContainText('Create a passkey here, then pair or import.');
  await page.click('.ragewarden-onb-primary');
  await expect(page.locator('.ragewarden-onb-card h1')).toHaveText('Pair this browser', { timeout: 30_000 });
  await page.getByRole('button', { name: 'Import phrase' }).click();
  await expect(page.locator('.ragewarden-onb-card h1')).toHaveText('Import recovery phrase', { timeout: 30_000 });
  await page.locator('.ragewarden-onb-card textarea').fill(journey.decoy);
  await page.click('.ragewarden-onb-primary');
  await expect(page.locator('.ragewarden-onb-error'), 'a valid phrase that is not a recipient is refused')
    .toContainText("not one of this account's recovery keys", { timeout: 60_000 });
  await page.locator('.ragewarden-onb-card textarea').fill(journey.phrase);
  await page.click('.ragewarden-onb-primary');
  await expect(page.locator('.ragewarden-onb-card h1')).toHaveText('Phrase imported', { timeout: 60_000 });
  await page.click('.ragewarden-onb-primary');
  await waitForBootstrap(page);
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
  await expect(page.locator('.vrow', { hasText: journey.androidItem })).toBeVisible();

  type Bridge = { RagewardenVault: {
    items(): { id: string; name: string }[];
    stanzaSummary(id: string): Promise<{ prfCredentialIdsB64: string[]; mlkem1024x25519: number }>;
  } };
  const summary = await page.evaluate(async (name) => {
    const v = (window as unknown as Bridge).RagewardenVault;
    const it = v.items().find(i => i.name === name)!;
    return v.stanzaSummary(it.id);
  }, journey.androidItem);
  expect(summary.prfCredentialIdsB64, 're-encrypted without a passkey stanza').toHaveLength(0);
  expect(summary.mlkem1024x25519, 'the paper recipient and this browser\'s software key').toBeGreaterThanOrEqual(2);

  await reveal(page, journey.androidItem, journey.androidSecret);
  await reveal(page, journey.item, journey.secret);
  await page.close();
});
