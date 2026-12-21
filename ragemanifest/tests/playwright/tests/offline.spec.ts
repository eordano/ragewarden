import { test, expect, signIn, waitForBootstrap, randomSuffix, type Vault } from './fixtures';
import type { Page } from '@playwright/test';

const V = (page: Page) => page.evaluate.bind(page);
const names = (page: Page) => page.evaluate(() =>
  (window as unknown as Vault).RagewardenVault.items().map((i: { name: string; id: string }) => ({ name: i.name, id: i.id })));
const offlineStatus = (page: Page) => page.evaluate(() =>
  (window as unknown as { RagewardenVault: { offline: { status: () => { offline: boolean; pending: number; conflicts: number } } } })
    .RagewardenVault.offline.status());

async function reopen(page: Page) {
  await page.reload();
  await waitForBootstrap(page);
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
}

test('offline: the vault lists, reveals and takes writes; they sync on reconnect, and a conflict is kept aside', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(180_000);
  const { page } = await signIn(context, popupUrl, vaultwardenUrl, { passkey: true });
  const a = `off-a-${randomSuffix()}`;
  const c = `off-c-${randomSuffix()}`;
  await page.evaluate(([x, y]) => Promise.all([
    (window as unknown as Vault).RagewardenVault.setCipher(x, 'secret-a'),
  ]).then(() => (window as unknown as Vault).RagewardenVault.setCipher(y, 'secret-c')), [a, c]);
  await reopen(page);
  const before = await names(page);
  const idA = before.find(i => i.name === a)!.id;
  const idC = before.find(i => i.name === c)!.id;

  await context.setOffline(true);
  await reopen(page);
  await expect(page.locator('.vrow-name', { hasText: a }), 'the saved copy lists offline').toBeVisible();
  await expect(page.getByText('Offline', { exact: true })).toBeVisible();

  await page.locator('.vrow-name', { hasText: a }).click();
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await expect(page.locator('.secret-value:not(.totp-code)'), 'a reveal works offline, with its tap')
    .toHaveText('secret-a', { timeout: 30_000 });

  const b = `off-b-${randomSuffix()}`;
  await V(page)(([n]) => (window as unknown as Vault).RagewardenVault.setCipher(n, 'secret-b'), [b]);
  await V(page)(([id, n]) => (window as unknown as Vault).RagewardenVault.editCipher(id, n, null), [idA, `${a}-renamed`]);
  await V(page)(([id, n]) => (window as unknown as Vault).RagewardenVault.editCipher(id, n, null), [idC, `${c}-renamed`]);
  const queued = await names(page);
  expect(queued.map(i => i.name), 'offline writes show at once').toEqual(
    expect.arrayContaining([b, `${a}-renamed`, `${c}-renamed`]));
  expect((await offlineStatus(page)).pending).toBe(3);

  const refused = await page.evaluate(() => (window as unknown as Vault).RagewardenVault.enrollRecovery('offline paper')
    .then(() => 'ok', (e: Error) => e.message));
  expect(refused, 'a registry change is refused offline, not queued').toMatch(/offline|connection|fetch/i);
  expect((await offlineStatus(page)).pending).toBe(3);

  const token = await page.evaluate(() => {
    const s = (window as unknown as { __ragewardenSession: Record<string, unknown> }).__ragewardenSession;
    return String(s.access_token ?? (s as { session?: { access_token?: string } }).session?.access_token);
  });
  const auth = { Authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const current = await (await fetch(`${vaultwardenUrl}/api/ciphers/${idC}`, { headers: auth })).json();
  const remote = await fetch(`${vaultwardenUrl}/api/ciphers/${idC}`, {
    method: 'PUT', headers: auth, body: JSON.stringify({
      ...current,
      encryptedFor: JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).sub,
    }),
  });
  expect(remote.ok, `remote edit: ${remote.status}`).toBe(true);

  await context.setOffline(false);
  await reopen(page);
  const after = await names(page);
  const afterNames = after.map(i => i.name);
  expect(afterNames, 'the offline create and rename reached the server').toEqual(
    expect.arrayContaining([b, `${a}-renamed`]));
  expect(after.find(i => i.name === b)!.id).not.toMatch(/^offline-/);
  expect(afterNames, 'the conflicting rename was not applied over the remote edit').toContain(c);
  const st = await offlineStatus(page);
  expect(st).toMatchObject({ offline: false, pending: 0, conflicts: 1 });
  await expect(page.getByText('1 conflict', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Dismiss' }).click();
  await expect(page.getByText('1 conflict', { exact: true })).toHaveCount(0);

  await context.setOffline(true);
  await reopen(page);
  await page.locator('.vrow-name', { hasText: b }).click();
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await expect(page.locator('.secret-value:not(.totp-code)'), 'an item created offline opens offline')
    .toHaveText('secret-b', { timeout: 30_000 });
  await context.setOffline(false);
  await page.close();
});

test('offline: the background worker answers autofill lookups from the saved copy', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(120_000);
  const { page } = await signIn(context, popupUrl, vaultwardenUrl, { passkey: true });
  const site = `https://offline-${randomSuffix()}.example.test`;
  await page.evaluate(([n, u]) => (window as unknown as Vault).RagewardenVault.setCipher(n, 'pw', { type: 'login', username: 'me', site: u }),
    [`site-${randomSuffix()}`, site]);
  const ask = (msg: object) => page.evaluate(m => new Promise<{ ok: boolean; error?: string; matches?: unknown[] }>(
    resolve => chrome.runtime.sendMessage(m, r => resolve(r))), msg);
  expect((await ask({ kind: 'vault.fetch', force: true })).ok).toBe(true);
  await context.setOffline(true);
  const fetched = await ask({ kind: 'vault.fetch', force: true });
  expect(fetched.error ?? '', 'a forced refetch offline reads the saved copy').toBe('');
  const lookup = await ask({ kind: 'vault.lookup', origin: site });
  expect(lookup.ok).toBe(true);
  expect(lookup.matches?.length, 'the login for this site is offered offline').toBe(1);
  await context.setOffline(false);
  await page.close();
});

test('offline: sign-out removes the saved copy', async ({ context, popupUrl, vaultwardenUrl }) => {
  const { page } = await signIn(context, popupUrl, vaultwardenUrl);
  await reopen(page);
  const saved = () => page.evaluate(() => new Promise<number>(res => {
    const r = indexedDB.open('ragewarden-offline', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => { const q = r.result.transaction('kv').objectStore('kv').count(); q.onsuccess = () => res(q.result); };
  }));
  expect(await saved()).toBeGreaterThan(0);
  await page.evaluate(() => (window as unknown as Vault).RagewardenVault.logout());
  expect(await saved()).toBe(0);
  await page.close();
});

test('the popup opens from the saved copy and picks up a remote change behind it', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(120_000);
  const { page } = await signIn(context, popupUrl, vaultwardenUrl, { passkey: true });
  const first = `swr-a-${randomSuffix()}`;
  await page.evaluate(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 's'), first);
  await page.reload(); await waitForBootstrap(page);
  const later = `swr-b-${randomSuffix()}`;
  await page.evaluate(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 's'), later);
  await context.route('**/api/sync**', async route => { await new Promise(r => setTimeout(r, 4000)); await route.continue(); });
  const t = Date.now();
  await page.reload();
  await expect(page.locator('.vrow-name', { hasText: first })).toBeVisible({ timeout: 3000 });
  expect(Date.now() - t, 'the list painted before the slowed /sync answered').toBeLessThan(3500);
  await expect(page.locator('.vrow-name', { hasText: later }), 'the refresh behind it brings the newer state').toBeVisible({ timeout: 15_000 });
  await context.unroute('**/api/sync**');
  await page.close();
});

test('offline: a new secret keeps its history at replay, and a set-aside one is kept in history too', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(240_000);
  const { page } = await signIn(context, popupUrl, vaultwardenUrl, { passkey: true });
  const a = `hist-a-${randomSuffix()}`;
  const c = `hist-c-${randomSuffix()}`;
  await page.evaluate(([x, y]) => (window as unknown as Vault).RagewardenVault.setCipher(x, 'a-1')
    .then(() => (window as unknown as Vault).RagewardenVault.setCipher(y, 'c-1')), [a, c]);
  await reopen(page);
  const ids = await names(page);
  const idA = ids.find(i => i.name === a)!.id;
  const idC = ids.find(i => i.name === c)!.id;
  await V(page)(([id, n]) => (window as unknown as Vault).RagewardenVault.editCipher(id, n, 'a-2'), [idA, a]);
  await reopen(page);
  const history = (id: string) => page.evaluate(i =>
    (window as unknown as { RagewardenVault: { history: { load: (i: string) => Promise<unknown[]> } } }).RagewardenVault.history.load(i), id);
  const histA = (await history(idA)).length;
  const histC = (await history(idC)).length;

  await context.setOffline(true);
  await reopen(page);
  await V(page)(([id, n]) => (window as unknown as Vault).RagewardenVault.editCipher(id, n, 'a-3'), [idA, a]);
  await V(page)(([id, n]) => (window as unknown as Vault).RagewardenVault.editCipher(id, n, 'c-offline'), [idC, c]);
  expect((await offlineStatus(page)).pending, 'two item changes wait (their history writes are not counted)').toBe(2);

  const token = await page.evaluate(() => {
    const s = (window as unknown as { __ragewardenSession: Record<string, unknown> }).__ragewardenSession;
    return String(s.access_token ?? (s as { session?: { access_token?: string } }).session?.access_token);
  });
  const auth = { Authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const current = await (await fetch(`${vaultwardenUrl}/api/ciphers/${idC}`, { headers: auth })).json();
  const remote = await fetch(`${vaultwardenUrl}/api/ciphers/${idC}`, {
    method: 'PUT', headers: auth, body: JSON.stringify({
      ...current, favorite: !current.favorite,
      encryptedFor: JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).sub,
    }),
  });
  expect(remote.ok).toBe(true);

  await context.setOffline(false);
  await reopen(page);
  const st = await offlineStatus(page) as { pending: number; conflicts: number; keptInHistory: number };
  expect(st).toMatchObject({ pending: 0, conflicts: 1, keptInHistory: 1 });
  expect((await history(idA)).length, 'the replayed change kept the value it replaced').toBe(histA + 1);
  expect((await history(idC)).length, 'the set-aside value is in the item\'s history').toBe(histC + 1);
  await expect(page.getByText('Saved in history.')).toBeVisible();

  await page.locator('.vrow-name', { hasText: a }).click();
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await expect(page.locator('.secret-value:not(.totp-code)')).toHaveText('a-3', { timeout: 30_000 });
  await page.close();
});
