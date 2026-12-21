import { test, expect, signIn, waitForBootstrap, randomSuffix, type Vault } from './fixtures';
import type { Page } from '@playwright/test';

type Bridge = Vault['RagewardenVault'] & Record<string, (...a: unknown[]) => Promise<unknown>>;
const bridge = (page: Page) => page.evaluate.bind(page);

async function reopen(page: Page) {
  await page.reload();
  await waitForBootstrap(page);
  await expect(page.locator('#vault-list')).toBeVisible({ timeout: 30_000 });
}

async function addKeyFromElsewhere(page: Page, id: string): Promise<string> {
  return page.evaluate(async (entryId) => {
    const mod = await (await import('/glue/crypto.js')).init();
    const session = (window as unknown as { __ragewardenSession: unknown }).__ragewardenSession;
    const key = mod.wasm_software_keygen();
    await mod.wasm_publish_recipient_to_registry(session, {
      id: entryId, kind: 'DevicePq', displayName: 'Pixel 10 · DevicePq', deviceLabel: 'Pixel 10',
      createdAt: Date.now(), defaultEncrypt: true, recoveryArmoredPubkey: key.armored_pubkey,
    });
    return key.armored_pubkey as string;
  }, id);
}

const wrapsTo = (page: Page, pubkey: string) => page.evaluate(async (pk) => {
  const sel = await ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault
    .previewEncryptRecipients() as Promise<{ recipients: { armored_pubkey?: string }[] }>);
  return sel.recipients.some(r => r.armored_pubkey === pk);
}, pubkey);

const idOf = async (page: Page, name: string) => (await page.evaluate(() =>
  (window as unknown as Vault).RagewardenVault.items().map((i: { name: string; id: string }) => ({ name: i.name, id: i.id }))))
  .find(i => i.name === name)!.id;

test('a key added from elsewhere waits for approval here, and Not mine revokes it', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(180_000);
  const { page } = await signIn(context, popupUrl, vaultwardenUrl, { passkey: true });
  const before = `trust-a-${randomSuffix()}`;
  await bridge(page)(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 'secret-a'), before);

  const intruderId = `intruder-${randomSuffix()}`;
  const pubkey = await addKeyFromElsewhere(page, intruderId);
  expect(await wrapsTo(page, pubkey), 'a new key is not wrapped to before it is approved').toBe(false);

  const after = `trust-b-${randomSuffix()}`;
  await bridge(page)(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 'secret-b'), after);
  await reopen(page);
  const count = (name: string) => idOf(page, name).then(id => page.evaluate(i =>
    ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.stanzaSummary(i) as Promise<{ mlkem1024x25519: number }>)
      .then(s => s.mlkem1024x25519), id));
  expect(await count(after), 'an item saved meanwhile has no stanza for the pending key').toBe(await count(before));

  await expect(page.locator('.pending-key', { hasText: 'Pixel 10 · DevicePq' })).toBeVisible({ timeout: 30_000 });
  const pending = await page.evaluate(() => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault
    .pendingKeys() as Promise<{ id: string; fingerprint: string; shortFingerprint: string }[]>));
  expect(pending.map(p => p.id)).toEqual([intruderId]);
  expect(pending[0].shortFingerprint).toMatch(/^[0-9a-f]{4}( [0-9a-f]{4}){4}$/);

  await page.locator('.pending-key').getByRole('button', { name: 'Pair & Sync' }).click();
  await page.getByRole('dialog', { name: 'Pair device' }).getByRole('button', { name: 'Pair & Sync' }).click();
  await expect(page.locator('.pending-key')).toHaveCount(0, { timeout: 30_000 });
  expect(await wrapsTo(page, pubkey), 'an approved key is wrapped to').toBe(true);

  await bridge(page)(id => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.rejectKey(id)), intruderId);
  expect(await wrapsTo(page, pubkey), 'a revoked key is never wrapped to, approved or not').toBe(false);
  const again = await page.evaluate(async ([entryId, pk]) => {
    const mod = await (await import('/glue/crypto.js')).init();
    const session = (window as unknown as { __ragewardenSession: unknown }).__ragewardenSession;
    const r = await mod.wasm_publish_recipient_to_registry(session, {
      id: entryId, kind: 'DevicePq', displayName: 'x', deviceLabel: 'x', createdAt: 1,
      defaultEncrypt: true, recoveryArmoredPubkey: pk,
    });
    const reg = await mod.wasm_fetch_registry(session);
    return { refused: r.refused, listed: reg.entries.some((e: { id: string }) => e.id === entryId), revoked: reg.revoked.length };
  }, [intruderId, pubkey]);
  expect(again, 'nobody can publish a revoked key again').toEqual({ refused: [intruderId], listed: false, revoked: 1 });
  await page.close();
});

test('a re-wrap that would drop a key asks first; a write from a stale copy is refused', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(180_000);
  const { page } = await signIn(context, popupUrl, vaultwardenUrl, { passkey: true });
  const otherId = `other-${randomSuffix()}`;
  await addKeyFromElsewhere(page, otherId);
  const pending = await page.evaluate(() => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault
    .pendingKeys() as Promise<{ fingerprint: string }[]>));
  await bridge(page)(fp => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.approveKey(fp)), pending[0].fingerprint);

  const name = `guard-${randomSuffix()}`;
  await bridge(page)(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 'first'), name);
  await reopen(page);
  const id = await idOf(page, name);

  await page.evaluate(fp => new Promise<void>(res => chrome.storage.local.get(['ragewarden:trustedKeys'], all => {
    const t = all['ragewarden:trustedKeys'] || {};
    for (const k of Object.keys(t)) t[k].trusted = t[k].trusted.filter((f: string) => f !== fp);
    chrome.storage.local.set({ 'ragewarden:trustedKeys': t }, () => res());
  })), pending[0].fingerprint);
  await reopen(page);

  const edit = (allowLost: boolean) => page.evaluate(([i, n, a]) =>
    ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.editCipher(i, n, 'second', { allowLost: a }) as Promise<unknown>)
      .then(() => ({ code: 'ok', lost: [] as string[] }), (e: { code?: string; lost?: string[] }) => ({ code: e.code ?? String(e), lost: e.lost ?? [] })),
  [id, name, allowLost] as const);
  const refused = await edit(false);
  expect(refused.code, 'the re-wrap is refused, not written').toBe('would_drop');
  expect(refused.lost.length).toBeGreaterThan(0);
  const rotate = await page.evaluate(i => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.rotateCipher(i) as Promise<unknown>)
    .then(() => 'ok', (e: { code?: string }) => e.code ?? 'error'), id);
  expect(rotate, 'a rotation never drops a key').toBe('would_drop');
  expect((await edit(true)).code, 'after the user agreed it is written').toBe('ok');

  await reopen(page);
  const token = await page.evaluate(() => {
    const s = (window as unknown as { __ragewardenSession: Record<string, unknown> }).__ragewardenSession;
    return String(s.access_token ?? (s as { session?: { access_token?: string } }).session?.access_token);
  });
  const auth = { Authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const current = await (await fetch(`${vaultwardenUrl}/api/ciphers/${id}`, { headers: auth })).json();
  const remote = await fetch(`${vaultwardenUrl}/api/ciphers/${id}`, {
    method: 'PUT', headers: auth, body: JSON.stringify({
      ...current, favorite: !current.favorite,
      encryptedFor: JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).sub,
    }),
  });
  expect(remote.ok, `remote edit: ${remote.status}`).toBe(true);
  const stale = await edit(true);
  expect(stale.code, 'a write from an older copy than the server\'s is refused').toBe('conflict');
  expect((await edit(true)).code, 'after the refresh it goes through').toBe('ok');
  await page.close();
});

test('a revoked recovery phrase is not restored by importing it', async ({ context, popupUrl, vaultwardenUrl }) => {
  test.setTimeout(180_000);
  const { page } = await signIn(context, popupUrl, vaultwardenUrl, { passkey: true });
  const papers = () => page.evaluate(() => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.listRecipients() as Promise<{ kind: string }[]>)
    .then(l => l.filter(e => e.kind === 'Recovery').length));
  const { phrase, registryEntryId } = await page.evaluate(() =>
    ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.enrollRecovery('paper') as Promise<{ phrase: string; registryEntryId: string }>));
  await bridge(page)(n => (window as unknown as Vault).RagewardenVault.setCipher(n, 'on-paper'), `paper-${randomSuffix()}`);
  await bridge(page)(i => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.removeRecipient(i)), registryEntryId);
  const left = await papers();
  const r = await page.evaluate(p => ((window as unknown as { RagewardenVault: Bridge }).RagewardenVault.importRecoveryPhrase(p) as Promise<unknown>)
    .then(() => 'ok', (e: Error) => e.message), phrase);
  expect(r).toMatch(/Recovery key revoked/);
  expect(await papers(), 'the revoked phrase was not added back').toBe(left);
  await page.close();
});
