import { test, expect, chromium } from '@playwright/test';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EXTENSION_DIST } from '../playwright.config';
test('the action popup hands sign-in to a tab, and reuses it', async () => {
  const ctx = await chromium.launchPersistentContext(mkdtempSync(join(tmpdir(), 'rw-')), {
    headless: false,
    executablePath: process.env.BROWSER_PATH || undefined,
    args: ['--headless=new', `--disable-extensions-except=${EXTENSION_DIST}`, `--load-extension=${EXTENSION_DIST}`],
  });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent('serviceworker');
  const anchor = await ctx.newPage(); await anchor.goto('about:blank');
  const tabPromise = ctx.waitForEvent('page', p => p.url().includes('/popup/index.html'));
  await sw.evaluate(() => (chrome as any).action.openPopup());
  const tab = await tabPromise;
  await tab.waitForLoadState();
  await expect(tab.locator('.ragewarden-onb-root')).toBeVisible({ timeout: 15000 });
  const isPopup = await tab.evaluate(() => (chrome as any).extension.getViews({ type: 'popup' }).includes(window));
  expect(isPopup).toBe(false);
  await anchor.bringToFront();
  await sw.evaluate(() => (chrome as any).action.openPopup());
  await new Promise(r => setTimeout(r, 2000));
  const signInTabs = ctx.pages().filter(p => p.url().includes('/popup/index.html'));
  expect(signInTabs.length).toBe(1);
  await ctx.close();
});
