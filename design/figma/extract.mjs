#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateTokens } from './lib/tokens.mjs';
import { generateRagemanifest } from './lib/ragemanifest.mjs';
import { generateRagedroid } from './lib/ragedroid.mjs';
import { generateRageterm } from './lib/rageterm.mjs';
import { escapeHtml, wrapDocument } from './lib/board-shell.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, '../..');
const OUT_DIR = HERE;

mkdirSync(OUT_DIR, { recursive: true });

console.log('1/4 Extracting W3C tokens.json, figma-variables.json, and tokens.html...');
const tokens = await generateTokens(REPO_ROOT, OUT_DIR);

console.log('2/4 Capturing live ragemanifest screens via headless Chromium...');
const extRes = await generateRagemanifest(REPO_ROOT, OUT_DIR, tokens);

console.log('3/4 Generating ragedroid Android Compose artboards...');
const droidRes = await generateRagedroid(REPO_ROOT, OUT_DIR, tokens);

console.log('4/4 Generating rageterm TUI artboards...');
const tuiRes = generateRageterm(OUT_DIR, tokens);

const cards = [
    ['tokens.html', 'Design Tokens & Primitives', 'Light/Dark palette, folder colors, type scale, spacing, radii, and 27 extension SVG icons (Source Serif 4 inlined).'],
    ['ragemanifest.html', `Browser Extension · ragemanifest (${extRes.count} artboards)`, `Live-captured DOM from popup (400×600), expanded tab (840×720), tap window, onboarding wizard, and in-page autofill. Pixel-diff verified (${extRes.pixelDiffCount} frames, max ${extRes.pixelDiffMax.toFixed(3)}%).`],
    ['ragedroid.html', `Android App · Real Compose (${droidRes.count} artboards)`, 'Pixel-exact 411×891 dp @ 2× Retina captures rendered directly by Jetpack Compose via Roborazzi in Light & Dark.'],
    ['ragedroid-editable.html', `Android App · Editable Auto Layout (${droidRes.editableCount} artboards)`, 'Token-linked HTML/CSS editable mirror of all Android screens for Figma Auto Layout iteration.'],
    ['rageterm.html', `Terminal TUI · rageterm (${tuiRes.count} artboards)`, 'Cell-exact 80×24 ratatui TestBackend captures directly from rageterm/src/tui.rs (Light & Dark).'],
    ['tokens.json', 'W3C DTCG Design Tokens (JSON)', 'Machine-readable colors, typography, spacing, radius, shadows, and motion tokens.'],
    ['figma-variables.json', 'Figma Variables Collection (JSON)', 'Light/Dark variable modes ready for Figma Variables import.'],
];

const indexHtml = wrapDocument({
    title: 'Ragewarden — Figma Design Extraction Hub',
    subtitle: 'Serve this folder locally and import each board into its own Figma page using the html.to.design plugin for full Auto Layout conversion.',
    styles: `
.hub-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 20px; }
.hub-card {
  display: flex; flex-direction: column; gap: 8px;
  padding: 20px; border-radius: 14px; text-decoration: none;
  background: #FAF6EE; border: 1px solid #D4CFC9; color: #1A1A1A;
  box-shadow: 0 4px 14px rgba(20,16,12,0.06);
}
.hub-card:hover { border-color: #6E5A3C; }
.hub-card-title { font-family: 'Source Serif 4', Georgia, serif; font-weight: 700; font-size: 18px; }
.hub-card-desc { font-size: 13px; color: #645C55; line-height: 1.45; }
.hub-card-file { font-family: ui-monospace, Menlo, monospace; font-size: 11.5px; color: #6E5A3C; }
.hub-steps {
  background: #FAF6EE; border: 1px solid #D4CFC9; border-radius: 14px;
  padding: 20px 24px; max-width: 780px; font-size: 13.5px; line-height: 1.6;
}
.hub-steps code {
  font-family: ui-monospace, Menlo, monospace; font-size: 12px;
  background: #ECE6DB; padding: 2px 6px; border-radius: 4px;
}
`,
    bodyHtml: `
<div class="hub-steps">
  <strong>Import into Figma (html.to.design + Variables):</strong>
  <ol>
    <li>Serve locally: <code>cd projects/ragewarden/design && python3 -m http.server 8765</code></li>
    <li>In Figma, create pages <em>Tokens</em>, <em>Extension</em>, <em>Android</em>, and <em>Terminal</em>.</li>
    <li>Run the <strong>html.to.design</strong> plugin on each page and import <code>http://localhost:8765/figma/tokens.html</code>, <code>ragemanifest.html</code>, <code>ragedroid.html</code>, and <code>rageterm.html</code> (Auto Layout enabled).</li>
    <li>Import <code>tokens.json</code> (Tokens Studio) or <code>figma-variables.json</code> (Variables Import) for Light/Dark variable modes.</li>
  </ol>
</div>
<div class="hub-grid">
  ${cards.map(([href, title, desc]) => `<a class="hub-card" href="${escapeHtml(href)}">
    <div class="hub-card-title">${escapeHtml(title)}</div>
    <div class="hub-card-desc">${escapeHtml(desc)}</div>
    <div class="hub-card-file">${escapeHtml(href)}</div>
  </a>`).join('\n')}
</div>`,
});

writeFileSync(join(OUT_DIR, 'index.html'), indexHtml);
console.log(`Done! Generated ${extRes.count + droidRes.count + tuiRes.count} screen artboards + tokens board.`);
