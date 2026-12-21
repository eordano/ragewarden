import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { escapeHtml, section, wrapDocument } from './board-shell.mjs';

function buildEmbeddedCss(repoRoot, rawCss) {
    const fontsDir = process.env.RW_FONTS_DIR || join(repoRoot, 'design/fonts');
    const keep = new Set([
        'SourceSerif4-Roman-latin.woff2',
        'SourceSerif4-Roman-latin-ext.woff2',
        'SourceSerif4-Italic-latin.woff2',
        'SourceSerif4-Italic-latin-ext.woff2',
    ]);
    let inlined = 0;
    const out = rawCss.replace(/@font-face\s*\{[\s\S]*?\}/g, (block) => {
        const m = block.match(/url\('fonts\/([^']+)'\)/);
        if (!m) return block;
        const file = m[1];
        if (!keep.has(file)) return '';
        const fp = join(fontsDir, file);
        if (!existsSync(fp)) {
            return block.replace(`url('fonts/${file}')`, `url('../fonts/${file}')`);
        }
        inlined++;
        const b64 = readFileSync(fp).toString('base64');
        return block.replace(`url('fonts/${file}')`, `url('data:font/woff2;base64,${b64}')`);
    });
    return { css: out.replace(/\n{3,}/g, '\n\n'), inlined };
}

function parseCssVars(block) {
    const out = {};
    for (const m of block.matchAll(/--([a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
        out[m[1]] = m[2].trim();
    }
    return out;
}

export function parseTokens(repoRoot) {
    const cssPath = join(repoRoot, 'design/colors_and_type.css');
    const css = readFileSync(cssPath, 'utf8');

    const rootMatch = css.match(/:root\s*\{([\s\S]*?)\}/);
    const lightMatch = css.match(/:root,\s*\[data-theme="light"\]\s*\{([\s\S]*?)\}/);
    const darkMatch = css.match(/\[data-theme="dark"\]\s*\{([\s\S]*?)\}/);

    const rootVars = rootMatch ? parseCssVars(rootMatch[1]) : {};
    const lightVars = lightMatch ? parseCssVars(lightMatch[1]) : {};
    const darkVars = darkMatch ? parseCssVars(darkMatch[1]) : {};

    const colorKt = readFileSync(
        join(repoRoot, 'ragedroid/app/src/main/kotlin/ragewarden/ragedroid/ui/theme/Color.kt'),
        'utf8',
    );
    const folderBlock = colorKt.match(/FolderPalette[\s\S]*?persistentListOf\(([\s\S]*?)\n\)/);
    const folderColors = folderBlock
        ? [...folderBlock[1].matchAll(/Color\(0xFF([0-9A-Fa-f]{6})\)/g)].map(m => `#${m[1].toUpperCase()}`)
        : [];

    const colorKeys = Object.keys(lightVars).filter(k => k.startsWith('color-'));
    const colors = { light: {}, dark: {} };
    for (const k of colorKeys) {
        const name = k.replace(/^color-/, '');
        colors.light[name] = lightVars[k];
        colors.dark[name] = darkVars[k] || lightVars[k];
    }
    // Add Android semantic ink tokens from Color.kt
    colors.light['on-filled'] = '#FAF6EE';
    colors.dark['on-filled'] = '#FAF6EE';
    colors.light['on-warning'] = '#1A140A';
    colors.dark['on-warning'] = '#1A140A';

    const spacing = {};
    for (const [k, v] of Object.entries(rootVars)) {
        if (k.startsWith('space-')) spacing[k] = v;
    }
    const radius = {};
    for (const [k, v] of Object.entries(rootVars)) {
        if (k.startsWith('radius-')) radius[k] = v;
    }
    radius['radius-sheet'] = '16px';
    radius['radius-pill'] = '999px';

    const motion = {
        'ease-out': rootVars['ease-out'] || 'cubic-bezier(0.2, 0.8, 0.2, 1)',
        'ease-in': rootVars['ease-in'] || 'cubic-bezier(0.4, 0, 1, 1)',
        'dur-fast': rootVars['dur-fast'] || '50ms',
        'dur-base': rootVars['dur-base'] || '110ms',
        'dur-slow': rootVars['dur-slow'] || '220ms',
    };

    const typography = {
        display:  { fontFamily: rootVars['font-serif'], fontWeight: 700, fontSize: '48px', lineHeight: '55px', letterSpacing: '-0.01em' },
        h1:       { fontFamily: rootVars['font-serif'], fontWeight: 700, fontSize: '26px', lineHeight: '30px', letterSpacing: '-0.01em' },
        h2:       { fontFamily: rootVars['font-serif'], fontWeight: 700, fontSize: '20px', lineHeight: '24px', letterSpacing: '-0.01em' },
        appbar:   { fontFamily: rootVars['font-serif'], fontWeight: 700, fontSize: '19px', lineHeight: '24px', letterSpacing: '-0.01em' },
        rowTitle: { fontFamily: rootVars['font-serif'], fontWeight: 700, fontSize: '15.5px', lineHeight: '19px', letterSpacing: '0' },
        body:     { fontFamily: rootVars['font-serif'], fontWeight: 400, fontSize: '14.5px', lineHeight: '22px', letterSpacing: '0' },
        sansBody: { fontFamily: rootVars['font-sans'],  fontWeight: 400, fontSize: '14px', lineHeight: '20px', letterSpacing: '0' },
        button:   { fontFamily: rootVars['font-sans'],  fontWeight: 600, fontSize: '13px', lineHeight: '16px', letterSpacing: '0' },
        caption:  { fontFamily: rootVars['font-sans'],  fontWeight: 400, fontSize: '12px', lineHeight: '16px', letterSpacing: '0' },
        meta:     { fontFamily: rootVars['font-sans'],  fontWeight: 400, fontSize: '11px', lineHeight: '14px', letterSpacing: '0' },
        eyebrow:  { fontFamily: rootVars['font-sans'],  fontWeight: 600, fontSize: '11px', lineHeight: '14px', letterSpacing: '0.06em', textTransform: 'uppercase' },
        mono:     { fontFamily: rootVars['font-mono'],  fontWeight: 400, fontSize: '13px', lineHeight: '18px', letterSpacing: '-0.01em' },
    };

    const shadows = {
        light: { subtle: lightVars['shadow-subtle'], raised: lightVars['shadow-raised'] },
        dark:  { subtle: darkVars['shadow-subtle'],  raised: darkVars['shadow-raised'] },
    };

    const embedded = buildEmbeddedCss(repoRoot, css);
    return {
        css,
        embeddedCss: embedded.css,
        inlinedFonts: embedded.inlined,
        colors, folderColors, spacing, radius, motion, typography, shadows,
    };
}

function toW3cTokens(t) {
    const mapGroup = (obj, $type) => Object.fromEntries(
        Object.entries(obj).map(([k, v]) => [k, { $type, $value: v }]),
    );
    return {
        $schema: 'https://design-tokens.github.io/community-group/format/',
        color: {
            light: mapGroup(t.colors.light, 'color'),
            dark: mapGroup(t.colors.dark, 'color'),
            folder: Object.fromEntries(t.folderColors.map((hex, i) => [`folder-${i + 1}`, { $type: 'color', $value: hex }])),
        },
        typography: Object.fromEntries(
            Object.entries(t.typography).map(([k, v]) => [k, { $type: 'typography', $value: v }]),
        ),
        spacing: mapGroup(t.spacing, 'dimension'),
        radius: mapGroup(t.radius, 'dimension'),
        shadow: {
            light: mapGroup(t.shadows.light, 'shadow'),
            dark: mapGroup(t.shadows.dark, 'shadow'),
        },
        motion: {
            'ease-out': { $type: 'cubicBezier', $value: [0.2, 0.8, 0.2, 1] },
            'ease-in':  { $type: 'cubicBezier', $value: [0.4, 0, 1, 1] },
            'dur-fast': { $type: 'duration', $value: t.motion['dur-fast'] },
            'dur-base': { $type: 'duration', $value: t.motion['dur-base'] },
            'dur-slow': { $type: 'duration', $value: t.motion['dur-slow'] },
        },
    };
}

function toFigmaVariables(t) {
    const colorVars = Object.keys(t.colors.light).map(name => ({
        name: `color/${name}`,
        type: 'COLOR',
        valuesByMode: {
            Light: t.colors.light[name],
            Dark: t.colors.dark[name],
        },
    }));
    const folderVars = t.folderColors.map((hex, i) => ({
        name: `folder/color-${i + 1}`,
        type: 'COLOR',
        valuesByMode: { Light: hex, Dark: hex },
    }));
    const dimVars = [
        ...Object.entries(t.spacing).map(([k, v]) => ({
            name: `spacing/${k}`,
            type: 'FLOAT',
            valuesByMode: { Default: parseFloat(v) },
        })),
        ...Object.entries(t.radius).map(([k, v]) => ({
            name: `radius/${k}`,
            type: 'FLOAT',
            valuesByMode: { Default: parseFloat(v) },
        })),
    ];
    return {
        collections: [
            { name: 'Ragewarden Colors', modes: ['Light', 'Dark'], variables: [...colorVars, ...folderVars] },
            { name: 'Ragewarden Scale', modes: ['Default'], variables: dimVars },
        ],
    };
}

function renderTokensHtml(t, iconsObj) {
    const swatchCard = (name, val, theme) => `<div class="tok-swatch">
  <div class="tok-chip" style="background:${escapeHtml(val)};"></div>
  <div class="tok-meta">
    <div class="tok-name">${escapeHtml(name)}</div>
    <div class="tok-val">${escapeHtml(val)}</div>
  </div>
</div>`;

    const themePanel = (theme) => `<div class="tok-panel" data-theme="${theme}">
  <div class="tok-panel-head">${theme === 'light' ? 'Light Theme' : 'Dark Theme'}</div>
  <div class="tok-grid">
    ${Object.entries(t.colors[theme]).map(([k, v]) => swatchCard(k, v, theme)).join('\n')}
  </div>
</div>`;

    const folderPanel = `<div class="tok-panel" data-theme="light">
  <div class="tok-panel-head">Folder Palette (Android & Shared)</div>
  <div class="tok-grid">
    ${t.folderColors.map((hex, i) => swatchCard(`folder-${i + 1}`, hex, 'light')).join('\n')}
  </div>
</div>`;

    const typeRows = Object.entries(t.typography).map(([name, spec]) => `<div class="type-row">
  <div class="type-meta">
    <div class="tok-name">${escapeHtml(name)}</div>
    <div class="tok-val">${escapeHtml(spec.fontSize)} / ${escapeHtml(spec.lineHeight)} · w${spec.fontWeight}</div>
  </div>
  <div class="type-sample" style="font-family:${spec.fontFamily};font-weight:${spec.fontWeight};font-size:${spec.fontSize};line-height:${spec.lineHeight};letter-spacing:${spec.letterSpacing};${spec.textTransform ? `text-transform:${spec.textTransform};` : ''}">
    Ragewarden · Design tokens
  </div>
</div>`).join('\n');

    const spaceRows = Object.entries(t.spacing).map(([k, v]) => `<div class="scale-row">
  <span class="tok-name" style="width:90px;">${escapeHtml(k)}</span>
  <span class="tok-val" style="width:52px;">${escapeHtml(v)}</span>
  <div class="scale-bar" style="width:${escapeHtml(v)};"></div>
</div>`).join('\n');

    const radiusRows = Object.entries(t.radius).map(([k, v]) => `<div class="rad-item">
  <div class="rad-box" style="border-radius:${escapeHtml(v)};"></div>
  <div class="tok-name">${escapeHtml(k)}</div>
  <div class="tok-val">${escapeHtml(v)}</div>
</div>`).join('\n');

    const iconCards = Object.entries(iconsObj).map(([name, shapes]) => {
        const inner = shapes.map(([tag, attrs]) => {
            const a = Object.entries(attrs).map(([k, v]) => `${k}="${escapeHtml(v)}"`).join(' ');
            return `<${tag} ${a}/>`;
        }).join('');
        return `<div class="ico-card">
  <svg viewBox="0 0 16 16" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${inner}</svg>
  <span class="tok-val">${escapeHtml(name)}</span>
</div>`;
    }).join('\n');

    const extraCss = `
${t.embeddedCss}
.tok-panel, .tok-panel *, .type-panel, .type-panel * { box-sizing: border-box; }
.tok-panel {
  width: 680px;
  padding: 24px;
  border-radius: 16px;
  background: var(--color-background);
  color: var(--color-fg-primary);
  border: 1px solid var(--color-border);
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.tok-panel-head {
  font-family: var(--font-serif);
  font-size: 20px;
  font-weight: 700;
  color: var(--color-fg-emphasis);
}
.tok-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 12px;
}
.tok-swatch {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px;
  border-radius: 10px;
  background: var(--color-surface-elevated);
  border: 1px solid var(--color-border);
}
.tok-chip {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  border: 1px solid rgba(0, 0, 0, 0.14);
  flex-shrink: 0;
}
.tok-meta { min-width: 0; display: flex; flex-direction: column; gap: 2px; }
.tok-name { font-size: 12px; font-weight: 600; color: var(--color-fg-emphasis); }
.tok-val { font-family: var(--font-mono); font-size: 11px; color: var(--color-fg-secondary); word-break: break-all; }
.type-panel {
  width: 960px;
  padding: 28px;
  border-radius: 16px;
  background: var(--color-background);
  color: var(--color-fg-primary);
  border: 1px solid var(--color-border);
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.type-row {
  display: flex;
  align-items: baseline;
  gap: 24px;
  padding: 10px 0;
  border-bottom: 1px solid var(--color-divider);
}
.type-row:last-child { border-bottom: none; }
.type-meta { width: 190px; flex-shrink: 0; display: flex; flex-direction: column; gap: 2px; }
.type-sample { color: var(--color-fg-emphasis); flex: 1; }
.scale-row { display: flex; align-items: center; gap: 12px; }
.scale-bar { height: 14px; border-radius: 4px; background: var(--color-accent); }
.rad-row { display: flex; gap: 20px; flex-wrap: wrap; }
.rad-item { display: flex; flex-direction: column; align-items: center; gap: 6px; }
.rad-box { width: 56px; height: 56px; background: var(--color-surface-elevated); border: 2px solid var(--color-accent); }
.ico-grid { display: grid; grid-template-columns: repeat(9, 1fr); gap: 10px; }
.ico-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 12px 6px;
  border-radius: 10px;
  background: var(--color-surface-elevated);
  border: 1px solid var(--color-border);
  color: var(--color-fg-emphasis);
}
`;

    const bodyHtml = [
        section('Color Tokens — Light & Dark', `${themePanel('light')}\n${themePanel('dark')}\n${folderPanel}`),
        section('Typography Scale', `<div class="type-panel" data-theme="light">${typeRows}</div>`),
        section('Spacing & Radius Scale', `
          <div class="tok-panel" data-theme="light" style="width:460px;">
            <div class="tok-panel-head">Spacing</div>
            ${spaceRows}
          </div>
          <div class="tok-panel" data-theme="light" style="width:480px;">
            <div class="tok-panel-head">Border Radius</div>
            <div class="rad-row">${radiusRows}</div>
          </div>`),
        section('Extension SVG Icon Primitives (16×16 stroke 1.6)', `
          <div class="type-panel" data-theme="light"><div class="ico-grid">${iconCards}</div></div>`),
    ].join('\n');

    return wrapDocument({
        title: 'Ragewarden — Design Tokens & Primitives',
        subtitle: 'Extracted from design/colors_and_type.css, ragedroid Color.kt / Type.kt, and ragemanifest ui.js ICONS. Import this page into Figma with html.to.design, and import tokens.json / figma-variables.json into Figma Variables.',
        styles: extraCss,
        bodyHtml,
    });
}

export async function generateTokens(repoRoot, outDir) {
    const tokens = parseTokens(repoRoot);
    const { ICONS } = await import(join(repoRoot, 'ragemanifest/ext/popup/ui.js'));

    writeFileSync(join(outDir, 'tokens.json'), JSON.stringify(toW3cTokens(tokens), null, 2) + '\n');
    writeFileSync(join(outDir, 'figma-variables.json'), JSON.stringify(toFigmaVariables(tokens), null, 2) + '\n');
    writeFileSync(join(outDir, 'tokens.html'), renderTokensHtml(tokens, ICONS));
    return tokens;
}
