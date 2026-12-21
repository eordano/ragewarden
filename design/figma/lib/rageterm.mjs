import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { artboard, escapeHtml, section, wrapDocument } from './board-shell.mjs';

function renderBufferFrame(frame) {
    const rowsHtml = frame.lines.map((runs) => {
        const spans = runs.map((run) => {
            const cls = [];
            if (run.fg) cls.push(`tui-fg-${run.fg}`);
            if (run.bg) cls.push(`tui-bg-${run.bg}`);
            if (run.b) cls.push('tui-b');
            if (run.r) cls.push('tui-rev');
            const text = escapeHtml(run.t);
            return cls.length ? `<span class="${cls.join(' ')}">${text}</span>` : text;
        }).join('');
        return `<div class="tui-line">${spans}</div>`;
    }).join('');

    return `<div class="tui-term">
  <div class="tui-chrome">
    <span class="tui-dot"></span><span class="tui-dot"></span><span class="tui-dot"></span>
    <span class="tui-chrome-title">rageterm tui — ${frame.cols}×${frame.rows} (ratatui TestBackend)</span>
  </div>
  <div class="tui-grid">${rowsHtml}</div>
</div>`;
}

export function generateRageterm(outDir, tokens) {
    const framesPath = join(outDir, 'rageterm-frames.json');
    if (!existsSync(framesPath)) {
        throw new Error(`Missing ${framesPath}: run cargo test -p rageterm --lib export_figma_tui_frames -- --ignored first`);
    }
    const frames = JSON.parse(readFileSync(framesPath, 'utf8'));

    const pairs = frames.map((fr) => `<div class="figma-pair">${['light', 'dark'].map((theme) =>
        artboard(
            `rageterm / ${fr.name} · ${theme === 'light' ? 'Light' : 'Dark'}`,
            656,
            468,
            theme,
            renderBufferFrame(fr),
            'tui-root',
        ),
    ).join('\n')}</div>`).join('\n');

    const extraCss = `
${tokens.embeddedCss}
.tui-root, .tui-root * { box-sizing: border-box; }
.tui-root {
  background: var(--color-background);
  color: var(--color-fg-primary);
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 18px;
}
.tui-term {
  width: 100%; height: 100%;
  display: flex; flex-direction: column;
  background: var(--color-background);
}
.tui-chrome {
  height: 28px; padding: 0 12px; flex-shrink: 0;
  display: flex; align-items: center; gap: 6px;
  background: var(--color-surface-sunken);
  border-bottom: 1px solid var(--color-border);
  font-family: var(--font-sans);
  font-size: 11px; color: var(--color-fg-secondary);
}
.tui-dot { width: 9px; height: 9px; border-radius: 50%; background: var(--color-border); }
.tui-chrome-title { margin-left: 6px; }
.tui-grid {
  flex: 1;
  padding: 4px 8px;
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 18px;
  font-variant-ligatures: none;
  white-space: pre;
  overflow: hidden;
}
.tui-line {
  height: 18px;
  line-height: 18px;
  white-space: pre;
}
.tui-b { font-weight: 700; }
.tui-fg-cyan { color: var(--color-info); }
.tui-fg-yellow { color: var(--color-warning); }
.tui-fg-green { color: var(--color-success); }
.tui-fg-red { color: var(--color-danger-strong); }
.tui-fg-muted { color: var(--color-fg-secondary); }
.tui-rev {
  background: var(--color-fg-emphasis);
  color: var(--color-background);
}
`;

    const doc = wrapDocument({
        title: 'Ragewarden — Terminal TUI (rageterm)',
        subtitle: `${frames.length} live 80×24 ratatui TestBackend captures × Light & Dark (${frames.length * 2} artboards). Cell-for-cell output of rageterm/src/tui.rs.`,
        styles: extraCss,
        bodyHtml: section('Terminal TUI Frames (80×24 Cell-Exact)', pairs),
    });

    writeFileSync(join(outDir, 'rageterm.html'), doc);
    return { count: frames.length * 2 };
}
