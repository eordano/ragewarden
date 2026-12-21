export function escapeHtml(s) {
    return String(s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

export function boardShellCss() {
    return `
body.figma-canvas, .figma-header, .figma-section, .figma-row, .figma-pair,
.figma-artboard-wrap, .figma-artboard-label, .figma-frame { box-sizing: border-box; }
body.figma-canvas {
  margin: 0;
  padding: 48px;
  background: #E5E3DF;
  color: #1A1A1A;
  font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
  display: flex;
  flex-direction: column;
  gap: 56px;
}
.figma-header {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-bottom: 24px;
  border-bottom: 1px solid #C8C4BC;
}
.figma-header h1 {
  margin: 0;
  font-family: 'Source Serif 4', Georgia, serif;
  font-size: 32px;
  line-height: 40px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: #1A1A1A;
}
.figma-header p {
  margin: 0;
  font-size: 14px;
  line-height: 20px;
  color: #5C564F;
  max-width: 720px;
}
.figma-section {
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.figma-section-title {
  margin: 0;
  font-size: 12px;
  line-height: 16px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: #5C564F;
}
.figma-row {
  display: flex;
  flex-wrap: wrap;
  gap: 32px;
  align-items: flex-start;
}
.figma-pair {
  display: flex;
  gap: 20px;
  align-items: flex-start;
}
.figma-artboard-wrap {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.figma-artboard-label {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  height: 16px;
  line-height: 16px;
  font-size: 12px;
  font-weight: 600;
  color: #3D3934;
}
.figma-artboard-label > span:first-child {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}
.figma-artboard-size {
  flex-shrink: 0;
  font-family: ui-monospace, 'SF Mono', Menlo, monospace;
  font-size: 11px;
  font-weight: 500;
  color: #706A63;
}
.figma-frame {
  position: relative;
  overflow: hidden;
  border-radius: 14px;
  border: none;
  box-shadow: 0 0 0 1px rgba(20, 16, 12, 0.14), 0 8px 28px rgba(20, 16, 12, 0.12);
}
`;
}

function splitTopLevelCommas(selText) {
    const out = [];
    let cur = '';
    let paren = 0;
    let bracket = 0;
    for (const ch of selText) {
        if (ch === '(') paren++;
        else if (ch === ')') paren = Math.max(0, paren - 1);
        else if (ch === '[') bracket++;
        else if (ch === ']') bracket = Math.max(0, bracket - 1);
        if (ch === ',' && paren === 0 && bracket === 0) {
            if (cur.trim()) out.push(cur.trim());
            cur = '';
        } else {
            cur += ch;
        }
    }
    if (cur.trim()) out.push(cur.trim());
    return out;
}

function prefixSingleSelector(sel, scope) {
    let s = sel.trim();
    if (!s) return s;
    if (/^(from|to|\d+%)$/.test(s)) return s;
    if (s === ':root' || s === 'html' || s === 'body' || s === ':host') return scope;
    // html[attr] body ... or html[attr] .foo -> scope[attr] .foo
    const mHtmlAttr = s.match(/^(?:html|:host)(\[[^\]]+\])(?:\s+body\b)?(.*)$/);
    if (mHtmlAttr) return `${scope}${mHtmlAttr[1]}${mHtmlAttr[2]}`;
    // html .foo or body .foo -> scope .foo
    const mRootDesc = s.match(/^(?:html|body|:root|:host)(\s+|(?=[.:#>+~]))([\s\S]+)$/);
    if (mRootDesc) return `${scope}${mRootDesc[1]}${mRootDesc[2]}`;
    if (s.startsWith(scope)) return s;
    return `${scope} ${s}`;
}

export function scopeCss(rawCss, scopeSelector, { unwrapMedia = null, dropMedia = null } = {}) {
    const css = rawCss.replace(/\/\*[\s\S]*?\*\//g, '');
    let i = 0;
    const n = css.length;

    function parseBlock(endChar) {
        let out = '';
        while (i < n) {
            while (i < n && /\s/.test(css[i])) i++;
            if (i >= n || css[i] === endChar) {
                if (i < n && css[i] === endChar) i++;
                break;
            }
            const start = i;
            let braceIdx = -1;
            let semiIdx = -1;
            let paren = 0;
            while (i < n) {
                const ch = css[i];
                if (ch === '(') paren++;
                else if (ch === ')') paren = Math.max(0, paren - 1);
                else if (ch === '{' && paren === 0) { braceIdx = i; i++; break; }
                else if (ch === ';' && paren === 0) { semiIdx = i; i++; break; }
                else if (ch === endChar && paren === 0) { break; }
                i++;
            }
            if (semiIdx !== -1) {
                out += css.slice(start, semiIdx + 1) + '\n';
                continue;
            }
            if (braceIdx === -1) break;
            const prelude = css.slice(start, braceIdx).trim();

            if (prelude.startsWith('@media') || prelude.startsWith('@supports')) {
                const inner = parseBlock('}');
                if (dropMedia && dropMedia.test(prelude)) continue;
                if (unwrapMedia && unwrapMedia.test(prelude)) {
                    out += inner;
                } else {
                    out += `${prelude} {\n${inner}}\n`;
                }
            } else if (prelude.startsWith('@')) {
                // @font-face, @keyframes, etc.: read balanced block verbatim
                let depth = 1;
                const bodyStart = i;
                while (i < n && depth > 0) {
                    if (css[i] === '{') depth++;
                    else if (css[i] === '}') depth--;
                    i++;
                }
                const body = css.slice(bodyStart, i - 1);
                out += `${prelude} {${body}}\n`;
            } else {
                // Regular rule block
                let depth = 1;
                const bodyStart = i;
                while (i < n && depth > 0) {
                    if (css[i] === '{') depth++;
                    else if (css[i] === '}') depth--;
                    i++;
                }
                const body = css.slice(bodyStart, i - 1);
                const scopedSels = splitTopLevelCommas(prelude)
                    .map(s => prefixSingleSelector(s, scopeSelector))
                    .join(', ');
                out += `${scopedSels} {${body}}\n`;
            }
        }
        return out;
    }

    return parseBlock(null);
}

export function artboard(name, width, height, theme, innerHtml, extraClass = '', extraAttrs = '') {
    const dim = `${width}×${height}`;
    return `<div class="figma-artboard-wrap" data-figma-name="${escapeHtml(name)}" style="width:${width}px;">
  <div class="figma-artboard-label">
    <span>${escapeHtml(name)}</span>
    <span class="figma-artboard-size">${dim}</span>
  </div>
  <div class="figma-frame ${extraClass}" data-theme="${theme}" data-figma-frame="${escapeHtml(name)}" style="width:${width}px;height:${height}px;" ${extraAttrs}>${innerHtml}</div>
</div>`;
}

export function section(title, bodyHtml) {
    return `<section class="figma-section" data-figma-section="${escapeHtml(title)}">
  <h2 class="figma-section-title">${escapeHtml(title)}</h2>
  <div class="figma-row">${bodyHtml}</div>
</section>`;
}

export function wrapDocument({ title, subtitle, styles, bodyHtml }) {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(title)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
${boardShellCss()}
${styles}
</style>
</head>
<body class="figma-canvas">
  <header class="figma-header">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(subtitle)}</p>
  </header>
  ${bodyHtml}
</body>
</html>
`;
}
