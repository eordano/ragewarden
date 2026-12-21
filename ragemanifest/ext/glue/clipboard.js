
function execCommandCopy(text) {
    if (typeof document === 'undefined' || !document.body) return false;
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:-1000px;left:-1000px;opacity:0;';
    document.body.appendChild(ta);
    let ok = false;
    try {
        ta.select();
        ta.setSelectionRange(0, ta.value.length);
        ok = document.execCommand('copy');
    } catch {
        ok = false;
    } finally {
        ta.value = '';
        ta.remove();
    }
    return ok;
}

export async function writeClipboard(text) {
    if (typeof text !== 'string' || text.length === 0) {
        throw new Error('clipboard: refusing to copy an empty value');
    }
    let asyncErr = null;
    if (typeof navigator !== 'undefined'
        && navigator.clipboard
        && typeof navigator.clipboard.writeText === 'function') {
        try {
            await navigator.clipboard.writeText(text);
            return 'navigator.clipboard';
        } catch (e) {
            asyncErr = e;
        }
    }
    if (execCommandCopy(text)) return 'execCommand';
    throw new Error(
        'clipboard write was refused by the browser'
        + (asyncErr ? `: ${(asyncErr && asyncErr.message) || asyncErr}` : '')
        + '. Nothing was copied.',
    );
}

export async function clearClipboard() {
    try {
        await writeClipboard(' ');
        return true;
    } catch {
        return false;
    }
}
