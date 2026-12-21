import test from 'node:test';
import assert from 'node:assert/strict';
import { qrFlatMatrix, qrMatrix, qrSvg, qrSvgString } from '../../ext/glue/qr.js';

function checkFinder(modules, x0, y0) {
    for (let dy = 0; dy < 7; dy++) {
        for (let dx = 0; dx < 7; dx++) {
            const dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
            const expected = dist !== 2;
            assert.equal(modules[y0 + dy][x0 + dx], expected, `finder mismatch at (${x0 + dx}, ${y0 + dy})`);
        }
    }
}

function readFormatCopies(modules) {
    const size = modules.length;
    let copy1 = 0;
    for (let i = 14; i >= 9; i--) copy1 = (copy1 << 1) | (modules[8][14 - i] ? 1 : 0);
    copy1 = (copy1 << 1) | (modules[8][7] ? 1 : 0);
    copy1 = (copy1 << 1) | (modules[8][8] ? 1 : 0);
    copy1 = (copy1 << 1) | (modules[7][8] ? 1 : 0);
    for (let i = 5; i >= 0; i--) copy1 = (copy1 << 1) | (modules[i][8] ? 1 : 0);

    let copy2 = 0;
    for (let i = 14; i >= 8; i--) copy2 = (copy2 << 1) | (modules[size - 15 + i][8] ? 1 : 0);
    for (let i = 7; i >= 0; i--) copy2 = (copy2 << 1) | (modules[8][size - 1 - i] ? 1 : 0);
    return { copy1, copy2 };
}

test('qrMatrix encodes short payload as Version 1 (21x21) with valid finders, timing, and format bits', () => {
    const res = qrMatrix('hello');
    assert.equal(res.version, 1);
    assert.equal(res.size, 21);
    assert.equal(res.modules.length, 21);
    assert.equal(res.modules[0].length, 21);

    checkFinder(res.modules, 0, 0);
    checkFinder(res.modules, 14, 0);
    checkFinder(res.modules, 0, 14);

    assert.equal(res.modules[res.size - 8][8], true);

    for (let i = 8; i < res.size - 8; i++) {
        assert.equal(res.modules[6][i], i % 2 === 0);
        assert.equal(res.modules[i][6], i % 2 === 0);
    }

    const { copy1, copy2 } = readFormatCopies(res.modules);
    assert.equal(copy1, copy2);
    const unmasked = copy1 ^ 0x5412;
    assert.equal((unmasked >>> 13) & 0b11, 0b01);
    assert.equal((unmasked >>> 10) & 0b111, res.mask);
});

test('qrMatrix encodes ~95B rw-pair://v1 URI cleanly as Version 5 (37x37)', () => {
    const uri = 'rw-pair://v1?id=browser-sw-0123456789abcdef&fp=0123456789abcdef0123456789abcdef&name=Firefox';
    assert.ok(uri.length >= 90 && uri.length <= 105);
    const res = qrMatrix(uri);
    assert.equal(res.version, 5);
    assert.equal(res.size, 37);
    checkFinder(res.modules, 0, 0);
    checkFinder(res.modules, res.size - 7, 0);
    checkFinder(res.modules, 0, res.size - 7);
    const { copy1, copy2 } = readFormatCopies(res.modules);
    assert.equal(copy1, copy2);
});

test('qrMatrix encodes ~900B rw-pub:1/3:... pubkey frame cleanly as Version 21 (101x101)', () => {
    const frame = 'rw-pub:1/3:a1b2c3d4:' + 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.repeat(27) + 'abcd123456789012';
    assert.ok(frame.length >= 890 && frame.length <= 920);
    const res = qrMatrix(frame);
    assert.equal(res.version, 21);
    assert.equal(res.size, 101);
    checkFinder(res.modules, 0, 0);
    checkFinder(res.modules, res.size - 7, 0);
    checkFinder(res.modules, 0, res.size - 7);
    assert.equal(res.modules[res.size - 8][8], true);
    const { copy1, copy2 } = readFormatCopies(res.modules);
    assert.equal(copy1, copy2);
});

test('qrSvg produces a crisp single-path SVG with 2-module quiet zone and accessibility attributes', () => {
    const uri = 'rw-pair://v1?id=dev1&fp=abcdef0123456789&name=Laptop';
    const svg = qrSvg(uri, { size: 180, label: 'Device pairing QR' });
    assert.equal(typeof svg, 'string');
    const m = qrMatrix(uri);
    const dim = m.size + 4;
    assert.ok(svg.includes(`viewBox="0 0 ${dim} ${dim}"`));
    assert.ok(svg.includes('width="180" height="180"'));
    assert.ok(svg.includes('role="img"'));
    assert.ok(svg.includes('aria-label="Device pairing QR"'));
    assert.equal((svg.match(/<path\b/g) || []).length, 1);

    const escaped = qrSvgString('hello', { label: 'A & "B" <C>' });
    assert.ok(escaped.includes('aria-label="A &amp; &quot;B&quot; &lt;C&gt;"'));
});

test('qrMatrix rejects empty and oversized payloads', () => {
    assert.throws(() => qrMatrix(''), /required/);
    assert.throws(() => qrFlatMatrix(''), /required/);
    assert.throws(() => qrMatrix('x'.repeat(1300)), /too large/);
});

test('qrFlatMatrix matches qrMatrix bit-for-bit across versions and returns independent buffers', () => {
    const payloads = [
        'hello',
        'UTF-8 café 🚀 日本語',
        'rw-pair://v1?id=browser-sw-0123456789abcdef&fp=0123456789abcdef0123456789abcdef&name=Firefox',
        'a'.repeat(250),
        'rw-pub:1/3:a1b2c3d4:' + 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.repeat(27) + 'abcd123456789012',
        '0123456789abcdef'.repeat(75),
    ];

    const first = qrFlatMatrix(payloads[0]);
    const snapshot = first.modules.slice();
    for (const text of payloads) {
        const flat = qrFlatMatrix(text);
        const grid = qrMatrix(text);
        assert.ok(flat.modules instanceof Uint8Array);
        assert.equal(flat.version, grid.version);
        assert.equal(flat.size, grid.size);
        assert.equal(flat.mask, grid.mask);
        assert.equal(flat.modules.length, grid.size * grid.size);
        for (let y = 0; y < grid.size; y++) {
            for (let x = 0; x < grid.size; x++) {
                assert.equal(flat.modules[y * grid.size + x], grid.modules[y][x] ? 1 : 0,
                    `mismatch at (${x},${y}) for V${grid.version}`);
            }
        }
    }
    assert.deepEqual(first.modules, snapshot);
});

test('qrSvgString run-length SVG path covers exact dark modules with zero overlap or drift', () => {
    const quiet = 2;
    const payloads = [
        'hello',
        'rw-pair://v1?id=browser-sw-0123456789abcdef&fp=0123456789abcdef0123456789abcdef&name=Firefox',
        'rw-pub:1/3:a1b2c3d4:' + 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.repeat(27) + 'abcd123456789012',
    ];

    for (const text of payloads) {
        const { size, modules } = qrFlatMatrix(text);
        const svg = qrSvgString(text, { quiet });
        const match = svg.match(/<path d="([^"]+)"/);
        assert.ok(match, 'SVG must contain path d attribute');
        const d = match[1];

        const reconstructed = new Uint8Array(size * size);
        const tokenRe = /([Mmh])([^Mmh]+)/g;
        let cx = 0;
        let cy = 0;
        let tok;
        while ((tok = tokenRe.exec(d)) !== null) {
            const cmd = tok[1];
            const nums = tok[2].trim().split(/[\s,]+/).map(Number);
            if (cmd === 'M') {
                cx = nums[0];
                cy = nums[1];
            } else if (cmd === 'm') {
                cx += nums[0];
                cy += nums[1];
            } else if (cmd === 'h') {
                const run = nums[0];
                assert.ok(run >= 1 && Number.isInteger(run), `invalid run length ${run}`);
                const row = Math.round(cy - 0.5) - quiet;
                assert.equal(cy, row + quiet + 0.5, `unexpected stroke y=${cy}`);
                const startX = cx - quiet;
                assert.ok(row >= 0 && row < size, `row out of bounds: ${row}`);
                assert.ok(startX >= 0 && startX + run <= size, `run out of bounds: [${startX}, ${startX + run})`);
                for (let k = 0; k < run; k++) {
                    const idx = row * size + startX + k;
                    assert.equal(reconstructed[idx], 0, `overlapping module at (${startX + k}, ${row})`);
                    reconstructed[idx] = 1;
                }
                cx += run;
            }
        }
        assert.deepEqual(reconstructed, modules, `SVG path mismatch for size=${size}`);
    }
});
