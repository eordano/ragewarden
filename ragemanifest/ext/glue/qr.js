
const SVG_NS = 'http://www.w3.org/2000/svg';
const TEXT_ENCODER = new TextEncoder();

const ECC_L = [
    null,
    [7, 1],
    [10, 1],
    [15, 1],
    [20, 1],
    [26, 1],
    [18, 2],
    [20, 2],
    [24, 2],
    [30, 2],
    [18, 4],
    [20, 4],
    [24, 4],
    [26, 4],
    [30, 4],
    [22, 6],
    [24, 6],
    [28, 6],
    [30, 6],
    [28, 7],
    [28, 8],
    [28, 8],
    [28, 9],
    [30, 9],
    [30, 10],
    [26, 12],
];

export const MAX_VERSION = 25;

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
    let x = 1;
    for (let i = 0; i < 255; i++) {
        GF_EXP[i] = x;
        GF_EXP[i + 255] = x;
        GF_LOG[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11d;
    }
    GF_EXP[510] = 1;
    GF_EXP[511] = 2;
}

const FORMAT_BITS_L = new Uint16Array(8);
for (let mask = 0; mask < 8; mask++) {
    const data = (0b01 << 3) | mask;
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    FORMAT_BITS_L[mask] = ((data << 10) | rem) ^ 0x5412;
}

const TOTAL_CW = new Uint16Array(MAX_VERSION + 1);
const DATA_CAP_CW = new Uint16Array(MAX_VERSION + 1);
for (let v = 1; v <= MAX_VERSION; v++) {
    let total = (16 * v + 128) * v + 64;
    if (v >= 2) {
        const numAlign = ((v / 7) | 0) + 2;
        total -= (25 * numAlign - 10) * numAlign - 55;
        if (v >= 7) total -= 36;
    }
    const totalCw = total >> 3;
    const [ecPerBlock, numBlocks] = ECC_L[v];
    TOTAL_CW[v] = totalCw;
    DATA_CAP_CW[v] = totalCw - ecPerBlock * numBlocks;
}

const INT_STR = Array.from({ length: 130 }, (_, i) => String(i));
const HALF_STR = Array.from({ length: 130 }, (_, i) => `${i}.5`);

const RS_GEN_CACHE = new Map();

function rsGeneratorLogs(degree) {
    let cached = RS_GEN_CACHE.get(degree);
    if (cached) return cached;
    const poly = new Uint8Array(degree);
    poly[degree - 1] = 1;
    for (let i = 0; i < degree; i++) {
        for (let j = 0; j < degree; j++) {
            const p = poly[j];
            poly[j] = p === 0 ? 0 : GF_EXP[GF_LOG[p] + i];
            if (j + 1 < degree) poly[j] ^= poly[j + 1];
        }
    }
    const genLog = new Uint8Array(degree);
    for (let j = 0; j < degree; j++) {
        genLog[j] = poly[j] === 0 ? 255 : GF_LOG[poly[j]];
    }
    RS_GEN_CACHE.set(degree, genLog);
    return genLog;
}

// Reusable scratch buffers (synchronous single-call usage only)
const RS_SCRATCH = new Uint8Array(256);
let ROW_SCRATCH = new Uint32Array(0);
let COL_SCRATCH = new Uint32Array(0);

const VERSION_TEMPLATES = new Array(MAX_VERSION + 1);

function wordMask(count, w) {
    const rem = count - (w << 5);
    if (rem <= 0) return 0;
    if (rem >= 32) return 0xffffffff;
    return 0xffffffff >>> (32 - rem);
}

function popcnt32(x) {
    x = x - ((x >>> 1) & 0x55555555);
    x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
    return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

function maskBit(mask, x, y) {
    switch (mask) {
        case 0: return ((x + y) & 1) === 0;
        case 1: return (y & 1) === 0;
        case 2: return x % 3 === 0;
        case 3: return (x + y) % 3 === 0;
        case 4: return (((x / 3) | 0) + (y >> 1) & 1) === 0;
        case 5: return (x * y) % 6 === 0;
        case 6: return (x * y) % 6 < 3;
        case 7: return (((x + y) + (x * y) % 3) & 1) === 0;
        default: return false;
    }
}

function alignmentPositions(version) {
    if (version === 1) return [];
    const numAlign = ((version / 7) | 0) + 2;
    const step = Math.ceil((version * 4 + 4) / (numAlign * 2 - 2)) * 2;
    const pos = [6];
    for (let c = version * 4 + 10; pos.length < numAlign; c -= step) {
        pos.splice(1, 0, c);
    }
    return pos;
}

function selectVersion(byteLen) {
    for (let v = 1; v <= MAX_VERSION; v++) {
        const headerBytes = v <= 9 ? 2 : 3;
        if (byteLen + headerBytes <= DATA_CAP_CW[v]) return v;
    }
    throw new Error(`QR payload too large (${byteLen} bytes; max ${DATA_CAP_CW[MAX_VERSION] - 3})`);
}

function buildDataCodewords(bytes, version) {
    const capCw = DATA_CAP_CW[version];
    const out = new Uint8Array(capCw);
    const len = bytes.length;
    let outIdx;
    let prev;

    if (version <= 9) {
        out[0] = 0x40 | (len >>> 4);
        prev = len & 0x0f;
        outIdx = 1;
    } else {
        out[0] = 0x40 | ((len >>> 12) & 0x0f);
        out[1] = (len >>> 4) & 0xff;
        prev = len & 0x0f;
        outIdx = 2;
    }

    for (let i = 0; i < len; i++) {
        const b = bytes[i];
        out[outIdx++] = (prev << 4) | (b >>> 4);
        prev = b & 0x0f;
    }
    out[outIdx++] = prev << 4;

    for (let pad = 0xec; outIdx < capCw; outIdx++, pad ^= 0xec ^ 0x11) {
        out[outIdx] = pad;
    }
    return out;
}

function interleaveWithEcc(dataCw, version) {
    const totalCw = TOTAL_CW[version];
    const [ecLen, numBlocks] = ECC_L[version];
    const numShort = numBlocks - (totalCw % numBlocks);
    const shortLen = (totalCw / numBlocks) | 0;
    const shortDataLen = shortLen - ecLen;
    const genLog = rsGeneratorLogs(ecLen);

    const out = new Uint8Array(totalCw);
    const ecStart = dataCw.length;
    const shortStride = shortDataLen * numBlocks;
    let offset = 0;

    for (let b = 0; b < numBlocks; b++) {
        const dLen = shortDataLen + (b < numShort ? 0 : 1);

        for (let i = 0; i < shortDataLen; i++) {
            out[i * numBlocks + b] = dataCw[offset + i];
        }
        if (dLen > shortDataLen) {
            out[shortStride + (b - numShort)] = dataCw[offset + shortDataLen];
        }

        for (let i = 0; i < dLen; i++) RS_SCRATCH[i] = dataCw[offset + i];
        RS_SCRATCH.fill(0, dLen, dLen + ecLen);
        for (let i = 0; i < dLen; i++) {
            const factor = RS_SCRATCH[i];
            if (factor === 0) continue;
            const logF = GF_LOG[factor];
            const base = i + 1;
            for (let j = 0; j < ecLen; j++) {
                const gLog = genLog[j];
                if (gLog !== 255) RS_SCRATCH[base + j] ^= GF_EXP[logF + gLog];
            }
        }

        for (let i = 0; i < ecLen; i++) {
            out[ecStart + i * numBlocks + b] = RS_SCRATCH[dLen + i];
        }
        offset += dLen;
    }
    return out;
}

function getVersionTemplate(version) {
    let tpl = VERSION_TEMPLATES[version];
    if (tpl) return tpl;

    const size = 17 + version * 4;
    const n2 = size * size;
    const W = (size + 31) >>> 5;
    const base = new Uint8Array(n2);
    const isFunc = new Uint8Array(n2);

    const set = (x, y, dark) => {
        if (x < 0 || y < 0 || x >= size || y >= size) return;
        const idx = y * size + x;
        base[idx] = dark ? 1 : 0;
        isFunc[idx] = 1;
    };

    for (let i = 0; i < size; i++) {
        const dark = (i & 1) === 0;
        set(6, i, dark);
        set(i, 6, dark);
    }

    const drawFinder = (cx, cy) => {
        for (let dy = -4; dy <= 4; dy++) {
            for (let dx = -4; dx <= 4; dx++) {
                const dist = Math.max(Math.abs(dx), Math.abs(dy));
                set(cx + dx, cy + dy, dist !== 2 && dist !== 4);
            }
        }
    };
    drawFinder(3, 3);
    drawFinder(size - 4, 3);
    drawFinder(3, size - 4);

    const align = alignmentPositions(version);
    for (let i = 0; i < align.length; i++) {
        for (let j = 0; j < align.length; j++) {
            if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) {
                continue;
            }
            const cx = align[i];
            const cy = align[j];
            for (let dy = -2; dy <= 2; dy++) {
                for (let dx = -2; dx <= 2; dx++) {
                    set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
                }
            }
        }
    }

    // Reserve format bits (all 0 in base so XOR with maskRowXor/maskColXor writes them directly)
    for (let i = 0; i <= 5; i++) set(8, i, false);
    set(8, 7, false);
    set(8, 8, false);
    set(7, 8, false);
    for (let i = 9; i < 15; i++) set(14 - i, 8, false);
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, false);
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, false);
    set(8, size - 8, true);

    if (version >= 7) {
        let rem = version;
        for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
        const bits = (version << 12) | rem;
        for (let i = 0; i < 18; i++) {
            const dark = ((bits >>> i) & 1) !== 0;
            const a = size - 11 + (i % 3);
            const b = (i / 3) | 0;
            set(a, b, dark);
            set(b, a, dark);
        }
    }

    const isData = new Uint8Array(n2);
    let dataCount = 0;
    for (let i = 0; i < n2; i++) {
        const d = isFunc[i] ^ 1;
        isData[i] = d;
        dataCount += d;
    }

    const dataRowWord = new Uint16Array(dataCount);
    const dataRowShift = new Uint8Array(dataCount);
    const dataColWord = new Uint16Array(dataCount);
    const dataColShift = new Uint8Array(dataCount);
    let orderIdx = 0;
    let upward = true;
    for (let right = size - 1; right >= 1; right -= 2) {
        if (right === 6) right = 5;
        for (let vert = 0; vert < size; vert++) {
            const y = upward ? size - 1 - vert : vert;
            const row = y * size;
            for (let j = 0; j < 2; j++) {
                const x = right - j;
                const idx = row + x;
                if (isData[idx]) {
                    dataRowWord[orderIdx] = y * W + (x >>> 5);
                    dataRowShift[orderIdx] = x & 31;
                    dataColWord[orderIdx] = x * W + (y >>> 5);
                    dataColShift[orderIdx] = y & 31;
                    orderIdx++;
                }
            }
        }
        upward = !upward;
    }

    const wordTotal = size * W;
    const baseRows = new Uint32Array(wordTotal);
    const baseCols = new Uint32Array(wordTotal);
    for (let y = 0; y < size; y++) {
        const row = y * size;
        const rBase = y * W;
        const cw = y >>> 5;
        const cBit = 1 << (y & 31);
        for (let x = 0; x < size; x++) {
            if (base[row + x]) {
                baseRows[rBase + (x >>> 5)] |= 1 << (x & 31);
                baseCols[x * W + cw] |= cBit;
            }
        }
    }

    const maskRowXor = new Array(8);
    const maskColXor = new Array(8);
    for (let m = 0; m < 8; m++) {
        const mRows = new Uint32Array(wordTotal);
        const mCols = new Uint32Array(wordTotal);
        for (let y = 0; y < size; y++) {
            const row = y * size;
            const rBase = y * W;
            const cw = y >>> 5;
            const cBit = 1 << (y & 31);
            for (let x = 0; x < size; x++) {
                if (isData[row + x] && maskBit(m, x, y)) {
                    mRows[rBase + (x >>> 5)] |= 1 << (x & 31);
                    mCols[x * W + cw] |= cBit;
                }
            }
        }
        const fBits = FORMAT_BITS_L[m];
        const setFmt = (x, y, bit) => {
            if (!bit) return;
            mRows[y * W + (x >>> 5)] |= 1 << (x & 31);
            mCols[x * W + (y >>> 5)] |= 1 << (y & 31);
        };
        for (let i = 0; i <= 5; i++) setFmt(8, i, (fBits >>> i) & 1);
        setFmt(8, 7, (fBits >>> 6) & 1);
        setFmt(8, 8, (fBits >>> 7) & 1);
        setFmt(7, 8, (fBits >>> 8) & 1);
        for (let i = 9; i < 15; i++) setFmt(14 - i, 8, (fBits >>> i) & 1);
        for (let i = 0; i < 8; i++) setFmt(size - 1 - i, 8, (fBits >>> i) & 1);
        for (let i = 8; i < 15; i++) setFmt(8, size - 15 + i, (fBits >>> i) & 1);

        maskRowXor[m] = mRows;
        maskColXor[m] = mCols;
    }

    const tm0 = wordMask(size, 0), tm1 = wordMask(size, 1), tm2 = wordMask(size, 2), tm3 = wordMask(size, 3);
    const em0 = wordMask(size - 1, 0), em1 = wordMask(size - 1, 1), em2 = wordMask(size - 1, 2), em3 = wordMask(size - 1, 3);
    const nm0 = wordMask(size - 10, 0), nm1 = wordMask(size - 10, 1), nm2 = wordMask(size - 10, 2), nm3 = wordMask(size - 10, 3);

    tpl = {
        size, n2, W, wordTotal,
        dataRowWord, dataRowShift, dataColWord, dataColShift,
        baseRows, baseCols, maskRowXor, maskColXor,
        tm0, tm1, tm2, tm3,
        em0, em1, em2, em3,
        nm0, nm1, nm2, nm3,
    };
    VERSION_TEMPLATES[version] = tpl;
    return tpl;
}

function penaltyScoreSWAR(uRows, uCols, mRows, mCols, tpl) {
    const {
        size, W,
        tm0, tm1, tm2, tm3,
        em0, em1, em2, em3,
        nm0, nm1, nm2, nm3,
    } = tpl;

    let r1Bits = 0;
    let r1Starts = 0;
    let r3Count = 0;
    let blocks = 0;
    let dark = 0;

    let prevA0 = 0, prevA1 = 0, prevA2 = 0, prevA3 = 0;
    for (let y = 0; y < size; y++) {
        const off = y * W;
        const b0 = uRows[off] ^ mRows[off];
        const b1 = W > 1 ? (uRows[off + 1] ^ mRows[off + 1]) : 0;
        const b2 = W > 2 ? (uRows[off + 2] ^ mRows[off + 2]) : 0;
        const b3 = W > 3 ? (uRows[off + 3] ^ mRows[off + 3]) : 0;

        dark += popcnt32(b0);
        if (W > 1) dark += popcnt32(b1);
        if (W > 2) dark += popcnt32(b2);
        if (W > 3) dark += popcnt32(b3);

        const b0s1 = (b0 >>> 1) | (b1 << 31);
        const b1s1 = W > 1 ? ((b1 >>> 1) | (b2 << 31)) : 0;
        const b2s1 = W > 2 ? ((b2 >>> 1) | (b3 << 31)) : 0;
        const b3s1 = W > 3 ? (b3 >>> 1) : 0;

        const e0 = (~(b0 ^ b0s1)) & em0;
        const e1 = W > 1 ? ((~(b1 ^ b1s1)) & em1) : 0;
        const e2 = W > 2 ? ((~(b2 ^ b2s1)) & em2) : 0;
        const e3 = W > 3 ? ((~(b3 ^ b3s1)) & em3) : 0;

        const q0 = e0 & ((e0 >>> 1) | (e1 << 31));
        const q1 = W > 1 ? (e1 & ((e1 >>> 1) | (e2 << 31))) : 0;
        const q2 = W > 2 ? (e2 & ((e2 >>> 1) | (e3 << 31))) : 0;
        const q3 = W > 3 ? (e3 & (e3 >>> 1)) : 0;

        const r0 = q0 & ((q0 >>> 2) | (q1 << 30));
        const r1 = W > 1 ? (q1 & ((q1 >>> 2) | (q2 << 30))) : 0;
        const r2 = W > 2 ? (q2 & ((q2 >>> 2) | (q3 << 30))) : 0;
        const r3 = W > 3 ? (q3 & (q3 >>> 2)) : 0;

        if (r0) { r1Bits += popcnt32(r0); r1Starts += popcnt32(r0 & ~(r0 << 1)); }
        if (r1) { r1Bits += popcnt32(r1); r1Starts += popcnt32(r1 & ~((r1 << 1) | (r0 >>> 31))); }
        if (r2) { r1Bits += popcnt32(r2); r1Starts += popcnt32(r2 & ~((r2 << 1) | (r1 >>> 31))); }
        if (r3) { r1Bits += popcnt32(r3); r1Starts += popcnt32(r3 & ~((r3 << 1) | (r2 >>> 31))); }

        if (y > 0) {
            const sv0 = ~(prevA0 ^ b0);
            const sv1 = W > 1 ? ~(prevA1 ^ b1) : 0;
            const sv2 = W > 2 ? ~(prevA2 ^ b2) : 0;
            const sv3 = W > 3 ? ~(prevA3 ^ b3) : 0;
            blocks += popcnt32(sv0 & ((sv0 >>> 1) | (sv1 << 31)) & e0);
            if (W > 1) blocks += popcnt32(sv1 & ((sv1 >>> 1) | (sv2 << 31)) & e1);
            if (W > 2) blocks += popcnt32(sv2 & ((sv2 >>> 1) | (sv3 << 31)) & e2);
            if (W > 3) blocks += popcnt32(sv3 & (sv3 >>> 1) & e3);
        }
        prevA0 = b0; prevA1 = b1; prevA2 = b2; prevA3 = b3;

        const c0 = b0 & ~b0s1
            & ((b0 >>> 2) | (b1 << 30))
            & ((b0 >>> 3) | (b1 << 29))
            & ((b0 >>> 4) | (b1 << 28))
            & ~((b0 >>> 5) | (b1 << 27))
            & ((b0 >>> 6) | (b1 << 26));
        const c1 = W > 1 ? (b1 & ~b1s1
            & ((b1 >>> 2) | (b2 << 30))
            & ((b1 >>> 3) | (b2 << 29))
            & ((b1 >>> 4) | (b2 << 28))
            & ~((b1 >>> 5) | (b2 << 27))
            & ((b1 >>> 6) | (b2 << 26))) : 0;
        const c2 = W > 2 ? (b2 & ~b2s1
            & ((b2 >>> 2) | (b3 << 30))
            & ((b2 >>> 3) | (b3 << 29))
            & ((b2 >>> 4) | (b3 << 28))
            & ~((b2 >>> 5) | (b3 << 27))
            & ((b2 >>> 6) | (b3 << 26))) : 0;
        const c3 = W > 3 ? (b3 & ~b3s1
            & (b3 >>> 2) & (b3 >>> 3) & (b3 >>> 4) & ~(b3 >>> 5) & (b3 >>> 6)) : 0;

        if (c0 | c1 | c2 | c3) {
            const z0 = (~b0) & tm0;
            const z1 = W > 1 ? ((~b1) & tm1) : 0;
            const z2 = W > 2 ? ((~b2) & tm2) : 0;
            const z3 = W > 3 ? ((~b3) & tm3) : 0;

            const z2_0 = z0 & ((z0 >>> 1) | (z1 << 31));
            const z2_1 = W > 1 ? (z1 & ((z1 >>> 1) | (z2 << 31))) : 0;
            const z2_2 = W > 2 ? (z2 & ((z2 >>> 1) | (z3 << 31))) : 0;
            const z2_3 = W > 3 ? (z3 & (z3 >>> 1)) : 0;

            const z4_0 = z2_0 & ((z2_0 >>> 2) | (z2_1 << 30));
            const z4_1 = W > 1 ? (z2_1 & ((z2_1 >>> 2) | (z2_2 << 30))) : 0;
            const z4_2 = W > 2 ? (z2_2 & ((z2_2 >>> 2) | (z2_3 << 30))) : 0;
            const z4_3 = W > 3 ? (z2_3 & (z2_3 >>> 2)) : 0;

            const a0 = c0 & ((z4_0 >>> 7) | (z4_1 << 25)) & nm0;
            const p0 = z4_0 & ((c0 >>> 4) | (c1 << 28)) & nm0;
            if (a0) r3Count += popcnt32(a0);
            if (p0) r3Count += popcnt32(p0);
            if (W > 1) {
                const a1 = c1 & ((z4_1 >>> 7) | (z4_2 << 25)) & nm1;
                const p1 = z4_1 & ((c1 >>> 4) | (c2 << 28)) & nm1;
                if (a1) r3Count += popcnt32(a1);
                if (p1) r3Count += popcnt32(p1);
            }
            if (W > 2) {
                const a2 = c2 & ((z4_2 >>> 7) | (z4_3 << 25)) & nm2;
                const p2 = z4_2 & ((c2 >>> 4) | (c3 << 28)) & nm2;
                if (a2) r3Count += popcnt32(a2);
                if (p2) r3Count += popcnt32(p2);
            }
            if (W > 3) {
                const a3 = c3 & (z4_3 >>> 7) & nm3;
                const p3 = z4_3 & (c3 >>> 4) & nm3;
                if (a3) r3Count += popcnt32(a3);
                if (p3) r3Count += popcnt32(p3);
            }
        }
    }

    for (let x = 0; x < size; x++) {
        const off = x * W;
        const b0 = uCols[off] ^ mCols[off];
        const b1 = W > 1 ? (uCols[off + 1] ^ mCols[off + 1]) : 0;
        const b2 = W > 2 ? (uCols[off + 2] ^ mCols[off + 2]) : 0;
        const b3 = W > 3 ? (uCols[off + 3] ^ mCols[off + 3]) : 0;

        const b0s1 = (b0 >>> 1) | (b1 << 31);
        const b1s1 = W > 1 ? ((b1 >>> 1) | (b2 << 31)) : 0;
        const b2s1 = W > 2 ? ((b2 >>> 1) | (b3 << 31)) : 0;
        const b3s1 = W > 3 ? (b3 >>> 1) : 0;

        const e0 = (~(b0 ^ b0s1)) & em0;
        const e1 = W > 1 ? ((~(b1 ^ b1s1)) & em1) : 0;
        const e2 = W > 2 ? ((~(b2 ^ b2s1)) & em2) : 0;
        const e3 = W > 3 ? ((~(b3 ^ b3s1)) & em3) : 0;

        const q0 = e0 & ((e0 >>> 1) | (e1 << 31));
        const q1 = W > 1 ? (e1 & ((e1 >>> 1) | (e2 << 31))) : 0;
        const q2 = W > 2 ? (e2 & ((e2 >>> 1) | (e3 << 31))) : 0;
        const q3 = W > 3 ? (e3 & (e3 >>> 1)) : 0;

        const r0 = q0 & ((q0 >>> 2) | (q1 << 30));
        const r1 = W > 1 ? (q1 & ((q1 >>> 2) | (q2 << 30))) : 0;
        const r2 = W > 2 ? (q2 & ((q2 >>> 2) | (q3 << 30))) : 0;
        const r3 = W > 3 ? (q3 & (q3 >>> 2)) : 0;

        if (r0) { r1Bits += popcnt32(r0); r1Starts += popcnt32(r0 & ~(r0 << 1)); }
        if (r1) { r1Bits += popcnt32(r1); r1Starts += popcnt32(r1 & ~((r1 << 1) | (r0 >>> 31))); }
        if (r2) { r1Bits += popcnt32(r2); r1Starts += popcnt32(r2 & ~((r2 << 1) | (r1 >>> 31))); }
        if (r3) { r1Bits += popcnt32(r3); r1Starts += popcnt32(r3 & ~((r3 << 1) | (r2 >>> 31))); }

        const c0 = b0 & ~b0s1
            & ((b0 >>> 2) | (b1 << 30))
            & ((b0 >>> 3) | (b1 << 29))
            & ((b0 >>> 4) | (b1 << 28))
            & ~((b0 >>> 5) | (b1 << 27))
            & ((b0 >>> 6) | (b1 << 26));
        const c1 = W > 1 ? (b1 & ~b1s1
            & ((b1 >>> 2) | (b2 << 30))
            & ((b1 >>> 3) | (b2 << 29))
            & ((b1 >>> 4) | (b2 << 28))
            & ~((b1 >>> 5) | (b2 << 27))
            & ((b1 >>> 6) | (b2 << 26))) : 0;
        const c2 = W > 2 ? (b2 & ~b2s1
            & ((b2 >>> 2) | (b3 << 30))
            & ((b2 >>> 3) | (b3 << 29))
            & ((b2 >>> 4) | (b3 << 28))
            & ~((b2 >>> 5) | (b3 << 27))
            & ((b2 >>> 6) | (b3 << 26))) : 0;
        const c3 = W > 3 ? (b3 & ~b3s1
            & (b3 >>> 2) & (b3 >>> 3) & (b3 >>> 4) & ~(b3 >>> 5) & (b3 >>> 6)) : 0;

        if (c0 | c1 | c2 | c3) {
            const z0 = (~b0) & tm0;
            const z1 = W > 1 ? ((~b1) & tm1) : 0;
            const z2 = W > 2 ? ((~b2) & tm2) : 0;
            const z3 = W > 3 ? ((~b3) & tm3) : 0;

            const z2_0 = z0 & ((z0 >>> 1) | (z1 << 31));
            const z2_1 = W > 1 ? (z1 & ((z1 >>> 1) | (z2 << 31))) : 0;
            const z2_2 = W > 2 ? (z2 & ((z2 >>> 1) | (z3 << 31))) : 0;
            const z2_3 = W > 3 ? (z3 & (z3 >>> 1)) : 0;

            const z4_0 = z2_0 & ((z2_0 >>> 2) | (z2_1 << 30));
            const z4_1 = W > 1 ? (z2_1 & ((z2_1 >>> 2) | (z2_2 << 30))) : 0;
            const z4_2 = W > 2 ? (z2_2 & ((z2_2 >>> 2) | (z2_3 << 30))) : 0;
            const z4_3 = W > 3 ? (z2_3 & (z2_3 >>> 2)) : 0;

            const a0 = c0 & ((z4_0 >>> 7) | (z4_1 << 25)) & nm0;
            const p0 = z4_0 & ((c0 >>> 4) | (c1 << 28)) & nm0;
            if (a0) r3Count += popcnt32(a0);
            if (p0) r3Count += popcnt32(p0);
            if (W > 1) {
                const a1 = c1 & ((z4_1 >>> 7) | (z4_2 << 25)) & nm1;
                const p1 = z4_1 & ((c1 >>> 4) | (c2 << 28)) & nm1;
                if (a1) r3Count += popcnt32(a1);
                if (p1) r3Count += popcnt32(p1);
            }
            if (W > 2) {
                const a2 = c2 & ((z4_2 >>> 7) | (z4_3 << 25)) & nm2;
                const p2 = z4_2 & ((c2 >>> 4) | (c3 << 28)) & nm2;
                if (a2) r3Count += popcnt32(a2);
                if (p2) r3Count += popcnt32(p2);
            }
            if (W > 3) {
                const a3 = c3 & (z4_3 >>> 7) & nm3;
                const p3 = z4_3 & (c3 >>> 4) & nm3;
                if (a3) r3Count += popcnt32(a3);
                if (p3) r3Count += popcnt32(p3);
            }
        }
    }

    let score = r1Bits + (r1Starts << 1) + r3Count * 40 + blocks * 3;
    const total = size * size;
    const k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
    if (k > 0) score += k * 10;
    return score;
}

function encodeBitPacked(text, opts = {}) {
    if (typeof text !== 'string' || text.length === 0) {
        throw new Error('QR text required');
    }
    const bytes = TEXT_ENCODER.encode(text);
    const version = selectVersion(bytes.length);
    const tpl = getVersionTemplate(version);
    const {
        wordTotal, baseRows, baseCols, maskRowXor, maskColXor,
        dataRowWord, dataRowShift, dataColWord, dataColShift,
    } = tpl;

    const dataCw = buildDataCodewords(bytes, version);
    const allCw = interleaveWithEcc(dataCw, version);

    if (ROW_SCRATCH.length < wordTotal) {
        ROW_SCRATCH = new Uint32Array(wordTotal);
        COL_SCRATCH = new Uint32Array(wordTotal);
    }
    const uRows = ROW_SCRATCH;
    const uCols = COL_SCRATCH;
    uRows.set(baseRows);

    const fixedMask = typeof opts.mask === 'number' && opts.mask >= 0 && opts.mask <= 7 ? opts.mask : -1;

    if (fixedMask >= 0) {
        let cellIdx = 0;
        for (let byteIdx = 0; byteIdx < allCw.length; byteIdx++) {
            const b = allCw[byteIdx];
            for (let shift = 7; shift >= 0; shift--) {
                const bit = (b >>> shift) & 1;
                uRows[dataRowWord[cellIdx]] |= bit << dataRowShift[cellIdx];
                cellIdx++;
            }
        }
        return { version, mask: fixedMask, tpl, uRows, mRows: maskRowXor[fixedMask] };
    }

    uCols.set(baseCols);
    let cellIdx = 0;
    for (let byteIdx = 0; byteIdx < allCw.length; byteIdx++) {
        const b = allCw[byteIdx];
        for (let shift = 7; shift >= 0; shift--) {
            const bit = (b >>> shift) & 1;
            uRows[dataRowWord[cellIdx]] |= bit << dataRowShift[cellIdx];
            uCols[dataColWord[cellIdx]] |= bit << dataColShift[cellIdx];
            cellIdx++;
        }
    }

    let bestMask = 0;
    let bestPenalty = Infinity;
    for (let m = 0; m < 8; m++) {
        const p = penaltyScoreSWAR(uRows, uCols, maskRowXor[m], maskColXor[m], tpl);
        if (p < bestPenalty) {
            bestPenalty = p;
            bestMask = m;
        }
    }

    return { version, mask: bestMask, tpl, uRows, mRows: maskRowXor[bestMask] };
}

export function qrFlatMatrix(text, opts = {}) {
    const { version, mask, tpl, uRows, mRows } = encodeBitPacked(text, opts);
    const { size, n2, W } = tpl;
    const modules = new Uint8Array(n2);
    for (let y = 0; y < size; y++) {
        const rowOff = y * size;
        const wOff = y * W;
        for (let w = 0; w < W; w++) {
            let bits = uRows[wOff + w] ^ mRows[wOff + w];
            const xBase = w << 5;
            const limit = xBase + 32 < size ? 32 : size - xBase;
            const dst = rowOff + xBase;
            for (let k = 0; k < limit; k++) {
                modules[dst + k] = (bits >>> k) & 1;
            }
        }
    }
    return { size, version, mask, modules };
}

export function qrMatrix(text, opts = {}) {
    const { version, mask, tpl, uRows, mRows } = encodeBitPacked(text, opts);
    const { size, W } = tpl;
    const modules = new Array(size);
    for (let y = 0; y < size; y++) {
        const row = new Array(size);
        const wOff = y * W;
        for (let w = 0; w < W; w++) {
            const bits = uRows[wOff + w] ^ mRows[wOff + w];
            const xBase = w << 5;
            const limit = xBase + 32 < size ? 32 : size - xBase;
            for (let k = 0; k < limit; k++) {
                row[xBase + k] = ((bits >>> k) & 1) !== 0;
            }
        }
        modules[y] = row;
    }
    return { size, version, mask, modules };
}

function buildPathDataPacked(uRows, mRows, size, W, quiet = 2) {
    let d = '';
    const useLut = quiet >= 0 && (quiet | 0) === quiet && size + quiet < INT_STR.length;
    for (let y = 0; y < size; y++) {
        const wOff = y * W;
        const yStr = useLut ? HALF_STR[y + quiet] : String(y + quiet + 0.5);
        let prevEnd = -1;
        let runStart = -1;
        let x = 0;
        for (let w = 0; w < W; w++) {
            const bits = uRows[wOff + w] ^ mRows[wOff + w];
            const limit = x + 32 < size ? 32 : size - x;
            for (let k = 0; k < limit; k++, x++) {
                if ((bits >>> k) & 1) {
                    if (runStart < 0) runStart = x;
                } else if (runStart >= 0) {
                    const run = x - runStart;
                    if (prevEnd < 0) {
                        d += 'M' + (useLut ? INT_STR[runStart + quiet] : (runStart + quiet)) + ' ' + yStr + 'h' + (useLut ? INT_STR[run] : run);
                    } else {
                        const gap = runStart - prevEnd;
                        d += 'm' + (useLut ? INT_STR[gap] : gap) + ' 0h' + (useLut ? INT_STR[run] : run);
                    }
                    prevEnd = x;
                    runStart = -1;
                }
            }
        }
        if (runStart >= 0) {
            const run = size - runStart;
            if (prevEnd < 0) {
                d += 'M' + (useLut ? INT_STR[runStart + quiet] : (runStart + quiet)) + ' ' + yStr + 'h' + (useLut ? INT_STR[run] : run);
            } else {
                const gap = runStart - prevEnd;
                d += 'm' + (useLut ? INT_STR[gap] : gap) + ' 0h' + (useLut ? INT_STR[run] : run);
            }
        }
    }
    return d;
}

function escapeAttr(s) {
    return String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function qrSvgString(text, { size = 180, label = 'QR code', quiet = 2 } = {}) {
    const { tpl, uRows, mRows } = encodeBitPacked(text);
    const n = tpl.size;
    const dim = n + quiet * 2;
    const d = buildPathDataPacked(uRows, mRows, n, tpl.W, quiet);
    return `<svg xmlns="${SVG_NS}" viewBox="0 0 ${dim} ${dim}" width="${size}" height="${size}" `
        + `role="img" aria-label="${escapeAttr(label)}" shape-rendering="crispEdges">`
        + `<rect width="${dim}" height="${dim}" fill="#ffffff"/>`
        + `<path d="${d}" fill="none" stroke="#1a1a1a" stroke-width="1"/></svg>`;
}

export function qrSvg(text, { size = 180, label = 'QR code', quiet = 2 } = {}) {
    if (typeof document === 'undefined' || typeof document.createElementNS !== 'function') {
        return qrSvgString(text, { size, label, quiet });
    }
    const { tpl, uRows, mRows } = encodeBitPacked(text);
    const n = tpl.size;
    const dim = n + quiet * 2;
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${dim} ${dim}`);
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', String(label));
    svg.setAttribute('shape-rendering', 'crispEdges');

    const bg = document.createElementNS(SVG_NS, 'rect');
    bg.setAttribute('width', String(dim));
    bg.setAttribute('height', String(dim));
    bg.setAttribute('fill', '#ffffff');

    const path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', buildPathDataPacked(uRows, mRows, n, tpl.W, quiet));
    path.setAttribute('fill', 'none');
    path.setAttribute('stroke', '#1a1a1a');
    path.setAttribute('stroke-width', '1');

    svg.appendChild(bg);
    svg.appendChild(path);
    return svg;
}
