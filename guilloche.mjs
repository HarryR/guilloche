/* global process */

/**
 * Guilloche pattern generator.
 * Visual "stamp" derived from key-value pairs + secret.
 *
 * Zero dependencies. Works in Node 12+ and browsers (ES2019).
 *
 * CLI:
 *   node guilloche.mjs -s secret -k income=85000 -o stamp.eps
 *
 * Library:
 *   import { stamp, digestFromKv } from "./guilloche.mjs"
 *   const eps = stamp({
 *       pairs: {income: "85000", tax: "21250"},
 *       secret: "key"
 *   })
 */

// ---------------------------------------------------------------
// SHA-256 (inline, synchronous)
// ---------------------------------------------------------------

var K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

/**
 * @param {number} x
 * @param {number} n
 * @returns {number}
 */
function rotr(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
}

/**
 * Compute SHA-256 hash.
 * @param {Uint8Array} data
 * @returns {Uint8Array} 32-byte digest
 */
function sha256(data) {
    var len = data.length;
    var bitLen = len * 8;
    var padded = 64 * (Math.ceil((len + 9) / 64));
    var buf = new Uint8Array(padded);
    var dv;
    var h0 = 0x6a09e667;
    var h1 = 0xbb67ae85;
    var h2 = 0x3c6ef372;
    var h3 = 0xa54ff53a;
    var h4 = 0x510e527f;
    var h5 = 0x9b05688c;
    var h6 = 0x1f83d9ab;
    var h7 = 0x5be0cd19;
    var w = new Uint32Array(64);
    var off;
    var i;
    var s0;
    var s1;
    var a;
    var b;
    var c;
    var d;
    var e;
    var f;
    var g;
    var h;
    var S0;
    var S1;
    var ch;
    var maj;
    var t1;
    var t2;
    var out;
    var odv;

    buf.set(data);
    buf[len] = 0x80;
    dv = new DataView(buf.buffer);
    dv.setUint32(padded - 4, bitLen, false);

    for (off = 0; off < padded; off += 64) {
        for (i = 0; i < 16; i += 1) {
            w[i] = dv.getUint32(off + i * 4, false);
        }
        for (i = 16; i < 64; i += 1) {
            s0 = rotr(w[i - 15], 7)
                ^ rotr(w[i - 15], 18)
                ^ (w[i - 15] >>> 3);
            s1 = rotr(w[i - 2], 17)
                ^ rotr(w[i - 2], 19)
                ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
        }

        a = h0;
        b = h1;
        c = h2;
        d = h3;
        e = h4;
        f = h5;
        g = h6;
        h = h7;
        for (i = 0; i < 64; i += 1) {
            S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            ch = (e & f) ^ (~e & g);
            t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
            S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            maj = (a & b) ^ (a & c) ^ (b & c);
            t2 = (S0 + maj) >>> 0;
            h = g;
            g = f;
            f = e;
            e = (d + t1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (t1 + t2) >>> 0;
        }

        h0 = (h0 + a) >>> 0;
        h1 = (h1 + b) >>> 0;
        h2 = (h2 + c) >>> 0;
        h3 = (h3 + d) >>> 0;
        h4 = (h4 + e) >>> 0;
        h5 = (h5 + f) >>> 0;
        h6 = (h6 + g) >>> 0;
        h7 = (h7 + h) >>> 0;
    }

    out = new Uint8Array(32);
    odv = new DataView(out.buffer);
    odv.setUint32(0, h0, false);
    odv.setUint32(4, h1, false);
    odv.setUint32(8, h2, false);
    odv.setUint32(12, h3, false);
    odv.setUint32(16, h4, false);
    odv.setUint32(20, h5, false);
    odv.setUint32(24, h6, false);
    odv.setUint32(28, h7, false);
    return out;
}

/**
 * Compute HMAC-SHA256.
 * @param {Uint8Array} key
 * @param {Uint8Array} msg
 * @returns {Uint8Array} 32-byte MAC
 */
function hmacSha256(key, msg) {
    var blockSize = 64;
    var k = new Uint8Array(blockSize);
    var iPad = new Uint8Array(blockSize + msg.length);
    var oPad = new Uint8Array(blockSize + 32);
    var i;
    var inner;

    if (key.length > blockSize) {
        key = sha256(key);
    }
    k.set(key);

    for (i = 0; i < blockSize; i += 1) {
        iPad[i] = k[i] ^ 0x36;
        oPad[i] = k[i] ^ 0x5c;
    }
    iPad.set(msg, blockSize);
    inner = sha256(iPad);
    oPad.set(inner, blockSize);
    return sha256(oPad);
}

// ---------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------

/**
 * Encode a string as UTF-8 bytes.
 * @param {string} s
 * @returns {Uint8Array}
 */
function toBytes(s) {
    var out = [];
    var i;
    var c;

    for (i = 0; i < s.length; i += 1) {
        c = s.charCodeAt(i);
        if (c < 0x80) {
            out.push(c);
        } else if (c < 0x800) {
            out.push(0xc0 | (c >> 6));
            out.push(0x80 | (c & 0x3f));
        } else {
            out.push(0xe0 | (c >> 12));
            out.push(0x80 | ((c >> 6) & 0x3f));
            out.push(0x80 | (c & 0x3f));
        }
    }
    return new Uint8Array(out);
}

/**
 * Encode bytes as lowercase hex string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function hexEncode(bytes) {
    var hex = "";
    var i;

    for (i = 0; i < bytes.length; i += 1) {
        hex += (bytes[i] < 16 ? "0" : "");
        hex += bytes[i].toString(16);
    }
    return hex;
}

/**
 * Decode a hex string to bytes.
 * @param {string} hex
 * @returns {Uint8Array}
 */
function hexDecode(hex) {
    var out = new Uint8Array(hex.length / 2);
    var i;

    for (i = 0; i < out.length; i += 1) {
        out[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return out;
}

/**
 * RFC 3986 percent-encode a string.
 * @param {string} s
 * @returns {string}
 */
function urlEncode(s) {
    var out = "";
    var i;
    var c;
    var hi;
    var lo;

    for (i = 0; i < s.length; i += 1) {
        c = s.charCodeAt(i);
        if (
            (c >= 0x41 && c <= 0x5a) ||
            (c >= 0x61 && c <= 0x7a) ||
            (c >= 0x30 && c <= 0x39) ||
            c === 0x2d || c === 0x5f ||
            c === 0x2e || c === 0x7e
        ) {
            out += s[i];
        } else {
            hi = (c >> 4).toString(16).toUpperCase();
            lo = (c & 0x0f).toString(16).toUpperCase();
            out += "%" + hi + lo;
        }
    }
    return out;
}

// ---------------------------------------------------------------
// Library API
// ---------------------------------------------------------------

/**
 * Sorted URL-encoded query string from key-value pairs.
 * @param {Object<string, string>} pairs
 * @returns {string}
 */
export function canonicalise(pairs) {
    var keys = Object.keys(pairs).sort();
    return keys.map(function (k) {
        return urlEncode(k) + "=" + urlEncode(pairs[k]);
    }).join("&");
}

/**
 * HMAC-SHA256 digest from key-value pairs and a secret.
 * @param {Object<string, string>} pairs
 * @param {string} [secret=""]
 * @returns {Uint8Array} 32-byte digest
 */
export function digestFromKv(pairs, secret) {
    var msg = canonicalise(pairs);
    return hmacSha256(
        toBytes(secret || ""),
        toBytes(msg)
    );
}

/**
 * @typedef {Object} Layer
 * @property {number} R - Outer circle radius
 * @property {number} r - Inner circle radius
 * @property {number} d - Pen offset from inner circle centre
 * @property {number} phase - Starting angle (radians)
 */

/**
 * @typedef {Object} Params
 * @property {Layer[]} layers - Four hypotrochoid layers
 * @property {number[]} hues - HSL hue per layer [0, 1]
 * @property {number} revolutions - Full curve rotations
 * @property {number} borderWaves - Waves on border circle
 * @property {number} borderAmp - Wave amplitude (fraction)
 */

/**
 * Derive guilloche parameters from a 32-byte digest.
 *
 * Byte layout:
 *   0-19: 4 layers x 5 bytes (R, r, d, phase, hue)
 *   20: revolutions, 21: border_waves, 22: border_amp
 *   23-31: unused
 *
 * @param {Uint8Array} digest
 * @returns {Params}
 */
export function paramsFromDigest(digest) {
    var layers = [];
    var hues = [];
    var i;
    var off;
    var R;
    var r;
    var d;
    var phase;

    function b(o) {
        return digest[o] / 255.0;
    }

    for (i = 0; i < 4; i += 1) {
        off = i * 5;
        R = 40 + b(off) * 80;
        r = 10 + b(off + 1) * (R * 0.8 - 10);
        d = r * 0.3 + b(off + 2) * r * 1.2;
        phase = b(off + 3) * 2 * Math.PI;
        layers.push({R: R, r: r, d: d, phase: phase});
        hues.push(b(off + 4));
    }

    return {
        layers: layers,
        hues: hues,
        revolutions: 8 + Math.floor(b(20) * 32),
        borderWaves: 3 + (digest[21] % 16),
        borderAmp: 0.01 + b(22) * 0.04
    };
}

function hue2rgb(p, q, t) {
    if (t < 0) { t += 1; }
    if (t > 1) { t -= 1; }
    if (t < 1 / 6) { return p + (q - p) * 6 * t; }
    if (t < 1 / 2) { return q; }
    if (t < 2 / 3) { return p + (q - p) * (2 / 3 - t) * 6; }
    return p;
}

/**
 * Convert HSL hue to RGB.
 * @param {number} h - Hue [0, 1]
 * @param {number} [saturation=0.7]
 * @param {number} [lightness=0.35]
 * @returns {number[]} RGB values [0, 1]
 */
export function hueToRgb(h, saturation, lightness) {
    var q;
    var p;

    if (saturation === undefined) { saturation = 0.7; }
    if (lightness === undefined) { lightness = 0.35; }
    if (saturation === 0) {
        return [lightness, lightness, lightness];
    }
    q = (
        lightness < 0.5
        ? lightness * (1 + saturation)
        : lightness + saturation - lightness * saturation
    );
    p = 2 * lightness - q;
    return [
        hue2rgb(p, q, h + 1 / 3),
        hue2rgb(p, q, h),
        hue2rgb(p, q, h - 1 / 3)
    ];
}

/**
 * Render a guilloche pattern as an EPS string.
 * @param {Params} params
 * @param {string} digestHex
 * @param {number} [size=400] - Canvas size in points
 * @param {number} [quadrant=0] - 0=full 1=TR 2=TL 3=BL 4=BR
 * @returns {string} Complete EPS document
 */
export function renderEps(params, digestHex, size, quadrant) {
    var cx;
    var cy;
    var radius;
    var half;
    var maxExtent;
    var scale;
    var colours;
    var layerBlocks;
    var layersPs;
    var bw;
    var ba;
    var outerR;
    var innerR;
    var h;
    var bb;
    var i;
    var ext;
    var l;
    var rgb;
    var ratio;
    var diff;
    var lw;
    var ps;

    if (size === undefined) { size = 400; }
    if (quadrant === undefined) { quadrant = 0; }

    cx = size / 2;
    cy = size / 2;
    radius = size / 2 * 0.95;
    half = size / 2;
    maxExtent = 0;

    for (i = 0; i < params.layers.length; i += 1) {
        ext = Math.abs(
            params.layers[i].R - params.layers[i].r
        ) + params.layers[i].d;
        if (ext > maxExtent) { maxExtent = ext; }
    }
    scale = (
        maxExtent > 0
        ? (radius * 0.95) / maxExtent
        : 1
    );

    colours = params.hues.map(function (v) {
        return hueToRgb(v);
    });

    layerBlocks = [];
    for (i = 0; i < params.layers.length; i += 1) {
        l = params.layers[i];
        rgb = colours[i];
        ratio = (l.r !== 0) ? (l.R - l.r) / l.r : 0;
        diff = l.R - l.r;
        lw = (0.4 + 0.15 * i).toFixed(2);
        ps = "  " +
            rgb[0].toFixed(4) + " " +
            rgb[1].toFixed(4) + " " +
            rgb[2].toFixed(4) +
            " setrgbcolor\n" +
            "  " + lw + " setlinewidth\n" +
            "  /lR " + l.R.toFixed(6) +
            " def /lr " + l.r.toFixed(6) +
            " def /ld " + l.d.toFixed(6) +
            " def\n" +
            "  /lphase " + l.phase.toFixed(6) +
            " def\n" +
            "  /ldiff " + diff.toFixed(6) +
            " def /lratio " + ratio.toFixed(6) +
            " def\n" +
            "  newpath\n" +
            "  0 1 steps {\n" +
            "    /i exch def\n" +
            "    /t lphase 6.283185307" +
            " revs mul i mul steps div" +
            " add def\n" +
            "    /td t rad2deg def" +
            " /trd lratio t mul rad2deg def\n" +
            "    /px cx ldiff td cos mul" +
            " ld trd cos mul add" +
            " sc mul add def\n" +
            "    /py cy ldiff td sin mul" +
            " ld trd sin mul sub" +
            " sc mul add def\n" +
            "    i 0 eq" +
            " { px py moveto }" +
            " { px py lineto } ifelse\n" +
            "  } for\n" +
            "  stroke";
        layerBlocks.push(ps);
    }

    layersPs = layerBlocks.join("\n");
    bw = params.borderWaves;
    ba = params.borderAmp;
    outerR = radius;
    innerR = radius * 0.25;

    h = Math.floor(half);
    if (quadrant === 1) {
        bb = h + " " + h + " " + size + " " + size;
    } else if (quadrant === 2) {
        bb = "0 " + h + " " + h + " " + size;
    } else if (quadrant === 3) {
        bb = "0 0 " + h + " " + h;
    } else if (quadrant === 4) {
        bb = h + " 0 " + size + " " + h;
    } else {
        bb = "0 0 " + size + " " + size;
    }

    return (
        "%!PS-Adobe-3.0 EPSF-3.0\n" +
        "%%BoundingBox: " + bb + "\n" +
        "%%EndComments\n\n" +
        "% --- Guilloche stamp ---\n" +
        "% Digest: " + digestHex + "\n\n" +
        "gsave\n\n" +
        "/cx " + cx.toFixed(1) + " def\n" +
        "/cy " + cy.toFixed(1) + " def\n" +
        "/sc " + scale.toFixed(6) + " def\n" +
        "/revs " + params.revolutions + " def\n" +
        "/steps revs 360 mul def\n" +
        "/rad2deg { 57.29577951 mul } def\n\n" +
        "% Modulated border: r(theta) = base_r" +
        " + amp * sin(waves * theta)\n" +
        "/waveborder { % base_r amp waves\n" +
        "  /bwaves exch def" +
        " /bamp exch def" +
        " /bbase exch def\n" +
        "  newpath\n" +
        "  0 1 360 {\n" +
        "    /a exch def\n" +
        "    /br bbase bamp" +
        " a bwaves mul sin mul" +
        " add def\n" +
        "    /bx cx br a cos mul" +
        " add def\n" +
        "    /by cy br a sin mul" +
        " add def\n" +
        "    a 0 eq" +
        " { bx by moveto }" +
        " { bx by lineto } ifelse\n" +
        "  } for\n" +
        "  closepath\n" +
        "} def\n\n" +
        "% Background fill\n" +
        outerR.toFixed(4) + " " +
        (outerR * ba).toFixed(4) + " " +
        bw + " waveborder\n" +
        "1 1 1 setrgbcolor fill\n\n" +
        "% Outer ring stroke\n" +
        (outerR * 0.98).toFixed(4) + " " +
        (outerR * 0.98 * ba).toFixed(4) + " " +
        bw + " waveborder\n" +
        "0.3 0.3 0.3 setrgbcolor" +
        " 1.5 setlinewidth stroke\n\n" +
        "% Guilloche layers\n" +
        layersPs + "\n\n" +
        "% Inner ring stroke\n" +
        innerR.toFixed(4) + " " +
        (innerR * ba).toFixed(4) + " " +
        bw + " waveborder\n" +
        "0.3 0.3 0.3 setrgbcolor" +
        " 1.0 setlinewidth stroke\n\n" +
        "grestore\n" +
        "showpage\n" +
        "%%EOF\n"
    );
}

/**
 * @typedef {Object} StampOptions
 * @property {Object<string, string>} [pairs]
 * @property {string} [secret=""]
 * @property {Uint8Array} [digest]
 * @property {number} [size=400]
 * @property {number} [quadrant=0]
 */

/**
 * Generate a guilloche EPS string.
 * Provide either pairs (+ optional secret) or digest.
 *
 * @param {StampOptions} opts
 * @returns {string} Complete EPS document
 * @throws {Error} If neither pairs nor digest is given
 */
export function stamp(opts) {
    var digest = opts.digest;
    var size = opts.size || 400;
    var quadrant = opts.quadrant || 0;

    if (!digest) {
        if (!opts.pairs) {
            throw new Error(
                "Provide either pairs or digest"
            );
        }
        digest = digestFromKv(
            opts.pairs,
            opts.secret || ""
        );
    }
    return renderEps(
        paramsFromDigest(digest),
        hexEncode(digest),
        size,
        quadrant
    );
}

// ---------------------------------------------------------------
// CLI (Node only)
// ---------------------------------------------------------------

async function main() {
    var args = process.argv.slice(2);
    var secret = "";
    var kvPairs = {};
    var hexDigestArg = null;
    var outPath = "stamp.eps";
    var size = 400;
    var doRandom = false;
    var doQuadrants = false;
    var doParams = false;
    var hasKv = false;
    var i;
    var kv;
    var eq;
    var digest;
    var infoStr;
    var padHex;
    var digestHex;
    var params;
    var mod;
    var req;
    var fs;
    var dot;
    var stem;
    var suffix;
    var q;
    var qpath;

    for (i = 0; i < args.length; i += 1) {
        if (args[i] === "-s" && i + 1 < args.length) {
            i += 1;
            secret = args[i];
        } else if (
            args[i] === "-k" && i + 1 < args.length
        ) {
            i += 1;
            kv = args[i];
            eq = kv.indexOf("=");
            if (eq < 0) {
                process.stderr.write(
                    "Invalid key=value: " +
                    kv + "\n"
                );
                process.exit(1);
            }
            kvPairs[kv.substring(0, eq)] =
                kv.substring(eq + 1);
            hasKv = true;
        } else if (
            args[i] === "-d" && i + 1 < args.length
        ) {
            i += 1;
            hexDigestArg = args[i];
        } else if (
            args[i] === "-o" && i + 1 < args.length
        ) {
            i += 1;
            outPath = args[i];
        } else if (
            args[i] === "-S" && i + 1 < args.length
        ) {
            i += 1;
            size = parseInt(args[i], 10);
        } else if (args[i] === "-r") {
            doRandom = true;
        } else if (args[i] === "-q") {
            doQuadrants = true;
        } else if (args[i] === "-p") {
            doParams = true;
        } else if (args[i] === "-h") {
            process.stderr.write(
                "Usage: node guilloche.mjs\n" +
                "  -s SECRET  HMAC secret key\n" +
                "  -k K=V     Key-value pair\n" +
                "  -d HEX     Raw hex digest\n" +
                "  -r         Random digest\n" +
                "  -o PATH    Output EPS\n" +
                "  -S SIZE    Canvas size\n" +
                "  -q         Quadrant files\n" +
                "  -p         Print parameters\n" +
                "  -h         This help\n"
            );
            process.exit(0);
        } else {
            process.stderr.write(
                "Unknown option: " + args[i] + "\n"
            );
            process.exit(1);
        }
    }

    mod = await import("module");
    req = mod.default.createRequire(import.meta.url);

    if (doRandom) {
        digest = new Uint8Array(
            req("crypto").randomBytes(32)
        );
        infoStr = "(random)";
    } else if (hexDigestArg) {
        padHex = hexDigestArg.padEnd(64, "0");
        digest = hexDecode(padHex.substring(0, 64));
        infoStr = "(raw hex digest: " +
            hexDigestArg.substring(0, 16) + "...)";
    } else if (hasKv) {
        infoStr = canonicalise(kvPairs);
        digest = digestFromKv(kvPairs, secret);
    } else {
        process.stderr.write(
            "Provide -k pairs, -d hex, or -r\n"
        );
        process.exit(1);
    }

    digestHex = hexEncode(digest);
    process.stdout.write(
        "Input:       " + infoStr + "\n"
    );
    process.stdout.write(
        "HMAC-SHA256: " + digestHex + "\n"
    );

    params = paramsFromDigest(digest);

    if (doParams) {
        process.stdout.write(
            "Parameters:  " +
            JSON.stringify(params, null, 2) + "\n"
        );
    }

    fs = req("fs");

    if (doQuadrants) {
        dot = outPath.lastIndexOf(".");
        if (dot > 0) {
            stem = outPath.substring(0, dot);
            suffix = outPath.substring(dot);
        } else {
            stem = outPath;
            suffix = ".eps";
        }
        for (q = 1; q <= 4; q += 1) {
            qpath = stem + "_q" + q + suffix;
            fs.writeFileSync(
                qpath,
                renderEps(params, digestHex, size, q)
            );
            process.stdout.write(
                "Written:     " + qpath + "\n"
            );
        }
    } else {
        fs.writeFileSync(
            outPath,
            renderEps(params, digestHex, size)
        );
        process.stdout.write(
            "Written:     " + outPath + "\n"
        );
    }
}

// Run CLI if executed directly
if (
    typeof process !== "undefined" &&
    process.argv &&
    process.argv[1] &&
    (
        process.argv[1].endsWith("guilloche.mjs") ||
        process.argv[1].endsWith("guilloche")
    )
) {
    main();
}
