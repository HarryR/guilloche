/*
 * guilloche.c — Guilloche pattern EPS generator
 *
 * Generates deterministic guilloche patterns as compact EPS files from
 * key-value pairs + HMAC-SHA256 secret, or from a raw hex digest.
 *
 * Build:
 *   cc -std=c99 -O2 -Wall -Wextra -pedantic -o guilloche guilloche.c -lcrypto -lm
 *
 * Usage:
 *   guilloche -s secret -k income=85000 -k tax=21250 -o stamp.eps
 *   guilloche -d a1b2c3d4...  -o stamp.eps
 *   guilloche -r -o stamp.eps
 *   guilloche -s secret -k income=85000 -q -o stamp.eps   (emits stamp_q1..q4.eps)
 */

#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/hmac.h>
#include <openssl/rand.h>

#define MAX_KV      64
#define BUFSIZE   4096
#define NUM_LAYERS   4
#define PI 3.14159265358979323846

/* checked snprintf — returns 0 on success, -1 on truncation */
static int snprintf_safe(char *buf, size_t size, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static int snprintf_safe(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= size) {
        fprintf(stderr, "Buffer overflow: needed %d, have %zu\n", n, size);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Utilities                                                          */
/* ------------------------------------------------------------------ */

static double b2f(unsigned char b)
{
    return b / 255.0;
}

/* RFC 3986 percent-encoding — encodes everything except unreserved chars.
 * Returns length written, or -1 on overflow. */
static int url_encode(const char *src, char *dst, int dst_len)
{
    static const char *hex = "0123456789ABCDEF";
    int j = 0;
    for (int i = 0; src[i]; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            if (j + 1 >= dst_len) goto overflow;
            dst[j++] = c;
        } else {
            if (j + 3 >= dst_len) goto overflow;
            dst[j++] = '%';
            dst[j++] = hex[c >> 4];
            dst[j++] = hex[c & 0x0F];
        }
    }
    dst[j] = '\0';
    return j;
overflow:
    dst[dst_len > 0 ? dst_len - 1 : 0] = '\0';
    fprintf(stderr, "URL encoding exceeds buffer (%d bytes)\n", dst_len);
    return -1;
}

/* ------------------------------------------------------------------ */
/* Key-value canonicalisation                                         */
/* ------------------------------------------------------------------ */

typedef struct { char *key; char *val; } kv_t;

static int kv_cmp(const void *a, const void *b)
{
    return strcmp(((const kv_t *)a)->key, ((const kv_t *)b)->key);
}

/* Build sorted, URL-encoded query string into buf. Returns length, -1 on overflow. */
static int canonicalise(kv_t *pairs, int n, char *buf, int buf_len)
{
    qsort(pairs, n, sizeof(kv_t), kv_cmp);
    int pos = 0;
    char enc[BUFSIZE];
    for (int i = 0; i < n; i++) {
        if (i > 0) {
            if (pos >= buf_len - 1) goto overflow;
            buf[pos++] = '&';
        }
        url_encode(pairs[i].key, enc, sizeof(enc));
        int n1 = snprintf(buf + pos, buf_len - pos, "%s=", enc);
        if (n1 < 0 || pos + n1 >= buf_len) goto overflow;
        pos += n1;
        url_encode(pairs[i].val, enc, sizeof(enc));
        int n2 = snprintf(buf + pos, buf_len - pos, "%s", enc);
        if (n2 < 0 || pos + n2 >= buf_len) goto overflow;
        pos += n2;
    }
    buf[pos] = '\0';
    return pos;
overflow:
    fprintf(stderr, "Canonical string exceeds buffer (%d bytes)\n", buf_len);
    return -1;
}

/* ------------------------------------------------------------------ */
/* Hash → parameters                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    double R, r, d, phase;
} layer_t;

typedef struct {
    layer_t layers[NUM_LAYERS];
    double  hues[NUM_LAYERS];
    int     revolutions;
    int     border_waves;
    double  border_amp;
} params_t;

static double hue2rgb(double p, double q, double t)
{
    if (t < 0.0) t += 1.0;
    if (t > 1.0) t -= 1.0;
    if (t < 1.0/6.0) return p + (q - p) * 6.0 * t;
    if (t < 0.5)     return q;
    if (t < 2.0/3.0) return p + (q - p) * (2.0/3.0 - t) * 6.0;
    return p;
}

static void hue_to_rgb(double h, double *rr, double *gg, double *bb)
{
    double sat = 0.7, lit = 0.35;
    double q = (lit < 0.5) ? lit * (1.0 + sat) : lit + sat - lit * sat;
    double p = 2.0 * lit - q;
    *rr = hue2rgb(p, q, h + 1.0/3.0);
    *gg = hue2rgb(p, q, h);
    *bb = hue2rgb(p, q, h - 1.0/3.0);
}

/*
 * Sequential byte consumption from 32-byte digest:
 *   bytes  0-19: 4 layers x 5 bytes (R, r, d, phase, hue)
 *   byte  20:    revolutions
 *   byte  21:    border_waves
 *   byte  22:    border_amp
 *   bytes 23-31: unused (future)
 */
static void params_from_digest(const unsigned char digest[32], params_t *out)
{
    int i;
    for (i = 0; i < NUM_LAYERS; i++) {
        int off = i * 5;
        double R = 40.0 + b2f(digest[off]) * 80.0;
        double r = 10.0 + b2f(digest[off + 1]) * (R * 0.8 - 10.0);
        double d = r * 0.3 + b2f(digest[off + 2]) * r * 1.2;
        double phase = b2f(digest[off + 3]) * 2.0 * PI;
        out->layers[i] = (layer_t){ R, r, d, phase };
        out->hues[i] = b2f(digest[off + 4]);
    }

    out->revolutions = 8 + (int)(b2f(digest[20]) * 32.0);
    out->border_waves = 3 + (digest[21] % 16);
    out->border_amp = 0.01 + b2f(digest[22]) * 0.04;
}

/* ------------------------------------------------------------------ */
/* EPS generation                                                     */
/* ------------------------------------------------------------------ */

static void generate_eps(const params_t *p, const char *digest_hex,
                         const char *out_path, int size, int quadrant)
{
    FILE *f = fopen(out_path, "w");
    if (!f) { perror(out_path); return; }

    double cx = size / 2.0;
    double cy = size / 2.0;
    double radius = size / 2.0 * 0.95;
    int half = size / 2;

    /* Max extent for scaling */
    double max_ext = 0;
    for (int i = 0; i < NUM_LAYERS; i++) {
        double ext = fabs(p->layers[i].R - p->layers[i].r) + p->layers[i].d;
        if (ext > max_ext) max_ext = ext;
    }
    double scale = (max_ext > 0) ? (radius * 0.95) / max_ext : 1.0;

    double outer_r = radius;
    double inner_r = radius * 0.25;
    int bw = p->border_waves;
    double ba = p->border_amp;

    /* Bounding box */
    if (quadrant == 0)
        fprintf(f, "%%!PS-Adobe-3.0 EPSF-3.0\n%%%%BoundingBox: 0 0 %d %d\n", size, size);
    else if (quadrant == 1)
        fprintf(f, "%%!PS-Adobe-3.0 EPSF-3.0\n%%%%BoundingBox: %d %d %d %d\n", half, half, size, size);
    else if (quadrant == 2)
        fprintf(f, "%%!PS-Adobe-3.0 EPSF-3.0\n%%%%BoundingBox: 0 %d %d %d\n", half, half, size);
    else if (quadrant == 3)
        fprintf(f, "%%!PS-Adobe-3.0 EPSF-3.0\n%%%%BoundingBox: 0 0 %d %d\n", half, half);
    else if (quadrant == 4)
        fprintf(f, "%%!PS-Adobe-3.0 EPSF-3.0\n%%%%BoundingBox: %d 0 %d %d\n", half, size, half);

    fprintf(f, "%%%%EndComments\n\n");
    fprintf(f, "%% --- Guilloche stamp ---\n");
    fprintf(f, "%% Digest: %s\n\n", digest_hex);
    fprintf(f, "gsave\n\n");

    fprintf(f, "/cx %.1f def\n", cx);
    fprintf(f, "/cy %.1f def\n", cy);
    fprintf(f, "/sc %.6f def\n", scale);
    fprintf(f, "/revs %d def\n", p->revolutions);
    fprintf(f, "/steps revs 360 mul def\n");
    fprintf(f, "/rad2deg { 57.29577951 mul } def\n\n");

    /* Waveborder procedure */
    fprintf(f,
        "%% Modulated border: r(theta) = base_r + amp * sin(waves * theta)\n"
        "/waveborder { %% base_r amp waves\n"
        "  /bwaves exch def /bamp exch def /bbase exch def\n"
        "  newpath\n"
        "  0 1 360 {\n"
        "    /a exch def\n"
        "    /br bbase bamp a bwaves mul sin mul add def\n"
        "    /bx cx br a cos mul add def\n"
        "    /by cy br a sin mul add def\n"
        "    a 0 eq { bx by moveto } { bx by lineto } ifelse\n"
        "  } for\n"
        "  closepath\n"
        "} def\n\n");

    /* Background */
    fprintf(f, "%% Background fill\n");
    fprintf(f, "%.4f %.4f %d waveborder\n", outer_r, outer_r * ba, bw);
    fprintf(f, "1 1 1 setrgbcolor fill\n\n");

    /* Outer ring */
    fprintf(f, "%% Outer ring stroke\n");
    fprintf(f, "%.4f %.4f %d waveborder\n", outer_r * 0.98, outer_r * 0.98 * ba, bw);
    fprintf(f, "0.3 0.3 0.3 setrgbcolor 1.5 setlinewidth stroke\n\n");

    /* Guilloche layers */
    fprintf(f, "%% Guilloche layers\n");
    for (int i = 0; i < NUM_LAYERS; i++) {
        const layer_t *l = &p->layers[i];
        double R = l->R, ri = l->r, d = l->d, phase = l->phase;
        double diff = R - ri;
        double ratio = (ri != 0) ? diff / ri : 0;
        double lw = 0.4 + 0.15 * i;
        double rr, gg, bb;
        hue_to_rgb(p->hues[i], &rr, &gg, &bb);

        fprintf(f, "  %.4f %.4f %.4f setrgbcolor\n", rr, gg, bb);
        fprintf(f, "  %.2f setlinewidth\n", lw);
        fprintf(f, "  /lR %.6f def /lr %.6f def /ld %.6f def\n", R, ri, d);
        fprintf(f, "  /lphase %.6f def\n", phase);
        fprintf(f, "  /ldiff %.6f def /lratio %.6f def\n", diff, ratio);
        fprintf(f, "  newpath\n");
        fprintf(f, "  0 1 steps {\n");
        fprintf(f, "    /i exch def\n");
        fprintf(f, "    /t lphase 6.283185307 revs mul i mul steps div add def\n");
        fprintf(f, "    /td t rad2deg def /trd lratio t mul rad2deg def\n");
        fprintf(f, "    /px cx ldiff td cos mul ld trd cos mul add sc mul add def\n");
        fprintf(f, "    /py cy ldiff td sin mul ld trd sin mul sub sc mul add def\n");
        fprintf(f, "    i 0 eq { px py moveto } { px py lineto } ifelse\n");
        fprintf(f, "  } for\n");
        fprintf(f, "  stroke\n");
    }

    /* Inner ring */
    fprintf(f, "\n%% Inner ring stroke\n");
    fprintf(f, "%.4f %.4f %d waveborder\n", inner_r, inner_r * ba, bw);
    fprintf(f, "0.3 0.3 0.3 setrgbcolor 1.0 setlinewidth stroke\n\n");

    fprintf(f, "grestore\nshowpage\n%%%%EOF\n");
    fclose(f);
}

/* ------------------------------------------------------------------ */
/* Hex digest helpers                                                 */
/* ------------------------------------------------------------------ */

static void digest_to_hex(const unsigned char *d, char *hex)
{
    for (int i = 0; i < 32; i++)
        sprintf(hex + i * 2, "%02x", d[i]);
    hex[64] = '\0';
}

static int hex_to_digest(const char *hex, unsigned char *d)
{
    int len = strlen(hex);
    if (len > 64) len = 64;
    memset(d, 0, 32);
    for (int i = 0; i < len && i < 64; i += 2) {
        unsigned int byte;
        if (sscanf(hex + i, "%2x", &byte) != 1) return -1;
        d[i / 2] = (unsigned char)byte;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Main                                                               */
/* ------------------------------------------------------------------ */

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -s SECRET    HMAC secret key\n"
        "  -k key=val   Key-value pair (repeatable)\n"
        "  -d HEX       Raw 64-char hex digest\n"
        "  -r           Random digest\n"
        "  -o PATH      Output EPS (default: stamp.eps)\n"
        "  -S SIZE      Canvas size in points (default: 400)\n"
        "  -q           Emit 4 quadrant files (_q1.._q4)\n"
        "  -p           Print parameters\n"
        "  -h           This help\n", prog);
}

int main(int argc, char **argv)
{
    const char *secret = "";
    const char *out_path = "stamp.eps";
    const char *hex_digest = NULL;
    int size = 400;
    int do_random = 0, do_quadrants = 0, do_params = 0;
    kv_t pairs[MAX_KV];
    int n_kv = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            secret = argv[++i];
        } else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) {
            char *arg = argv[++i];
            char *eq = strchr(arg, '=');
            if (!eq) { fprintf(stderr, "Invalid key=value: %s\n", arg); return 1; }
            if (n_kv >= MAX_KV) { fprintf(stderr, "Too many key-value pairs\n"); return 1; }
            *eq = '\0';
            pairs[n_kv].key = arg;
            pairs[n_kv].val = eq + 1;
            n_kv++;
        } else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
            hex_digest = argv[++i];
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "-S") == 0 && i + 1 < argc) {
            size = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-r") == 0) {
            do_random = 1;
        } else if (strcmp(argv[i], "-q") == 0) {
            do_quadrants = 1;
        } else if (strcmp(argv[i], "-p") == 0) {
            do_params = 1;
        } else if (strcmp(argv[i], "-h") == 0) {
            usage(argv[0]); return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]); return 1;
        }
    }

    unsigned char digest[32];
    char info_str[BUFSIZE] = "";
    char digest_hex[65];

    if (do_random) {
        RAND_bytes(digest, 32);
        snprintf(info_str, sizeof(info_str), "(random)");
    } else if (hex_digest) {
        if (hex_to_digest(hex_digest, digest) != 0) {
            fprintf(stderr, "Invalid hex digest\n");
            return 1;
        }
        snprintf(info_str, sizeof(info_str), "(hex digest)");
    } else if (n_kv > 0) {
        if (canonicalise(pairs, n_kv, info_str, sizeof(info_str)) < 0)
            return 1;
        unsigned int md_len = 32;
        HMAC(EVP_sha256(), secret, strlen(secret),
             (unsigned char *)info_str, strlen(info_str), digest, &md_len);
    } else {
        fprintf(stderr, "Provide -k key=value pairs, -d hex digest, or -r\n");
        return 1;
    }

    digest_to_hex(digest, digest_hex);
    fprintf(stdout, "Input:       %s\n", info_str);
    fprintf(stdout, "HMAC-SHA256: %s\n", digest_hex);

    params_t params;
    params_from_digest(digest, &params);

    if (do_params) {
        fprintf(stdout, "Revolutions: %d\n", params.revolutions);
        fprintf(stdout, "Border:      waves=%d amp=%.4f\n",
                params.border_waves, params.border_amp);
        for (int i = 0; i < NUM_LAYERS; i++) {
            double rr, gg, bb;
            hue_to_rgb(params.hues[i], &rr, &gg, &bb);
            fprintf(stdout, "Layer %d:     R=%.2f r=%.2f d=%.2f phase=%.4f "
                    "rgb=(%.3f,%.3f,%.3f)\n",
                    i, params.layers[i].R, params.layers[i].r,
                    params.layers[i].d, params.layers[i].phase, rr, gg, bb);
        }
    }

    if (do_quadrants) {
        char stem[BUFSIZE], suffix[64], qpath[BUFSIZE];
        const char *dot = strrchr(out_path, '.');
        const char *slash = strrchr(out_path, '/');
        if (dot && (!slash || dot > slash)) {
            int stem_len = dot - out_path;
            if (snprintf_safe(stem, sizeof(stem), "%.*s", stem_len, out_path) < 0)
                return 1;
            if (snprintf_safe(suffix, sizeof(suffix), "%s", dot) < 0)
                return 1;
        } else {
            if (snprintf_safe(stem, sizeof(stem), "%s", out_path) < 0)
                return 1;
            if (snprintf_safe(suffix, sizeof(suffix), ".eps") < 0)
                return 1;
        }
        for (int q = 1; q <= 4; q++) {
            if (snprintf_safe(qpath, sizeof(qpath), "%s_q%d%s", stem, q, suffix) < 0)
                return 1;
            generate_eps(&params, digest_hex, qpath, size, q);
            fprintf(stdout, "Written:     %s\n", qpath);
        }
    } else {
        generate_eps(&params, digest_hex, out_path, size, 0);
        fprintf(stdout, "Written:     %s\n", out_path);
    }

    return 0;
}
