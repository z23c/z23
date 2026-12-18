/* QOI lossless RGB8/RGBA8 codec. Caller-owned buffers. */
#include "zimg_internal.h"

#include <string.h>

struct qoi_px { uint8_t r, g, b, a; };

static int qoi_same(struct qoi_px a, struct qoi_px b) {
    if (a.r != b.r || a.g != b.g) return 0;
    return a.b == b.b && a.a == b.a;
}
static int qoi_hash(struct qoi_px px) {
    int h = (int)px.r * 3 + (int)px.g * 5 + (int)px.b * 7 + (int)px.a * 11;
    return h & 63;
}
static int qoi_wrap(uint8_t cur, uint8_t prev) {
    unsigned d = ((unsigned)cur - (unsigned)prev) & 255u;
    return d > 127u ? (int)d - 256 : (int)d;
}
static int qoi_diff_small(int vr, int vg, int vb) {
    if (vr < -2 || vr > 1) return 0;
    if (vg < -2 || vg > 1) return 0;
    return vb >= -2 && vb <= 1;
}
static int qoi_luma_ok(int vr, int vg, int vb, int *drg, int *dbg) {
    int gr = vr - vg, gb = vb - vg;
    if (gr < -8 || gr > 7 || vg < -32 || vg > 31) return 0;
    if (gb < -8 || gb > 7) return 0;
    *drg = gr;
    *dbg = gb;
    return 1;
}
static void qoi_load(const uint8_t *pix, size_t i, int ch, struct qoi_px *px) {
    size_t o = i * (size_t)ch;
    px->r = pix[o];
    px->g = pix[o + 1u];
    px->b = pix[o + 2u];
    px->a = (uint8_t)(ch == 4 ? pix[o + 3u] : 255u);
}
static int qoi_emit_color(uint8_t *o, size_t cap, size_t *p,
                          struct qoi_px px, struct qoi_px prev) {
    int vr, vg, vb, drg, dbg;
    uint8_t raw[5];
    if (px.a != prev.a) {
        raw[0] = 0xffu; raw[1] = px.r; raw[2] = px.g; raw[3] = px.b; raw[4] = px.a;
        return zimg_wbytes(o, cap, p, raw, 5) ? -1 : 0;
    }
    vr = qoi_wrap(px.r, prev.r);
    vg = qoi_wrap(px.g, prev.g);
    vb = qoi_wrap(px.b, prev.b);
    if (qoi_diff_small(vr, vg, vb)) {
        uint8_t b = (uint8_t)(0x40u | ((unsigned)(vr + 2) << 4) |
                              ((unsigned)(vg + 2) << 2) | (unsigned)(vb + 2));
        return zimg_wu8(o, cap, p, b) ? -1 : 0;
    }
    if (qoi_luma_ok(vr, vg, vb, &drg, &dbg)) {
        raw[0] = (uint8_t)(0x80u | (unsigned)(vg + 32));
        raw[1] = (uint8_t)(((unsigned)(drg + 8) << 4) | (unsigned)(dbg + 8));
        return zimg_wbytes(o, cap, p, raw, 2) ? -1 : 0;
    }
    raw[0] = 0xfeu; raw[1] = px.r; raw[2] = px.g; raw[3] = px.b;
    return zimg_wbytes(o, cap, p, raw, 4) ? -1 : 0;
}
static int qoi_try_index(uint8_t *o, size_t cap, size_t *p,
                         struct qoi_px *index, struct qoi_px px) {
    int slot = qoi_hash(px);
    if (!qoi_same(index[slot], px)) { index[slot] = px; return 1; }
    return zimg_wu8(o, cap, p, (uint8_t)slot) ? -1 : 0;
}
static int qoi_encode_loop(uint8_t *out, size_t cap, size_t *p,
                           const uint8_t *pix, size_t npx, int ch) {
    struct qoi_px index[64], prev, px;
    size_t i;
    int run = 0;
    memset(index, 0, sizeof index);
    prev.r = 0; prev.g = 0; prev.b = 0; prev.a = 255u;
    for (i = 0; i < npx; i++) {
        int tr;
        qoi_load(pix, i, ch, &px);
        if (qoi_same(px, prev)) {
            run++;
            if (run == 62 || i + 1u == npx) {
                if (zimg_wu8(out, cap, p, (uint8_t)(0xc0u | (unsigned)(run - 1))))
                    return ZIMG_ERR_SMALL;
                run = 0;
            }
        } else {
            if (run > 0) {
                if (zimg_wu8(out, cap, p, (uint8_t)(0xc0u | (unsigned)(run - 1))))
                    return ZIMG_ERR_SMALL;
                run = 0;
            }
            tr = qoi_try_index(out, cap, p, index, px);
            if (tr < 0) return ZIMG_ERR_SMALL;
            if (tr > 0 && qoi_emit_color(out, cap, p, px, prev)) return ZIMG_ERR_SMALL;
        }
        prev = px;
    }
    return ZIMG_OK;
}
static int qoi_put_be32(uint8_t *o, size_t cap, size_t *p, uint32_t v) {
    if (*p > cap || 4u > cap - *p) return -1;
    zimg_put_be32(o + *p, v);
    *p += 4u;
    return 0;
}
static int qoi_pad(uint8_t *o, size_t cap, size_t *p) {
    int i;
    for (i = 0; i < 7; i++) if (zimg_wu8(o, cap, p, 0)) return -1;
    return zimg_wu8(o, cap, p, 1);
}
static int qoi_header(uint8_t *o, size_t cap, size_t *p, uint32_t w, uint32_t h,
                      uint8_t ch, uint8_t cs) {
    if (zimg_wu8(o, cap, p, 'q') || zimg_wu8(o, cap, p, 'o')) return -1;
    if (zimg_wu8(o, cap, p, 'i') || zimg_wu8(o, cap, p, 'f')) return -1;
    if (qoi_put_be32(o, cap, p, w) || qoi_put_be32(o, cap, p, h)) return -1;
    if (zimg_wu8(o, cap, p, ch) || zimg_wu8(o, cap, p, cs)) return -1;
    return 0;
}
int zimg_qoi_encode(const uint8_t *pix, uint32_t w, uint32_t h,
                    uint8_t channels, uint8_t colorspace,
                    uint8_t *out, size_t cap, size_t *out_len) {
    size_t npx = 0, nbytes = 0, p = 0;
    int rc;
    if (!pix || !out || !out_len) return ZIMG_ERR_NULL;
    if (colorspace > 1u) return ZIMG_ERR_RANGE;
    rc = zimg_span(w, h, channels, &npx, &nbytes);
    if (rc) return rc;
    if (qoi_header(out, cap, &p, w, h, channels, colorspace)) return ZIMG_ERR_SMALL;
    rc = qoi_encode_loop(out, cap, &p, pix, npx, (int)channels);
    if (rc) return rc;
    if (qoi_pad(out, cap, &p)) return ZIMG_ERR_SMALL;
    *out_len = p;
    return ZIMG_OK;
}
static int qoi_take(const uint8_t *in, size_t end, size_t *p, uint8_t *o) {
    if (*p >= end) return -1;
    *o = in[(*p)++];
    return 0;
}
static void qoi_note(struct qoi_px *index, struct qoi_px px) {
    index[qoi_hash(px)] = px;
}
static int qoi_op_rgb(const uint8_t *in, size_t end, size_t *p,
                      struct qoi_px *px, struct qoi_px *index) {
    uint8_t r, g, b;
    if (qoi_take(in, end, p, &r) || qoi_take(in, end, p, &g)) return -1;
    if (qoi_take(in, end, p, &b)) return -1;
    px->r = r; px->g = g; px->b = b;
    qoi_note(index, *px);
    return 0;
}
static int qoi_op_rgba(const uint8_t *in, size_t end, size_t *p,
                       struct qoi_px *px, struct qoi_px *index) {
    uint8_t r, g, b, a;
    if (qoi_take(in, end, p, &r) || qoi_take(in, end, p, &g)) return -1;
    if (qoi_take(in, end, p, &b) || qoi_take(in, end, p, &a)) return -1;
    px->r = r; px->g = g; px->b = b; px->a = a;
    qoi_note(index, *px);
    return 0;
}
static int qoi_op_index(struct qoi_px *px, struct qoi_px *index, uint8_t b1) {
    *px = index[b1 & 63u];
    qoi_note(index, *px);
    return 0;
}
static int qoi_op_diff(struct qoi_px *px, struct qoi_px *index, uint8_t b1) {
    px->r = (uint8_t)(px->r + ((b1 >> 4) & 3u) - 2);
    px->g = (uint8_t)(px->g + ((b1 >> 2) & 3u) - 2);
    px->b = (uint8_t)(px->b + (b1 & 3u) - 2);
    qoi_note(index, *px);
    return 0;
}
static int qoi_op_luma(const uint8_t *in, size_t end, size_t *p,
                       struct qoi_px *px, struct qoi_px *index, uint8_t b1) {
    uint8_t b2;
    int vg, dr, db;
    if (qoi_take(in, end, p, &b2)) return -1;
    vg = (int)(b1 & 63u) - 32;
    dr = vg - 8 + (int)((b2 >> 4) & 15u);
    db = vg - 8 + (int)(b2 & 15u);
    px->r = (uint8_t)(px->r + dr);
    px->g = (uint8_t)(px->g + vg);
    px->b = (uint8_t)(px->b + db);
    qoi_note(index, *px);
    return 0;
}
static int qoi_op_run(struct qoi_px *px, struct qoi_px *index, uint8_t b1,
                      size_t left, int *run) {
    unsigned stored = (unsigned)(b1 & 63u);
    if ((size_t)stored + 1u > left) return -2;
    *run = (int)stored;
    qoi_note(index, *px);
    return 0;
}
static int qoi_opcode(const uint8_t *in, size_t end, size_t *p, struct qoi_px *px,
                      struct qoi_px *index, size_t left, int *run) {
    uint8_t b1;
    if (qoi_take(in, end, p, &b1)) return -1;
    if (b1 == 0xfeu) return qoi_op_rgb(in, end, p, px, index);
    if (b1 == 0xffu) return qoi_op_rgba(in, end, p, px, index);
    if ((b1 & 0xc0u) == 0x00u) return qoi_op_index(px, index, b1);
    if ((b1 & 0xc0u) == 0x40u) return qoi_op_diff(px, index, b1);
    if ((b1 & 0xc0u) == 0x80u) return qoi_op_luma(in, end, p, px, index, b1);
    return qoi_op_run(px, index, b1, left, run);
}
static void qoi_store(uint8_t *out, size_t i, int ch, struct qoi_px px) {
    size_t o = i * (size_t)ch;
    out[o] = px.r; out[o + 1u] = px.g; out[o + 2u] = px.b;
    if (ch == 4) out[o + 3u] = px.a;
}
static int qoi_pixels(const uint8_t *in, size_t chunk_end, uint8_t *out,
                      size_t npx, int ch) {
    struct qoi_px index[64], px;
    size_t i, p = 14;
    int run = 0;
    memset(index, 0, sizeof index);
    px.r = 0; px.g = 0; px.b = 0; px.a = 255u;
    for (i = 0; i < npx; i++) {
        if (run > 0) run--;
        else {
            int st = qoi_opcode(in, chunk_end, &p, &px, index, npx - i, &run);
            if (st) return (st == -2) ? ZIMG_ERR_FORMAT : ZIMG_ERR_TRUNC;
        }
        qoi_store(out, i, ch, px);
    }
    return p == chunk_end ? ZIMG_OK : ZIMG_ERR_FORMAT;
}
static int qoi_magic(const uint8_t *in) {
    if (in[0] != 'q' || in[1] != 'o') return 0;
    return in[2] == 'i' && in[3] == 'f';
}
static int qoi_marker(const uint8_t *m) {
    int i;
    for (i = 0; i < 7; i++) if (m[i] != 0) return 0;
    return m[7] == 1;
}
int zimg_qoi_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                    struct zimg_info *info) {
    size_t npx = 0, nbytes = 0;
    uint32_t w, h;
    uint8_t ch, cs;
    int rc;
    if (!in || !out || !info) return ZIMG_ERR_NULL;
    if (in_len < 22u) return ZIMG_ERR_TRUNC;
    if (!qoi_magic(in) || !qoi_marker(in + in_len - 8u)) return ZIMG_ERR_FORMAT;
    w = zimg_get_be32(in + 4);
    h = zimg_get_be32(in + 8);
    ch = in[12];
    cs = in[13];
    if (cs > 1u) return ZIMG_ERR_FORMAT;
    rc = zimg_span(w, h, ch, &npx, &nbytes);
    if (rc) return rc;
    if (cap < nbytes) return ZIMG_ERR_SMALL;
    rc = qoi_pixels(in, in_len - 8u, out, npx, (int)ch);
    if (rc) return rc;
    info->width = w; info->height = h; info->channels = ch; info->colorspace = cs;
    info->depth = (uint8_t)(ch * 8u);
    info->orient = (uint8_t)ZIMG_TOP_DOWN;
    return ZIMG_OK;
}
