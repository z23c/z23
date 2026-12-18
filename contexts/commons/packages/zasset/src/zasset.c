/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zasset/zasset.h"

#include <string.h>

uint64_t zasset_fnv1a64(const void *data, size_t len)
{
    const uint8_t *b = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ull;
    size_t i;
    if (!b && len) return 0;
    for (i = 0; i < len; i++) {
        h ^= b[i];
        h *= 1099511628211ull;
    }
    return h;
}

uint64_t zasset_tag64(const void *data, size_t len)
{
    const uint8_t *b = (const uint8_t *)data;
    uint64_t h = 0x84222325cbf29ce4ull;
    size_t i;
    if (!b && len) return 0;
    for (i = 0; i < len; i++) {
        h ^= b[i];
        h *= 0x100000001b3ull;
    }
    h ^= (uint64_t)len * 0x9e3779b185ebca87ull;
    return h;
}

static int dims_bytes(uint32_t w, uint32_t h, uint8_t ch, size_t *out)
{
    size_t n;
    if (w == 0 || h == 0 || (ch != 3 && ch != 4)) return ZASSET_ERR_ARG;
    if ((size_t)h > SIZE_MAX / (size_t)w) return ZASSET_ERR_OVERFLOW;
    n = (size_t)w * (size_t)h;
    if (n > SIZE_MAX / 4u) return ZASSET_ERR_OVERFLOW;
    if (n > SIZE_MAX / (size_t)ch) return ZASSET_ERR_OVERFLOW;
    *out = n * (size_t)ch;
    return ZASSET_OK;
}

struct zasset_px {
    uint8_t r, g, b, a;
};

static struct zasset_px px_read(const uint8_t *p, uint8_t ch)
{
    struct zasset_px x;
    x.r = p[0];
    x.g = p[1];
    x.b = p[2];
    x.a = (ch == 4) ? p[3] : 255;
    return x;
}

static void px_write(uint8_t *p, uint8_t ch, struct zasset_px x)
{
    p[0] = x.r;
    p[1] = x.g;
    p[2] = x.b;
    if (ch == 4) p[3] = x.a;
}

static int px_eq(struct zasset_px a, struct zasset_px b)
{
    return a.r == b.r && a.g == b.g && a.b == b.b && a.a == b.a;
}

static uint8_t px_hash(struct zasset_px p)
{
    return (uint8_t)((p.r * 3u + p.g * 5u + p.b * 7u + p.a * 11u) & 63u);
}

static int emit_u8(uint8_t *o, size_t cap, size_t *n, uint8_t v)
{
    if (*n >= cap) return ZASSET_ERR_FULL;
    o[(*n)++] = v;
    return ZASSET_OK;
}

static int emit_run(uint8_t *o, size_t cap, size_t *n, int run)
{
    if (run <= 0) return ZASSET_OK;
    return emit_u8(o, cap, n, (uint8_t)(0xc0 | (run - 1)));
}

static int bias2(int d)
{
    if (d < -2 || d > 1) return -1;
    return d + 2;
}

static int emit_diff(uint8_t *o, size_t cap, size_t *n, struct zasset_px p,
                     struct zasset_px prev)
{
    int dr, dg, db;
    if (p.a != prev.a) return 0;
    dr = bias2((int)p.r - (int)prev.r);
    dg = bias2((int)p.g - (int)prev.g);
    db = bias2((int)p.b - (int)prev.b);
    if (dr < 0 || dg < 0 || db < 0) return 0;
    if (emit_u8(o, cap, n, (uint8_t)(0x40 | (dr << 4) | (dg << 2) | db)))
        return ZASSET_ERR_FULL;
    return 1;
}

static int bias_luma(int d, int lo, int hi, int bias)
{
    if (d < lo || d > hi) return -1;
    return d + bias;
}

static int emit_luma(uint8_t *o, size_t cap, size_t *n, struct zasset_px p,
                     struct zasset_px prev)
{
    int dr, dg, db, drg, dbg;
    uint8_t b1, b2;
    if (p.a != prev.a) return 0;
    dr = (int)p.r - (int)prev.r;
    dg = (int)p.g - (int)prev.g;
    db = (int)p.b - (int)prev.b;
    dg = bias_luma(dg, -32, 31, 32);
    if (dg < 0) return 0;
    drg = bias_luma(dr - ((int)p.g - (int)prev.g), -8, 7, 8);
    dbg = bias_luma(db - ((int)p.g - (int)prev.g), -8, 7, 8);
    if (drg < 0 || dbg < 0) return 0;
    b1 = (uint8_t)(0x80 | dg);
    b2 = (uint8_t)((drg << 4) | dbg);
    if (emit_u8(o, cap, n, b1) || emit_u8(o, cap, n, b2)) return ZASSET_ERR_FULL;
    return 1;
}

static int emit_color(uint8_t *o, size_t cap, size_t *n, struct zasset_px p,
                      struct zasset_px prev)
{
    if (p.a == prev.a) {
        if (emit_u8(o, cap, n, 0xfe) || emit_u8(o, cap, n, p.r) ||
            emit_u8(o, cap, n, p.g) || emit_u8(o, cap, n, p.b))
            return ZASSET_ERR_FULL;
        return ZASSET_OK;
    }
    if (emit_u8(o, cap, n, 0xff) || emit_u8(o, cap, n, p.r) ||
        emit_u8(o, cap, n, p.g) || emit_u8(o, cap, n, p.b) ||
        emit_u8(o, cap, n, p.a))
        return ZASSET_ERR_FULL;
    return ZASSET_OK;
}

static int emit_pixel(uint8_t *o, size_t cap, size_t *n, struct zasset_px *index,
                      struct zasset_px p, struct zasset_px prev)
{
    uint8_t h = px_hash(p);
    int rc;
    if (px_eq(index[h], p)) return emit_u8(o, cap, n, h);
    rc = emit_diff(o, cap, n, p, prev);
    if (rc != 0) return rc < 0 ? rc : ZASSET_OK;
    rc = emit_luma(o, cap, n, p, prev);
    if (rc != 0) return rc < 0 ? rc : ZASSET_OK;
    return emit_color(o, cap, n, p, prev);
}

static int emit_header(uint8_t *o, size_t cap, size_t *n, uint32_t w, uint32_t h,
                       uint8_t ch, uint8_t cs)
{
    uint8_t hdr[14];
    hdr[0] = 'q';
    hdr[1] = 'o';
    hdr[2] = 'i';
    hdr[3] = 'f';
    hdr[4] = (uint8_t)(w >> 24);
    hdr[5] = (uint8_t)(w >> 16);
    hdr[6] = (uint8_t)(w >> 8);
    hdr[7] = (uint8_t)w;
    hdr[8] = (uint8_t)(h >> 24);
    hdr[9] = (uint8_t)(h >> 16);
    hdr[10] = (uint8_t)(h >> 8);
    hdr[11] = (uint8_t)h;
    hdr[12] = ch;
    hdr[13] = cs;
    if (cap < 14) return ZASSET_ERR_FULL;
    memcpy(o, hdr, 14);
    *n = 14;
    return ZASSET_OK;
}

static int encode_span(const uint8_t *pixels, size_t nbytes, uint8_t ch,
                       uint8_t *out, size_t out_cap, size_t *n)
{
    struct zasset_px index[64];
    struct zasset_px prev;
    size_t npx, i;
    int run = 0;
    memset(index, 0, sizeof index);
    prev.r = 0;
    prev.g = 0;
    prev.b = 0;
    prev.a = 255;
    npx = nbytes / ch;
    for (i = 0; i < npx; i++) {
        struct zasset_px p = px_read(pixels + i * ch, ch);
        if (px_eq(p, prev)) {
            run++;
            if (run == 62 || i + 1 == npx) {
                if (emit_run(out, out_cap, n, run)) return ZASSET_ERR_FULL;
                run = 0;
            }
        } else {
            if (emit_run(out, out_cap, n, run)) return ZASSET_ERR_FULL;
            run = 0;
            if (emit_pixel(out, out_cap, n, index, p, prev)) return ZASSET_ERR_FULL;
            index[px_hash(p)] = p;
        }
        prev = p;
    }
    return ZASSET_OK;
}

int zasset_qoi_encode(const uint8_t *pixels, uint32_t width, uint32_t height,
                      uint8_t channels, uint8_t colorspace, uint8_t *out,
                      size_t out_cap, size_t *out_len)
{
    size_t nbytes, n = 0;
    int rc;
    static const uint8_t endm[8] = {0, 0, 0, 0, 0, 0, 0, 1};
    if (!pixels || !out || !out_len || colorspace > 1) return ZASSET_ERR_ARG;
    rc = dims_bytes(width, height, channels, &nbytes);
    if (rc) return rc;
    rc = emit_header(out, out_cap, &n, width, height, channels, colorspace);
    if (rc) return rc;
    rc = encode_span(pixels, nbytes, channels, out, out_cap, &n);
    if (rc) return rc;
    if (n > out_cap || out_cap - n < 8) return ZASSET_ERR_FULL;
    memcpy(out + n, endm, 8);
    *out_len = n + 8;
    return ZASSET_OK;
}

struct zasset_dec {
    const uint8_t *base;
    size_t pos;
    size_t end;
    size_t left;
    struct zasset_px px;
    struct zasset_px index[64];
    int run;
};

static int dec_need(const struct zasset_dec *d, size_t n)
{
    if (d->pos > d->end || n > d->end - d->pos) return ZASSET_ERR_ARG;
    return ZASSET_OK;
}

static int dec_rgb(struct zasset_dec *d)
{
    if (dec_need(d, 3)) return ZASSET_ERR_ARG;
    d->px.r = d->base[d->pos];
    d->px.g = d->base[d->pos + 1];
    d->px.b = d->base[d->pos + 2];
    d->pos += 3;
    return ZASSET_OK;
}

static int dec_rgba(struct zasset_dec *d)
{
    if (dec_need(d, 4)) return ZASSET_ERR_ARG;
    d->px.r = d->base[d->pos];
    d->px.g = d->base[d->pos + 1];
    d->px.b = d->base[d->pos + 2];
    d->px.a = d->base[d->pos + 3];
    d->pos += 4;
    return ZASSET_OK;
}

static int dec_diff(struct zasset_dec *d, uint8_t b1)
{
    d->px.r = (uint8_t)(d->px.r + ((b1 >> 4) & 3) - 2);
    d->px.g = (uint8_t)(d->px.g + ((b1 >> 2) & 3) - 2);
    d->px.b = (uint8_t)(d->px.b + (b1 & 3) - 2);
    return ZASSET_OK;
}

static int dec_luma(struct zasset_dec *d, uint8_t b1)
{
    uint8_t b2;
    int dg, drg, dbg;
    if (dec_need(d, 1)) return ZASSET_ERR_ARG;
    b2 = d->base[d->pos++];
    dg = (int)(b1 & 0x3f) - 32;
    drg = (int)(b2 >> 4) - 8;
    dbg = (int)(b2 & 0x0f) - 8;
    d->px.r = (uint8_t)(d->px.r + (uint8_t)(dg + drg));
    d->px.g = (uint8_t)(d->px.g + (uint8_t)dg);
    d->px.b = (uint8_t)(d->px.b + (uint8_t)(dg + dbg));
    return ZASSET_OK;
}

static int dec_run(struct zasset_dec *d, uint8_t b1)
{
    size_t total = (size_t)(b1 & 0x3f) + 1u;
    if (total > d->left) return ZASSET_ERR_ARG;
    d->run = (int)(b1 & 0x3f);
    return ZASSET_OK;
}

static int dec_op(struct zasset_dec *d)
{
    uint8_t b1;
    if (d->run > 0) {
        d->run--;
        return ZASSET_OK;
    }
    if (dec_need(d, 1)) return ZASSET_ERR_ARG;
    b1 = d->base[d->pos++];
    if (b1 == 0xfe) return dec_rgb(d);
    if (b1 == 0xff) return dec_rgba(d);
    if ((b1 & 0xc0) == 0x00) {
        d->px = d->index[b1 & 63];
        return ZASSET_OK;
    }
    if ((b1 & 0xc0) == 0x40) return dec_diff(d, b1);
    if ((b1 & 0xc0) == 0x80) return dec_luma(d, b1);
    return dec_run(d, b1);
}

static int end_marker_ok(const uint8_t *in, size_t pos, size_t in_len)
{
    static const uint8_t endm[8] = {0, 0, 0, 0, 0, 0, 0, 1};
    if (pos > in_len || in_len - pos != 8) return 0;
    return memcmp(in + pos, endm, 8) == 0;
}

static uint32_t be32(const uint8_t *p)
{
    uint32_t value = 0;
    for (size_t i = 0; i < 4; i++) {
        value = (value << 8) | p[i];
    }
    return value;
}

static int decode_header(const uint8_t *in, size_t in_len, struct zasset_qoi_info *tmp,
                         size_t *pay, size_t *pend)
{
    if (!in || in_len < 14 + 8) return ZASSET_ERR_ARG;
    if (in[0] != 'q' || in[1] != 'o' || in[2] != 'i' || in[3] != 'f')
        return ZASSET_ERR_ARG;
    tmp->width = be32(in + 4);
    tmp->height = be32(in + 8);
    tmp->channels = in[12];
    tmp->colorspace = in[13];
    if (tmp->colorspace > 1) return ZASSET_ERR_ARG;
    *pay = 14;
    *pend = in_len - 8;
    return ZASSET_OK;
}

int zasset_qoi_decode(const uint8_t *in, size_t in_len, uint8_t *out,
                      size_t out_cap, struct zasset_qoi_info *info)
{
    struct zasset_qoi_info tmp;
    struct zasset_dec d;
    size_t pay, pend, nbytes, npx, i;
    int rc;
    if (!out || !info) return ZASSET_ERR_ARG;
    rc = decode_header(in, in_len, &tmp, &pay, &pend);
    if (rc) return rc;
    rc = dims_bytes(tmp.width, tmp.height, tmp.channels, &nbytes);
    if (rc) return rc;
    if (nbytes > out_cap) return ZASSET_ERR_FULL;
    memset(&d, 0, sizeof d);
    d.base = in;
    d.pos = pay;
    d.end = pend;
    d.px.a = 255;
    npx = nbytes / tmp.channels;
    for (i = 0; i < npx; i++) {
        d.left = npx - i;
        if (dec_op(&d)) return ZASSET_ERR_ARG;
        d.index[px_hash(d.px)] = d.px;
        px_write(out + i * tmp.channels, tmp.channels, d.px);
    }
    if (d.run != 0 || d.pos != d.end) return ZASSET_ERR_ARG;
    if (!end_marker_ok(in, d.pos, in_len)) return ZASSET_ERR_ARG;
    *info = tmp;
    return ZASSET_OK;
}

static int slot_ok(const struct zasset_store *s, uint32_t id)
{
    return s && s->slots && id < s->cap && s->slots[id].used;
}

int zasset_store_init(struct zasset_store *store, struct zasset_slot *slots,
                      uint32_t cap, uint8_t *arena, uint32_t stride,
                      size_t arena_bytes, uint64_t budget)
{
    if (!store || !slots || !arena) return ZASSET_ERR_ARG;
    if (cap == 0 || cap > ZASSET_SLOT_MAX || stride == 0) return ZASSET_ERR_ARG;
    if ((size_t)cap > SIZE_MAX / (size_t)stride) return ZASSET_ERR_OVERFLOW;
    if (arena_bytes < (size_t)cap * (size_t)stride) return ZASSET_ERR_ARG;
    memset(slots, 0, sizeof(*slots) * cap);
    memset(store, 0, sizeof(*store));
    store->slots = slots;
    store->arena = arena;
    store->cap = cap;
    store->stride = stride;
    store->budget = budget;
    return ZASSET_OK;
}

static uint8_t *slot_bytes(struct zasset_store *s, uint32_t id)
{
    return s->arena + (size_t)id * (size_t)s->stride;
}

static int stamp_outranks(const struct zasset_store *s, uint32_t id,
                          uint32_t stamp, uint32_t prev)
{
    uint32_t ps = s->slots[prev].stamp;
    if (ps > stamp) return 1;
    if (ps == stamp && prev > id) return 1;
    return 0;
}

static void rerank_stamps(struct zasset_store *s)
{
    uint32_t order[ZASSET_SLOT_MAX];
    uint32_t n = 0, i;
    for (i = 0; i < s->cap; i++)
        if (s->slots[i].used) order[n++] = i;
    for (i = 1; i < n; i++) {
        uint32_t id = order[i];
        uint32_t stamp = s->slots[id].stamp;
        uint32_t j = i;
        while (j > 0 && stamp_outranks(s, id, stamp, order[j - 1])) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = id;
    }
    for (i = 0; i < n; i++) s->slots[order[i]].stamp = i + 1;
    s->clock = n;
}

static void touch(struct zasset_store *s, struct zasset_slot *sl)
{
    if (s->clock == UINT32_MAX) rerank_stamps(s);
    s->clock++;
    sl->stamp = s->clock;
}

static int bytes_match(const uint8_t *a, const uint8_t *b, uint32_t n)
{
    if (n == 0) return 1;
    return memcmp(a, b, n) == 0;
}

static void bytes_copy(uint8_t *dst, const uint8_t *src, uint32_t n)
{
    if (n == 0) return;
    memcpy(dst, src, n);
}

static int same_bytes(struct zasset_store *s, uint32_t id, const uint8_t *b,
                      uint32_t n)
{
    struct zasset_slot *sl = &s->slots[id];
    if (!sl->used || sl->size != n || sl->hash != zasset_fnv1a64(b, n)) return 0;
    return bytes_match(slot_bytes(s, id), b, n);
}

int zasset_find(const struct zasset_store *store, const void *bytes,
                uint32_t size, uint32_t *out_id)
{
    uint32_t i;
    const uint8_t *b = (const uint8_t *)bytes;
    uint64_t h;
    if (!slot_ok(store, 0) && (!store || !store->slots)) return ZASSET_ERR_ARG;
    if (!store || !out_id || (!bytes && size)) return ZASSET_ERR_ARG;
    h = zasset_fnv1a64(bytes, size);
    for (i = 0; i < store->cap; i++) {
        const struct zasset_slot *sl = &store->slots[i];
        if (!sl->used || sl->size != size || sl->hash != h) continue;
        if (bytes_match(store->arena + (size_t)i * store->stride, b, size)) {
            *out_id = i;
            return ZASSET_OK;
        }
    }
    return ZASSET_ERR_STATE;
}

static int depended_on(const struct zasset_store *s, uint32_t id,
                       const uint8_t *ignore)
{
    uint64_t bit = 1ull << id;
    uint32_t i;
    for (i = 0; i < s->cap; i++) {
        if (ignore && ignore[i]) continue;
        if (s->slots[i].used && (s->slots[i].deps & bit)) return 1;
    }
    return 0;
}

static int evictable(const struct zasset_store *s, uint32_t id,
                     const uint8_t *ignore)
{
    const struct zasset_slot *sl = &s->slots[id];
    if (!sl->used || sl->pinned || sl->refs) return 0;
    return !depended_on(s, id, ignore);
}

static void evict_slot(struct zasset_store *s, uint32_t id)
{
    struct zasset_slot *sl = &s->slots[id];
    if (s->used_bytes >= sl->size) s->used_bytes -= sl->size;
    else s->used_bytes = 0;
    memset(sl, 0, sizeof(*sl));
}

static int oldest_victim(const struct zasset_store *s, const uint8_t *skip)
{
    uint32_t i, best_stamp = UINT32_MAX;
    int best = -1;
    for (i = 0; i < s->cap; i++) {
        if (skip[i] || !evictable(s, i, skip)) continue;
        if (best < 0 || s->slots[i].stamp < best_stamp) {
            best = (int)i;
            best_stamp = s->slots[i].stamp;
        }
    }
    return best;
}

static int plan_space(struct zasset_store *s, uint32_t size, uint8_t *drop)
{
    uint64_t live = s->used_bytes;
    int frees = 0;
    uint32_t i;
    memset(drop, 0, ZASSET_SLOT_MAX);
    if ((uint64_t)size > s->budget) return ZASSET_ERR_FULL;
    for (i = 0; i < s->cap; i++)
        if (!s->slots[i].used) frees++;
    while (live > s->budget - size || frees == 0) {
        int v = oldest_victim(s, drop);
        if (v < 0) return ZASSET_ERR_FULL;
        drop[v] = 1;
        live -= s->slots[v].size;
        frees++;
    }
    return ZASSET_OK;
}

static int insert_new(struct zasset_store *s, const uint8_t *b, uint32_t size,
                      uint32_t *out_id)
{
    uint32_t i;
    for (i = 0; i < s->cap; i++) {
        struct zasset_slot *sl;
        if (s->slots[i].used) continue;
        sl = &s->slots[i];
        bytes_copy(slot_bytes(s, i), b, size);
        sl->hash = zasset_fnv1a64(b, size);
        sl->tag = zasset_tag64(b, size);
        sl->size = size;
        sl->refs = 1;
        sl->used = 1;
        sl->deps = 0;
        sl->pinned = 0;
        touch(s, sl);
        s->used_bytes += size;
        *out_id = i;
        return ZASSET_OK;
    }
    return ZASSET_ERR_FULL;
}

int zasset_put(struct zasset_store *store, const void *bytes, uint32_t size,
               uint32_t *out_id)
{
    const uint8_t *b = (const uint8_t *)bytes;
    uint8_t drop[ZASSET_SLOT_MAX];
    uint32_t i;
    int rc;
    if (!store || !store->slots || !store->arena || !out_id) return ZASSET_ERR_ARG;
    if (!b && size) return ZASSET_ERR_ARG;
    if (size > store->stride) return ZASSET_ERR_ARG;
    for (i = 0; i < store->cap; i++) {
        if (!same_bytes(store, i, b, size)) continue;
        if (store->slots[i].refs == UINT32_MAX) return ZASSET_ERR_OVERFLOW;
        store->slots[i].refs++;
        touch(store, &store->slots[i]);
        *out_id = i;
        return ZASSET_OK;
    }
    rc = plan_space(store, size, drop);
    if (rc) return rc;
    for (i = 0; i < store->cap; i++)
        if (drop[i]) evict_slot(store, i);
    return insert_new(store, b, size, out_id);
}

int zasset_acquire(struct zasset_store *store, uint32_t id)
{
    if (!slot_ok(store, id)) return ZASSET_ERR_ARG;
    if (store->slots[id].refs == UINT32_MAX) return ZASSET_ERR_OVERFLOW;
    store->slots[id].refs++;
    touch(store, &store->slots[id]);
    return ZASSET_OK;
}

int zasset_release(struct zasset_store *store, uint32_t id)
{
    if (!slot_ok(store, id)) return ZASSET_ERR_ARG;
    if (store->slots[id].refs == 0) return ZASSET_ERR_STATE;
    store->slots[id].refs--;
    return ZASSET_OK;
}

int zasset_pin(struct zasset_store *store, uint32_t id)
{
    if (!slot_ok(store, id)) return ZASSET_ERR_ARG;
    store->slots[id].pinned = 1;
    return ZASSET_OK;
}

int zasset_unpin(struct zasset_store *store, uint32_t id)
{
    if (!slot_ok(store, id)) return ZASSET_ERR_ARG;
    store->slots[id].pinned = 0;
    return ZASSET_OK;
}

static void reach_push(uint32_t *stack, uint32_t *n, uint64_t *seen, uint32_t id)
{
    if (*seen & (1ull << id)) return;
    *seen |= 1ull << id;
    stack[(*n)++] = id;
}

static int reaches(const struct zasset_store *s, uint32_t start, uint32_t goal)
{
    uint32_t stack[ZASSET_SLOT_MAX];
    uint32_t n = 0;
    uint64_t seen = 0;
    reach_push(stack, &n, &seen, start);
    while (n) {
        uint32_t cur = stack[--n];
        uint64_t deps;
        uint32_t i;
        if (cur == goal) return 1;
        deps = s->slots[cur].deps;
        for (i = 0; i < s->cap; i++) {
            if ((deps & (1ull << i)) == 0) continue;
            reach_push(stack, &n, &seen, i);
        }
    }
    return 0;
}

int zasset_depend(struct zasset_store *store, uint32_t from, uint32_t to)
{
    if (!slot_ok(store, from) || !slot_ok(store, to) || from == to)
        return ZASSET_ERR_ARG;
    if (store->slots[from].deps & (1ull << to)) return ZASSET_OK;
    if (reaches(store, to, from)) return ZASSET_ERR_CYCLE;
    store->slots[from].deps |= 1ull << to;
    return ZASSET_OK;
}

int zasset_undepend(struct zasset_store *store, uint32_t from, uint32_t to)
{
    if (!slot_ok(store, from) || to >= store->cap) return ZASSET_ERR_ARG;
    store->slots[from].deps &= ~(1ull << to);
    return ZASSET_OK;
}

int zasset_unload(struct zasset_store *store, uint32_t id)
{
    if (!slot_ok(store, id)) return ZASSET_ERR_ARG;
    if (store->slots[id].pinned || store->slots[id].refs) return ZASSET_ERR_PINNED;
    if (depended_on(store, id, NULL)) return ZASSET_ERR_PINNED;
    evict_slot(store, id);
    return ZASSET_OK;
}

const uint8_t *zasset_get(struct zasset_store *store, uint32_t id,
                          uint32_t *out_size)
{
    if (!slot_ok(store, id) || !out_size) return NULL;
    touch(store, &store->slots[id]);
    *out_size = store->slots[id].size;
    return slot_bytes(store, id);
}

int zquest_init(struct zquest_log *log)
{
    if (!log) return ZASSET_ERR_ARG;
    memset(log, 0, sizeof(*log));
    return ZASSET_OK;
}

static int mask_in_range(uint32_t count, uint64_t mask)
{
    if (count >= 64) return 1;
    return (mask >> count) == 0;
}

int zquest_add(struct zquest_log *log, uint32_t target_count,
               uint64_t prereq_mask, uint32_t xp_reward, uint32_t *out_id)
{
    struct zquest_objective *o;
    if (!log || !out_id || target_count == 0) return ZASSET_ERR_ARG;
    if (log->count >= ZQUEST_MAX) return ZASSET_ERR_FULL;
    if (!mask_in_range(log->count, prereq_mask)) return ZASSET_ERR_ARG;
    o = &log->obj[log->count];
    memset(o, 0, sizeof(*o));
    o->target_count = target_count;
    o->prereq_mask = prereq_mask;
    o->xp_reward = xp_reward;
    *out_id = log->count;
    log->count++;
    return ZASSET_OK;
}

static int prereq_met(const struct zquest_log *log, uint64_t mask)
{
    uint32_t i;
    if (!mask_in_range(log->count, mask)) return 0;
    for (i = 0; i < log->count; i++) {
        if ((mask & (1ull << i)) && !log->obj[i].complete) return 0;
    }
    return 1;
}

static int grant_xp(struct zquest_log *log, uint32_t reward)
{
    if (log->xp > UINT64_MAX - (uint64_t)reward) return ZASSET_ERR_OVERFLOW;
    log->xp += reward;
    return ZASSET_OK;
}

int zquest_advance(struct zquest_log *log, uint32_t id, uint32_t delta)
{
    struct zquest_objective *o;
    uint32_t next;
    if (!log || id >= log->count) return ZASSET_ERR_ARG;
    o = &log->obj[id];
    if (o->complete) return ZASSET_ERR_STATE;
    if (!prereq_met(log, o->prereq_mask)) return ZASSET_ERR_PREREQ;
    if (delta > UINT32_MAX - o->current_count) return ZASSET_ERR_OVERFLOW;
    next = o->current_count + delta;
    if (next >= o->target_count) {
        if (grant_xp(log, o->xp_reward)) return ZASSET_ERR_OVERFLOW;
        o->current_count = o->target_count;
        o->complete = 1;
        return ZASSET_OK;
    }
    o->current_count = next;
    return ZASSET_OK;
}

static int vol_ok(uint16_t w, uint16_t h, uint16_t d, uint32_t cells_len,
                  uint32_t *cap)
{
    uint32_t wh, v;
    if (w == 0 || h == 0 || d == 0) return ZASSET_ERR_ARG;
    if ((uint32_t)w > UINT32_MAX / (uint32_t)h) return ZASSET_ERR_OVERFLOW;
    wh = (uint32_t)w * (uint32_t)h;
    if (wh > UINT32_MAX / (uint32_t)d) return ZASSET_ERR_OVERFLOW;
    v = wh * (uint32_t)d;
    if (v > cells_len) return ZASSET_ERR_ARG;
    *cap = v;
    return ZASSET_OK;
}

int zbuild_init(struct zbuild_grid *grid, uint8_t *cells, uint32_t cells_len,
                uint16_t w, uint16_t h, uint16_t d)
{
    uint32_t cap = 0;
    int rc;
    if (!grid || !cells) return ZASSET_ERR_ARG;
    rc = vol_ok(w, h, d, cells_len, &cap);
    if (rc) return rc;
    memset(cells, 0, cap);
    grid->cells = cells;
    grid->w = w;
    grid->h = h;
    grid->d = d;
    grid->cap = cap;
    return ZASSET_OK;
}

static int cell_index(const struct zbuild_grid *g, uint16_t x, uint16_t y,
                      uint16_t z, uint32_t *out)
{
    uint32_t i;
    if (!g || !g->cells || x >= g->w || y >= g->h || z >= g->d)
        return ZASSET_ERR_BOUNDS;
    i = (uint32_t)x + (uint32_t)g->w * ((uint32_t)y + (uint32_t)g->h * (uint32_t)z);
    if (i >= g->cap) return ZASSET_ERR_BOUNDS;
    *out = i;
    return ZASSET_OK;
}

int zbuild_can_place(const struct zbuild_grid *grid, uint16_t x, uint16_t y,
                     uint16_t z)
{
    uint32_t i = 0, below = 0;
    int rc = cell_index(grid, x, y, z, &i);
    if (rc) return rc;
    if (grid->cells[i] != 0) return ZASSET_ERR_OCCUPIED;
    if (y == 0) return ZASSET_OK;
    rc = cell_index(grid, x, (uint16_t)(y - 1), z, &below);
    if (rc) return rc;
    if (grid->cells[below] == 0) return ZASSET_ERR_SUPPORT;
    return ZASSET_OK;
}

int zbuild_place(struct zbuild_grid *grid, uint16_t x, uint16_t y, uint16_t z,
                 uint8_t piece)
{
    uint32_t i = 0;
    int rc;
    if (piece == 0) return ZASSET_ERR_ARG;
    rc = zbuild_can_place(grid, x, y, z);
    if (rc) return rc;
    rc = cell_index(grid, x, y, z, &i);
    if (rc) return rc;
    grid->cells[i] = piece;
    return ZASSET_OK;
}

int zbuild_remove(struct zbuild_grid *grid, uint16_t x, uint16_t y, uint16_t z)
{
    uint32_t i = 0;
    int rc = cell_index(grid, x, y, z, &i);
    if (rc) return rc;
    if (grid->cells[i] == 0) return ZASSET_ERR_STATE;
    grid->cells[i] = 0;
    return ZASSET_OK;
}

static int push_seen(const struct zbuild_grid *g, uint8_t *seen, uint32_t *q,
                     uint32_t *qt, uint32_t qcap, int x, int y, int z)
{
    uint32_t i = 0;
    if (x < 0 || y < 0 || z < 0) return 0;
    if ((uint32_t)x >= g->w || (uint32_t)y >= g->h || (uint32_t)z >= g->d)
        return 0;
    if (cell_index(g, (uint16_t)x, (uint16_t)y, (uint16_t)z, &i)) return 0;
    if (seen[i] || g->cells[i] == 0) return 0;
    if (*qt >= qcap) return ZASSET_ERR_FULL;
    seen[i] = 1;
    q[(*qt)++] = i;
    return 1;
}

static void cell_xyz(const struct zbuild_grid *g, uint32_t i, int *x, int *y,
                     int *z)
{
    uint32_t wh = (uint32_t)g->w * (uint32_t)g->h;
    uint32_t rem = i % wh;
    *z = (int)(i / wh);
    *y = (int)(rem / g->w);
    *x = (int)(rem % g->w);
}

static int push_neighbors(const struct zbuild_grid *g, uint8_t *seen,
                          uint32_t *q, uint32_t *qt, uint32_t qcap, uint32_t i)
{
    int x, y, z, rc;
    cell_xyz(g, i, &x, &y, &z);
    rc = push_seen(g, seen, q, qt, qcap, x + 1, y, z);
    if (rc < 0) return rc;
    rc = push_seen(g, seen, q, qt, qcap, x - 1, y, z);
    if (rc < 0) return rc;
    rc = push_seen(g, seen, q, qt, qcap, x, y + 1, z);
    if (rc < 0) return rc;
    rc = push_seen(g, seen, q, qt, qcap, x, y - 1, z);
    if (rc < 0) return rc;
    rc = push_seen(g, seen, q, qt, qcap, x, y, z + 1);
    if (rc < 0) return rc;
    return push_seen(g, seen, q, qt, qcap, x, y, z - 1);
}

static uint32_t seed_ground(const struct zbuild_grid *g, uint8_t *seen,
                            uint32_t *q, uint32_t qcap, uint32_t *occupied)
{
    uint32_t i, qt = 0, occ = 0;
    for (i = 0; i < g->cap; i++) {
        int y, x, z;
        if (g->cells[i] == 0) continue;
        occ++;
        cell_xyz(g, i, &x, &y, &z);
        if (y != 0 || seen[i]) continue;
        if (qt >= qcap) return UINT32_MAX;
        seen[i] = 1;
        q[qt++] = i;
    }
    *occupied = occ;
    return qt;
}

int zbuild_count_unsupported(const struct zbuild_grid *grid, uint32_t *queue,
                             uint32_t queue_cap, uint8_t *seen, uint32_t seen_len,
                             uint32_t *out_count)
{
    uint32_t occupied = 0, qh = 0, qt, reached;
    if (!grid || !grid->cells || !queue || !seen || !out_count)
        return ZASSET_ERR_ARG;
    if (seen_len < grid->cap || queue_cap < grid->cap) return ZASSET_ERR_ARG;
    memset(seen, 0, grid->cap);
    qt = seed_ground(grid, seen, queue, queue_cap, &occupied);
    if (qt == UINT32_MAX) return ZASSET_ERR_FULL;
    reached = qt;
    while (qh < qt) {
        int rc = push_neighbors(grid, seen, queue, &qt, queue_cap, queue[qh]);
        if (rc < 0) return rc;
        qh++;
        reached = qt;
    }
    *out_count = occupied - reached;
    return ZASSET_OK;
}

uint64_t zbuild_checksum(const struct zbuild_grid *grid)
{
    uint8_t hdr[8];
    uint64_t h;
    if (!grid || !grid->cells) return 0;
    hdr[0] = (uint8_t)(grid->w >> 8);
    hdr[1] = (uint8_t)grid->w;
    hdr[2] = (uint8_t)(grid->h >> 8);
    hdr[3] = (uint8_t)grid->h;
    hdr[4] = (uint8_t)(grid->d >> 8);
    hdr[5] = (uint8_t)grid->d;
    hdr[6] = 0;
    hdr[7] = 0;
    h = zasset_fnv1a64(hdr, 8);
    h ^= zasset_fnv1a64(grid->cells, grid->cap);
    h *= 1099511628211ull;
    return h;
}
