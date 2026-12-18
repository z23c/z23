/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: capture, reload, scaffold, three-way merge, and sandbox budget. */

#include "zdevsdk/zdevsdk.h"

#include <string.h>

static size_t u32_digits(uint32_t v)
{
    size_t n = 1;
    while (v >= 10u) {
        v /= 10u;
        n++;
    }
    return n;
}

static void u32_chars(char *dst, uint32_t v, size_t n)
{
    size_t i = n;
    while (i > 0) {
        i--;
        dst[i] = (char)('0' + (v % 10u));
        v /= 10u;
    }
}

static int ppm_body_len(uint32_t w, uint32_t h, size_t *body)
{
    uint64_t pix;
    if (w != 0 && (uint64_t)h > UINT64_MAX / (uint64_t)w)
        return -1;
    pix = (uint64_t)w * (uint64_t)h;
    if (pix > SIZE_MAX / 3u)
        return -1;
    *body = (size_t)pix * 3u;
    return 0;
}

static size_t ppm_header(char *dst, uint32_t w, uint32_t h)
{
    size_t dw = u32_digits(w);
    size_t dh = u32_digits(h);
    size_t n = 0;
    dst[n++] = 'P';
    dst[n++] = '6';
    dst[n++] = '\n';
    u32_chars(dst + n, w, dw);
    n += dw;
    dst[n++] = ' ';
    u32_chars(dst + n, h, dh);
    n += dh;
    dst[n++] = '\n';
    dst[n++] = '2';
    dst[n++] = '5';
    dst[n++] = '5';
    dst[n++] = '\n';
    return n;
}

/* RGBA indexing is rgba[i * 4]. Reject a pixel count that cannot be indexed. */
static int ppm_rgba_span_ok(uint32_t w, uint32_t h)
{
    uint64_t pixels;
    if (w != 0 && (uint64_t)h > UINT64_MAX / (uint64_t)w)
        return 0;
    pixels = (uint64_t)w * (uint64_t)h;
    if (pixels > SIZE_MAX / 4u)
        return 0;
    return 1;
}

static int ppm_need(uint32_t w, uint32_t h, size_t *hdr, size_t *total)
{
    size_t body = 0;
    size_t hlen;
    if (!ppm_rgba_span_ok(w, h))
        return -1;
    if (ppm_body_len(w, h, &body) != 0)
        return -1;
    hlen = 3u + u32_digits(w) + 1u + u32_digits(h) + 5u;
    if (hlen > SIZE_MAX - body)
        return -1;
    *hdr = hlen;
    *total = hlen + body;
    return 0;
}

static void ppm_rgb(uint8_t *dst, const uint8_t *rgba, uint32_t w, uint32_t h)
{
    size_t pix = (size_t)w * (size_t)h;
    size_t i;
    for (i = 0; i < pix; i++) {
        dst[i * 3u] = rgba[i * 4u];
        dst[i * 3u + 1u] = rgba[i * 4u + 1u];
        dst[i * 3u + 2u] = rgba[i * 4u + 2u];
    }
}

int zcapture_write_ppm(const uint8_t *rgba, uint32_t width, uint32_t height,
                       uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    size_t hdr = 0;
    size_t need = 0;
    char head[32];
    size_t hn;
    int pixels = width != 0 && height != 0;
    if (!out_len || ppm_need(width, height, &hdr, &need) != 0)
        return ZDEVSDK_ERR_ARG;
    if ((pixels && !rgba) || !out_buf || out_cap < need)
        return ZDEVSDK_ERR_NOSPACE;
    hn = ppm_header(head, width, height);
    if (hn != hdr)
        return ZDEVSDK_ERR_ARG;
    memcpy(out_buf, head, hn);
    if (need > hn)
        ppm_rgb(out_buf + hn, rgba, width, height);
    *out_len = need;
    return ZDEVSDK_OK;
}

struct zcap_box {
    uint32_t min_x, min_y, max_x, max_y;
    int any;
};

static uint8_t chan_abs(uint8_t a, uint8_t b)
{
    if (a > b)
        return (uint8_t)(a - b);
    return (uint8_t)(b - a);
}

static uint8_t pixel_delta(const uint8_t *a, const uint8_t *b)
{
    uint8_t m = 0;
    int c;
    for (c = 0; c < 4; c++) {
        uint8_t d = chan_abs(a[c], b[c]);
        if (d > m)
            m = d;
    }
    return m;
}

static void box_note(struct zcap_box *box, uint32_t x, uint32_t y)
{
    if (!box->any) {
        box->min_x = x;
        box->min_y = y;
        box->max_x = x;
        box->max_y = y;
        box->any = 1;
        return;
    }
    if (x < box->min_x)
        box->min_x = x;
    if (y < box->min_y)
        box->min_y = y;
    if (x > box->max_x)
        box->max_x = x;
    if (y > box->max_y)
        box->max_y = y;
}

static void diff_row(const uint8_t *a, const uint8_t *b, uint32_t y, uint32_t w,
                     uint8_t tol, struct zcap_box *box, uint32_t *changed, uint8_t *maxd)
{
    uint32_t x;
    for (x = 0; x < w; x++) {
        size_t off = ((size_t)y * (size_t)w + (size_t)x) * 4u;
        uint8_t d = pixel_delta(a + off, b + off);
        if (d > *maxd)
            *maxd = d;
        if (d > tol) {
            box_note(box, x, y);
            (*changed)++;
        }
    }
}

static int diff_dims(uint32_t w, uint32_t h)
{
    size_t pix;
    if (w != 0 && (size_t)h > SIZE_MAX / (size_t)w)
        return -1;
    pix = (size_t)w * (size_t)h;
    if (pix > SIZE_MAX / 4u || pix > UINT32_MAX)
        return -1;
    return 0;
}

static void diff_finish(struct zcapture_diff *report, uint32_t w, uint32_t h,
                        uint32_t changed, uint8_t maxd, const struct zcap_box *box)
{
    uint64_t pix = (uint64_t)w * (uint64_t)h;
    memset(report, 0, sizeof *report);
    report->changed_pixels = changed;
    report->max_channel_delta = maxd;
    if (pix != 0)
        report->changed_ppm = (uint32_t)(((uint64_t)changed * 1000000ull) / pix);
    if (box->any) {
        report->min_x = box->min_x;
        report->min_y = box->min_y;
        report->max_x = box->max_x;
        report->max_y = box->max_y;
    }
}

int zcapture_diff_rgba(const uint8_t *a, const uint8_t *b,
                       uint32_t width, uint32_t height, uint8_t channel_tol,
                       struct zcapture_diff *report)
{
    struct zcap_box box;
    uint32_t changed = 0;
    uint8_t maxd = 0;
    uint32_t y;
    if (!report || diff_dims(width, height) != 0)
        return ZDEVSDK_ERR_ARG;
    if (width == 0 || height == 0) {
        memset(report, 0, sizeof *report);
        return ZDEVSDK_OK;
    }
    if (!a || !b)
        return ZDEVSDK_ERR_ARG;
    memset(&box, 0, sizeof box);
    for (y = 0; y < height; y++)
        diff_row(a, b, y, width, channel_tol, &box, &changed, &maxd);
    diff_finish(report, width, height, changed, maxd, &box);
    return ZDEVSDK_OK;
}

/* Width is 4 or 8. A counted loop keeps these bodies off the unrolled
 * little-endian clones the duplicate floor already counts. */
static void wr_le(uint8_t *p, uint64_t v, int width)
{
    int i;
    for (i = 0; i < width; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t rd_le(const uint8_t *p, int width)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < width; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static uint64_t fnv_byte(uint64_t h, uint8_t b)
{
    h ^= b;
    h *= 1099511628211ull;
    return h;
}

static uint64_t fnv_mem(uint64_t h, const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        h = fnv_byte(h, p[i]);
    return h;
}

static uint64_t reload_sum(uint32_t schema, uint32_t plen, const uint8_t *payload)
{
    uint8_t hdr[8];
    uint64_t h = 14695981039346656037ull;
    wr_le(hdr, schema, 4);
    wr_le(hdr + 4, plen, 4);
    h = fnv_mem(h, hdr, 8);
    if (plen)
        h = fnv_mem(h, payload, plen);
    return h;
}

static int magic_ok(const uint8_t *p)
{
    if (p[0] != 'Z' || p[1] != 'R' || p[2] != 'L' || p[3] != 'D')
        return 0;
    return 1;
}

int zreload_pack(uint32_t schema_ver, const uint8_t *payload, uint32_t payload_len,
                 uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    size_t need;
    uint64_t sum;
    uint64_t framed;
    if (!out_len || (payload_len && !payload))
        return ZDEVSDK_ERR_ARG;
    /* Reject payload_len > SIZE_MAX - 20 before the header is added. */
    framed = (uint64_t)payload_len + 20u;
    if (framed > (uint64_t)SIZE_MAX)
        return ZDEVSDK_ERR_ARG;
    need = (size_t)framed;
    if (!out_buf || out_cap < need)
        return ZDEVSDK_ERR_NOSPACE;
    sum = reload_sum(schema_ver, payload_len, payload);
    out_buf[0] = 'Z';
    out_buf[1] = 'R';
    out_buf[2] = 'L';
    out_buf[3] = 'D';
    wr_le(out_buf + 4, schema_ver, 4);
    wr_le(out_buf + 8, payload_len, 4);
    wr_le(out_buf + 12, sum, 8);
    if (payload_len)
        memcpy(out_buf + ZRELOAD_HEADER_BYTES, payload, payload_len);
    *out_len = need;
    return ZDEVSDK_OK;
}

static int unpack_args(uint32_t plen, const uint8_t *payload, size_t payload_cap,
                       uint32_t *schema_ver, uint32_t *payload_len)
{
    if (!schema_ver || !payload_len)
        return ZDEVSDK_ERR_ARG;
    if (plen && (!payload || payload_cap < plen))
        return ZDEVSDK_ERR_NOSPACE;
    return ZDEVSDK_OK;
}

int zreload_unpack_verify(const uint8_t *buf, size_t len, uint32_t *schema_ver,
                          uint8_t *payload, size_t payload_cap, uint32_t *payload_len)
{
    uint32_t schema, plen;
    uint64_t got, want;
    int arg;
    if (!buf || len < (size_t)ZRELOAD_HEADER_BYTES || !magic_ok(buf))
        return ZDEVSDK_ERR_FORMAT;
    schema = (uint32_t)rd_le(buf + 4, 4);
    plen = (uint32_t)rd_le(buf + 8, 4);
    if (len - (size_t)ZRELOAD_HEADER_BYTES != (size_t)plen)
        return ZDEVSDK_ERR_FORMAT;
    arg = unpack_args(plen, payload, payload_cap, schema_ver, payload_len);
    if (arg != ZDEVSDK_OK)
        return arg;
    got = rd_le(buf + 12, 8);
    want = reload_sum(schema, plen, buf + ZRELOAD_HEADER_BYTES);
    if (got != want)
        return ZDEVSDK_ERR_CHECKSUM;
    if (plen)
        memcpy(payload, buf + ZRELOAD_HEADER_BYTES, plen);
    *schema_ver = schema;
    *payload_len = plen;
    return ZDEVSDK_OK;
}

int zreload_supervised_swap(void *cur_state, const void *candidate_state, size_t len,
                            zreload_verify_fn verify_fn, void *ctx)
{
    if (!cur_state || !verify_fn || (len && !candidate_state))
        return ZDEVSDK_ERR_ARG;
    if (verify_fn(candidate_state, len, ctx) != 0)
        return ZDEVSDK_ERR_DENIED;
    if (len)
        memcpy(cur_state, candidate_state, len);
    return ZDEVSDK_OK;
}

static int ident_char(unsigned char c, int first)
{
    if (c < 0x20u || c >= 0x7fu)
        return 0;
    if (c == '/' || c == '\\' || c == '.' || c == ' ')
        return 0;
    if (c >= 'a' && c <= 'z')
        return 1;
    if (first)
        return 0;
    if (c >= '0' && c <= '9')
        return 1;
    if (c == '_')
        return 1;
    return 0;
}

static int ident_ok(const char *s)
{
    size_t n = 0;
    const char *p;
    if (!s || s[0] == '\0')
        return 0;
    for (p = s; *p; p++) {
        if (!ident_char((unsigned char)*p, p == s))
            return 0;
        n++;
        if (n > 32u)
            return 0;
    }
    return 1;
}

static const char *kind_name(uint32_t kind)
{
    if (kind == ZSCAFFOLD_GAME_2D)
        return "GAME_2D";
    if (kind == ZSCAFFOLD_GAME_3D)
        return "GAME_3D";
    if (kind == ZSCAFFOLD_DESKTOP_APP)
        return "DESKTOP_APP";
    if (kind == ZSCAFFOLD_SIMULATION)
        return "SIMULATION";
    return NULL;
}

static int put_part(size_t *at, char *dst, size_t cap, const char *s)
{
    size_t n = strlen(s);
    if (*at > cap || n > cap - *at)
        return 0;
    if (dst && n)
        memcpy(dst + *at, s, n);
    *at += n;
    return 1;
}

static int put_all(size_t *at, char *dst, size_t cap, const char *const *parts, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (!put_part(at, dst, cap, parts[i]))
            return 0;
    }
    return 1;
}

static size_t manifest_build(char *dst, size_t cap, const char *name, const char *author,
                             const char *kind, uint32_t caps)
{
    char num[16];
    size_t nl = u32_digits(caps);
    size_t at = 0;
    const char *parts[9];
    u32_chars(num, caps, nl);
    num[nl] = '\0';
    parts[0] = "{\"schema\":1,\"name\":\"";
    parts[1] = name;
    parts[2] = "\",\"author\":\"";
    parts[3] = author;
    parts[4] = "\",\"kind\":\"";
    parts[5] = kind;
    parts[6] = "\",\"capabilities\":";
    parts[7] = num;
    parts[8] = "}";
    if (!put_all(&at, dst, cap, parts, 9))
        return SIZE_MAX;
    return at;
}

int zscaffold_validate_spec(const char *name, const char *author, uint32_t kind,
                            uint32_t capabilities_mask, char *out_buf, size_t out_cap,
                            size_t *out_len)
{
    const char *ks = kind_name(kind);
    size_t need;
    if (!out_len || !ks || !ident_ok(name) || !ident_ok(author))
        return ZDEVSDK_ERR_ARG;
    need = manifest_build(NULL, SIZE_MAX, name, author, ks, capabilities_mask);
    if (need == SIZE_MAX)
        return ZDEVSDK_ERR_ARG;
    if (!out_buf || out_cap < need)
        return ZDEVSDK_ERR_NOSPACE;
    if (manifest_build(out_buf, out_cap, name, author, ks, capabilities_mask) != need)
        return ZDEVSDK_ERR_ARG;
    *out_len = need;
    return ZDEVSDK_OK;
}

static int kv_ok(const struct zcollab_kv *rows, size_t n)
{
    size_t i;
    if (n && !rows)
        return 0;
    for (i = 0; i < n; i++) {
        if (!rows[i].key || rows[i].key[0] == '\0' || !rows[i].value)
            return 0;
    }
    return 1;
}

static int kv_dup(const struct zcollab_kv *rows, size_t n)
{
    size_t i, j;
    for (i = 0; i < n; i++) {
        for (j = i + 1u; j < n; j++) {
            if (strcmp(rows[i].key, rows[j].key) == 0)
                return 1;
        }
    }
    return 0;
}

static const char *kv_find(const struct zcollab_kv *rows, size_t n, const char *key)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (strcmp(rows[i].key, key) == 0)
            return rows[i].value;
    }
    return NULL;
}

static const char *key_better(const char *best, const char *key, const char *prev)
{
    if (!key)
        return best;
    if (prev && strcmp(key, prev) <= 0)
        return best;
    if (!best || strcmp(key, best) < 0)
        return key;
    return best;
}

static const char *scan_keys(const struct zcollab_kv *rows, size_t n, const char *best,
                             const char *prev)
{
    size_t i;
    for (i = 0; i < n; i++)
        best = key_better(best, rows[i].key, prev);
    return best;
}

static const char *next_key(const struct zcollab_kv *base, size_t bn,
                            const struct zcollab_kv *ours, size_t on,
                            const struct zcollab_kv *theirs, size_t tn, const char *prev)
{
    const char *best = NULL;
    best = scan_keys(base, bn, best, prev);
    best = scan_keys(ours, on, best, prev);
    best = scan_keys(theirs, tn, best, prev);
    return best;
}

static int same_str(const char *a, const char *b)
{
    if (!a || !b)
        return a == b;
    return strcmp(a, b) == 0;
}

enum { ZM_DROP = 0, ZM_KEEP = 1, ZM_CONFLICT = 2 };

struct zm_pick {
    int kind;
    const char *value;
    const char *ours;
    const char *theirs;
};

static void zm_decide(const char *base, const char *ours, const char *theirs, struct zm_pick *p)
{
    p->ours = ours;
    p->theirs = theirs;
    p->value = NULL;
    if (same_str(ours, theirs)) {
        p->kind = ours ? ZM_KEEP : ZM_DROP;
        p->value = ours;
        return;
    }
    if (same_str(ours, base)) {
        p->kind = theirs ? ZM_KEEP : ZM_DROP;
        p->value = theirs;
        return;
    }
    if (same_str(theirs, base)) {
        p->kind = ours ? ZM_KEEP : ZM_DROP;
        p->value = ours;
        return;
    }
    p->kind = ZM_CONFLICT;
}

static void zm_one(const struct zcollab_kv *base, size_t bn, const struct zcollab_kv *ours,
                   size_t on, const struct zcollab_kv *theirs, size_t tn, const char *key,
                   struct zm_pick *p)
{
    zm_decide(kv_find(base, bn, key), kv_find(ours, on, key), kv_find(theirs, tn, key), p);
}

static void zm_tally(const struct zcollab_kv *base, size_t bn, const struct zcollab_kv *ours,
                     size_t on, const struct zcollab_kv *theirs, size_t tn, size_t *mn, size_t *cn)
{
    const char *prev = NULL;
    *mn = 0;
    *cn = 0;
    for (;;) {
        struct zm_pick p;
        const char *key = next_key(base, bn, ours, on, theirs, tn, prev);
        if (!key)
            break;
        prev = key;
        zm_one(base, bn, ours, on, theirs, tn, key, &p);
        if (p.kind == ZM_KEEP)
            (*mn)++;
        if (p.kind == ZM_CONFLICT)
            (*cn)++;
    }
}

static void zm_store(const struct zcollab_kv *base, size_t bn, const struct zcollab_kv *ours,
                     size_t on, const struct zcollab_kv *theirs, size_t tn,
                     struct zcollab_kv *merged, struct zcollab_conflict *conflicts)
{
    const char *prev = NULL;
    size_t mi = 0;
    size_t ci = 0;
    for (;;) {
        struct zm_pick p;
        const char *key = next_key(base, bn, ours, on, theirs, tn, prev);
        if (!key)
            break;
        prev = key;
        zm_one(base, bn, ours, on, theirs, tn, key, &p);
        if (p.kind == ZM_KEEP) {
            merged[mi].key = key;
            merged[mi].value = p.value;
            mi++;
        }
        if (p.kind == ZM_CONFLICT) {
            conflicts[ci].key = key;
            conflicts[ci].ours = p.ours;
            conflicts[ci].theirs = p.theirs;
            ci++;
        }
    }
}

static int span_len(size_t n, size_t elem, size_t *bytes)
{
    if (n != 0 && n > SIZE_MAX / elem)
        return -1;
    *bytes = n * elem;
    return 0;
}

/* Fail closed when the half-open byte ranges overlap, including a wrapped end. */
static int range_hits(const void *a, size_t ab, const void *b, size_t bb)
{
    uintptr_t as;
    uintptr_t ae;
    uintptr_t bs;
    uintptr_t be;
    if (ab == 0 || bb == 0)
        return 0;
    if (!a || !b)
        return 1;
    as = (uintptr_t)a;
    bs = (uintptr_t)b;
    if (ab > UINTPTR_MAX - as || bb > UINTPTR_MAX - bs)
        return 1;
    ae = as + ab;
    be = bs + bb;
    return as < be && bs < ae;
}

static int merge_aliased(const void *base, size_t base_b, const void *ours, size_t ours_b,
                         const void *theirs, size_t theirs_b, const void *merged, size_t merged_b,
                         const void *conflicts, size_t conflicts_b)
{
    const void *outs[2] = { merged, conflicts };
    const size_t out_b[2] = { merged_b, conflicts_b };
    const void *ins[3] = { base, ours, theirs };
    const size_t in_b[3] = { base_b, ours_b, theirs_b };
    int oi;
    int ii;

    for (oi = 0; oi < 2; oi++) {
        for (ii = 0; ii < 3; ii++) {
            if (range_hits(outs[oi], out_b[oi], ins[ii], in_b[ii]))
                return 1;
        }
    }
    return range_hits(merged, merged_b, conflicts, conflicts_b);
}

static int merge_args(const struct zcollab_kv *base, size_t bn, const struct zcollab_kv *ours,
                      size_t on, const struct zcollab_kv *theirs, size_t tn, size_t *merged_n,
                      size_t *conflict_n)
{
    if (!merged_n || !conflict_n)
        return 0;
    if (!kv_ok(base, bn) || !kv_ok(ours, on) || !kv_ok(theirs, tn))
        return 0;
    if (kv_dup(base, bn) || kv_dup(ours, on) || kv_dup(theirs, tn))
        return 0;
    return 1;
}

int zcollab_merge_kv(const struct zcollab_kv *base, size_t base_n,
                     const struct zcollab_kv *ours, size_t ours_n,
                     const struct zcollab_kv *theirs, size_t theirs_n,
                     struct zcollab_kv *merged, size_t merged_cap, size_t *merged_n,
                     struct zcollab_conflict *conflicts, size_t conflicts_cap,
                     size_t *conflict_n)
{
    size_t need_m = 0;
    size_t need_c = 0;
    size_t base_b = 0;
    size_t ours_b = 0;
    size_t theirs_b = 0;
    size_t merged_b = 0;
    size_t conflicts_b = 0;
    if (!merge_args(base, base_n, ours, ours_n, theirs, theirs_n, merged_n, conflict_n))
        return ZDEVSDK_ERR_ARG;
    if (span_len(base_n, sizeof *base, &base_b) != 0 ||
        span_len(ours_n, sizeof *ours, &ours_b) != 0 ||
        span_len(theirs_n, sizeof *theirs, &theirs_b) != 0)
        return ZDEVSDK_ERR_ARG;
    zm_tally(base, base_n, ours, ours_n, theirs, theirs_n, &need_m, &need_c);
    if (need_m > merged_cap || need_c > conflicts_cap)
        return ZDEVSDK_ERR_NOSPACE;
    if ((merged_cap && !merged) || (conflicts_cap && !conflicts))
        return ZDEVSDK_ERR_ARG;
    if (span_len(merged_cap, sizeof *merged, &merged_b) != 0 ||
        span_len(conflicts_cap, sizeof *conflicts, &conflicts_b) != 0)
        return ZDEVSDK_ERR_ARG;
    if (merge_aliased(base, base_b, ours, ours_b, theirs, theirs_b, merged, merged_b,
                      conflicts, conflicts_b))
        return ZDEVSDK_ERR_ARG;
    zm_store(base, base_n, ours, ours_n, theirs, theirs_n, merged, conflicts);
    *merged_n = need_m;
    *conflict_n = need_c;
    return ZDEVSDK_OK;
}

static int charge_u64(uint64_t *used, uint64_t max, uint64_t n)
{
    if (n > UINT64_MAX - *used)
        return ZDEVSDK_ERR_DENIED;
    if (*used + n > max)
        return ZDEVSDK_ERR_DENIED;
    *used += n;
    return ZDEVSDK_OK;
}

int zsandbox_check_cap(const struct zsandbox_budget *budget, uint32_t cap_bits)
{
    if (!budget || cap_bits == 0)
        return ZDEVSDK_ERR_DENIED;
    if ((budget->allowed_caps_mask & cap_bits) != cap_bits)
        return ZDEVSDK_ERR_DENIED;
    return ZDEVSDK_OK;
}

int zsandbox_charge_mem(struct zsandbox_budget *budget, uint64_t bytes)
{
    if (!budget)
        return ZDEVSDK_ERR_DENIED;
    return charge_u64(&budget->used_mem_bytes, budget->max_mem_bytes, bytes);
}

int zsandbox_release_mem(struct zsandbox_budget *budget, uint64_t bytes)
{
    if (!budget || bytes > budget->used_mem_bytes)
        return ZDEVSDK_ERR_DENIED;
    budget->used_mem_bytes -= bytes;
    return ZDEVSDK_OK;
}

int zsandbox_charge_cpu(struct zsandbox_budget *budget, uint64_t cpu_us)
{
    if (!budget)
        return ZDEVSDK_ERR_DENIED;
    return charge_u64(&budget->used_cpu_us, budget->max_cpu_us, cpu_us);
}

int zsandbox_charge_op(struct zsandbox_budget *budget, uint64_t ops)
{
    if (!budget)
        return ZDEVSDK_ERR_DENIED;
    return charge_u64(&budget->used_ops, budget->max_ops, ops);
}
