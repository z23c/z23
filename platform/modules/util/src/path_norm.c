/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fixed-stack lexical path parsing, rendering and containment. */
#include "util/path_norm.h"
#include <stdint.h>
#include <string.h>

typedef struct { size_t offset, len; } pn_segment;
typedef struct {
    const char *text;
    pn_segment segments[ZCL_PATH_MAX_SEGMENTS];
    size_t count, bytes;
    bool absolute;
} pn_path;

static bool pn_drive(const char *s, size_t n)
{
    if (n < 2 || s[1] != ':') return false;
    unsigned char c = (unsigned char)s[0];
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool pn_bytes(const char *s, size_t n, bool url)
{
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 32 || c == 127 || c == '\\') return false;
        if (url && (c == '?' || c == '#')) return false;
    }
    return true;
}

static bool pn_push(pn_path *p, size_t start, size_t n)
{
    if (n == 0) return true;
    const char *s = p->text + start;
    if (n == 1 && s[0] == '.') return true;
    if (n == 2 && s[0] == '.' && s[1] == '.') {
        if (p->count == 0) return false;
        --p->count;
        return true;
    }
    if (p->count == ZCL_PATH_MAX_SEGMENTS) return false;
    p->segments[p->count++] = (pn_segment){start, n};
    return true;
}

static void pn_measure(pn_path *p)
{
    p->bytes = p->absolute ? 1 : 0;
    for (size_t i = 0; i < p->count; ++i) {
        if (i != 0) ++p->bytes;
        p->bytes += p->segments[i].len;
    }
}

static bool pn_scan(pn_path *p, size_t n)
{
    size_t start = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i != n && p->text[i] != '/') continue;
        if (!pn_push(p, start, i - start)) return false;
        start = i + 1;
    }
    return true;
}

static bool pn_valid(const char *s, size_t n, bool absolute, bool url)
{
    if (s == NULL || n == 0 || n == SIZE_MAX) return false;
    if ((s[0] == '/') != absolute) return false;
    if (!absolute && pn_drive(s, n)) return false;
    return pn_bytes(s, n, url);
}

static bool pn_parse(pn_path *p, const char *s, size_t n, bool absolute, bool url)
{
    if (!pn_valid(s, n, absolute, url)) return false;
    *p = (pn_path){.text = s, .absolute = absolute};
    if (!pn_scan(p, n)) return false;
    if (!absolute && p->count != 0) {
        pn_segment first = p->segments[0];
        if (pn_drive(s + first.offset, first.len)) return false;
    }
    pn_measure(p);
    return absolute || p->count != 0;
}

static size_t pn_render(const pn_path *p, char *out)
{
    size_t used = 0;
    if (p->absolute) out[used++] = '/';
    for (size_t i = 0; i < p->count; ++i) {
        if (i != 0) out[used++] = '/';
        pn_segment seg = p->segments[i];
        memcpy(out + used, p->text + seg.offset, seg.len);
        used += seg.len;
    }
    return used;
}

static bool pn_norm(const char *s, size_t n, char *out, size_t cap,
                    size_t *len, bool absolute, bool url)
{
    pn_path p;
    if (out == NULL || !pn_parse(&p, s, n, absolute, url)) return false;
    if (cap <= p.bytes) return false;
    pn_render(&p, out);
    out[p.bytes] = '\0';
    if (len != NULL) *len = p.bytes;
    return true;
}

bool zcl_path_norm_rel(const char *s, size_t n, char *out, size_t cap, size_t *len)
{
    return pn_norm(s, n, out, cap, len, false, false);
}

bool zcl_path_norm_abs(const char *s, size_t n, char *out, size_t cap, size_t *len)
{
    return pn_norm(s, n, out, cap, len, true, false);
}

bool zcl_path_norm_url_target(const char *s, size_t n, char *out, size_t cap, size_t *len)
{
    return pn_norm(s, n, out, cap, len, true, true);
}

static bool pn_contains(const pn_path *root, const pn_path *cand, bool equal)
{
    if (cand->count < root->count) return false;
    if (cand->count == root->count && !equal) return false;
    for (size_t i = 0; i < root->count; ++i) {
        pn_segment a = root->segments[i], b = cand->segments[i];
        if (a.len != b.len) return false;
        if (memcmp(root->text + a.offset, cand->text + b.offset, a.len) != 0)
            return false;
    }
    return true;
}

bool zcl_path_is_confined(const char *root, size_t rn, const char *cand,
                          size_t cn, bool equal)
{
    pn_path r, c;
    if (!pn_parse(&r, root, rn, true, false)) return false;
    if (!pn_parse(&c, cand, cn, true, false)) return false;
    return pn_contains(&r, &c, equal);
}

bool zcl_path_join_confined(const char *root, size_t rn, const char *rel,
                            size_t nn, char *out, size_t cap, size_t *len)
{
    pn_path r, n;
    if (out == NULL || !pn_parse(&r, root, rn, true, false)) return false;
    if (!pn_parse(&n, rel, nn, false, false)) return false;
    /* Appending nonempty normalized relative components proves strict containment.
     * Bound the joined depth too, so the result is accepted by this same API. */
    if (r.count + n.count > ZCL_PATH_MAX_SEGMENTS) return false;
    size_t sep = r.count != 0 ? 1 : 0;
    if (n.bytes > SIZE_MAX - r.bytes - sep) return false;
    size_t total = r.bytes + sep + n.bytes;
    if (cap <= total) return false;
    size_t used = pn_render(&r, out);
    if (sep != 0) out[used++] = '/';
    pn_render(&n, out + used);
    out[total] = '\0';
    if (len != NULL) *len = total;
    return true;
}
