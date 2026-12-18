/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zom_internal.h"

#include <stdint.h>
#include <string.h>

void zom_material_reset(zom_material *m, const char *name, size_t nlen)
{
    memset(m, 0, sizeof *m);
    zom_copy_trunc(m->name, sizeof m->name, name ? name : "", nlen);
    m->kd[0] = m->kd[1] = m->kd[2] = 1.f;
    m->d = 1.f;
    m->ni = 1.f;
}

static int begin_mtl(zom_material *out, size_t cap, size_t *count, zom_span name)
{
    if (name.len == 0) return ZOM_ERR_SYNTAX;
    if (*count >= cap) return ZOM_ERR_CAPACITY;
    zom_material_reset(&out[*count], name.data, name.len);
    (*count)++;
    return ZOM_OK;
}

static int read_map(zom_span *line, char *dst, size_t cap)
{
    zom_trim_comment(line);
    if (line->len == 0) return ZOM_ERR_SYNTAX;
    zom_copy_trunc(dst, cap, line->data, line->len);
    line->len = 0;
    return ZOM_OK;
}

static int dispatch_color(zom_material *m, zom_span kw, zom_span *rest)
{
    if (zom_tok_is(kw, "Ka")) return zom_take_f32s(rest, m->ka, 3);
    if (zom_tok_is(kw, "Kd")) return zom_take_f32s(rest, m->kd, 3);
    if (zom_tok_is(kw, "Ks")) return zom_take_f32s(rest, m->ks, 3);
    if (zom_tok_is(kw, "Ke")) return zom_take_f32s(rest, m->ke, 3);
    return -1;
}

static int dispatch_scalar(zom_material *m, zom_span kw, zom_span *rest)
{
    float v = 0;
    int st;
    float *slot = NULL;
    if (zom_tok_is(kw, "Ns")) slot = &m->ns;
    else if (zom_tok_is(kw, "d")) slot = &m->d;
    else if (zom_tok_is(kw, "Tr")) slot = &m->tr;
    else if (zom_tok_is(kw, "Ni")) slot = &m->ni;
    if (!slot) return -1;
    st = zom_take_f32s(rest, &v, 1);
    if (st != ZOM_OK) return st;
    *slot = v;
    return ZOM_OK;
}

static int dispatch_map(zom_material *m, zom_span kw, zom_span *rest)
{
    if (zom_tok_is(kw, "map_Kd")) return read_map(rest, m->map_kd, sizeof m->map_kd);
    if (zom_tok_is(kw, "map_Bump"))
        return read_map(rest, m->map_bump, sizeof m->map_bump);
    if (zom_tok_is(kw, "map_Roughness"))
        return read_map(rest, m->map_roughness, sizeof m->map_roughness);
    return -1;
}

static int is_known(zom_span kw)
{
    static const char *keys[] = {
        "Ka", "Kd", "Ks", "Ke", "Ns", "d", "Tr", "Ni",
        "map_Kd", "map_Bump", "map_Roughness", NULL
    };
    for (int i = 0; keys[i]; i++)
        if (zom_tok_is(kw, keys[i])) return 1;
    return 0;
}

static int apply_kw(zom_material *m, zom_span kw, zom_span *line)
{
    int st = dispatch_color(m, kw, line);
    if (st < 0) st = dispatch_scalar(m, kw, line);
    if (st < 0) st = dispatch_map(m, kw, line);
    return st;
}

static int one_mtl_line(zom_material *out, size_t cap, size_t *count, zom_span line)
{
    zom_span kw, name;
    int st;
    if (!zom_next_tok(&line, &kw)) return ZOM_OK;
    if (zom_tok_is(kw, "newmtl")) {
        if (!zom_next_tok(&line, &name)) return ZOM_ERR_SYNTAX;
        if (zom_next_tok(&line, &kw)) return ZOM_ERR_SYNTAX;
        return begin_mtl(out, cap, count, name);
    }
    if (*count == 0) return is_known(kw) ? ZOM_ERR_SYNTAX : ZOM_OK;
    st = apply_kw(&out[*count - 1], kw, &line);
    if (st < 0) return ZOM_OK;
    return st;
}

static void clear_mtl(zom_material *out, size_t cap, size_t *count)
{
    if (out && cap) memset(out, 0, cap * sizeof *out);
    if (count) *count = 0;
}

static int mtl_alias(const char *text, size_t len, zom_material *out, size_t cap)
{
    uintptr_t a, b;
    size_t an, bn;
    if (!text || !out || len == 0 || cap == 0) return 0;
    if (cap > SIZE_MAX / sizeof *out) return 1;
    a = (uintptr_t)text;
    b = (uintptr_t)out;
    an = len;
    bn = cap * sizeof *out;
    if (a > UINTPTR_MAX - an || b > UINTPTR_MAX - bn) return 1;
    return a < b + bn && b < a + an;
}

int zom_parse_mtl(const char *text, size_t len, zom_material *out, size_t cap,
                  size_t *count)
{
    zom_span src, line;
    size_t n = 0;
    if (count) *count = 0;
    if (!count || (!text && len) || (cap > 0 && !out)) return ZOM_ERR_ARG;
    if (mtl_alias(text, len, out, cap)) {
        clear_mtl(out, cap, count);
        return ZOM_ERR_ARG;
    }
    src.data = text ? text : "";
    src.len = len;
    while (zom_next_line(&src, &line)) {
        int st = one_mtl_line(out, cap, &n, line);
        if (st != ZOM_OK) {
            clear_mtl(out, cap, count);
            return st;
        }
    }
    *count = n;
    return ZOM_OK;
}
