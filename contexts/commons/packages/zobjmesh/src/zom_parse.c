/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zom_internal.h"

#include <stdint.h>
#include <string.h>

static int resolve_one(int64_t raw, size_t total, size_t seen, int32_t *out)
{
    size_t count = raw < 0 ? seen : total;
    if (count > (size_t)INT32_MAX) return ZOM_ERR_CAPACITY;
    int64_t n = (int64_t)count;
    if (!raw || raw > n || raw < -n) return ZOM_ERR_INDEX;
    *out = (int32_t)(raw > 0 ? raw - 1 : n + raw);
    return ZOM_OK;
}

static int take_field(zom_span *cur, int64_t *raw, int *has, int *ended)
{
    const char *s = cur->data;
    const char *end = s + cur->len;
    const char *q = s;
    while (q < end && *q != '/') q++;
    *has = 0;
    *ended = q == end;
    if (q > s) {
        zom_span field = {s, (size_t)(q - s)};
        int st = zom_parse_index(field, raw);
        if (st != ZOM_OK) return st;
        *has = 1;
    }
    if (*ended) {
        cur->len = 0;
        return ZOM_OK;
    }
    if (q + 1 == end) return ZOM_ERR_SYNTAX;
    cur->data = q + 1;
    cur->len = (size_t)(end - (q + 1));
    return ZOM_OK;
}

static int parse_corner(zom_span tok, const zom_job *j, zom_corner *c)
{
    int64_t raw[3] = {0, 0, 0};
    int has[3] = {0, 0, 0};
    zom_span cur = tok;
    int st;
    c->v = 0;
    c->vt = ZOM_NO_ATTR;
    c->vn = ZOM_NO_ATTR;
    for (int i = 0; i < 3; i++) {
        int ended = 0;
        st = take_field(&cur, &raw[i], &has[i], &ended);
        if (st != ZOM_OK) return st;
        if (ended) break;
        if (i == 2) return ZOM_ERR_SYNTAX;
    }
    if (!has[0]) return ZOM_ERR_SYNTAX;
    st = resolve_one(raw[0], j->mesh.positions, j->seen_positions, &c->v);
    if (st != ZOM_OK) return st;
    if (has[1]) {
        st = resolve_one(raw[1], j->mesh.texcoords, j->seen_texcoords, &c->vt);
        if (st != ZOM_OK) return st;
    }
    if (!has[2]) return ZOM_OK;
    return resolve_one(raw[2], j->mesh.normals, j->seen_normals, &c->vn);
}

static void close_span(zom_job *j)
{
    zom_group *g;
    if (!j->span_live) return;
    g = &j->buf.groups[j->mesh.groups - 1];
    g->index_count = (uint32_t)(j->mesh.corners - j->span_begin);
    j->span_live = 0;
}

static int ensure_span(zom_job *j)
{
    zom_group *g;
    if (j->span_live) return ZOM_OK;
    if (j->mesh.groups >= j->buf.group_cap) return ZOM_ERR_CAPACITY;
    if (j->mesh.corners > UINT32_MAX) return ZOM_ERR_CAPACITY;
    g = &j->buf.groups[j->mesh.groups];
    memset(g, 0, sizeof *g);
    memcpy(g->object, j->object, ZOM_NAME);
    memcpy(g->group, j->group_name, ZOM_NAME);
    memcpy(g->material, j->mtl_name, ZOM_NAME);
    g->material_id = j->material_id;
    g->index_begin = (uint32_t)j->mesh.corners;
    j->span_begin = j->mesh.corners;
    j->span_live = 1;
    j->mesh.groups++;
    return ZOM_OK;
}

static int write_fan(zom_job *j, const zom_corner *c, uint32_t n)
{
    for (uint32_t i = 1; i + 1 < n; i++) {
        j->buf.corners[j->mesh.corners++] = c[0];
        j->buf.corners[j->mesh.corners++] = c[i];
        j->buf.corners[j->mesh.corners++] = c[i + 1];
    }
    return ZOM_OK;
}

static int emit_poly(zom_job *j, const zom_corner *c, uint32_t n)
{
    uint32_t add = (n - 2) * 3;
    int st;
    if (add > j->buf.corner_cap || j->mesh.corners > j->buf.corner_cap - add)
        return ZOM_ERR_CAPACITY;
    st = ensure_span(j);
    if (st != ZOM_OK) return st;
    zom_add_poly_normal(j->buf.smooth, j->buf.pos, c, n);
    return write_fan(j, c, n);
}

static int parse_f(zom_job *j, zom_span *line)
{
    zom_corner c[ZOM_POLY];
    uint32_t n = 0;
    zom_span tok;
    while (zom_next_tok(line, &tok)) {
        int st;
        if (n == ZOM_POLY) return ZOM_ERR_SYNTAX;
        st = parse_corner(tok, j, &c[n]);
        if (st != ZOM_OK) return st;
        c[n].material = j->material_id;
        n++;
    }
    if (n < 3) return ZOM_ERR_SYNTAX;
    return emit_poly(j, c, n);
}

static int parse_vec(float *pool, size_t width, size_t cap, size_t *count,
                     zom_span *line)
{
    float tmp[3];
    int st = zom_take_f32s(line, tmp, width);
    if (st != ZOM_OK) return st;
    if (*count >= cap) return ZOM_ERR_CAPACITY;
    memcpy(pool + width * *count, tmp, width * sizeof(float));
    (*count)++;
    return ZOM_OK;
}

static int parse_position(zom_job *j, zom_span *line)
{
    float xyz[3], rgb[3];
    for (size_t i = 0; i < 3; i++) {
        zom_span tok;
        if (!zom_next_tok(line, &tok)) return ZOM_ERR_SYNTAX;
        int st = zom_parse_f32(tok, &xyz[i]);
        if (st != ZOM_OK) return st;
    }
    zom_span color = *line;
    zom_span first;
    int has_colors = zom_next_tok(&color, &first);
    size_t slot = j->mesh.positions;
    if (slot && has_colors != j->mesh.has_colors) return ZOM_ERR_SYNTAX;
    if (has_colors) {
        int st = zom_take_f32s(line, rgb, 3);
        if (st != ZOM_OK) return st;
    }
    if (slot >= j->buf.pos_cap) return ZOM_ERR_CAPACITY;
    memcpy(j->buf.pos + 3 * slot, xyz, sizeof xyz);
    if (has_colors && j->buf.rgb)
        memcpy(j->buf.rgb + 3 * slot, rgb, sizeof rgb);
    j->mesh.has_colors = has_colors;
    j->mesh.positions++;
    return ZOM_OK;
}

static int take_name(zom_span *line, zom_span *name, int required)
{
    zom_span extra;
    if (!zom_next_tok(line, name)) {
        name->data = "";
        name->len = 0;
        return required ? ZOM_ERR_SYNTAX : ZOM_OK;
    }
    if (zom_next_tok(line, &extra)) return ZOM_ERR_SYNTAX;
    return ZOM_OK;
}

static int set_boundary(zom_job *j, zom_span *line, char *dst, int required)
{
    zom_span name;
    int st = take_name(line, &name, required);
    if (st != ZOM_OK) return st;
    close_span(j);
    zom_copy_trunc(dst, ZOM_NAME, name.data, name.len);
    return ZOM_OK;
}

static int find_mat(const zom_material *m, size_t n, const char *name, uint32_t *id)
{
    size_t want = strlen(name);
    for (size_t i = 0; i < n; i++) {
        if (strlen(m[i].name) == want && memcmp(m[i].name, name, want) == 0) {
            *id = (uint32_t)i;
            return 1;
        }
    }
    return 0;
}

static int parse_usemtl(zom_job *j, zom_span *line)
{
    zom_span name;
    uint32_t id = 0;
    int st = take_name(line, &name, 1);
    if (st != ZOM_OK) return st;
    close_span(j);
    zom_copy_trunc(j->mtl_name, sizeof j->mtl_name, name.data, name.len);
    if (find_mat(j->buf.materials, j->mesh.materials, j->mtl_name, &id)) {
        j->material_id = id;
        return ZOM_OK;
    }
    if (j->mesh.materials >= j->buf.material_cap) return ZOM_ERR_CAPACITY;
    zom_material_reset(&j->buf.materials[j->mesh.materials], j->mtl_name,
                       strlen(j->mtl_name));
    j->material_id = (uint32_t)j->mesh.materials;
    j->mesh.materials++;
    return ZOM_OK;
}

static int dispatch_attribute(zom_job *j, zom_span kw, zom_span *rest)
{
    if (zom_tok_is(kw, "v")) return parse_position(j, rest);
    if (zom_tok_is(kw, "vt"))
        return parse_vec(j->buf.uv, 2, j->buf.uv_cap, &j->mesh.texcoords, rest);
    if (zom_tok_is(kw, "vn"))
        return parse_vec(j->buf.nrm, 3, j->buf.nrm_cap, &j->mesh.normals, rest);
    return ZOM_OK;
}

static int dispatch_geometry(zom_job *j, zom_span kw, zom_span *rest)
{
    if (zom_tok_is(kw, "v")) j->seen_positions++;
    if (zom_tok_is(kw, "vt")) j->seen_texcoords++;
    if (zom_tok_is(kw, "vn")) j->seen_normals++;
    if (zom_tok_is(kw, "f")) return parse_f(j, rest);
    if (zom_tok_is(kw, "o")) return set_boundary(j, rest, j->object, 0);
    if (zom_tok_is(kw, "g")) return set_boundary(j, rest, j->group_name, 0);
    if (zom_tok_is(kw, "usemtl")) return parse_usemtl(j, rest);
    return ZOM_OK;
}

static int scan_records(zom_job *j, int (*dispatch)(zom_job *, zom_span, zom_span *))
{
    zom_span input = j->src, line, kw;
    while (zom_next_line(&input, &line)) {
        int st;
        if (!zom_next_tok(&line, &kw)) continue;
        st = dispatch(j, kw, &line);
        if (st != ZOM_OK) return st;
    }
    return ZOM_OK;
}

int zom_parse_records(zom_job *j)
{
    int st = scan_records(j, dispatch_attribute);
    if (st != ZOM_OK) return st;
    st = scan_records(j, dispatch_geometry);
    if (st == ZOM_OK) close_span(j);
    return st;
}
