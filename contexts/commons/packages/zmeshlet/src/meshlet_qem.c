/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshlet/zmeshlet.h"
#include "zml_vec.h"

#define NONE UINT32_MAX
#define MAX_ELEMENTS (1u << 24)
#define BORDER_WEIGHT 100.0
#define LENGTH_BIAS 1e-6 /* prefer short edges among equal costs */

/* Corners of each vertex form a linked list. A tournament tree over vertices
 * yields the lowest (cost, vertex number) candidate. */
struct mesh {
    const struct zmsh_vec3 *pos;
    double (*q)[10], *key, *err;
    uint32_t *idx, *head, *next, *target, *tree;
    uint8_t *dead;
    uint32_t verts, tris, live, leaves;
};

static uint32_t leaf_count(uint32_t verts)
{
    uint32_t n = 1;
    while (n < verts) n *= 2;
    return n;
}

size_t zml_simplify_scratch_size(uint32_t vert_count, uint32_t index_count)
{
    if (!vert_count || !index_count || index_count % 3 || vert_count > MAX_ELEMENTS ||
        index_count > MAX_ELEMENTS) return 0;
    size_t v = vert_count, i = index_count;
    return v * 12 * sizeof(double) +
           (2 * i + 2 * v + 2 * (size_t)leaf_count(vert_count)) * sizeof(uint32_t) + i / 3;
}

static void layout(struct mesh *m, void *scratch, uint32_t index_count)
{
    double *d = scratch;
    m->q = (double (*)[10])(void *)d;
    m->key = d + (size_t)10 * m->verts;
    m->err = m->key + m->verts;
    uint32_t *u = (uint32_t *)(void *)(m->err + m->verts);
    m->idx = u;
    m->next = m->idx + index_count;
    m->head = m->next + index_count;
    m->target = m->head + m->verts;
    m->tree = m->target + m->verts;
    m->dead = (uint8_t *)(m->tree + (size_t)2 * m->leaves);
}

static struct zml_v at(const struct mesh *m, uint32_t v)
{
    return zml_sub(zml_point(m->pos[v]), zml_point(m->pos[0]));
}

static bool has(const struct mesh *m, uint32_t t, uint32_t v)
{
    const uint32_t *k = m->idx + 3 * t;
    return k[0] == v || k[1] == v || k[2] == v;
}

/* Live triangles of u that also contain a and b (pass a twice for an edge). */
static uint32_t shared(const struct mesh *m, uint32_t u, uint32_t a, uint32_t b)
{
    uint32_t n = 0;
    for (uint32_t c = m->head[u]; c != NONE; c = m->next[c])
        if (!m->dead[c / 3] && has(m, c / 3, a) && has(m, c / 3, b)) ++n;
    return n;
}

static uint32_t other(const struct mesh *m, uint32_t corner, uint32_t step)
{
    return m->idx[corner - corner % 3 + (corner % 3 + step) % 3];
}

static bool border(const struct mesh *m, uint32_t u)
{
    for (uint32_t c = m->head[u]; c != NONE; c = m->next[c]) {
        if (m->dead[c / 3]) continue;
        for (uint32_t s = 1; s < 3; ++s) {
            uint32_t w = other(m, c, s);
            if (shared(m, u, w, w) == 1) return true;
        }
    }
    return false;
}

static void plane(double q[10], struct zml_v n, struct zml_v p, double w)
{
    const double e[4] = {n.x, n.y, n.z, -zml_dot(n, p)};
    unsigned k = 0;
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = i; j < 4; ++j) q[k++] += w * e[i] * e[j];
}

static double cost(const struct mesh *m, uint32_t u, uint32_t v)
{
    struct zml_v p = at(m, v);
    const double h[4] = {p.x, p.y, p.z, 1};
    double sum = 0;
    unsigned k = 0;
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = i; j < 4; ++j, ++k)
            sum += (i == j ? 1 : 2) * (m->q[u][k] + m->q[v][k]) * h[i] * h[j];
    return fmax(sum, 0);
}

static struct zml_v face(const struct mesh *m, uint32_t a, uint32_t b, uint32_t c)
{
    return zml_cross(zml_sub(at(m, b), at(m, a)), zml_sub(at(m, c), at(m, a)));
}

/* A moved triangle must not flip, collapse to zero area or duplicate one
 * already at v. */
static bool keeps_shape(const struct mesh *m, uint32_t corner, uint32_t v)
{
    uint32_t u = m->idx[corner], a = other(m, corner, 1), b = other(m, corner, 2);
    if (shared(m, v, a, b)) return false;
    struct zml_v before = face(m, u, a, b), after = face(m, v, a, b);
    double d = zml_dot(before, after);
    return d > 0 && d * d > 0.04 * zml_dot(before, before) * zml_dot(after, after);
}

/* Link condition: the only common neighbours are the apexes of edge uv. */
static bool linked(const struct mesh *m, uint32_t u, uint32_t v, uint32_t corner)
{
    for (uint32_t s = 1; s < 3; ++s) {
        uint32_t w = other(m, corner, s);
        if (w != v && shared(m, v, w, w) && !shared(m, u, v, w)) return false;
    }
    return true;
}

static bool allowed(const struct mesh *m, uint32_t u, uint32_t v)
{
    uint32_t n = shared(m, u, v, v);
    if (n < 1 || n > 2 || (n != 1 && border(m, u))) return false;
    for (uint32_t c = m->head[u]; c != NONE; c = m->next[c]) {
        if (m->dead[c / 3]) continue;
        if (!linked(m, u, v, c)) return false;
        if (!has(m, c / 3, v) && !keeps_shape(m, c, v)) return false;
    }
    return true;
}

static uint32_t winner(const struct mesh *m, uint32_t a, uint32_t b)
{
    if (a == NONE) return b;
    if (b == NONE) return a;
    return m->key[b] < m->key[a] ? b : a;
}

static void publish(struct mesh *m, uint32_t u)
{
    for (uint32_t i = (m->leaves + u) / 2; i; i /= 2)
        m->tree[i] = winner(m, m->tree[2 * i], m->tree[2 * i + 1]);
}

static void consider(struct mesh *m, uint32_t u, uint32_t v)
{
    double e = cost(m, u, v);
    struct zml_v d = zml_sub(at(m, u), at(m, v));
    double key = e + LENGTH_BIAS * zml_dot(d, d);
    if (!(key < m->key[u]) || !allowed(m, u, v)) return;
    m->key[u] = key;
    m->err[u] = e;
    m->target[u] = v;
}

static void rescore(struct mesh *m, uint32_t u)
{
    m->key[u] = INFINITY;
    m->target[u] = NONE;
    for (uint32_t c = m->head[u]; c != NONE; c = m->next[c]) {
        if (m->dead[c / 3]) continue;
        consider(m, u, other(m, c, 1));
        consider(m, u, other(m, c, 2));
    }
    publish(m, u);
}

static void attach(struct mesh *m, uint32_t corner)
{
    uint32_t v = m->idx[corner];
    m->next[corner] = m->head[v];
    m->head[v] = corner;
}

static void collapse(struct mesh *m, uint32_t u, uint32_t v)
{
    uint32_t c = m->head[u];
    m->head[u] = NONE;
    while (c != NONE) {
        uint32_t after = m->next[c];
        if (!m->dead[c / 3] && has(m, c / 3, v)) {
            m->dead[c / 3] = 1;
            --m->live;
        } else if (!m->dead[c / 3]) {
            m->idx[c] = v;
            attach(m, c);
        }
        c = after;
    }
    for (unsigned k = 0; k < 10; ++k) m->q[v][k] += m->q[u][k];
    rescore(m, u);
    rescore(m, v);
    for (c = m->head[v]; c != NONE; c = m->next[c]) {
        if (m->dead[c / 3]) continue;
        rescore(m, other(m, c, 1));
        rescore(m, other(m, c, 2));
    }
}

static void quadrics(struct mesh *m, uint32_t t)
{
    const uint32_t *k = m->idx + 3 * t;
    struct zml_v n = zml_unit(face(m, k[0], k[1], k[2]));
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t a = k[i], b = k[(i + 1) % 3];
        plane(m->q[a], n, at(m, a), 1);
        if (shared(m, a, b, b) != 1) continue;
        struct zml_v wall = zml_unit(zml_cross(zml_sub(at(m, b), at(m, a)), n));
        plane(m->q[a], wall, at(m, a), BORDER_WEIGHT);
        plane(m->q[b], wall, at(m, a), BORDER_WEIGHT);
    }
}

/* Repeated corners, or a cross-product norm at most 1e-12 (compared squared). */
static bool degenerate(const struct mesh *m, const uint32_t *k)
{
    if (k[0] == k[1] || k[1] == k[2] || k[0] == k[2]) return true;
    struct zml_v a = zml_point(m->pos[k[0]]);
    struct zml_v n = zml_cross(zml_sub(zml_point(m->pos[k[1]]), a),
                               zml_sub(zml_point(m->pos[k[2]]), a));
    return zml_dot(n, n) <= 1e-24;
}

static void prepare(struct mesh *m, const uint32_t *indices)
{
    for (uint32_t v = 0; v < m->verts; ++v) {
        m->head[v] = m->target[v] = NONE;
        m->key[v] = INFINITY;
        for (unsigned k = 0; k < 10; ++k) m->q[v][k] = 0;
    }
    for (uint32_t c = 0; c < 3 * m->tris; ++c) m->idx[c] = indices[c];
    m->live = m->tris;
    for (uint32_t t = 0; t < m->tris; ++t) {
        m->dead[t] = degenerate(m, m->idx + 3 * t);
        if (m->dead[t]) --m->live;
        else for (unsigned i = 0; i < 3; ++i) attach(m, 3 * t + i);
    }
    for (uint32_t t = 0; t < m->tris; ++t)
        if (!m->dead[t]) quadrics(m, t);
    for (uint32_t i = 0; i < m->leaves; ++i)
        m->tree[m->leaves + i] = i < m->verts ? i : NONE;
    for (uint32_t i = m->leaves - 1; i; --i)
        m->tree[i] = winner(m, m->tree[2 * i], m->tree[2 * i + 1]);
    for (uint32_t v = 0; v < m->verts; ++v) rescore(m, v);
}

/* Returns the largest accepted cost. A candidate made unsafe by a nearby
 * collapse is rescored instead of applied. */
static double reduce(struct mesh *m, uint32_t target)
{
    double worst = 0;
    while (m->live > target) {
        uint32_t u = m->tree[1];
        if (m->target[u] == NONE) break;
        uint32_t v = m->target[u];
        if (!allowed(m, u, v)) {
            rescore(m, u);
            continue;
        }
        worst = fmax(worst, m->err[u]);
        collapse(m, u, v);
    }
    return worst;
}

static bool valid_mesh(const struct zmsh_vec3 *p, uint32_t n, const uint32_t *idx,
                       uint32_t size)
{
    for (uint32_t i = 0; i < n; ++i)
        if (!zml_finite(p[i])) return false;
    for (uint32_t i = 0; i < size; ++i)
        if (idx[i] >= n) return false;
    return true;
}

bool zml_simplify(const struct zmsh_vec3 *positions, uint32_t vert_count,
    const uint32_t *indices, uint32_t index_count, uint32_t target_tris,
    void *scratch, size_t scratch_size, uint32_t *out_indices, uint32_t out_cap,
    struct zml_simplify_result *out)
{
    if (!out) return false;
    *out = (struct zml_simplify_result){0};
    size_t need = zml_simplify_scratch_size(vert_count, index_count);
    if (!need || !positions || !indices || !out_indices || out_cap < index_count ||
        !scratch || scratch_size < need || (uintptr_t)scratch % alignof(double) ||
        !valid_mesh(positions, vert_count, indices, index_count)) return false;
    struct mesh m = {.pos = positions, .verts = vert_count, .tris = index_count / 3,
                     .leaves = leaf_count(vert_count)};
    layout(&m, scratch, index_count);
    prepare(&m, indices);
    double worst = reduce(&m, target_tris);
    uint32_t n = 0;
    for (uint32_t c = 0; c < index_count; ++c)
        if (!m.dead[c / 3]) out_indices[n++] = m.idx[c];
    *out = (struct zml_simplify_result){n, (float)sqrt(worst)};
    return true;
}

/* Each level restarts from the input. The collapse order is deterministic, so
 * a smaller target extends the larger one's sequence. */
bool zml_build_lod_chain(const struct zmsh_vec3 *positions, uint32_t vert_count,
    const uint32_t *indices, uint32_t index_count, uint32_t level_count,
    void *scratch, size_t scratch_size, uint32_t *out_indices, uint32_t out_cap,
    struct zml_lod_level *out_levels, uint32_t *out_level_count)
{
    if (!out_level_count) return false;
    *out_level_count = 0;
    if (!out_levels || !level_count || level_count > ZML_MAX_LOD_LEVELS ||
        !zml_simplify_scratch_size(vert_count, index_count) ||
        out_cap / level_count < index_count) return false;
    uint32_t used = 0, n = 0;
    for (; n < level_count; ++n) {
        struct zml_simplify_result r;
        uint32_t target = n ? (index_count / 3) >> n : index_count / 3;
        if (!zml_simplify(positions, vert_count, indices, index_count, target, scratch,
                          scratch_size, out_indices + used, out_cap - used, &r))
            return false;
        if (n && (!r.index_count || r.index_count >= out_levels[n - 1].index_count)) break;
        out_levels[n] = (struct zml_lod_level){used, r.index_count, r.max_qem_error};
        used += r.index_count;
    }
    *out_level_count = n;
    return true;
}
