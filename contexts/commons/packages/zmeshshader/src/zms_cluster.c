/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshshader/zmeshshader.h"

#include <math.h>

typedef struct { double x, y, z; } vec;
typedef struct { vec center; double r2; } ball;

static vec point(zms_vec3 a) { return (vec){a.x, a.y, a.z}; }
static vec add(vec a, vec b) { return (vec){a.x + b.x, a.y + b.y, a.z + b.z}; }
static vec sub(vec a, vec b) { return (vec){a.x - b.x, a.y - b.y, a.z - b.z}; }
static vec scale(vec a, double s) { return (vec){a.x * s, a.y * s, a.z * s}; }
static double dot(vec a, vec b) { return a.x*b.x + a.y*b.y + a.z*b.z; }

static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static double distance2(vec a, vec b)
{
    vec d = sub(a, b);
    return dot(d, d);
}

static bool contains(ball b, vec p)
{
    return distance2(p, b.center) <= b.r2 * (1 + 32 * DBL_EPSILON);
}

static ball ball2(vec a, vec b)
{
    return (ball){scale(add(a, b), 0.5), 0.25 * distance2(a, b)};
}

/* Support-set refinement follows the enclosing-ball approach in zmeshlet.
 * Work relative to the first support point when solving circumcenters. */
static ball ball3(vec p, vec q, vec r)
{
    vec a = sub(q, p), b = sub(r, p), n = cross(a, b);
    double aa = dot(a, a), bb = dot(b, b), nn = dot(n, n);
    if (nn <= DBL_EPSILON * DBL_EPSILON * aa * bb) {
        ball best = ball2(p, q), other = ball2(p, r), third = ball2(q, r);
        if (other.r2 > best.r2) best = other;
        return third.r2 > best.r2 ? third : best;
    }
    vec offset = scale(add(scale(cross(b, n), aa), scale(cross(n, a), bb)), 0.5 / nn);
    return (ball){add(p, offset), dot(offset, offset)};
}

static ball ball4(vec p, vec q, vec r, vec s)
{
    vec a = sub(q, p), b = sub(r, p), c = sub(s, p);
    double aa = dot(a, a), bb = dot(b, b), cc = dot(c, c);
    double det = dot(a, cross(b, c));
    if (det * det <= DBL_EPSILON * DBL_EPSILON * aa * bb * cc) {
        ball faces[] = {ball3(p,q,r), ball3(p,q,s), ball3(p,r,s), ball3(q,r,s)};
        ball best = {p, INFINITY};
        for (unsigned i = 0; i < 4; ++i) {
            ball b3 = faces[i];
            b3.r2 = fmax(fmax(distance2(b3.center, p), distance2(b3.center, q)),
                         fmax(distance2(b3.center, r), distance2(b3.center, s)));
            if (b3.r2 < best.r2) best = b3;
        }
        return best;
    }
    vec numerator = add(scale(cross(b, c), aa),
                        add(scale(cross(c, a), bb), scale(cross(a, b), cc)));
    vec offset = scale(numerator, 0.5 / det);
    return (ball){add(p, offset), dot(offset, offset)};
}

static ball refine(const vec *p, unsigned count)
{
    ball b = {p[0], 0};
    for (unsigned i = 1; i < count; ++i) {
        if (contains(b, p[i])) continue;
        b = (ball){p[i], 0};
        for (unsigned j = 0; j < i; ++j) {
            if (contains(b, p[j])) continue;
            b = ball2(p[i], p[j]);
            for (unsigned k = 0; k < j; ++k) {
                if (contains(b, p[k])) continue;
                b = ball3(p[i], p[j], p[k]);
                for (unsigned l = 0; l < k; ++l)
                    if (!contains(b, p[l])) b = ball4(p[i], p[j], p[k], p[l]);
            }
        }
    }
    return b;
}

static vec farthest(const vec *p, unsigned count, vec from)
{
    vec result = p[0];
    double best = 0;
    for (unsigned i = 0; i < count; ++i) {
        double d = distance2(p[i], from);
        if (d <= best) continue;
        best = d;
        result = p[i];
    }
    return result;
}

static vec ritter(const vec *p, unsigned count)
{
    vec a = farthest(p, count, p[0]);
    ball b = ball2(a, farthest(p, count, a));
    double r = sqrt(b.r2);
    for (unsigned i = 0; i < count; ++i) {
        vec d = sub(p[i], b.center);
        double reach = sqrt(dot(d, d));
        if (reach <= r) continue;
        r = 0.5 * (r + reach);
        b.center = add(b.center, scale(d, (reach - r) / reach));
    }
    return b.center;
}

static bool store(float dst[3], vec p)
{
    if (!(fabs(p.x) <= FLT_MAX && fabs(p.y) <= FLT_MAX && fabs(p.z) <= FLT_MAX))
        return false;
    dst[0] = (float)p.x;
    dst[1] = (float)p.y;
    dst[2] = (float)p.z;
    return true;
}

static vec load(const float p[3]) { return (vec){p[0], p[1], p[2]}; }

static double radius_at(const vec *p, unsigned count, vec center)
{
    double r2 = 0;
    for (unsigned i = 0; i < count; ++i) r2 = fmax(r2, distance2(p[i], center));
    return sqrt(r2);
}

static bool sphere(const vec *p, unsigned count, float out[4])
{
    float trial[3];
    if (!store(out, ritter(p, count))) return false;
    double radius = radius_at(p, count, load(out));
    if (store(trial, refine(p, count).center)) {
        double refined = radius_at(p, count, load(trial));
        if (refined < radius) {
            radius = refined;
            store(out, load(trial));
        }
    }
    if (!(radius <= FLT_MAX)) return false;
    out[3] = nextafterf((float)radius, FLT_MAX);
    return (double)out[3] >= radius;
}

static bool face_normals(const vec *p, const uint8_t *tris, unsigned count, vec *normals)
{
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *t = tris + 3u*i;
        vec a = sub(p[t[1]], p[t[0]]), b = sub(p[t[2]], p[t[0]]);
        vec n = cross(a, b);
        double nn = dot(n, n);
        if (nn <= 1e-16 * dot(a, a) * dot(b, b)) return false;
        normals[i] = scale(n, 1 / sqrt(nn));
    }
    return true;
}

static bool cone_apex(zms_meshlet_desc *d, const vec *p, const uint8_t *tris,
                      const vec *normals, vec axis)
{
    vec center = load(d->sphere);
    double back = 0;
    for (unsigned i = 0; i < d->triangle_count; ++i) {
        double depth = dot(normals[i], sub(center, p[tris[3u*i]]));
        back = fmax(back, depth / dot(normals[i], axis));
    }
    double magnitude = fabs(center.x) + fabs(center.y) + fabs(center.z) + back + d->sphere[3];
    back += 32 * FLT_EPSILON * magnitude;
    if (!store(d->apex, sub(center, scale(axis, back)))) return false;
    for (unsigned i = 0; i < d->triangle_count; ++i)
        if (dot(normals[i], sub(load(d->apex), p[tris[3u*i]])) > 0) return false;
    return true;
}

static void cone(zms_meshlet_desc *d, const vec *p, const uint8_t *tris)
{
    vec normals[ZMS_MAX_TRIANGLES];
    d->cone = UINT32_C(255) << 24;
    store(d->apex, load(d->sphere));
    if (!face_normals(p, tris, d->triangle_count, normals)) return;
    vec axis = refine(normals, d->triangle_count).center;
    double length = sqrt(dot(axis, axis));
    if (!(length > 0)) return;
    axis = scale(axis, 127 / length);
    int x = (int)round(axis.x), y = (int)round(axis.y), z = (int)round(axis.z);
    vec decoded = {(double)x, (double)y, (double)z};
    decoded = scale(decoded, 1 / sqrt(dot(decoded, decoded)));
    double cosine = 1;
    for (unsigned i = 0; i < d->triangle_count; ++i)
        cosine = fmin(cosine, dot(decoded, normals[i]));
    if (cosine <= 0.1) return;
    double cutoff = sqrt(1 - cosine*cosine) + 1e-5;
    unsigned code = (unsigned)ceil(cutoff * 255);
    if (code >= 255 || !cone_apex(d, p, tris, normals, decoded)) return;
    d->cone = (uint32_t)(uint8_t)x | ((uint32_t)(uint8_t)y << 8) |
              ((uint32_t)(uint8_t)z << 16) | ((uint32_t)code << 24);
}

enum { WINDOW = 64 };
typedef struct { uint32_t ids[WINDOW], size, next; } window;
typedef struct {
    uint32_t vertices[ZMS_MAX_VERTICES], source[ZMS_MAX_TRIANGLES];
    uint8_t triangles[3 * ZMS_MAX_TRIANGLES];
    unsigned nv, nt;
    vec sum;
} cluster;

static unsigned local_index(const cluster *c, uint32_t id)
{
    unsigned i = 0;
    while (i < c->nv && c->vertices[i] != id) ++i;
    return i;
}

static unsigned fresh_vertices(const cluster *c, const uint32_t ids[3])
{
    unsigned fresh = local_index(c, ids[0]) == c->nv;
    if (ids[1] != ids[0]) fresh += local_index(c, ids[1]) == c->nv;
    if (ids[2] != ids[0] && ids[2] != ids[1]) fresh += local_index(c, ids[2]) == c->nv;
    return fresh;
}

static vec centroid(const zms_indexed_mesh *m, const uint32_t ids[3])
{
    return scale(add(point(m->positions[ids[0]]),
                 add(point(m->positions[ids[1]]), point(m->positions[ids[2]]))), 1.0/3);
}

static unsigned choose(const zms_indexed_mesh *m, const cluster *c, const window *w)
{
    if (!c->nt) return 0;
    vec center = scale(c->sum, 1.0/c->nt);
    unsigned best = WINDOW, best_fresh = 4;
    double nearest = INFINITY;
    for (unsigned i = 0; i < w->size; ++i) {
        const uint32_t *ids = m->indices + (size_t)3*w->ids[i];
        unsigned fresh = fresh_vertices(c, ids);
        if (fresh > best_fresh || c->nv + fresh > ZMS_MAX_VERTICES) continue;
        double d = distance2(center, centroid(m, ids));
        if (fresh == best_fresh && d >= nearest) continue;
        best = i;
        best_fresh = fresh;
        nearest = d;
    }
    return best;
}

static void append(cluster *c, const zms_indexed_mesh *m, uint32_t id)
{
    const uint32_t *ids = m->indices + (size_t)3*id;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned index = local_index(c, ids[i]);
        if (index == c->nv) c->vertices[c->nv++] = ids[i];
        c->triangles[3*c->nt + i] = (uint8_t)index;
    }
    c->sum = add(c->sum, centroid(m, ids));
    c->source[c->nt++] = id;
}

static void collect(cluster *c, const zms_indexed_mesh *m, window *w)
{
    while (w->size && c->nt < ZMS_MAX_TRIANGLES) {
        unsigned take = choose(m, c, w);
        if (take == WINDOW) break;
        append(c, m, w->ids[take]);
        if (w->next < m->triangle_count) w->ids[take] = w->next++;
        else w->ids[take] = w->ids[--w->size];
    }
}

static zms_status flush(const zms_indexed_mesh *m, const cluster *c, zms_meshlet_buffer *b)
{
    if (b->meshlet_count == b->meshlet_capacity || c->nv > b->vertex_capacity - b->vertex_count ||
        c->nt > b->triangle_capacity - b->triangle_count) return ZMS_CAPACITY;
    zms_meshlet_desc d = {.vertex_offset = b->vertex_count, .triangle_offset = b->triangle_count,
        .vertex_count = c->nv, .triangle_count = c->nt, .parent_error = INFINITY};
    vec p[ZMS_MAX_VERTICES];
    p[0] = point(m->positions[c->vertices[0]]);
    for (unsigned i = 1; i < c->nv; ++i) p[i] = point(m->positions[c->vertices[i]]);
    if (!sphere(p, c->nv, d.sphere)) return ZMS_INVALID;
    cone(&d, p, c->triangles);
    b->meshlets[b->meshlet_count++] = d;
    for (unsigned i = 0; i < c->nv; ++i) b->vertices[b->vertex_count++] = c->vertices[i];
    for (unsigned i = 0; i < 3*c->nt; ++i)
        b->triangles[(size_t)3*d.triangle_offset + i] = c->triangles[i];
    if (b->triangle_ids)
        for (unsigned i = 0; i < c->nt; ++i) b->triangle_ids[b->triangle_count + i] = c->source[i];
    b->triangle_count += c->nt;
    return ZMS_OK;
}

static bool references_valid(const zms_indexed_mesh *m)
{
    for (size_t i = 0; i < (size_t)3*m->triangle_count; ++i) {
        uint32_t id = m->indices[i];
        if (id >= m->position_count) return false;
        zms_vec3 p = m->positions[id];
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) return false;
    }
    return true;
}

static bool valid_input(const zms_indexed_mesh *m, const zms_meshlet_buffer *b)
{
    if (!m) return false;
#if SIZE_MAX <= UINT32_MAX
    if (m->triangle_count > SIZE_MAX / (3 * sizeof(uint32_t)) ||
        m->position_count > SIZE_MAX / sizeof(zms_vec3) ||
        b->meshlet_capacity > SIZE_MAX / sizeof(zms_meshlet_desc) ||
        b->vertex_capacity > SIZE_MAX / sizeof(uint32_t)) return false;
#endif
    if (!m->triangle_count) return true;
    return m->positions && m->indices && b->meshlets && b->vertices && b->triangles && references_valid(m);
}

zms_status zms_build_meshlets(const zms_indexed_mesh *mesh, zms_meshlet_buffer *out)
{
    if (!out) return ZMS_INVALID;
    out->meshlet_count = out->vertex_count = out->triangle_count = 0;
    if (!valid_input(mesh, out)) return ZMS_INVALID;
    zms_meshlet_buffer result = *out;
    window w = {0};
    while (w.size < WINDOW && w.next < mesh->triangle_count) w.ids[w.size++] = w.next++;
    while (w.size) {
        cluster c = {0};
        collect(&c, mesh, &w);
        zms_status rc = flush(mesh, &c, &result);
        if (rc != ZMS_OK) return rc;
    }
    *out = result;
    return ZMS_OK;
}
