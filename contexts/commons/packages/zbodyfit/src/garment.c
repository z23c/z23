/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbodyfit/zbodyfit.h"

#include <float.h>
#include <math.h>

enum { SMOOTH_PASSES = 4 };
static const double frame_epsilon = 1e-8;

static zb_vec add(zb_vec a, zb_vec b)
{
    return (zb_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static zb_vec subtract(zb_vec a, zb_vec b)
{
    return (zb_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

static zb_vec scale(zb_vec a, double s)
{
    return (zb_vec){a.x * s, a.y * s, a.z * s};
}

static double dot(zb_vec a, zb_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static zb_vec cross(zb_vec a, zb_vec b)
{
    return (zb_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                    a.x * b.y - a.y * b.x};
}

static double length(zb_vec a)
{
    return hypot(hypot(a.x, a.y), a.z);
}

static zb_vec normalize(zb_vec a, double norm)
{
    return (zb_vec){a.x / norm, a.y / norm, a.z / norm};
}

static bool finite_vec(zb_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static bool unit(zb_vec a)
{
    return fabs(length(a) - 1.0) <= frame_epsilon;
}

typedef struct {
    const void *data;
    size_t bytes;
} span;

static bool overlap(span a, span b)
{
    if (!a.bytes || !b.bytes)
        return false;
    uintptr_t x = (uintptr_t)a.data;
    uintptr_t y = (uintptr_t)b.data;
    return x <= y ? y - x < a.bytes : x - y < b.bytes;
}

static bool disjoint(span input, const span writable[3])
{
    return !overlap(input, writable[0]) && !overlap(input, writable[1])
           && !overlap(input, writable[2]);
}

static bool validate_inner(const zbf_garment *g, const span writable[3])
{
    int previous = -1;
    for (size_t l = 0; l < g->inner_count; ++l) {
        const zbf_inner_layer *inner = &g->inner[l];
        if ((unsigned)inner->layer >= (unsigned)g->layer ||
            (int)inner->layer <= previous || !inner->binding || !inner->vertices ||
            !inner->vertex_count || inner->vertex_count > SIZE_MAX / sizeof(zb_vertex))
            return false;
        size_t count = inner->vertex_count;
        if (!disjoint((span){inner->binding, count * sizeof *inner->binding}, writable) ||
            !disjoint((span){inner->vertices, count * sizeof *inner->vertices}, writable))
            return false;
        for (size_t i = 0; i < count; ++i) {
            const zbf_binding *bind = &inner->binding[i];
            const zb_vertex *v = &inner->vertices[i];
            if (bind->sample >= g->skin_count || !finite_vec(bind->bind_offset) ||
                !finite_vec(v->position) || !unit(v->normal))
                return false;
        }
        previous = inner->layer;
    }
    return true;
}

static bool validate_frames(const zbf_garment *g)
{
    for (size_t i = 0; i < g->skin_count; ++i) {
        zbf_skin_sample s = g->skin[i];
        if (!finite_vec(s.position) || !unit(s.normal) || !unit(s.tangent) ||
            fabs(dot(s.normal, s.tangent)) > frame_epsilon)
            return false;
    }
    for (size_t i = 0; i < g->vertex_count; ++i) {
        if (g->binding[i].sample >= g->skin_count || !finite_vec(g->binding[i].bind_offset))
            return false;
    }
    return true;
}

static bool validate_triangles(const zbf_garment *g)
{
    for (size_t t = 0; t < g->triangle_count; ++t) {
        const size_t *v = g->triangles[t].vertex;
        if (v[0] >= g->vertex_count || v[1] >= g->vertex_count || v[2] >= g->vertex_count ||
            v[0] == v[1] || v[1] == v[2] || v[2] == v[0])
            return false;
    }
    return true;
}

static bool validate_storage(const zbf_garment *g, const zbf_workspace *w,
                             const zb_vertex *out)
{
    const span writable[3] = {
        {out, g->vertex_count * sizeof *out},
        {w->vertices, g->vertex_count * sizeof *w->vertices},
        {w->samples, g->skin_count * sizeof *w->samples}
    };
    if (overlap(writable[0], writable[1]) || overlap(writable[0], writable[2]) ||
        overlap(writable[1], writable[2]))
        return false;
    const span inputs[] = {
        {g, sizeof *g}, {w, sizeof *w},
        {g->skin, g->skin_count * sizeof *g->skin},
        {g->binding, g->vertex_count * sizeof *g->binding},
        {g->triangles, g->triangle_count * sizeof *g->triangles},
        {g->inner, g->inner_count * sizeof *g->inner}
    };
    for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i) {
        if (!disjoint(inputs[i], writable))
            return false;
    }
    return validate_inner(g, writable);
}

static enum zcontract_err validate(const zbf_garment *g, const zbf_workspace *w,
                                   const zb_vertex *out, size_t capacity)
{
    if (!g || !w || !out || !g->skin || !g->binding || !g->triangles ||
        !w->vertices || !w->samples || (g->inner_count && !g->inner))
        return ZCONTRACT_INVALID_ARG;
    if (g->vertex_count > capacity || g->vertex_count > w->vertex_capacity ||
        g->skin_count > w->skin_capacity)
        return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

static enum zcontract_err validate_garment(const zbf_garment *g, const zbf_workspace *w,
                                           const zb_vertex *out)
{
    if (!g->vertex_count || !g->skin_count || !g->triangle_count ||
        (unsigned)g->layer > ZBF_ARMOR_VEST || g->inner_count > (unsigned)g->layer ||
        !isfinite(g->clearance_m) || g->clearance_m < 0.0)
        return ZCONTRACT_OUT_OF_RANGE;
    if (g->vertex_count > SIZE_MAX / sizeof(zbf_fit_vertex) ||
        g->skin_count > SIZE_MAX / sizeof(zbf_skin_sample) ||
        g->triangle_count > SIZE_MAX / sizeof(zbf_triangle))
        return ZCONTRACT_OVERFLOW;
    return validate_storage(g, w, out) && validate_frames(g) && validate_triangles(g)
           ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

static zb_vec outward(const zbf_skin_sample *s)
{
    return normalize(s->normal, length(s->normal));
}

static bool measure_envelope(const zbf_garment *g, zbf_fit_sample *samples)
{
    for (size_t i = 0; i < g->skin_count; ++i)
        samples[i] = (zbf_fit_sample){.first = SIZE_MAX};
    for (size_t l = 0; l < g->inner_count; ++l) {
        const zbf_inner_layer *inner = &g->inner[l];
        for (size_t i = 0; i < inner->vertex_count; ++i) {
            size_t k = inner->binding[i].sample;
            const zbf_skin_sample *s = &g->skin[k];
            double d = dot(subtract(inner->vertices[i].position, s->position), outward(s));
            if (!isfinite(d))
                return false;
            samples[k].floor = fmax(samples[k].floor, d);
        }
    }
    for (size_t i = 0; i < g->skin_count; ++i) {
        double inner = samples[i].floor;
        double floor = inner + g->clearance_m;
        if (floor - inner < g->clearance_m)
            floor = nextafter(floor, INFINITY);
        if (!isfinite(floor))
            return false;
        samples[i].floor = floor;
    }
    return true;
}

static void count_neighbor(zbf_fit_vertex *a, zbf_fit_vertex *b)
{
    a->sum += b->distance;
    b->sum += a->distance;
    ++a->neighbors;
    ++b->neighbors;
}

/* Smooth the outward correction, reapplying each vertex's lower bound. */
static bool smooth(const zbf_garment *g, const zbf_workspace *w)
{
    zbf_fit_vertex *v = w->vertices;
    for (unsigned pass = 0; pass < SMOOTH_PASSES; ++pass) {
        for (size_t t = 0; t < g->triangle_count; ++t) {
            const size_t *i = g->triangles[t].vertex;
            count_neighbor(&v[i[0]], &v[i[1]]);
            count_neighbor(&v[i[1]], &v[i[2]]);
            count_neighbor(&v[i[2]], &v[i[0]]);
        }
        for (size_t i = 0; i < g->vertex_count; ++i) {
            zbf_binding b = g->binding[i];
            double blended = v[i].distance;
            if (v[i].neighbors)
                blended = 0.5 * blended + 0.5 * (v[i].sum / (double)v[i].neighbors);
            v[i].next = fmax(blended, w->samples[b.sample].floor - b.bind_offset.z);
            if (!isfinite(v[i].next))
                return false;
        }
        for (size_t i = 0; i < g->vertex_count; ++i) {
            v[i].distance = v[i].next;
            v[i].sum = 0.0;
            v[i].neighbors = 0;
        }
    }
    return true;
}

static bool place(const zbf_skin_sample *s, zb_vec bind, double distance,
                  double floor, zb_vec *position)
{
    zb_vec n = outward(s);
    zb_vec bitangent = cross(n, s->tangent);
    bitangent = normalize(bitangent, length(bitangent));
    zb_vec tangent = cross(bitangent, n);
    zb_vec tangential = add(s->position, add(scale(tangent, bind.x), scale(bitangent, bind.y)));
    double height = fmax(bind.z + distance, floor);
    double margin = 8.0 * DBL_EPSILON * fmax(fabs(height), length(tangential));
    zb_vec p = add(tangential, scale(n, height + margin));
    double measured = dot(subtract(p, s->position), n);
    if (!finite_vec(p) || !isfinite(measured) || measured < floor)
        return false;
    *position = p;
    return true;
}

/* Subtract directly from the inner vertex to avoid cancellation from
 * computing both positions relative to a distant skin origin. */
static bool verify_layers(const zbf_garment *g, const zbf_workspace *w)
{
    for (size_t l = 0; l < g->inner_count; ++l) {
        const zbf_inner_layer *inner = &g->inner[l];
        for (size_t i = 0; i < inner->vertex_count; ++i) {
            size_t k = inner->binding[i].sample;
            zb_vec n = outward(&g->skin[k]);
            for (size_t j = w->samples[k].first; j != SIZE_MAX; j = w->vertices[j].next_at_sample) {
                zb_vec p = w->vertices[j].fitted.position;
                double gap = dot(subtract(p, inner->vertices[i].position), n);
                if (!isfinite(gap) || gap < g->clearance_m)
                    return false;
            }
        }
    }
    return true;
}

static bool normals(const zbf_garment *g, zbf_fit_vertex *v)
{
    for (size_t t = 0; t < g->triangle_count; ++t) {
        const size_t *i = g->triangles[t].vertex;
        zb_vec a = v[i[0]].fitted.position;
        zb_vec face = cross(subtract(v[i[1]].fitted.position, a),
                            subtract(v[i[2]].fitted.position, a));
        for (unsigned j = 0; j < 3; ++j)
            v[i[j]].fitted.normal = add(v[i[j]].fitted.normal, face);
    }
    for (size_t i = 0; i < g->vertex_count; ++i) {
        zb_vec n = v[i].fitted.normal;
        if (!finite_vec(n))
            return false;
        double peak = fmax(fabs(n.x), fmax(fabs(n.y), fabs(n.z)));
        if (peak == 0.0)
            n = outward(&g->skin[g->binding[i].sample]);
        else
            n = normalize(n, peak);
        v[i].fitted.normal = normalize(n, length(n));
    }
    return true;
}

static bool stage(const zbf_garment *g, const zbf_workspace *w)
{
    if (!measure_envelope(g, w->samples))
        return false;
    for (size_t i = 0; i < g->vertex_count; ++i) {
        zbf_binding b = g->binding[i];
        double correction = fmax(0.0, w->samples[b.sample].floor - b.bind_offset.z);
        if (!isfinite(correction))
            return false;
        w->vertices[i] = (zbf_fit_vertex){.distance = correction};
    }
    if (!smooth(g, w))
        return false;
    for (size_t i = 0; i < g->vertex_count; ++i) {
        zbf_binding b = g->binding[i];
        zbf_fit_sample *sample = &w->samples[b.sample];
        zbf_fit_vertex *vertex = &w->vertices[i];
        if (!place(&g->skin[b.sample], b.bind_offset, vertex->distance,
                   sample->floor, &vertex->fitted.position))
            return false;
        vertex->next_at_sample = sample->first;
        sample->first = i;
    }
    return verify_layers(g, w) && normals(g, w->vertices);
}

enum zcontract_err zbf_fit_garment(const zbf_garment *garment,
                                   const zbf_workspace *work,
                                   zb_vertex *out, size_t capacity)
{
    enum zcontract_err status = validate(garment, work, out, capacity);
    if (status != ZCONTRACT_OK)
        return status;
    status = validate_garment(garment, work, out);
    if (status != ZCONTRACT_OK)
        return status;
    if (!stage(garment, work))
        return ZCONTRACT_OVERFLOW;
    for (size_t i = 0; i < garment->vertex_count; ++i)
        out[i] = work->vertices[i].fitted;
    return ZCONTRACT_OK;
}
