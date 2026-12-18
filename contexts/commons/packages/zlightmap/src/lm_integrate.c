/* SPDX-License-Identifier: Apache-2.0 */
#include "zlm_internal.h"

static const double pi = 3.14159265358979323846;
typedef struct {
    zlm_scene scene;
    size_t lights;
    uint64_t state;
} tracer;
typedef struct {
    size_t id;
    double distance, u, v;
} hit;

static uint64_t mix(uint64_t x)
{
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}
static double random01(tracer *r)
{
    r->state += UINT64_C(0x9e3779b97f4a7c15);
    return ((mix(r->state) >> 12) + 0.5) * 0x1p-52;
}
static vec hemisphere(tracer *r, vec n)
{
    vec axis = fabs(n.x) < 0.8 ? (vec){1, 0, 0} : (vec){0, 1, 0};
    vec a = unit(cross(axis, n)), b = cross(n, a);
    double u = random01(r);
    double angle = 2 * pi * random01(r);
    return add(scale(n, sqrt(1 - u)),
               add(scale(a, sqrt(u) * cos(angle)), scale(b, sqrt(u) * sin(angle))));
}
static void intersect(const tri *t, size_t id, vec p, vec d, double minimum, hit *h)
{
    vec a = edge(t, 1), b = edge(t, 2), q = cross(d, b);
    double det = dot(a, q);
    if (det == 0)
        return;
    vec s = sub(p, t->vertex[0].pos);
    double u = dot(s, q) / det;
    if (!(u >= 0 && u <= 1))
        return;
    vec k = cross(s, a);
    double v = dot(d, k) / det;
    if (!(v >= 0 && u + v <= 1))
        return;
    double distance = dot(b, k) / det;
    if (distance > minimum && distance < h->distance)
        *h = (hit){id, distance, u, v};
}
static hit trace(tracer *r, zlm_texel from, vec d, double limit, size_t skip)
{
    hit h = {SIZE_MAX, limit, 0, 0};
    for (size_t i = 0; i < r->scene.count; i++)
        if (i != from.primitive && i != skip)
            intersect(r->scene.triangles + i, i, from.pos, d, 0, &h);
    return h;
}
/* Power heuristic for the first strategy, evaluated without squaring large PDFs. */
static double weight(double a, double b)
{
    if (a >= b) {
        double x = b / a;
        return 1 / (1 + x * x);
    }
    double x = a / b;
    return x * x / (1 + x * x);
}
/* Uniform emitter index, then uniform area. The face length is twice the area. */
static double light_pdf(tracer *r, const tri *t, vec d, double distance2)
{
    double projected = -dot(face(t), d);
    if (projected <= 0)
        return 0;
    return 2 * distance2 / (r->lights * projected);
}
static size_t choose(tracer *r)
{
    size_t index = (size_t)(random01(r) * r->lights);
    for (size_t i = 0; i < r->scene.count; i++) {
        if (peak(r->scene.triangles[i].emission) > 0 && index-- == 0)
            return i;
    }
    return SIZE_MAX;
}
static vec direct(tracer *r, zlm_texel p)
{
    vec black = {0};
    size_t id = choose(r);
    if (id == SIZE_MAX || id == p.primitive)
        return black;
    const tri *t = r->scene.triangles + id;
    double u = sqrt(random01(r));
    double v = random01(r) * u;
    vec delta = sub(zlm_surface(t, id, u - v, v).pos, p.pos);
    if (dot(p.geometric, delta) <= 0)
        return black;
    double d2 = dot(delta, delta);
    vec d = unit(delta);
    double bsdf = dot(p.normal, d) / pi;
    double light = light_pdf(r, t, d, d2);
    if (bsdf <= 0 || light <= 0)
        return black;
    if (trace(r, p, d, sqrt(d2), id).id != SIZE_MAX)
        return black;
    return scale(t->emission, weight(light, bsdf) * bsdf / light);
}
static bool continuation(tracer *r, zlm_texel *p, vec throughput, vec *sum)
{
    vec d = hemisphere(r, p->normal);
    if (dot(d, p->geometric) <= 0)
        return false;
    hit h = trace(r, *p, d, INFINITY, SIZE_MAX);
    if (h.id == SIZE_MAX)
        return false;
    const tri *t = r->scene.triangles + h.id;
    if (dot(face(t), d) >= 0)
        return false;
    if (peak(t->emission) > 0) {
        double light = light_pdf(r, t, d, h.distance * h.distance);
        double w = weight(dot(p->normal, d) / pi, light);
        *sum = add(*sum, scale(mul(throughput, t->emission), w));
    }
    *p = zlm_surface(t, h.id, h.u, h.v);
    return true;
}
/* E/pi at the receiver. At subsequent vertices the diffuse BRDF and
   cosine-weighted sampling density cancel, leaving just reflectance. */
static vec path(tracer *r, zlm_texel p, uint32_t bounces)
{
    vec throughput = {1, 1, 1}, sum = {0};
    for (uint32_t depth = 0; depth <= bounces; depth++) {
        sum = add(sum, mul(throughput, direct(r, p)));
        if (!continuation(r, &p, throughput, &sum) || depth == bounces)
            break;
        throughput = mul(throughput, p.albedo);
        if (peak(throughput) == 0)
            break;
        if (depth + 1 >= 2) {
            double survival = fmin(0.95, fmax(0.1, peak(throughput)));
            if (random01(r) >= survival)
                break;
            throughput = scale(throughput, 1 / survival);
        }
    }
    return sum;
}
static bool accumulate(zlm_sum *a, vec sample)
{
    double values[] = {sample.x, sample.y, sample.z};
    for (int i = 0; i < 3; i++) {
        double q = values[i] * ZLM_SCALE + 0.5;
        if (!(q >= 0 && q < 0x1p64) || UINT64_MAX - a->rgb[i] < (uint64_t)q)
            return false;
        a->rgb[i] += (uint64_t)q;
    }
    a->sample_count++;
    return true;
}
static bool bake_one(tracer *r, zlm_job job, zlm_tile t, uint32_t x, uint32_t y, zlm_sum *out)
{
    zlm_texel p = zlm_at(r->scene, t, x, y);
    zlm_sum a = {0};
    if (p.coverage) {
        uint64_t key = mix(((uint64_t)y << 32 | x) ^ mix(job.world_seed));
        for (uint32_t i = job.first; i < job.end; i++) {
            r->state = mix(key + UINT64_C(0xd1342543de82ef95) * (i + 1ULL));
            if (!accumulate(&a, path(r, p, job.bounces)))
                return false;
        }
    }
    *out = a;
    return true;
}
bool zlm_bake(zlm_scene s, zlm_job job, zlm_buffer b)
{
    zlm_tile t = b.tile;
    if (job.first >= job.end || job.bounces > 64 ||
        !zlm_check(s, t, b.data, b.capacity, sizeof *b.data))
        return false;
    tracer r = {s, 0, 0};
    for (size_t i = 0; i < s.count; i++)
        r.lights += peak(s.triangles[i].emission) > 0;
    size_t k = 0;
    for (uint32_t y = t.y0; y < t.y1; y++)
        for (uint32_t x = t.x0; x < t.x1; x++) {
            if (!bake_one(&r, job, t, x, y, b.data + k++)) {
                for (size_t i = 0; i < zlm_size(t); i++)
                    b.data[i] = (zlm_sum){0};
                return false;
            }
        }
    return true;
}

size_t zlm_nearest(zlm_scene s, vec p, vec d, double minimum, double *distance)
{
    hit h = {SIZE_MAX, *distance, 0, 0};
    for (size_t i = 0; i < s.count; ++i)
        intersect(s.triangles + i, i, p, d, minimum, &h);
    *distance = h.distance;
    return h.id;
}

vec zlm_diffuse_direction(uint64_t *state, vec normal)
{
    tracer r = {.state = *state};
    vec d = hemisphere(&r, normal);
    *state = r.state;
    return d;
}
