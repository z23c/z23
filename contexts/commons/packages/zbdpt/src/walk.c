/* Copyright 2026 Rhett Creighton. */
#include "internal.h"

static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static bool prepare_face(geometry *g, size_t i)
{
    const zb_face *f = &g->scene->face[i];
    if (!(f->rho >= 0 && f->rho <= 1 && f->emission >= 0 && f->emission <= 1e100))
        return false;
    if (!(dot(f->origin,f->origin) <= 1e40 && dot(f->u,f->u) <= 1e40 &&
          dot(f->v,f->v) <= 1e40)) return false;
    vec n = cross(f->u, f->v);
    double length = sqrt(dot(n,n));
    if (!(length > 1e-18)) return false;
    g->normal[i] = scale(n, 1 / length);
    g->area[i] = length * (f->triangle ? 0.5 : 1);
    if (f->emission > 0) g->luminous += g->area[i];
    return true;
}

bool zb_prepare(geometry *g, const zb_scene *scene)
{
    if (scene->count > ZB_FACES || scene->camera >= scene->count ||
        scene->depth < 2 || scene->depth > ZB_DEPTH) return false;
    g->scene = scene;
    g->luminous = 0;
    for (size_t i = 0; i < scene->count; ++i)
        if (!prepare_face(g,i)) return false;
    return g->luminous > 0;
}

static double random_unit(uint64_t *state)
{
    uint64_t x = (*state += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (double)((x ^ (x >> 31)) >> 11) * 0x1p-53;
}

static size_t emitter(const geometry *g, uint64_t *state)
{
    double target = random_unit(state) * g->luminous;
    size_t last = 0;
    for (size_t i = 0; i < g->scene->count; ++i) {
        if (g->scene->face[i].emission == 0) continue;
        last = i;
        target -= g->area[i];
        if (target < 0) break;
    }
    return last;
}

static vec position(const zb_face *f, uint64_t *state)
{
    double u = random_unit(state);
    double v = random_unit(state);
    if (f->triangle && u+v > 1) {
        u = 1-u;
        v = 1-v;
    }
    return add(f->origin, add(scale(f->u,u), scale(f->v,v)));
}

static vec cosine_sample(vec n, uint64_t *state)
{
    vec axis = fabs(n.x) < 0.8 ? (vec){1,0,0} : (vec){0,1,0};
    vec u = cross(n,axis);
    u = scale(u,1/sqrt(dot(u,u)));
    double r2 = random_unit(state);
    double angle = 2 * ZB_PI * random_unit(state);
    vec tangent = add(scale(u,cos(angle)), scale(cross(n,u),sin(angle)));
    return add(scale(n,sqrt(1-r2)), scale(tangent,sqrt(r2)));
}

static double intersect(const zb_face *f, vec p, vec d)
{
    vec h = cross(d,f->v);
    double det = dot(f->u,h);
    if (det == 0) return INFINITY;
    vec offset = sub(p,f->origin);
    double u = dot(offset,h)/det;
    if (u < 0 || u > 1) return INFINITY;
    vec q = cross(offset,f->u);
    double v = dot(d,q)/det;
    if (v < 0 || v > 1 || (f->triangle && u+v > 1)) return INFINITY;
    double t = dot(f->v,q)/det;
    return t > 0 ? t : INFINITY;
}

bool zb_visible(const geometry *g, zb_vertex a, zb_vertex b)
{
    vec d = sub(b.point,a.point);
    for (size_t i = 0; i < g->scene->count; ++i) {
        if (i == a.face || i == b.face) continue;
        if (intersect(&g->scene->face[i],a.point,d) < 1) return false;
    }
    return true;
}

static bool advance(const geometry *g, zb_vertex a, vec d, zb_vertex *b)
{
    double nearest = INFINITY;
    size_t id = 0;
    for (size_t i = 0; i < g->scene->count; ++i) {
        if (i == a.face) continue;
        double t = intersect(&g->scene->face[i],a.point,d);
        if (t < nearest) {
            nearest = t;
            id = i;
        }
    }
    if (!isfinite(nearest) || dot(g->normal[id],d) >= 0) return false;
    *b = (zb_vertex){add(a.point,scale(d,nearest)),id};
    return true;
}

void zb_walk(const geometry *g, uint64_t *state, bool light, zb_path *path)
{
    size_t id = light ? emitter(g,state) : g->scene->camera;
    path->vertex[0] = (zb_vertex){position(&g->scene->face[id],state),id};
    path->count = 1;
    vec d = cosine_sample(g->normal[id],state);
    while (path->count < g->scene->depth) {
        zb_vertex *b = &path->vertex[path->count];
        if (!advance(g,b[-1],d,b)) break;
        ++path->count;
        const zb_face *f = &g->scene->face[b->face];
        if (random_unit(state) >= f->rho) break;
        vec n = g->normal[b->face];
        d = f->mirror ? sub(d,scale(n,2*dot(d,n))) : cosine_sample(n,state);
    }
}
