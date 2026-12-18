/* Copyright 2026 Rhett Creighton. */
#include "internal.h"

static bool densities(const zb_pdf *p, size_t n, double *logp)
{
    double prefix = 0;
    for (size_t i = 0; i < n; ++i) {
        double f = p[i].forward, r = p[i].reverse;
        if (!isfinite(f) || !isfinite(r) || f < 0 || r < 0) return false;
        logp[i] = prefix;
        prefix += f ? log(f) : -INFINITY;
    }
    logp[n] = prefix;
    double suffix = 0;
    for (size_t i = n; i > 0; --i) {
        double r = p[i-1].reverse;
        suffix += r ? log(r) : -INFINITY;
        logp[i-1] += suffix;
        if (p[i-1].delta) logp[i-1] = logp[i] = -INFINITY;
    }
    return true;
}

bool zb_weights(const zb_pdf *pdf, size_t count, double *weights)
{
    if (!pdf || !weights || count < 2 || count > ZB_DEPTH) return false;
    if (overlaps(pdf,count*sizeof(*pdf),weights,(count+1)*sizeof(*weights))) return false;
    double p[ZB_DEPTH+1];
    if (!densities(pdf,count,p)) return false;
    double peak = -INFINITY;
    for (size_t i = 0; i <= count; ++i) peak = fmax(peak,p[i]);
    if (!isfinite(peak)) return false;
    double total = 0;
    for (size_t i = 0; i <= count; ++i) {
        p[i] = exp(2*(p[i]-peak));
        total += p[i];
    }
    double sum = 0;
    for (size_t i = 0; i <= count; ++i) {
        p[i] /= total;
        sum += p[i];
    }
    if (!(fabs(sum-1) < 1e-12)) return false;
    for (size_t i = 0; i <= count; ++i) weights[i] = p[i];
    return true;
}

/* Cosine sampling converted to area at the other end of the edge.
   The projected solid angle measure is reciprocal through a flat mirror. */
static double transfer(const geometry *g, zb_vertex a, zb_vertex b)
{
    if (a.face == b.face) return 0;
    vec d = sub(b.point,a.point);
    double r2 = dot(d,d);
    double x = dot(g->normal[a.face],d), y = -dot(g->normal[b.face],d);
    if (x <= 0 || y <= 0 || r2 == 0) return 0;
    return (x/r2)*(y/r2)/ZB_PI;
}

static double strategy(const geometry *g, const zb_vertex *v, size_t n, size_t s)
{
    zb_pdf pdf[ZB_DEPTH] = {0};
    double weights[ZB_DEPTH+1];
    pdf[0].forward = 1/g->luminous;
    pdf[n-1].reverse = 1/g->area[g->scene->camera];
    for (size_t i = 1; i < n; ++i) {
        const zb_face *left = &g->scene->face[v[i-1].face];
        const zb_face *right = &g->scene->face[v[i].face];
        double k = transfer(g,v[i-1],v[i]);
        pdf[i].forward = k * (i == 1 ? 1 : left->rho);
        pdf[i-1].reverse = k * (i == n-1 ? 1 : right->rho);
        pdf[i].delta = i < n-1 && right->mirror;
    }
    if (!zb_weights(pdf,n,weights)) return NAN;
    return weights[s];
}

static double scatter(const geometry *g, zb_vertex v, size_t length)
{
    if (length == 1) return 1;
    const zb_face *f = &g->scene->face[v.face];
    return f->mirror ? 0 : f->rho;
}

/* Surviving sampled bounces carry rho / survival = 1. Only unsampled
   scattering at the two connection vertices remains in the estimator. */
static double contribution(const geometry *g, const zb_vertex *v, size_t n, size_t s)
{
    double le = g->scene->face[v[0].face].emission;
    if (!le || v[n-1].face != g->scene->camera) return 0;
    double value = le;
    if (s == n) value *= g->luminous/g->area[g->scene->camera];
    else if (s > 0) {
        zb_vertex a = v[s-1], b = v[s];
        double k = scatter(g,a,s)*scatter(g,b,n-s)*transfer(g,a,b);
        if (!k || !zb_visible(g,a,b)) return 0;
        value *= g->luminous*k;
    }
    return value * strategy(g,v,n,s);
}

static bool estimate(const geometry *g, zb_sample *out)
{
    zb_vertex v[ZB_DEPTH];
    for (size_t s = 0; s <= out->light.count; ++s) {
        for (size_t i = 0; i < s; ++i) v[i] = out->light.vertex[i];
        size_t limit = g->scene->depth-s;
        if (limit > out->camera.count) limit = out->camera.count;
        for (size_t t = 0; t <= limit; ++t) {
            if (s+t < 2) continue;
            for (size_t j = 0; j < t; ++j) v[s+j] = out->camera.vertex[t-1-j];
            if (!s) out->pt += g->scene->face[v[0].face].emission;
            out->bdpt += contribution(g,v,s+t,s);
        }
    }
    return isfinite(out->bdpt);
}

bool zb_trace(const zb_scene *scene, uint64_t *state, zb_sample *sample)
{
    if (!scene || !state || !sample) return false;
    if (overlaps(scene,sizeof(*scene),sample,sizeof(*sample)) ||
        overlaps(scene,sizeof(*scene),state,sizeof(*state)) ||
        overlaps(sample,sizeof(*sample),state,sizeof(*state))) return false;
    geometry g;
    if (!zb_prepare(&g,scene)) return false;
    uint64_t next = *state;
    zb_sample result = {0};
    zb_walk(&g,&next,true,&result.light);
    zb_walk(&g,&next,false,&result.camera);
    if (!estimate(&g,&result)) return false;
    *state = next;
    *sample = result;
    return true;
}
