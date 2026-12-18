/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

struct scene {
    const struct zdn_gbuffer *g;
    const uint32_t *mesh;
    const struct zdn_svgf_cfg *cfg;
};

static bool matches(const struct zdn_svgf_state *a, const struct zdn_svgf_state *b)
{
    return a->mesh_id == b->mesh_id && fabs((double)a->depth - b->depth) <= .03*a->depth &&
           cosine(a->normal, b->normal) >= .9;
}

static void accumulate(struct scene s, const float *rgb, size_t i,
                       const struct zdn_svgf_state *previous, struct zdn_svgf_state *p)
{
    const struct zdn_gbuffer *g = s.g;
    double l = clamp(luma(rgb), -FLT_MAX, FLT_MAX);
    p->mean = l;
    p->second_moment = l*l;
    p->history_len = 1;
    p->mesh_id = s.mesh[i];
    p->depth = g->depth[i];
    memcpy(p->normal, g->normal + 3*i, sizeof p->normal);
    memcpy(p->rgb, rgb, sizeof p->rgb);
    double x = i%g->width + (double)g->motion_xy[2*i];
    double y = i/g->width + (double)g->motion_xy[2*i+1];
    if (!previous || x < 0 || y < 0 || x > g->width-1 || y > g->height-1)
        return;
    const struct zdn_svgf_state *old = previous + index_at(x+.5, y+.5, g->width, g->height);
    if (!matches(p, old))
        return;
    p->history_len = old->history_len < 32 ? old->history_len+1 : 32;
    double a = 1.0/p->history_len;
    p->mean = old->mean + a*(l - old->mean);
    p->second_moment = old->second_moment + a*(l*l - old->second_moment);
    for (int c = 0; c < 3; ++c)
        p->rgb[c] = (float)(a*rgb[c] + (1-a)*old->rgb[c]);
}

static float estimate(const struct zdn_svgf_state *state, size_t i, uint32_t w, uint32_t h)
{
    const struct zdn_svgf_state *p = state+i;
    double var = (p->second_moment - p->mean*p->mean)/p->history_len;
    if (p->history_len < 4) {
        int64_t x = i%w, y = i/w;
        double sum = 0, sq = 0;
        int n = 0;
        for (int dy = -1; dy <= 1; ++dy)
            for (int dx = -1; dx <= 1; ++dx) {
                const struct zdn_svgf_state *q = state + index_at(x+dx, y+dy, w, h);
                if (matches(p,q)) {
                    sum += q->mean;
                    sq += q->mean*q->mean;
                    ++n;
                }
            }
        var = (sq - sum*sum/n)/n;
    }
    return (float)clamp(var, 0, FLT_MAX);
}

struct plane { float *rgb, *var; };

static double gradient(const struct zdn_gbuffer *g, size_t i, int dx, int dy)
{
    int64_t x = i%g->width, y = i/g->width;
    double z = g->depth[i];
    double a = g->depth[index_at(x-dx,y-dy,g->width,g->height)];
    double b = g->depth[index_at(x+dx,y+dy,g->width,g->height)];
    return fmin(fabs(z-a), fabs(z-b));
}

static double stop(struct scene s, struct plane in, size_t i, size_t j, double slope)
{
    if (i == j)
        return 1;
    if (s.mesh[i] != s.mesh[j])
        return 0;
    const struct zdn_gbuffer *g = s.g;
    double normal = fmax(0,cosine(g->normal+3*i,g->normal+3*j));
    double dz = fabs((double)g->depth[i] - g->depth[j]);
    double dl = fabs(luma(in.rgb+3*i) - luma(in.rgb+3*j));
    double sigma = sqrt((double)in.var[i] + in.var[j]);
    return pow(normal, s.cfg->phi_N) *
           exp(-dz/(s.cfg->phi_Z*slope + 1e-7) - dl/(s.cfg->phi_L*sigma + 1e-7));
}

static void wavelet(struct scene s, struct plane in, struct plane out, size_t i, int step)
{
    const int kernel[] = {1,4,6,4,1};
    uint32_t w = s.g->width, h = s.g->height;
    int64_t x = i%w, y = i/w;
    double gx = gradient(s.g,i,1,0), gy = gradient(s.g,i,0,1);
    double sum = 0, variance = 0, rgb[3] = {0};
    for (int dy = -2; dy <= 2; ++dy)
        for (int dx = -2; dx <= 2; ++dx) {
            size_t j = index_at(x+step*dx, y+step*dy, w, h);
            double slope = step*(fabs((double)dx)*gx + fabs((double)dy)*gy);
            double weight = kernel[dx+2]*kernel[dy+2]*stop(s,in,i,j,slope);
            sum += weight;
            variance += weight*weight*in.var[j];
            for (int c = 0; c < 3; ++c)
                rgb[c] += weight*in.rgb[3*j+c];
        }
    for (int c = 0; c < 3; ++c)
        out.rgb[3*i+c] = (float)clamp(rgb[c]/sum,-FLT_MAX,FLT_MAX);
    out.var[i] = (float)(variance/(sum*sum));
}

static bool valid_state(const struct zdn_svgf_state *p, size_t n)
{
    for (size_t i = 0; i < n; ++i, ++p)
        if (!p->history_len || p->history_len > 32 || !finite_plane(p->rgb,3,false) ||
            !finite_plane(p->normal,3,false) || !dot(p->normal,p->normal) ||
            !isfinite(p->depth) || p->depth < 0 || !(fabs(p->mean) <= FLT_MAX) ||
            !(p->second_moment >= 0 && p->second_moment <= (double)FLT_MAX*FLT_MAX))
            return false;
    return true;
}

static bool params(const struct zdn_svgf_cfg *cfg)
{
    return isfinite(cfg->phi_L) && cfg->phi_L > 0 && isfinite(cfg->phi_N) && cfg->phi_N > 0 &&
           isfinite(cfg->phi_Z) && cfg->phi_Z > 0;
}

bool zdn_svgf_denoise(const float *rgb, const struct zdn_gbuffer *g, const uint32_t *mesh,
                      const struct zdn_svgf_cfg *cfg, const struct zdn_svgf_state *previous,
                      struct zdn_svgf_state *next, float *scratch, size_t scratch_floats,
                      float *out)
{
    size_t n = count(g);
    if (!n || n > PTRDIFF_MAX/sizeof *next)
        return false;
    size_t b = n*sizeof(float), bytes = n*sizeof *next;
    struct span spans[] = {{next,bytes}, {out,3*b}, {scratch,5*b}, {rgb,3*b}, {g,sizeof *g},
                           {mesh,n*sizeof *mesh}, {cfg,sizeof *cfg}, {g->depth,b},
                           {g->normal,3*b}, {g->motion_xy,2*b}, {previous,bytes}};
    if (scratch_floats < 5*n || !layout(spans, previous ? 11 : 10, 3) || !params(cfg) ||
        !geometry(g,n) || !finite_plane(rgb,3*n,false) || (previous && !valid_state(previous,n))) {
        clear_output(next,bytes);
        return clear_output(out,3*b);
    }
    struct scene s = {g,mesh,cfg};
    struct plane planes[] = {{out,scratch+3*n}, {scratch,scratch+4*n}};
    for (size_t i = 0; i < n; ++i) {
        accumulate(s,rgb+3*i,i,previous,next+i);
        memcpy(out+3*i,next[i].rgb,sizeof next[i].rgb);
    }
    for (size_t i = 0; i < n; ++i)
        planes[0].var[i] = estimate(next,i,g->width,g->height);
    for (int pass = 0; pass < 4; ++pass)
        for (size_t i = 0; i < n; ++i)
            wavelet(s,planes[pass%2],planes[1-pass%2],i,1<<pass);
    return true;
}
