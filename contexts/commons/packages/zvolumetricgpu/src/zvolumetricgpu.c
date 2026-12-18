// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include <zvolumetricgpu/zvolumetricgpu.h>
#include <math.h>

static zvg_vec scale(zvg_vec a, float s)
{
    return (zvg_vec){a.x*s, a.y*s, a.z*s};
}

static zvg_vec add(zvg_vec a, zvg_vec b)
{
    return (zvg_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static float dot(zvg_vec a, zvg_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static bool finite3(zvg_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static bool color(zvg_vec a)
{
    return finite3(a) && a.x >= 0 && a.y >= 0 && a.z >= 0;
}

size_t zvg_count(zvg_grid g)
{
    if (!g.width || !g.height || !g.slices || !(g.near_z > 0 && g.far_z > g.near_z)
        || !(g.tan_x > 0 && g.tan_y > 0)) return 0;
    if (!isfinite(g.far_z/g.near_z) || !isfinite(g.tan_x+g.tan_y)) return 0;
    if (SIZE_MAX/sizeof(zvg_sample)/g.width/g.height < g.slices) return 0;
    return (size_t)g.width*g.height*g.slices;
}

float zvg_depth(zvg_grid g, unsigned i)
{
    if (!zvg_count(g) || i > g.slices) return NAN;
    if (i == g.slices) return g.far_z;
    return g.near_z * powf(g.far_z/g.near_z, (float)i/g.slices);
}

float zvg_phase(float c, float g)
{
    if (!(fabsf(g) < 1 && fabsf(c) <= 1)) return NAN;
    float a = 1-fabsf(g);
    float d = a*a + 2*(fabsf(g)-g*c);
    return (1-g*g) / (12.56637061436f*d*sqrtf(d));
}

static float row(const float *m, zvg_vec p)
{
    return m[0]*p.x + m[4]*p.y + m[8]*p.z + m[12];
}

static zvg_vec transform(const float *m, zvg_vec p)
{
    return (zvg_vec){row(m,p), row(m+1,p), row(m+2,p)};
}

static bool inside(zvg_vec p)
{
    return p.x >= 0 && p.x < 1 && p.y >= 0 && p.y < 1 && p.z >= 0 && p.z < 1;
}

static bool visible(const zvg_shadow *s, zvg_vec p)
{
    if (!s->depth) return true;
    const float *m = s->view_to_shadow.m;
    float w = row(m+3,p);
    if (!(w > 0)) return true;
    zvg_vec q = scale(transform(m,p), 1/w);
    if (!inside(q)) return true;
    size_t x = (size_t)((double)q.x*s->width);
    size_t y = (size_t)((double)q.y*s->height);
    return q.z-s->bias <= s->depth[y*s->width+x];
}

static zvg_vec incident(const zvg_light *l, zvg_vec p, zvg_vec ray, float g, float t)
{
    zvg_vec delta = add(p, scale(l->position,-1));
    float d2 = dot(delta,delta);
    if (!(d2 > 0) || !visible(&l->shadow,p)) return (zvg_vec){0};
    zvg_vec beam = scale(delta,1/sqrtf(d2));
    if (l->cutoff > -1 && dot(beam,l->direction) < l->cutoff*sqrtf(dot(l->direction,l->direction)))
        return (zvg_vec){0};
    float pulse = 1;
    if (l->flash_hz > 0)
        pulse = 0.5f + 0.5f*cosf(6.28318530718f*(t*l->flash_hz+l->phase_cycles));
    float c = fminf(1, fmaxf(-1,-dot(beam,ray)));
    return scale(l->intensity, pulse*zvg_phase(c,g)/fmaxf(d2,0.01f));
}

static zvg_vec reproject(const zvg_scene *s, zvg_vec p, zvg_vec now, const zvg_vec *old)
{
    if (!s->history_weight) return now;
    zvg_grid g = s->grid;
    zvg_vec q = transform(s->view_to_previous.m,p);
    if (!(q.z >= g.near_z && q.z < g.far_z)) return now;
    zvg_vec uv = {0.5f+0.5f*q.x/(q.z*g.tan_x), 0.5f+0.5f*q.y/(q.z*g.tan_y),
                  logf(q.z/g.near_z)/logf(g.far_z/g.near_z)};
    if (!inside(uv)) return now;
    size_t x = (size_t)((double)uv.x*g.width);
    size_t y = (size_t)((double)uv.y*g.height);
    size_t z = (size_t)((double)uv.z*g.slices);
    zvg_vec prev = old[(z*g.height+y)*g.width+x];
    return add(scale(now,1-s->history_weight), scale(prev,s->history_weight));
}

static float jitter(uint32_t i)
{
    i ^= i >> 16;
    i *= 0x7feb352du;
    i ^= i >> 15;
    return ((i & 65535u)+0.5f)/65536;
}

static bool column(const zvg_scene *s, unsigned x, unsigned y, const zvg_vec *old,
                   zvg_vec *history, zvg_sample *faces)
{
    zvg_grid g = s->grid;
    zvg_vec dir = {((2.0f*x+1)/g.width-1)*g.tan_x, ((2.0f*y+1)/g.height-1)*g.tan_y, 1};
    float length = sqrtf(dot(dir,dir));
    zvg_vec ray = scale(dir,1/length);
    zvg_sample sum = {{0},1};
    float a = g.near_z;
    size_t stride = (size_t)g.width*g.height;
    size_t i = (size_t)y*g.width+x;
    for (unsigned z = 0; z < g.slices; ++z, i += stride) {
        float b = zvg_depth(g,z+1);
        float j = jitter((uint32_t)i + s->frame*0x9e3779b9u);
        zvg_vec p = scale(dir,a+(b-a)*j);
        zvg_vec light = s->ambient;
        for (size_t k = 0; k < s->light_count; ++k)
            light = add(light,incident(s->lights+k,p,ray,s->anisotropy,s->seconds));
        history[i] = reproject(s,scale(dir,a+(b-a)*0.5f),light,old);
        float snow = s->snow*sinf(3*p.x+p.z)*sinf(6*(p.y+s->seconds));
        float tau = s->extinction*(1+snow)*(b-a)*length;
        float weight = sum.transmission*s->albedo*(-expm1f(-tau));
        sum.rgb = add(sum.rgb,scale(history[i],weight));
        sum.transmission *= expf(-tau);
        if (!color(sum.rgb) || !isfinite(sum.transmission)) return false;
        faces[i] = sum;
        a = b;
    }
    return true;
}

static bool valid_light(const zvg_light *l)
{
    if (!finite3(l->position) || !color(l->intensity) || !(fabsf(l->cutoff) <= 1)
        || !(l->flash_hz >= 0) || !isfinite(l->flash_hz+l->phase_cycles)) return false;
    if (l->cutoff > -1 && !(finite3(l->direction) && dot(l->direction,l->direction) > 0))
        return false;
    const zvg_shadow *m = &l->shadow;
    return !m->depth || (m->width && m->height && isfinite(m->bias)
                         && SIZE_MAX/sizeof(float)/m->width >= m->height);
}

static bool valid_scene(const zvg_scene *s)
{
    if (!(s->extinction >= 0 && isfinite(s->extinction) && fabsf(s->anisotropy) < 1
          && s->albedo >= 0 && s->albedo <= 1 && s->snow >= 0 && s->snow <= 1))
        return false;
    if (!color(s->ambient) || !isfinite(s->seconds) || s->light_count > ZVG_MAX_LIGHTS
        || (s->light_count && !s->lights)) return false;
    for (size_t k = 0; k < s->light_count; ++k)
        if (!valid_light(s->lights+k)) return false;
    return true;
}

bool zvg_render(const zvg_scene *s, const zvg_vec *previous,
                zvg_vec *history, zvg_sample *faces, size_t count)
{
    if (!s || !history || !faces || !valid_scene(s)) return false;
    size_t n = zvg_count(s->grid);
    if (!n || count < n || !(s->history_weight >= 0 && s->history_weight < 1))
        return false;
    if (s->history_weight && (!previous || previous == history)) return false;
    for (unsigned y = 0; y < s->grid.height; ++y)
        for (unsigned x = 0; x < s->grid.width; ++x)
            if (!column(s,x,y,previous,history,faces)) return false;
    return true;
}
