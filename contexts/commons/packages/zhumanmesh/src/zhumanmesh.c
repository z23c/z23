/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhumanmesh/zhumanmesh.h"
#include <float.h>
#include <math.h>
#include <stddef.h>
#include <string.h>

#define ZHM_TAU 6.28318530717958647692f
#define ZHM_COUNT(a) ((uint8_t)(sizeof(a) / sizeof((a)[0])))

enum { W_NONE, W_SHOULDER, W_CHEST, W_WAIST, W_HIP, W_JAW, W_COUNT };
enum { M_TORSO, M_SKIN, M_HEAD, M_EYE, M_PANTS, M_SHOE, M_ARM };
enum { F_AXIS_Z = 1, F_PAIR = 2, F_FINE = 4, F_COARSE = 8 };
/* Control section in unit height: axial position, centre, radii, joint, build. */
struct ring { float a, cu, cv, ru, rv; uint8_t joint, width; };
struct part {
    const struct ring *r; float cap0, cap1, du, dv; uint8_t n, flags, mat, xbuild;
};
#define J(x) ZHM_##x
#define JL(x) ZHM_L_##x
static const struct ring torso[] = {
    {.470f,0,0,.055f,.040f,J(PELVIS),W_HIP}, {.500f,0,0,.092f,.060f,J(PELVIS),W_HIP},
    {.522f,0,0,.099f,.067f,J(PELVIS),W_HIP}, {.532f,0,0,.090f,.060f,J(PELVIS),W_HIP},
    {.600f,0,0,.074f,.050f,J(SPINE1),W_WAIST}, {.675f,0,0,.090f,.060f,J(SPINE2),W_CHEST},
    {.740f,0,.004f,.105f,.069f,J(CHEST),W_CHEST}, {.805f,0,0,.112f,.050f,J(CHEST),W_SHOULDER},
    {.835f,0,-.003f,.082f,.042f,J(CHEST),W_SHOULDER}, {.852f,0,0,.038f,.038f,J(NECK),W_NONE}};
static const struct ring neck[] = {
    {.838f,0,0,.031f,.033f,J(CHEST),0}, {.856f,0,0,.028f,.030f,J(NECK),0},
    {.872f,0,0,.027f,.029f,J(NECK),0}, {.892f,0,0,.028f,.030f,J(HEAD),0}};
static const struct ring head[] = {
    {.874f,0,.014f,.018f,.030f,J(HEAD),W_JAW}, {.883f,0,.007f,.031f,.043f,J(HEAD),W_JAW},
    {.895f,0,.003f,.038f,.049f,J(HEAD),W_JAW}, {.910f,0,.001f,.042f,.052f,J(HEAD),0},
    {.925f,0,0,.044f,.054f,J(HEAD),0}, {.940f,0,0,.045f,.055f,J(HEAD),0},
    {.955f,0,-.002f,.045f,.055f,J(HEAD),0}, {.970f,0,-.003f,.043f,.053f,J(HEAD),0},
    {.984f,0,-.003f,.035f,.044f,J(HEAD),0}, {.994f,0,-.003f,.022f,.029f,J(HEAD),0}};
static const struct ring ear[] = {
    {.911f,.043f,-.005f,.003f,.004f,J(HEAD),0}, {.921f,.045f,-.005f,.005f,.008f,J(HEAD),0},
    {.933f,.046f,-.006f,.006f,.010f,J(HEAD),0}, {.943f,.044f,-.006f,.003f,.006f,J(HEAD),0}};
static const struct ring eye[] = {
    {.9300f,.0165f,.040f,.0040f,.0040f,J(HEAD),0}, {.9325f,.0165f,.040f,.0070f,.0070f,J(HEAD),0},
    {.9350f,.0165f,.040f,.0080f,.0080f,J(HEAD),0}, {.9375f,.0165f,.040f,.0070f,.0070f,J(HEAD),0},
    {.9400f,.0165f,.040f,.0040f,.0040f,J(HEAD),0}};
static const struct ring leg[] = {
    {.040f,.055f,-.004f,.021f,.023f,JL(ANKLE),0}, {.075f,.055f,-.004f,.019f,.021f,JL(KNEE),0},
    {.190f,.054f,-.010f,.033f,.036f,JL(KNEE),0}, {.265f,.053f,-.002f,.027f,.029f,JL(KNEE),0},
    {.290f,.053f,.003f,.029f,.032f,JL(KNEE),0}, {.320f,.052f,0,.030f,.031f,JL(HIP),0},
    {.420f,.052f,0,.045f,.047f,JL(HIP),0}, {.490f,.049f,0,.047f,.050f,JL(HIP),0},
    {.520f,.042f,0,.034f,.040f,J(PELVIS),0}};
static const struct ring foot[] = { /* axial is z; cv is height */
    {-.030f,.055f,.023f,.019f,.019f,JL(ANKLE),0}, {-.008f,.055f,.031f,.027f,.029f,JL(ANKLE),0},
    {.028f,.055f,.024f,.029f,.022f,JL(ANKLE),0}, {.062f,.055f,.018f,.029f,.016f,JL(TOE),0},
    {.088f,.055f,.014f,.021f,.011f,JL(TOE),0}};
static const struct ring arm[] = {
    {.488f,.156f,.004f,.013f,.015f,JL(WRIST),0}, {.540f,.150f,.002f,.019f,.020f,JL(ELBOW),0},
    {.595f,.144f,0,.023f,.023f,JL(ELBOW),0}, {.630f,.140f,-.002f,.020f,.021f,JL(ELBOW),0},
    {.660f,.136f,-.001f,.022f,.023f,JL(SHOULDER),0}, {.715f,.130f,0,.028f,.029f,JL(SHOULDER),0},
    {.755f,.127f,0,.026f,.027f,JL(SHOULDER),0}, {.795f,.119f,0,.030f,.032f,JL(SHOULDER),0},
    {.822f,.105f,0,.021f,.025f,JL(CLAVICLE),0}};
static const struct ring palm[] = {
    {.438f,.157f,.002f,.007f,.019f,JL(HAND),0}, {.462f,.157f,.004f,.010f,.022f,JL(HAND),0},
    {.494f,.156f,.004f,.010f,.013f,JL(WRIST),0}};
static const struct ring finger[] = { /* shifted per digit by du, dv */
    {.400f,0,0,.0033f,.0033f,JL(HAND),0}, {.412f,0,0,.0040f,.0040f,JL(HAND),0},
    {.426f,0,0,.0046f,.0044f,JL(HAND),0}, {.443f,0,0,.0050f,.0046f,JL(HAND),0}};
static const struct ring thumb[] = {
    {.428f,.150f,.031f,.004f,.004f,JL(HAND),0}, {.444f,.151f,.027f,.0055f,.0055f,JL(HAND),0},
    {.466f,.154f,.017f,.007f,.008f,JL(HAND),0}};
#define P(t, c0, c1, du, dv, f, m, x) {t, c0, c1, du, dv, ZHM_COUNT(t), f, m, x}
static const struct part parts[] = {
    P(torso, .008f, .004f, 0, 0, F_FINE, M_TORSO, W_NONE),
    P(neck, .004f, .004f, 0, 0, 0, M_SKIN, W_NONE),
    P(head, .004f, .006f, 0, 0, F_FINE, M_HEAD, W_NONE),
    P(ear, .002f, .002f, 0, 0, F_PAIR | F_COARSE, M_SKIN, W_JAW),
    P(eye, .0015f, .0015f, 0, 0, F_PAIR, M_EYE, W_NONE),
    P(leg, .006f, .006f, 0, 0, F_PAIR, M_PANTS, W_HIP),
    P(foot, .007f, .007f, 0, 0, F_PAIR | F_AXIS_Z, M_SHOE, W_HIP),
    P(arm, .004f, .006f, 0, 0, F_PAIR, M_ARM, W_SHOULDER),
    P(palm, .004f, .004f, 0, 0, F_PAIR, M_SKIN, W_SHOULDER),
    P(thumb, .003f, .003f, 0, 0, F_PAIR | F_COARSE, M_SKIN, W_SHOULDER),
    P(finger, .003f, .003f, .157f, -.0135f, F_PAIR | F_COARSE, M_SKIN, W_SHOULDER),
    P(finger, .001f, .003f, .157f, -.0045f, F_PAIR | F_COARSE, M_SKIN, W_SHOULDER),
    P(finger, .002f, .003f, .157f, .0045f, F_PAIR | F_COARSE, M_SKIN, W_SHOULDER),
    P(finger, -.002f, .003f, .157f, .0135f, F_PAIR | F_COARSE, M_SKIN, W_SHOULDER)};
enum { PART_COUNT = sizeof(parts) / sizeof(parts[0]) };
struct grid { uint32_t seg, sub, rings, verts, tris; };
static struct grid grid_of(const struct part *pt, uint32_t detail)
{
    struct grid g = {12u + 8u * detail, detail + 1u, 0, 0, 0};
    if (pt->flags & F_FINE) g.seg *= 2u;
    if (pt->flags & F_COARSE) g.seg /= 2u;
    g.rings = (pt->n - 1u) * g.sub + 1u;
    g.verts = g.rings * (g.seg + 1u) + 2u; g.tris = 2u * g.seg * g.rings;
    return g;
}
bool zhm_required_counts(uint32_t detail, uint32_t *verts, uint32_t *tris)
{
    if (verts) *verts = 0;
    if (tris) *tris = 0;
    if (!verts || !tris || verts == tris || detail > ZHM_DETAIL_MAX) return false;
    for (size_t i = 0; i < PART_COUNT; ++i) {
        struct grid g = grid_of(&parts[i], detail);
        uint32_t copies = (parts[i].flags & F_PAIR) ? 2u : 1u;
        *verts += copies * g.verts; *tris += copies * g.tris;
    }
    return true;
}
bool zhm_default_params(struct zhm_params *p)
{
    if (!p) return false;
    *p = (struct zhm_params){1.75f, 1, 1, 1, 1, .5f, .5f, .5f, .5f, 1,
        {198, 150, 120, 255}, {52, 36, 26, 255}, {58, 72, 96, 255},
        {44, 46, 54, 255}, {30, 26, 24, 255}, {70, 110, 90, 255}};
    return true;
}
static bool in_range(float v, float lo, float hi)
{ return isfinite(v) && v >= lo && v <= hi; }
static bool params_ok(const struct zhm_params *p)
{
    const float build[] = {p->shoulder, p->chest, p->waist, p->hip};
    const float morph[] = {p->jaw_width, p->nose_bridge, p->brow_ridge, p->cheekbone};
    for (size_t i = 0; i < 4; ++i)
        if (!in_range(build[i], .8f, 1.3f) || !in_range(morph[i], 0, 1)) return false;
    return in_range(p->height_m, 1.4f, 2.2f) && p->detail <= ZHM_DETAIL_MAX;
}
static float width_of(const struct zhm_params *p, uint8_t cls)
{
    const float w[W_COUNT] = {1, p->shoulder, p->chest, p->waist, p->hip, .82f + .36f * p->jaw_width};
    return w[cls];
}
static float spline(float a, float b, float c, float d, float t)
{
    return .5f * (2 * b + (c - a) * t + (2 * a - 5 * b + 4 * c - d) * t * t
                  + (3 * b - a - 3 * c + d) * t * t * t);
}
static float radius(float a, float b, float c, float d, float t)
{
    float v = spline(a, b, c, d, t), floor_v = .5f * fminf(b, c);
    return v < floor_v ? floor_v : v;
}
struct section { float a, cu, cv, ru, rv, t; uint8_t j0, j1; };
static struct section section_at(const struct part *pt, const struct zhm_params *p,
                                 struct grid g, uint32_t k)
{
    uint32_t i = k / g.sub;
    float t = (float)(k % g.sub) / (float)g.sub;
    if (i >= pt->n - 1u) { i = pt->n - 2u; t = 1; }
    struct ring c[4];
    for (int n = 0; n < 4; ++n) {
        int at = (int)i + n - 1;
        at = at < 0 ? 0 : at >= pt->n ? pt->n - 1 : at; c[n] = pt->r[at];
        float w = width_of(p, c[n].width);
        c[n].ru *= w; c[n].rv *= w;
        c[n].cu = (c[n].cu + pt->du) * width_of(p, pt->xbuild); c[n].cv += pt->dv;
    }
    return (struct section){c[1].a + (c[2].a - c[1].a) * t,
        spline(c[0].cu, c[1].cu, c[2].cu, c[3].cu, t),
        spline(c[0].cv, c[1].cv, c[2].cv, c[3].cv, t),
        radius(c[0].ru, c[1].ru, c[2].ru, c[3].ru, t),
        radius(c[0].rv, c[1].rv, c[2].rv, c[3].rv, t), t, c[1].joint, c[2].joint};
}
/* Gaussian bump on the head; th is the absolute angle from straight ahead. */
static float bump(float th, float y, float th0, float y0, float sth, float sy)
{
    float u = (th - th0) / sth, v = (y - y0) / sy;
    return expf(-(u * u + v * v));
}
static float head_relief(const struct zhm_params *p, float th, float y)
{
    float d = (.002f + .005f * p->brow_ridge) * bump(th, y, .34f, .949f, .34f, .006f);
    d -= .006f * bump(th, y, .38f, .935f, .22f, .0065f);
    d += (.002f + .006f * p->nose_bridge) * bump(th, y, 0, .928f, .13f, .012f);
    d += (.006f + .006f * p->nose_bridge) * bump(th, y, 0, .914f, .17f, .006f);
    d += (.001f + .005f * p->cheekbone) * bump(th, y, .75f, .915f, .30f, .009f);
    d += .0025f * bump(th, y, 0, .897f, .30f, .0035f);
    d += .003f * bump(th, y, 0, .880f, .30f, .006f); return d;
}
static const uint8_t *colour_of(const struct zhm_params *p, uint8_t mat, float th, float y)
{
    static const uint8_t sclera[4] = {232, 230, 226, 255};
    if (mat == M_TORSO) return y < .521f ? p->pants : p->jacket;
    if (mat == M_HEAD) return y > .968f || (th > 1.75f && y > .905f) ? p->hair : p->skin;
    if (mat == M_EYE) return th < .4f && fabsf(y - .935f) < .002f ? p->iris : sclera;
    if (mat == M_PANTS) return p->pants;
    if (mat == M_SHOE) return p->shoe;
    if (mat == M_ARM) return p->jacket;
    return p->skin;
}
static void weigh(struct zhm_vertex *v, struct section s)
{
    v->bone_idx[0] = s.j0; v->bone_idx[1] = s.j1;
    /* Complement the rounded first weight so thirds sum to one even in double. */
    v->bone_w[0] = 1.0f - s.t; v->bone_w[1] = 1.0f - v->bone_w[0];
}
static void ring_vertex(struct zhm_vertex *v, const struct zhm_params *p,
                        const struct part *pt, struct section s, float turn)
{
    float ang = turn * ZHM_TAU, sn = sinf(ang), cs = cosf(ang);
    float th = fabsf(turn > .5f ? ang - ZHM_TAU : ang);
    *v = (struct zhm_vertex){0};
    if (pt->flags & F_AXIS_Z) {
        v->pos[0] = s.cu + s.ru * cs;
        v->pos[1] = s.cv + s.rv * sn; v->pos[2] = s.a;
    } else {
        float d = pt->mat == M_HEAD ? head_relief(p, th, s.a) : 0;
        v->pos[0] = s.cu + (s.ru + d) * sn; v->pos[1] = s.a;
        v->pos[2] = s.cv + (s.rv + d) * cs;
    }
    weigh(v, s);
    memcpy(v->rgba, colour_of(p, pt->mat, th, s.a), 4);
}
static void cap_vertex(struct zhm_vertex *v, const struct zhm_params *p,
                       const struct part *pt, struct section s, float off)
{
    bool z = (pt->flags & F_AXIS_Z) != 0;
    *v = (struct zhm_vertex){0};
    v->pos[0] = s.cu; v->pos[1] = z ? s.cv : s.a + off;
    v->pos[2] = z ? s.a + off : s.cv; weigh(v, s);
    memcpy(v->rgba, colour_of(p, pt->mat, 3.0f, s.a), 4);
}
static void emit_vertices(struct zhm_vertex *v, const struct zhm_params *p,
                          size_t index, struct grid g)
{
    const struct part *pt = &parts[index];
    struct section first = section_at(pt, p, g, 0);
    struct section last = section_at(pt, p, g, g.rings - 1u);
    for (uint32_t k = 0; k < g.rings; ++k) {
        struct section s = section_at(pt, p, g, k);
        for (uint32_t i = 0; i <= g.seg; ++i)
            ring_vertex(&v[k * (g.seg + 1u) + i], p, pt, s,
                        (float)(i % g.seg) / (float)g.seg);
    }
    cap_vertex(&v[g.verts - 2u], p, pt, first, -pt->cap0);
    cap_vertex(&v[g.verts - 1u], p, pt, last, pt->cap1);
    for (uint32_t i = 0; i < g.verts; ++i) {
        bool cap = i >= g.verts - 2u;
        float s = cap ? .5f : (float)(i % (g.seg + 1u)) / (float)g.seg;
        float t = cap ? (float)(i - (g.verts - 2u))
                      : (float)(i / (g.seg + 1u)) / (float)(g.rings - 1u);
        v[i].uv[0] = ((float)index + .02f + .96f * s) / (float)PART_COUNT;
        v[i].uv[1] = .02f + .96f * t;
    }
}
static void set_tri(struct zhm_tri *t, uint32_t a, uint32_t b, uint32_t c)
{ *t = (struct zhm_tri){{a, b, c}}; }
/* Indices are relative to the part's first vertex. */
static void emit_triangles(struct zhm_tri *t, struct grid g)
{
    uint32_t row = g.seg + 1u, top = (g.rings - 1u) * row;
    for (uint32_t k = 0; k + 1u < g.rings; ++k)
        for (uint32_t i = 0; i < g.seg; ++i) {
            uint32_t a = k * row + i;
            set_tri(t++, a, a + 1u, a + row); set_tri(t++, a + 1u, a + row + 1u, a + row);
        }
    for (uint32_t i = 0; i < g.seg; ++i) {
        set_tri(t++, g.verts - 2u, i + 1u, i);
        set_tri(t++, g.verts - 1u, top + i, top + i + 1u);
    }
}
static void face_cross(const struct zhm_vertex *v, const struct zhm_tri *t, double n[3])
{
    double a[3], b[3];
    for (int i = 0; i < 3; ++i) {
        a[i] = (double)v[t->v[1]].pos[i] - v[t->v[0]].pos[i];
        b[i] = (double)v[t->v[2]].pos[i] - v[t->v[0]].pos[i];
    }
    n[0] = a[1] * b[2] - a[2] * b[1]; n[1] = a[2] * b[0] - a[0] * b[2]; n[2] = a[0] * b[1] - a[1] * b[0];
}
static float length3(const float n[3]) { return sqrtf(n[0] * n[0] + n[1] * n[1] + n[2] * n[2]); }
static void shade(struct zhm_vertex *v, const struct zhm_tri *t, struct grid g)
{
    for (uint32_t f = 0; f < g.tris; ++f) {
        double n[3];
        face_cross(v, &t[f], n);
        for (int c = 0; c < 3; ++c)
            for (int i = 0; i < 3; ++i) v[t[f].v[c]].normal[i] += (float)n[i];
    }
    for (uint32_t k = 0; k < g.rings; ++k) { /* join the UV seam */
        struct zhm_vertex *a = &v[k * (g.seg + 1u)], *b = a + g.seg;
        for (int i = 0; i < 3; ++i) a->normal[i] = b->normal[i] = a->normal[i] + b->normal[i];
    }
    for (uint32_t i = 0; i < g.verts; ++i) {
        float len = length3(v[i].normal);
        for (int c = 0; c < 3 && len > 0; ++c) v[i].normal[c] /= len;
    }
}
static uint8_t mirror_joint(uint8_t j)
{
    if (j >= ZHM_L_CLAVICLE && j <= ZHM_L_HAND) return (uint8_t)(j + 5);
    if (j >= ZHM_L_HIP && j <= ZHM_L_TOE) return (uint8_t)(j + 4);
    return j;
}
static void mirror_part(struct zhm_mesh *m, struct grid g)
{
    uint32_t vbase = m->vert_count - g.verts, tbase = m->tri_count - g.tris;
    for (uint32_t i = 0; i < g.verts; ++i) {
        struct zhm_vertex v = m->verts[vbase + i];
        v.pos[0] = -v.pos[0]; v.normal[0] = -v.normal[0];
        for (int b = 0; b < 2; ++b) v.bone_idx[b] = mirror_joint(v.bone_idx[b]);
        m->verts[m->vert_count + i] = v;
    }
    for (uint32_t f = 0; f < g.tris; ++f) {
        const uint32_t *s = m->tris[tbase + f].v;
        set_tri(&m->tris[m->tri_count + f], s[0] + g.verts, s[2] + g.verts, s[1] + g.verts);
    }
    m->vert_count += g.verts; m->tri_count += g.tris;
}
static void emit_part(struct zhm_mesh *m, const struct zhm_params *p, size_t index)
{
    struct grid g = grid_of(&parts[index], p->detail);
    struct zhm_vertex *v = m->verts + m->vert_count;
    struct zhm_tri *t = m->tris + m->tri_count;
    emit_vertices(v, p, index, g); emit_triangles(t, g); shade(v, t, g);
    for (uint32_t f = 0; f < g.tris; ++f)
        for (int c = 0; c < 3; ++c) t[f].v[c] += m->vert_count;
    m->vert_count += g.verts; m->tri_count += g.tris;
    if (parts[index].flags & F_PAIR) mirror_part(m, g);
}
static void y_bounds(const struct zhm_mesh *m, float *lo, float *hi)
{
    *lo = *hi = m->verts[0].pos[1];
    for (uint32_t i = 1; i < m->vert_count; ++i) {
        *lo = fminf(*lo, m->verts[i].pos[1]);
        *hi = fmaxf(*hi, m->verts[i].pos[1]);
    }
}
/* Uniform scale, so normals stay valid. */
static void fit_height(struct zhm_mesh *m, float height)
{
    float lo, hi;
    y_bounds(m, &lo, &hi);
    float k = height / (hi - lo);
    for (uint32_t i = 0; i < m->vert_count; ++i) {
        float *p = m->verts[i].pos;
        p[0] *= k; p[1] = (p[1] - lo) * k; p[2] *= k;
    }
}
bool zhm_build_humanoid(const struct zhm_params *p, struct zhm_mesh *mesh)
{
    if (!mesh) return false;
    mesh->vert_count = mesh->tri_count = 0;
    uint32_t nv, nt;
    if (!p || !mesh->verts || !mesh->tris || !params_ok(p)) return false;
    if (!zhm_required_counts(p->detail, &nv, &nt)) return false;
    if (mesh->vert_cap < nv || mesh->tri_cap < nt) return false;
    for (size_t i = 0; i < PART_COUNT; ++i) emit_part(mesh, p, i);
    fit_height(mesh, p->height_m);
    return true;
}
static bool vertex_ok(const struct zhm_vertex *v)
{
    double sum = 0;
    for (int i = 0; i < 3; ++i)
        if (!isfinite(v->pos[i]) || !in_range(v->normal[i], -1, 1)) return false;
    for (int b = 0; b < 4; ++b) {
        if (!in_range(v->bone_w[b], 0, 1) || v->bone_idx[b] >= ZHM_JOINT_COUNT) return false;
        sum += v->bone_w[b];
    }
    if (!isfinite(v->uv[0]) || !isfinite(v->uv[1])) return false;
    return fabsf(length3(v->normal) - 1) <= 4 * FLT_EPSILON && sum == 1.0;
}
static bool triangle_ok(const struct zhm_mesh *m, const struct zhm_tri *t)
{
    for (int c = 0; c < 3; ++c)
        if (t->v[c] >= m->vert_count) return false;
    double n[3];
    face_cross(m->verts, t, n);
    double area2 = sqrt(n[0] * n[0] + n[1] * n[1] + n[2] * n[2]);
    return area2 > 1e-10 && area2 <= FLT_MAX;
}
bool zhm_validate_mesh(const struct zhm_mesh *m, float height_m)
{
    if (!m || !m->verts || !m->tris || !in_range(height_m, 1.4f, 2.2f)) return false;
    if (!m->vert_count || !m->tri_count) return false;
    if (m->vert_count > m->vert_cap || m->tri_count > m->tri_cap) return false;
    for (uint32_t i = 0; i < m->vert_count; ++i)
        if (!vertex_ok(&m->verts[i])) return false;
    for (uint32_t i = 0; i < m->tri_count; ++i)
        if (!triangle_ok(m, &m->tris[i])) return false;
    float lo, hi;
    y_bounds(m, &lo, &hi);
    return fabs(((double)hi - lo) - height_m) <= .05f * height_m;
}
