/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmesh/zmesh.h"

#include <float.h>
#include <math.h>
#include <string.h>

static const float ZM_PI = 3.14159265358979323846f;

static int finite_pos(float x) { return isfinite(x) != 0; }

static int mul3(uint32_t a, uint32_t b, uint32_t c, uint32_t* out) {
    uint64_t p;
    if (out == NULL) { return 0; }
    p = (uint64_t)a * (uint64_t)b;
    if (p > 0xffffffffu) { return 0; }
    p *= (uint64_t)c;
    if (p > 0xffffffffu) { return 0; }
    *out = (uint32_t)p;
    return 1;
}

static int room_for(const zmesh_buf* mesh, uint32_t nv, uint32_t ni) {
    if (mesh == NULL || mesh->verts == NULL || mesh->indices == NULL) { return 0; }
    if (nv == 0 || ni == 0 || nv > mesh->vert_cap || ni > mesh->index_cap) { return 0; }
    return 1;
}

static void clear_vert(zmesh_vertex* v) { memset(v, 0, sizeof *v); }
static void put_vert(zmesh_vertex* v, float px, float py, float pz, float nx, float ny, float nz, float u, float vv) {
    clear_vert(v);
    v->pos[0] = px;
    v->pos[1] = py;
    v->pos[2] = pz;
    v->nrm[0] = nx;
    v->nrm[1] = ny;
    v->nrm[2] = nz;
    v->uv[0] = u;
    v->uv[1] = vv;
}
static void put_quad(uint32_t* idx, uint32_t base, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    idx[0] = base + a;
    idx[1] = base + b;
    idx[2] = base + c;
    idx[3] = base + a;
    idx[4] = base + c;
    idx[5] = base + d;
}
static void put_u32(float* slot, uint32_t value) { memcpy(slot, &value, sizeof value); }
static uint32_t get_u32(const float* slot) {
    uint32_t value;
    memcpy(&value, slot, sizeof value);
    return value;
}
static void v3_cross(float* o, const float* a, const float* b) {
    o[0] = a[1] * b[2] - a[2] * b[1];
    o[1] = a[2] * b[0] - a[0] * b[2];
    o[2] = a[0] * b[1] - a[1] * b[0];
}
static float v3_len(const float* a) {
    double x = (double)a[0];
    double y = (double)a[1];
    double z = (double)a[2];
    double len = sqrt(x * x + y * y + z * z);
    if (!isfinite(len) || len > (double)FLT_MAX) { return INFINITY; }
    return (float)len;
}
static int v3_unit(float* a) {
    double x = (double)a[0];
    double y = (double)a[1];
    double z = (double)a[2];
    double len = sqrt(x * x + y * y + z * z);
    if (!isfinite(len) || len < 1.0e-20) { return 0; }
    a[0] = (float)(x / len);
    a[1] = (float)(y / len);
    a[2] = (float)(z / len);
    return finite_pos(a[0]) && finite_pos(a[1]) && finite_pos(a[2]);
}

static int axis_same(float a, float b, float eps) {
    double qa;
    double qb;
    if (!finite_pos(a) || !finite_pos(b) || !(eps > 0.0f)) { return 0; }
    qa = round((double)a / (double)eps);
    qb = round((double)b / (double)eps);
    if (!isfinite(qa) || !isfinite(qb)) { return 0; }
    return qa == qb;
}

static int pos_same(const zmesh_vertex* a, const zmesh_vertex* b, float eps) {
    if (!axis_same(a->pos[0], b->pos[0], eps)) { return 0; }
    if (!axis_same(a->pos[1], b->pos[1], eps)) { return 0; }
    return axis_same(a->pos[2], b->pos[2], eps);
}

static int index_ok(const zmesh_buf* mesh) {
    uint32_t i;
    if (mesh == NULL || mesh->verts == NULL) { return 0; }
    if (mesh->vert_count > mesh->vert_cap) { return 0; }
    if (mesh->index_count > mesh->index_cap) { return 0; }
    if ((mesh->index_count % 3u) != 0u) { return 0; }
    if (mesh->index_count > 0 && mesh->indices == NULL) { return 0; }
    for (i = 0; i < mesh->index_count; i++) {
        if (mesh->indices[i] >= mesh->vert_count) { return 0; }
    }
    return 1;
}

int zmesh_gen_box(zmesh_buf* mesh, float sx, float sy, float sz) {
    float hx;
    float hy;
    float hz;
    zmesh_vertex* v;
    uint32_t* ix;
    uint32_t f;
    if (!finite_pos(sx) || !finite_pos(sy) || !finite_pos(sz)) { return -1; }
    if (!(sx > 0.0f) || !(sy > 0.0f) || !(sz > 0.0f)) { return -1; }
    if (!room_for(mesh, 24, 36)) { return -1; }
    hx = sx * 0.5f;
    hy = sy * 0.5f;
    hz = sz * 0.5f;
    v = mesh->verts;
    ix = mesh->indices;
    for (f = 0; f < 6u; f++) { put_quad(ix + f * 6u, f * 4u, 0, 1, 2, 3); }
    put_vert(v + 0, -hx, -hy, hz, 0, 0, 1, 0, 0);
    put_vert(v + 1, hx, -hy, hz, 0, 0, 1, 1, 0);
    put_vert(v + 2, hx, hy, hz, 0, 0, 1, 1, 1);
    put_vert(v + 3, -hx, hy, hz, 0, 0, 1, 0, 1);
    put_vert(v + 4, hx, -hy, -hz, 0, 0, -1, 0, 0);
    put_vert(v + 5, -hx, -hy, -hz, 0, 0, -1, 1, 0);
    put_vert(v + 6, -hx, hy, -hz, 0, 0, -1, 1, 1);
    put_vert(v + 7, hx, hy, -hz, 0, 0, -1, 0, 1);
    put_vert(v + 8, -hx, hy, hz, 0, 1, 0, 0, 0);
    put_vert(v + 9, hx, hy, hz, 0, 1, 0, 1, 0);
    put_vert(v + 10, hx, hy, -hz, 0, 1, 0, 1, 1);
    put_vert(v + 11, -hx, hy, -hz, 0, 1, 0, 0, 1);
    put_vert(v + 12, -hx, -hy, -hz, 0, -1, 0, 0, 0);
    put_vert(v + 13, hx, -hy, -hz, 0, -1, 0, 1, 0);
    put_vert(v + 14, hx, -hy, hz, 0, -1, 0, 1, 1);
    put_vert(v + 15, -hx, -hy, hz, 0, -1, 0, 0, 1);
    put_vert(v + 16, hx, -hy, hz, 1, 0, 0, 0, 0);
    put_vert(v + 17, hx, -hy, -hz, 1, 0, 0, 1, 0);
    put_vert(v + 18, hx, hy, -hz, 1, 0, 0, 1, 1);
    put_vert(v + 19, hx, hy, hz, 1, 0, 0, 0, 1);
    put_vert(v + 20, -hx, -hy, -hz, -1, 0, 0, 0, 0);
    put_vert(v + 21, -hx, -hy, hz, -1, 0, 0, 1, 0);
    put_vert(v + 22, -hx, hy, hz, -1, 0, 0, 1, 1);
    put_vert(v + 23, -hx, hy, -hz, -1, 0, 0, 0, 1);
    mesh->vert_count = 24;
    mesh->index_count = 36;
    return 0;
}

static int sphere_args(float radius, uint32_t stacks, uint32_t slices, uint32_t* nv, uint32_t* ni) {
    if (!finite_pos(radius) || !(radius > 0.0f)) { return 0; }
    if (stacks < 2u || slices < 3u) { return 0; }
    {
        uint64_t rings = (uint64_t)(stacks - 1u) * (uint64_t)slices;
        if (rings > 0xfffffffeu) { return 0; }
        *nv = (uint32_t)rings + 2u;
    }
    if (!mul3(stacks - 1u, slices, 6u, ni)) { return 0; }
    return 1;
}

static void sphere_vert(zmesh_vertex* v, float radius, uint32_t stack, uint32_t stacks, uint32_t slice,
                        uint32_t slices) {
    float vrel = (float)stack / (float)stacks;
    float urel = (float)slice / (float)slices;
    float phi = vrel * ZM_PI;
    float theta = urel * ZM_PI * 2.0f;
    float sp = sinf(phi);
    float nx = sp * cosf(theta);
    float ny = cosf(phi);
    float nz = sp * sinf(theta);
    put_vert(v, nx * radius, ny * radius, nz * radius, nx, ny, nz, urel, vrel);
}

static void sphere_quad(uint32_t* idx, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    idx[0] = a;
    idx[1] = d;
    idx[2] = c;
    idx[3] = a;
    idx[4] = c;
    idx[5] = b;
}

int zmesh_gen_uv_sphere(zmesh_buf* mesh, float radius, uint32_t stacks, uint32_t slices) {
    uint32_t nv = 0;
    uint32_t ni = 0;
    uint32_t stack;
    uint32_t slice;
    uint32_t south;
    uint32_t at = 0;
    if (!sphere_args(radius, stacks, slices, &nv, &ni)) { return -1; }
    if (!room_for(mesh, nv, ni)) { return -1; }
    sphere_vert(&mesh->verts[0], radius, 0, stacks, 0, slices);
    for (stack = 1; stack < stacks; stack++) {
        for (slice = 0; slice < slices; slice++) {
            sphere_vert(&mesh->verts[1u + (stack - 1u) * slices + slice], radius, stack, stacks, slice, slices);
        }
    }
    south = nv - 1u;
    sphere_vert(&mesh->verts[south], radius, stacks, stacks, 0, slices);
    for (slice = 0; slice < slices; slice++) {
        uint32_t s1 = (slice + 1u) % slices;
        uint32_t* tri = &mesh->indices[at];
        tri[0] = 0;
        tri[1] = 1u + s1;
        tri[2] = 1u + slice;
        at += 3u;
    }
    for (stack = 0; stack + 2u < stacks; stack++) {
        uint32_t row = 1u + stack * slices;
        uint32_t next = row + slices;
        for (slice = 0; slice < slices; slice++) {
            uint32_t s1 = (slice + 1u) % slices;
            sphere_quad(&mesh->indices[at], row + slice, next + slice, next + s1, row + s1);
            at += 6u;
        }
    }
    for (slice = 0; slice < slices; slice++) {
        uint32_t row = 1u + (stacks - 2u) * slices;
        uint32_t s1 = (slice + 1u) % slices;
        uint32_t* tri = &mesh->indices[at];
        tri[0] = row + slice;
        tri[1] = row + s1;
        tri[2] = south;
        at += 3u;
    }
    mesh->vert_count = nv;
    mesh->index_count = ni;
    return 0;
}

static void cyl_ring(zmesh_vertex* v, float radius, float y, uint32_t slices, float ny, float vv) {
    uint32_t i;
    for (i = 0; i <= slices; i++) {
        float u = (float)i / (float)slices;
        float theta = u * ZM_PI * 2.0f;
        float nx = cosf(theta);
        float nz = sinf(theta);
        float nny = 0.0f;
        if (ny != 0.0f) {
            nx = 0.0f;
            nz = 0.0f;
            nny = ny;
        }
        put_vert(v + i, nx * radius + (ny == 0.0f ? 0.0f : radius * cosf(theta)), y,
                 nz * radius + (ny == 0.0f ? 0.0f : radius * sinf(theta)), nx, nny, nz, u, vv);
    }
}

static int cyl_counts(uint32_t slices, uint32_t* nv, uint32_t* ni) {
    uint32_t ring;
    if (slices < 3u) { return 0; }
    if (!mul3(slices + 1u, 4u, 1u, &ring)) { return 0; }
    if (ring > 0xfffffffeu) { return 0; }
    *nv = ring + 2u;
    if (!mul3(slices, 12u, 1u, ni)) { return 0; }
    return 1;
}

static void cyl_side(uint32_t* idx, uint32_t slices) {
    uint32_t i;
    for (i = 0; i < slices; i++) { put_quad(idx + i * 6u, 0, i, slices + 1u + i, slices + 2u + i, i + 1u); }
}

static void cyl_cap(uint32_t* idx, uint32_t slices, uint32_t center, uint32_t rim, int top) {
    uint32_t i;
    for (i = 0; i < slices; i++) {
        uint32_t a = rim + i;
        uint32_t b = rim + i + 1u;
        idx[i * 3u] = center;
        if (top) {
            idx[i * 3u + 1u] = b;
            idx[i * 3u + 2u] = a;
        } else {
            idx[i * 3u + 1u] = a;
            idx[i * 3u + 2u] = b;
        }
    }
}

int zmesh_gen_cylinder(zmesh_buf* mesh, float radius, float height, uint32_t slices) {
    uint32_t nv = 0;
    uint32_t ni = 0;
    uint32_t ring;
    float hy;
    zmesh_vertex* top_c;
    zmesh_vertex* bot_c;
    if (!finite_pos(radius) || !finite_pos(height)) { return -1; }
    if (!(radius > 0.0f) || !(height > 0.0f)) { return -1; }
    if (!cyl_counts(slices, &nv, &ni) || !room_for(mesh, nv, ni)) { return -1; }
    hy = height * 0.5f;
    ring = slices + 1u;
    cyl_ring(mesh->verts, radius, -hy, slices, 0.0f, 0.0f);
    cyl_ring(mesh->verts + ring, radius, hy, slices, 0.0f, 1.0f);
    cyl_ring(mesh->verts + ring * 2u, radius, hy, slices, 1.0f, 1.0f);
    cyl_ring(mesh->verts + ring * 3u, radius, -hy, slices, -1.0f, 0.0f);
    top_c = mesh->verts + ring * 4u;
    bot_c = top_c + 1;
    put_vert(top_c, 0, hy, 0, 0, 1, 0, 0.5f, 0.5f);
    put_vert(bot_c, 0, -hy, 0, 0, -1, 0, 0.5f, 0.5f);
    cyl_side(mesh->indices, slices);
    cyl_cap(mesh->indices + slices * 6u, slices, ring * 4u, ring * 2u, 1);
    cyl_cap(mesh->indices + slices * 9u, slices, ring * 4u + 1u, ring * 3u, 0);
    mesh->vert_count = nv;
    mesh->index_count = ni;
    return 0;
}

static int plane_counts(uint32_t seg_x, uint32_t seg_z, uint32_t* nv, uint32_t* ni) {
    if (seg_x == 0u || seg_z == 0u) { return 0; }
    if (!mul3(seg_x + 1u, seg_z + 1u, 1u, nv)) { return 0; }
    if (!mul3(seg_x, seg_z, 6u, ni)) { return 0; }
    return 1;
}

int zmesh_gen_plane(zmesh_buf* mesh, float width, float depth, uint32_t seg_x, uint32_t seg_z) {
    uint32_t nv = 0;
    uint32_t ni = 0;
    uint32_t z;
    uint32_t x;
    uint32_t cols;
    if (!finite_pos(width) || !finite_pos(depth)) { return -1; }
    if (!(width > 0.0f) || !(depth > 0.0f)) { return -1; }
    if (!plane_counts(seg_x, seg_z, &nv, &ni) || !room_for(mesh, nv, ni)) { return -1; }
    cols = seg_x + 1u;
    for (z = 0; z <= seg_z; z++) {
        float vz = (float)z / (float)seg_z;
        float pz = (vz - 0.5f) * depth;
        for (x = 0; x <= seg_x; x++) {
            float u = (float)x / (float)seg_x;
            float px = (u - 0.5f) * width;
            put_vert(&mesh->verts[z * cols + x], px, 0, pz, 0, 1, 0, u, vz);
        }
    }
    for (z = 0; z < seg_z; z++) {
        for (x = 0; x < seg_x; x++) {
            uint32_t a = z * cols + x;
            uint32_t* q = &mesh->indices[(z * seg_x + x) * 6u];
            q[0] = a;
            q[1] = a + cols;
            q[2] = a + cols + 1u;
            q[3] = a;
            q[4] = a + cols + 1u;
            q[5] = a + 1u;
        }
    }
    mesh->vert_count = nv;
    mesh->index_count = ni;
    return 0;
}

static void torus_vert(zmesh_vertex* v, float major, float minor, uint32_t i, uint32_t seg_major, uint32_t j,
                       uint32_t seg_minor) {
    float u = (float)i / (float)seg_major;
    float vv = (float)j / (float)seg_minor;
    float theta = u * ZM_PI * 2.0f;
    float phi = vv * ZM_PI * 2.0f;
    float cp = cosf(phi);
    float sp = sinf(phi);
    float ct = cosf(theta);
    float st = sinf(theta);
    float rr = major + minor * cp;
    float nx = cp * ct;
    float ny = sp;
    float nz = cp * st;
    put_vert(v, rr * ct, minor * sp, rr * st, nx, ny, nz, u, vv);
}

static int torus_args(float major, float minor, uint32_t seg_major, uint32_t seg_minor) {
    if (!finite_pos(major) || !finite_pos(minor)) { return 0; }
    if (!finite_pos(major + minor)) { return 0; }
    if (!(major > 0.0f) || !(minor > 0.0f) || !(major > minor)) { return 0; }
    if (seg_major < 3u || seg_minor < 3u) { return 0; }
    return 1;
}

int zmesh_gen_torus(zmesh_buf* mesh, float major, float minor, uint32_t seg_major, uint32_t seg_minor) {
    uint32_t nv = 0;
    uint32_t ni = 0;
    uint32_t i;
    uint32_t j;
    if (!torus_args(major, minor, seg_major, seg_minor)) { return -1; }
    if (!mul3(seg_major, seg_minor, 1u, &nv)) { return -1; }
    if (!mul3(nv, 6u, 1u, &ni) || !room_for(mesh, nv, ni)) { return -1; }
    for (i = 0; i < seg_major; i++) {
        for (j = 0; j < seg_minor; j++) {
            torus_vert(&mesh->verts[i * seg_minor + j], major, minor, i, seg_major, j, seg_minor);
        }
    }
    for (i = 0; i < seg_major; i++) {
        uint32_t i1 = (i + 1u) % seg_major;
        for (j = 0; j < seg_minor; j++) {
            uint32_t j1 = (j + 1u) % seg_minor;
            uint32_t a = i * seg_minor + j;
            uint32_t b = i1 * seg_minor + j;
            uint32_t c = i1 * seg_minor + j1;
            uint32_t d = i * seg_minor + j1;
            uint32_t* q = &mesh->indices[(i * seg_minor + j) * 6u];
            q[0] = a;
            q[1] = d;
            q[2] = c;
            q[3] = a;
            q[4] = c;
            q[5] = b;
        }
    }
    mesh->vert_count = nv;
    mesh->index_count = ni;
    return 0;
}

static int tri_verts(const zmesh_buf* mesh, uint32_t t, zmesh_vertex** a, zmesh_vertex** b, zmesh_vertex** c) {
    uint32_t i0;
    uint32_t i1;
    uint32_t i2;
    i0 = mesh->indices[t * 3u];
    i1 = mesh->indices[t * 3u + 1u];
    i2 = mesh->indices[t * 3u + 2u];
    if (i0 >= mesh->vert_count || i1 >= mesh->vert_count || i2 >= mesh->vert_count) { return 0; }
    *a = &mesh->verts[i0];
    *b = &mesh->verts[i1];
    *c = &mesh->verts[i2];
    return 1;
}

/* Largest absolute component. Zero means the vector is unusable. */
static double max_abs3(const double* v) {
    double m = fabs(v[0]);
    double b = fabs(v[1]);
    double c = fabs(v[2]);
    if (b > m) { m = b; }
    if (c > m) { m = c; }
    if (!isfinite(m)) { return 0.0; }
    return m;
}

/* Scale by the largest component, then by length, both in double, so a
 * 1e20-by-1 sliver still yields an exact unit direction. */
static int unit_scaled(double* n) {
    double span = max_abs3(n);
    double len;
    int k;
    if (!(span > 0.0)) { return 0; }
    for (k = 0; k < 3; k++) { n[k] /= span; }
    len = sqrt(n[0] * n[0] + n[1] * n[1] + n[2] * n[2]);
    if (!isfinite(len) || !(len > 0.0)) { return 0; }
    for (k = 0; k < 3; k++) { n[k] /= len; }
    return 1;
}

/* Unnormalized cross. Its length is twice the triangle area, which is the
 * weight a smooth normal must keep. double holds FLT_MAX^2. */
static void tri_cross(const zmesh_vertex* a, const zmesh_vertex* b, const zmesh_vertex* c, double* n) {
    double ax = (double)b->pos[0] - (double)a->pos[0];
    double ay = (double)b->pos[1] - (double)a->pos[1];
    double az = (double)b->pos[2] - (double)a->pos[2];
    double bx = (double)c->pos[0] - (double)a->pos[0];
    double by = (double)c->pos[1] - (double)a->pos[1];
    double bz = (double)c->pos[2] - (double)a->pos[2];
    n[0] = ay * bz - az * by;
    n[1] = az * bx - ax * bz;
    n[2] = ax * by - ay * bx;
}

static void add_into(double* dst, const double* n) {
    dst[0] += n[0];
    dst[1] += n[1];
    dst[2] += n[2];
}

static void write_unit_normal(zmesh_vertex* v, double* n) {
    int k;
    if (!unit_scaled(n)) {
        v->nrm[0] = 0.0f;
        v->nrm[1] = 1.0f;
        v->nrm[2] = 0.0f;
        return;
    }
    for (k = 0; k < 3; k++) { v->nrm[k] = (float)n[k]; }
}

/* Fixed window: the library does not allocate, and a VLA is rejected.
 * Each vertex's sum stays in double until the one scaled normalize. */
enum { ZMESH_NRM_WIN = 32 };

/* Span of the normal window that starts at base. Returns 0 when base is
 * not strictly below vcount. Otherwise the span is at most ZMESH_NRM_WIN
 * and base + span cannot wrap: span <= vcount - base. */
uint32_t zmesh_nrm_span(uint32_t base, uint32_t vcount) {
    uint32_t nwin;
    if (base >= vcount) { return 0; }
    nwin = vcount - base;
    if (nwin > (uint32_t)ZMESH_NRM_WIN) { nwin = (uint32_t)ZMESH_NRM_WIN; }
    if (nwin == 0 || base > vcount - nwin) { return 0; }
    return nwin;
}

static void accumulate_window(zmesh_buf* mesh, uint32_t base, uint32_t nwin) {
    double acc[ZMESH_NRM_WIN][3];
    uint32_t t;
    uint32_t i;
    uint32_t ntri = mesh->index_count / 3u;
    for (i = 0; i < nwin; i++) {
        acc[i][0] = 0.0;
        acc[i][1] = 0.0;
        acc[i][2] = 0.0;
    }
    for (t = 0; t < ntri; t++) {
        uint32_t id[3];
        double n[3];
        int k;
        int hit = 0;
        id[0] = mesh->indices[t * 3u];
        id[1] = mesh->indices[t * 3u + 1u];
        id[2] = mesh->indices[t * 3u + 2u];
        for (k = 0; k < 3; k++) {
            if (id[k] >= base && id[k] < base + nwin) { hit = 1; }
        }
        if (!hit) { continue; }
        tri_cross(&mesh->verts[id[0]], &mesh->verts[id[1]], &mesh->verts[id[2]], n);
        for (k = 0; k < 3; k++) {
            if (id[k] >= base && id[k] < base + nwin) { add_into(acc[id[k] - base], n); }
        }
    }
    for (i = 0; i < nwin; i++) { write_unit_normal(&mesh->verts[base + i], acc[i]); }
}

static void accumulate_normal(zmesh_buf* mesh) {
    uint32_t base = 0;
    while (base < mesh->vert_count) {
        uint32_t nwin = zmesh_nrm_span(base, mesh->vert_count);
        if (nwin == 0 || base > mesh->vert_count - nwin) { break; }
        accumulate_window(mesh, base, nwin);
        base += nwin;
    }
}

int zmesh_compute_normals(zmesh_buf* mesh) {
    if (!index_ok(mesh)) { return -1; }
    accumulate_normal(mesh);
    return 0;
}

static void add_tan(zmesh_vertex* v, float tx, float ty, float tz, float hand) {
    v->tan[0] += tx;
    v->tan[1] += ty;
    v->tan[2] += tz;
    v->tan[3] += hand;
}

static int tangent_of(const zmesh_vertex* a, const zmesh_vertex* b, const zmesh_vertex* c, float* t, float* hand) {
    float x1 = b->pos[0] - a->pos[0];
    float y1 = b->pos[1] - a->pos[1];
    float z1 = b->pos[2] - a->pos[2];
    float x2 = c->pos[0] - a->pos[0];
    float y2 = c->pos[1] - a->pos[1];
    float z2 = c->pos[2] - a->pos[2];
    float s1 = b->uv[0] - a->uv[0];
    float t1 = b->uv[1] - a->uv[1];
    float s2 = c->uv[0] - a->uv[0];
    float t2 = c->uv[1] - a->uv[1];
    float den = s1 * t2 - s2 * t1;
    float inv;
    float bx;
    float by;
    float bz;
    float cx;
    float cy;
    float cz;
    float area;
    if (den > -1.0e-20f && den < 1.0e-20f) { return 0; }
    inv = 1.0f / den;
    t[0] = (t2 * x1 - t1 * x2) * inv;
    t[1] = (t2 * y1 - t1 * y2) * inv;
    t[2] = (t2 * z1 - t1 * z2) * inv;
    bx = (s1 * x2 - s2 * x1) * inv;
    by = (s1 * y2 - s2 * y1) * inv;
    bz = (s1 * z2 - s2 * z1) * inv;
    cx = a->nrm[1] * t[2] - a->nrm[2] * t[1];
    cy = a->nrm[2] * t[0] - a->nrm[0] * t[2];
    cz = a->nrm[0] * t[1] - a->nrm[1] * t[0];
    area = v3_len(t);
    if (!(area > 0.0f)) { area = 1.0f; }
    if ((cx * bx + cy * by + cz * bz) < 0.0f) {
        *hand = -area;
    } else {
        *hand = area;
    }
    t[0] *= area;
    t[1] *= area;
    t[2] *= area;
    return 1;
}

static void tangent_fallback(zmesh_vertex* v) {
    float ax = 1.0f;
    float ay = 0.0f;
    float az = 0.0f;
    float d;
    if (!(fabsf(v->nrm[0]) < 0.9f)) {
        ax = 0.0f;
        ay = 1.0f;
    }
    d = ax * v->nrm[0] + ay * v->nrm[1] + az * v->nrm[2];
    v->tan[0] = ax - v->nrm[0] * d;
    v->tan[1] = ay - v->nrm[1] * d;
    v->tan[2] = az - v->nrm[2] * d;
    if (!v3_unit(v->tan)) {
        v->tan[0] = 0.0f;
        v->tan[1] = 0.0f;
        v->tan[2] = 1.0f;
    }
}

static void orth_tangent(zmesh_vertex* v) {
    float d;
    float hand = v->tan[3];
    d = v->tan[0] * v->nrm[0] + v->tan[1] * v->nrm[1] + v->tan[2] * v->nrm[2];
    v->tan[0] -= v->nrm[0] * d;
    v->tan[1] -= v->nrm[1] * d;
    v->tan[2] -= v->nrm[2] * d;
    if (!v3_unit(v->tan)) { tangent_fallback(v); }
    v->tan[3] = hand < 0.0f ? -1.0f : 1.0f;
}

int zmesh_compute_tangents(zmesh_buf* mesh) {
    uint32_t i;
    uint32_t t;
    uint32_t ntri;
    if (!index_ok(mesh)) { return -1; }
    for (i = 0; i < mesh->vert_count; i++) {
        mesh->verts[i].tan[0] = 0.0f;
        mesh->verts[i].tan[1] = 0.0f;
        mesh->verts[i].tan[2] = 0.0f;
        mesh->verts[i].tan[3] = 0.0f;
    }
    ntri = mesh->index_count / 3u;
    for (t = 0; t < ntri; t++) {
        zmesh_vertex* a;
        zmesh_vertex* b;
        zmesh_vertex* c;
        float tanv[3];
        float hand;
        if (!tri_verts(mesh, t, &a, &b, &c)) { continue; }
        if (!tangent_of(a, b, c, tanv, &hand)) { continue; }
        add_tan(a, tanv[0], tanv[1], tanv[2], hand);
        add_tan(b, tanv[0], tanv[1], tanv[2], hand);
        add_tan(c, tanv[0], tanv[1], tanv[2], hand);
    }
    for (i = 0; i < mesh->vert_count; i++) { orth_tangent(&mesh->verts[i]); }
    return 0;
}

static int bounds_expand(const zmesh_buf* mesh, zmesh_bounds* out) {
    uint32_t i;
    for (i = 0; i < 3u; i++) {
        out->aabb_min[i] = mesh->verts[0].pos[i];
        out->aabb_max[i] = mesh->verts[0].pos[i];
    }
    for (i = 0; i < mesh->vert_count; i++) {
        uint32_t k;
        for (k = 0; k < 3u; k++) {
            float p = mesh->verts[i].pos[k];
            if (!finite_pos(p)) { return 0; }
            if (p < out->aabb_min[k]) { out->aabb_min[k] = p; }
            if (p > out->aabb_max[k]) { out->aabb_max[k] = p; }
        }
    }
    return 1;
}

static int bounds_center(const zmesh_bounds* box, double* center) {
    uint32_t i;
    for (i = 0; i < 3u; i++) {
        double c;
        float fc;
        if (!finite_pos(box->aabb_min[i]) || !finite_pos(box->aabb_max[i])) { return 0; }
        /* Opposite FLT_MAX endpoints span 2*FLT_MAX, which is not a float. */
        c = (double)box->aabb_max[i] - (double)box->aabb_min[i];
        if (!isfinite(c) || c > (double)FLT_MAX) { return 0; }
        c = ((double)box->aabb_min[i] + (double)box->aabb_max[i]) * 0.5;
        fc = (float)c;
        if (!finite_pos(fc)) { return 0; }
        center[i] = c;
    }
    return 1;
}

/* Scale each offset before the square so a large but finite box does not
 * overflow, then reject a radius that still does not fit in float. */
static int bounds_radius(const zmesh_buf* mesh, const double* center, float* radius) {
    uint32_t i;
    double best = 0.0;
    for (i = 0; i < mesh->vert_count; i++) {
        double d[3];
        double scale;
        double len;
        uint32_t k;
        for (k = 0; k < 3u; k++) { d[k] = (double)mesh->verts[i].pos[k] - center[k]; }
        scale = fabs(d[0]);
        if (fabs(d[1]) > scale) { scale = fabs(d[1]); }
        if (fabs(d[2]) > scale) { scale = fabs(d[2]); }
        if (scale == 0.0) { continue; }
        d[0] /= scale;
        d[1] /= scale;
        d[2] /= scale;
        len = sqrt(d[0] * d[0] + d[1] * d[1] + d[2] * d[2]) * scale;
        if (len > best) { best = len; }
    }
    if (!isfinite(best) || best > (double)FLT_MAX) { return 0; }
    *radius = (float)best;
    return finite_pos(*radius);
}

int zmesh_compute_bounds(const zmesh_buf* mesh, zmesh_bounds* out) {
    double center[3];
    float radius = 0.0f;
    if (mesh == NULL || out == NULL || mesh->verts == NULL) { return -1; }
    if (mesh->vert_count == 0 || mesh->vert_count > mesh->vert_cap) { return -1; }
    if (!bounds_expand(mesh, out)) { return -1; }
    if (!bounds_center(out, center) || !bounds_radius(mesh, center, &radius)) { return -1; }
    out->center[0] = (float)center[0];
    out->center[1] = (float)center[1];
    out->center[2] = (float)center[2];
    out->radius = radius;
    return 0;
}

static uint32_t canon_of(zmesh_vertex* verts, uint32_t i, float eps) {
    uint32_t j;
    for (j = 0; j < i; j++) {
        if (pos_same(&verts[j], &verts[i], eps)) { return get_u32(&verts[j].tan[0]); }
    }
    return i;
}

static int weld_map(zmesh_buf* mesh, float eps) {
    uint32_t i;
    uint32_t k;
    uint32_t dense = 0;
    for (i = 0; i < mesh->vert_count; i++) { put_u32(&mesh->verts[i].tan[0], canon_of(mesh->verts, i, eps)); }
    for (k = 0; k < mesh->index_count; k++) {
        uint32_t ix = mesh->indices[k];
        mesh->indices[k] = get_u32(&mesh->verts[ix].tan[0]);
    }
    for (i = 0; i < mesh->vert_count; i++) {
        if (get_u32(&mesh->verts[i].tan[0]) == i) {
            put_u32(&mesh->verts[i].tan[1], dense);
            dense++;
        }
    }
    for (i = 0; i < mesh->vert_count; i++) {
        uint32_t c = get_u32(&mesh->verts[i].tan[0]);
        put_u32(&mesh->verts[i].tan[1], get_u32(&mesh->verts[c].tan[1]));
    }
    for (k = 0; k < mesh->index_count; k++) {
        uint32_t ix = mesh->indices[k];
        mesh->indices[k] = get_u32(&mesh->verts[ix].tan[1]);
    }
    return (int)dense;
}

static void weld_pack(zmesh_buf* mesh, uint32_t dense) {
    uint32_t i;
    uint32_t w = 0;
    for (i = 0; i < mesh->vert_count; i++) {
        if (get_u32(&mesh->verts[i].tan[0]) == i) {
            zmesh_vertex tmp = mesh->verts[i];
            tmp.tan[0] = 0.0f;
            tmp.tan[1] = 0.0f;
            tmp.tan[2] = 0.0f;
            tmp.tan[3] = 0.0f;
            mesh->verts[w] = tmp;
            w++;
        }
    }
    mesh->vert_count = w;
    if (w != dense) { mesh->vert_count = w; }
}

int zmesh_weld_vertices(zmesh_buf* mesh, float epsilon) {
    int dense;
    if (!finite_pos(epsilon) || !(epsilon > 0.0f)) { return -1; }
    if (!index_ok(mesh) && mesh != NULL && mesh->index_count != 0) { return -1; }
    if (mesh == NULL || mesh->verts == NULL) { return -1; }
    if (mesh->vert_count == 0) { return 0; }
    if (mesh->vert_count > mesh->vert_cap) { return -1; }
    if (mesh->index_count > 0 && !index_ok(mesh)) { return -1; }
    dense = weld_map(mesh, epsilon);
    weld_pack(mesh, (uint32_t)dense);
    return 0;
}

static int tri_degenerate(const zmesh_buf* mesh, uint32_t t) {
    uint32_t a = mesh->indices[t * 3u];
    uint32_t b = mesh->indices[t * 3u + 1u];
    uint32_t c = mesh->indices[t * 3u + 2u];
    float e1[3];
    float e2[3];
    float n[3];
    int k;
    if (a == b || b == c || a == c) { return 1; }
    for (k = 0; k < 3; k++) {
        e1[k] = mesh->verts[b].pos[k] - mesh->verts[a].pos[k];
        e2[k] = mesh->verts[c].pos[k] - mesh->verts[a].pos[k];
    }
    v3_cross(n, e1, e2);
    return v3_len(n) < 1.0e-12f;
}

static int edge_in_tri(uint32_t i0, uint32_t i1, uint32_t i2, uint32_t a, uint32_t b) {
    int ab = (i0 == a && i1 == b) || (i0 == b && i1 == a);
    int bc = (i1 == a && i2 == b) || (i1 == b && i2 == a);
    int ca = (i2 == a && i0 == b) || (i2 == b && i0 == a);
    return ab || bc || ca;
}

static int edge_uses(const uint32_t* idx, uint32_t kept, uint32_t a, uint32_t b) {
    uint32_t t;
    int n = 0;
    for (t = 0; t < kept; t++) {
        if (edge_in_tri(idx[t * 3u], idx[t * 3u + 1u], idx[t * 3u + 2u], a, b)) { n++; }
    }
    return n;
}

/* A new triangle may extend the umbrella at v only by sharing an edge.
 * Touching v alone would open a second fan (a bowtie). */
static int fan_touches(const uint32_t* idx, uint32_t kept, uint32_t v, uint32_t n1, uint32_t n2) {
    uint32_t t;
    int seen = 0;
    for (t = 0; t < kept; t++) {
        uint32_t i0 = idx[t * 3u];
        uint32_t i1 = idx[t * 3u + 1u];
        uint32_t i2 = idx[t * 3u + 2u];
        if (i0 != v && i1 != v && i2 != v) { continue; }
        seen = 1;
        if (edge_in_tri(i0, i1, i2, v, n1) || edge_in_tri(i0, i1, i2, v, n2)) { return 1; }
    }
    return !seen;
}

static int admit_tri(const zmesh_buf* mesh, uint32_t kept, uint32_t t) {
    uint32_t a;
    uint32_t b;
    uint32_t c;
    if (tri_degenerate(mesh, t)) { return 0; }
    a = mesh->indices[t * 3u];
    b = mesh->indices[t * 3u + 1u];
    c = mesh->indices[t * 3u + 2u];
    if (edge_uses(mesh->indices, kept, a, b) >= 2) { return 0; }
    if (edge_uses(mesh->indices, kept, b, c) >= 2) { return 0; }
    if (edge_uses(mesh->indices, kept, c, a) >= 2) { return 0; }
    if (!fan_touches(mesh->indices, kept, a, b, c)) { return 0; }
    if (!fan_touches(mesh->indices, kept, b, a, c)) { return 0; }
    if (!fan_touches(mesh->indices, kept, c, a, b)) { return 0; }
    return 1;
}

static int tri_contains(const uint32_t* idx, uint32_t t, uint32_t v) {
    return idx[t * 3u] == v || idx[t * 3u + 1u] == v || idx[t * 3u + 2u] == v;
}

static int spoke_pair(const uint32_t* idx, uint32_t t, uint32_t v, uint32_t* p, uint32_t* q) {
    uint32_t i0 = idx[t * 3u];
    uint32_t i1 = idx[t * 3u + 1u];
    uint32_t i2 = idx[t * 3u + 2u];
    if (i0 == v) {
        *p = i1;
        *q = i2;
        return 1;
    }
    if (i1 == v) {
        *p = i2;
        *q = i0;
        return 1;
    }
    if (i2 == v) {
        *p = i0;
        *q = i1;
        return 1;
    }
    return 0;
}

static uint32_t tri_across(const uint32_t* idx, uint32_t ntri, uint32_t except, uint32_t v, uint32_t nbr) {
    uint32_t t;
    for (t = 0; t < ntri; t++) {
        if (t == except) { continue; }
        if (edge_in_tri(idx[t * 3u], idx[t * 3u + 1u], idx[t * 3u + 2u], v, nbr)) { return t; }
    }
    return UINT32_MAX;
}

/* Walk one way around v. Stops at a boundary or when the link closes. */
static uint32_t walk_fan(const uint32_t* idx, uint32_t ntri, uint32_t first, uint32_t v, uint32_t spoke, uint32_t limit,
                         int* closed) {
    uint32_t prev = first;
    uint32_t n = 0;
    *closed = 0;
    while (n < limit) {
        uint32_t nxt = tri_across(idx, ntri, prev, v, spoke);
        uint32_t a;
        uint32_t b;
        if (nxt == UINT32_MAX) { return n; }
        if (nxt == first) {
            *closed = 1;
            return n;
        }
        if (!spoke_pair(idx, nxt, v, &a, &b)) { return n; }
        spoke = a == spoke ? b : a;
        prev = nxt;
        n++;
    }
    return n;
}

static int star_one_fan(const zmesh_buf* mesh, uint32_t v) {
    uint32_t ntri = mesh->index_count / 3u;
    uint32_t t;
    uint32_t first = UINT32_MAX;
    uint32_t count = 0;
    uint32_t left;
    uint32_t right;
    uint32_t seen;
    int closed = 0;
    for (t = 0; t < ntri; t++) {
        if (!tri_contains(mesh->indices, t, v)) { continue; }
        if (first == UINT32_MAX) { first = t; }
        count++;
    }
    if (count <= 1u) { return 1; }
    if (!spoke_pair(mesh->indices, first, v, &left, &right)) { return 0; }
    seen = 1u + walk_fan(mesh->indices, ntri, first, v, right, count, &closed);
    if (closed) { return seen == count; }
    seen += walk_fan(mesh->indices, ntri, first, v, left, count, &closed);
    return seen == count;
}

static int edges_at_most_two(const zmesh_buf* mesh) {
    uint32_t ntri = mesh->index_count / 3u;
    uint32_t t;
    for (t = 0; t < ntri; t++) {
        uint32_t a = mesh->indices[t * 3u];
        uint32_t b = mesh->indices[t * 3u + 1u];
        uint32_t c = mesh->indices[t * 3u + 2u];
        if (a == b || b == c || a == c) { return 0; }
        if (edge_uses(mesh->indices, ntri, a, b) > 2) { return 0; }
        if (edge_uses(mesh->indices, ntri, b, c) > 2) { return 0; }
        if (edge_uses(mesh->indices, ntri, c, a) > 2) { return 0; }
    }
    return 1;
}

static int mesh_already_manifold(const zmesh_buf* mesh) {
    uint32_t v;
    if (!edges_at_most_two(mesh)) { return 0; }
    for (v = 0; v < mesh->vert_count; v++) {
        if (!star_one_fan(mesh, v)) { return 0; }
    }
    return 1;
}

static void keep_tris(zmesh_buf* mesh, uint32_t target) {
    uint32_t ntri = mesh->index_count / 3u;
    uint32_t t;
    uint32_t kept = 0;
    for (t = 0; t < ntri; t++) {
        uint32_t a;
        uint32_t b;
        uint32_t c;
        if (kept >= target) { break; }
        if (!admit_tri(mesh, kept, t)) { continue; }
        a = mesh->indices[t * 3u];
        b = mesh->indices[t * 3u + 1u];
        c = mesh->indices[t * 3u + 2u];
        mesh->indices[kept * 3u] = a;
        mesh->indices[kept * 3u + 1u] = b;
        mesh->indices[kept * 3u + 2u] = c;
        kept++;
    }
    mesh->index_count = kept * 3u;
}

static float mesh_extent(const zmesh_buf* mesh) {
    zmesh_bounds box;
    float ex;
    float ey;
    float ez;
    float m;
    if (zmesh_compute_bounds(mesh, &box) != 0) { return 1.0f; }
    ex = box.aabb_max[0] - box.aabb_min[0];
    ey = box.aabb_max[1] - box.aabb_min[1];
    ez = box.aabb_max[2] - box.aabb_min[2];
    m = ex;
    if (ey > m) { m = ey; }
    if (ez > m) { m = ez; }
    if (!(m > 1.0e-8f)) { m = 1.0e-8f; }
    return m;
}

static void compact_used(zmesh_buf* mesh) {
    uint32_t i;
    uint32_t k;
    uint32_t dense = 0;
    for (i = 0; i < mesh->vert_count; i++) { put_u32(&mesh->verts[i].tan[0], 0); }
    for (k = 0; k < mesh->index_count; k++) { put_u32(&mesh->verts[mesh->indices[k]].tan[0], 1); }
    for (i = 0; i < mesh->vert_count; i++) {
        if (get_u32(&mesh->verts[i].tan[0]) == 1u) {
            put_u32(&mesh->verts[i].tan[1], dense);
            dense++;
        }
    }
    for (k = 0; k < mesh->index_count; k++) {
        uint32_t ix = mesh->indices[k];
        mesh->indices[k] = get_u32(&mesh->verts[ix].tan[1]);
    }
    dense = 0;
    for (i = 0; i < mesh->vert_count; i++) {
        if (get_u32(&mesh->verts[i].tan[0]) == 1u) {
            zmesh_vertex tmp = mesh->verts[i];
            tmp.tan[0] = 0.0f;
            tmp.tan[1] = 0.0f;
            tmp.tan[2] = 0.0f;
            tmp.tan[3] = 0.0f;
            mesh->verts[dense] = tmp;
            dense++;
        }
    }
    mesh->vert_count = dense;
}

int zmesh_simplify_lod(zmesh_buf* mesh, float triangle_ratio) {
    uint32_t tris;
    uint32_t target;
    float cells;
    float eps;
    if (!finite_pos(triangle_ratio) || !(triangle_ratio > 0.0f)) { return -1; }
    if (triangle_ratio > 1.0f || !index_ok(mesh)) { return -1; }
    tris = mesh->index_count / 3u;
    if (tris == 0u) { return 0; }
    target = tris;
    if (triangle_ratio < 1.0f) {
        target = (uint32_t)((double)tris * (double)triangle_ratio);
        if (target < 1u) { target = 1u; }
        cells = sqrtf((float)target);
        if (cells < 1.0f) { cells = 1.0f; }
        eps = mesh_extent(mesh) / cells;
        if (eps < 1.0e-6f) { eps = 1.0e-6f; }
        if (zmesh_weld_vertices(mesh, eps) != 0) { return -1; }
    }
    /* A whole manifold at ratio 1 stays intact. Greedy admission would
     * drop a later quad triangle before its neighbor joins the fan. */
    if (triangle_ratio < 1.0f || !mesh_already_manifold(mesh)) { keep_tris(mesh, target); }
    compact_used(mesh);
    return 0;
}

uint32_t zmesh_triangle_count(const zmesh_buf* mesh) {
    if (mesh == NULL) { return 0; }
    return mesh->index_count / 3u;
}

static void digest_bytes(uint64_t* hash, const void* data, size_t n) {
    const unsigned char* bytes = data;
    size_t i;
    for (i = 0; i < n; i++) {
        *hash ^= bytes[i];
        *hash *= 0x100000001b3ull;
    }
}

static void digest_vert(uint64_t* hash, const zmesh_vertex* v) {
    digest_bytes(hash, v->pos, sizeof v->pos);
    digest_bytes(hash, v->nrm, sizeof v->nrm);
    digest_bytes(hash, v->uv, sizeof v->uv);
    digest_bytes(hash, v->tan, sizeof v->tan);
}

uint64_t zmesh_digest(const zmesh_buf* mesh) {
    uint64_t hash = 14695981039346656037ull;
    uint32_t i;
    if (mesh == NULL || mesh->verts == NULL) { return hash; }
    for (i = 0; i < mesh->vert_count && i < mesh->vert_cap; i++) { digest_vert(&hash, &mesh->verts[i]); }
    if (mesh->indices != NULL) {
        uint32_t n = mesh->index_count;
        if (n > mesh->index_cap) { n = mesh->index_cap; }
        digest_bytes(&hash, mesh->indices, (size_t)n * sizeof(uint32_t));
    }
    return hash;
}
