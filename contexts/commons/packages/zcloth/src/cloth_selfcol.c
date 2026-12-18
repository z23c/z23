/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Particle-particle thickness contacts found through a counting-sort hash. */
#include "zcloth_internal.h"

typedef struct { int32_t x, y, z; } Cell;

static int32_t axis_cell(float x, float size)
{
    double q = floor((double)x/size);
    return (int32_t)fmin(1e9, fmax(-1e9, q));
}

static Cell cell_of(Vec p, float size)
{
    return (Cell){axis_cell(p.x, size), axis_cell(p.y, size), axis_cell(p.z, size)};
}

static uint32_t bucket(Cell k, uint32_t table)
{
    uint32_t h = (uint32_t)k.x*73856093u ^ (uint32_t)k.y*19349663u ^
        (uint32_t)k.z*83492791u;
    return h % table;
}

static void build(const Cloth *c, const struct zcl_selfcol *s)
{
    uint32_t *start = s->cell_start;
    for (uint32_t i = 0; i <= s->table_size; ++i)
        start[i] = 0;
    for (uint32_t i = 0; i < c->vert_count; ++i)
        ++start[bucket(cell_of(c->pos[i], s->min_thickness), s->table_size)];
    for (uint32_t i = 1; i <= s->table_size; ++i)
        start[i] += start[i-1];
    for (uint32_t i = c->vert_count; i--;)
        s->entries[--start[bucket(cell_of(c->pos[i], s->min_thickness),
                                  s->table_size)]] = i;
}

/* Inelastic along the normal, frictional across it. Writes the two new
 * velocities to out without touching the cloth. */
static void damp(const Cloth *c, uint32_t i, uint32_t j, D3 n, double friction,
                 D3 out[2])
{
    double wi = c->inv_mass[i], wj = c->inv_mass[j];
    D3 rel = sub(wide(c->vel[j]), wide(c->vel[i]));
    double vn = dot(rel, n);
    D3 change = scale(sub(rel, scale(n, vn)), -friction);
    if (vn < 0)
        change = sub(change, scale(n, vn));
    out[0] = sub(wide(c->vel[i]), scale(change, wi/(wi+wj)));
    out[1] = add(wide(c->vel[j]), scale(change, wj/(wi+wj)));
}

/* A contact commits both velocities and both positions, or nothing. */
static bool separate(Cloth *c, const struct zcl_selfcol *s, uint32_t i, uint32_t j,
                     uint32_t *contacts)
{
    double wi = c->inv_mass[i], wj = c->inv_mass[j], t = s->min_thickness;
    D3 d = sub(wide(c->pos[j]), wide(c->pos[i]));
    double l = length(d);
    if (l >= t || wi+wj == 0 ||
        (s->rest_pos && length(sub(wide(s->rest_pos[j]), wide(s->rest_pos[i]))) < t))
        return true;
    D3 n = l ? scale(d, 1/l) : (D3){0,1,0};
    double push = (t-l)/(wi+wj);
    D3 vel[2];
    damp(c, i, j, n, s->friction, vel);
    D3 at_i = sub(wide(c->pos[i]), scale(n, push*wi));
    D3 at_j = add(wide(c->pos[j]), scale(n, push*wj));
    if (!representable(vel[0]) || !representable(vel[1]) ||
        !representable(at_i) || !representable(at_j))
        return false;
    (void)store(&c->vel[i], vel[0]); /* all four were checked above */
    (void)store(&c->vel[j], vel[1]);
    (void)store(&c->pos[i], at_i);
    (void)store(&c->pos[j], at_j);
    if (contacts)
        ++*contacts;
    return true;
}

/* Hash collisions share buckets, so only members of the asked cell count. */
static bool visit(Cloth *c, const struct zcl_selfcol *s, uint32_t i, Cell k,
                  uint32_t *contacts)
{
    uint32_t h = bucket(k, s->table_size);
    for (uint32_t e = s->cell_start[h]; e < s->cell_start[h+1]; ++e) {
        uint32_t j = s->entries[e];
        if (j <= i)
            continue;
        Cell at = cell_of(c->pos[j], s->min_thickness);
        if (at.x == k.x && at.y == k.y && at.z == k.z &&
            !separate(c, s, i, j, contacts))
            return false;
    }
    return true;
}

bool zcl__selfcol_pass(Cloth *c, const struct zcl_selfcol *s, uint32_t *contacts)
{
    for (uint32_t pass = 0; pass < s->iterations; ++pass) {
        build(c, s);
        for (uint32_t i = 0; i < c->vert_count; ++i) {
            Cell home = cell_of(c->pos[i], s->min_thickness);
            for (int n = 0; n < 27; ++n) {
                Cell k = {home.x + n%3 - 1, home.y + n/3%3 - 1, home.z + n/9 - 1};
                if (!visit(c, s, i, k, contacts))
                    return false;
            }
        }
    }
    return true;
}

bool zcl__selfcol_valid(const Cloth *c, const struct zcl_selfcol *s)
{
    if (!s->cell_start || !s->entries || !s->iterations || !s->table_size ||
        s->table_size == UINT32_MAX ||
        !isfinite(s->min_thickness) || s->min_thickness <= 0 ||
        !nonnegative(s->friction) || s->friction > 1)
        return false;
    for (uint32_t i = 0; s->rest_pos && i < c->vert_count; ++i)
        if (!finite_vec(s->rest_pos[i]))
            return false;
    return true;
}

bool zcl_cloth_self_collide(Cloth *c, const struct zcl_selfcol *s,
                            uint32_t *out_contacts)
{
    if (!s || !zcl__cloth_valid(c) || !zcl__selfcol_valid(c, s))
        return false;
    if (out_contacts)
        *out_contacts = 0;
    return zcl__selfcol_pass(c, s, out_contacts);
}
