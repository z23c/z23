/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcloth_internal.h"

static bool grid_size(uint64_t x, uint64_t y, uint32_t cap)
{
    if (x < 2 || y < 2 || x*y > UINT32_MAX || !fits(x*y, sizeof(Vec)))
        return false;
    uint64_t count = (x-1)*y + x*(y-1) + 2*(x-1)*(y-1) + (x-2)*y + x*(y-2);
    return count <= cap && fits(count, sizeof(struct zcl_dist_constraint));
}

static void link_pair(Cloth *c, uint32_t a, uint32_t b, float rest, float compliance)
{
    c->constraints[c->constraint_count++] =
        (struct zcl_dist_constraint){.a=a, .b=b, .rest_len=rest, .compliance=compliance};
}

static void grid_links(Cloth *c, uint32_t x, uint32_t y, uint32_t cols,
                       uint32_t rows, float s, float stretch, float bend)
{
    uint32_t i = y*cols+x;
    if (x+1 < cols)
        link_pair(c, i, i+1, s, stretch);
    if (y+1 < rows)
        link_pair(c, i, i+cols, s, stretch);
    if (x+1 < cols && y+1 < rows) {
        float diagonal = (float)(sqrt(2.0)*s);
        link_pair(c, i, i+cols+1, diagonal, stretch);
        link_pair(c, i+1, i+cols, diagonal, stretch);
    }
    if (x+2 < cols)
        link_pair(c, i, i+2, 2*s, bend);
    if (y+2 < rows)
        link_pair(c, i, i+2*cols, 2*s, bend);
}

static bool material(float mass, float stretch, float bend)
{
    return nonnegative(stretch) && nonnegative(bend) && isfinite(mass) &&
        mass > 0 && 1.0/mass <= FLT_MAX;
}

bool zcl_cloth_init_grid(Cloth *c, uint32_t cols, uint32_t rows, float s,
    float mass, float stretch, float bend, Vec *pos, Vec *prev, Vec *vel,
    float *weights, struct zcl_dist_constraint *links, uint32_t cap)
{
    if (!c || !links || !grid_size(cols, rows, cap) || !material(mass, stretch, bend) ||
        !isfinite(s) || s <= 0 || s*fmax(2, fmax(cols-1, rows-1)) > FLT_MAX)
        return false;
    Cloth grid = {.pos=pos, .prev_pos=prev, .vel=vel, .inv_mass=weights,
        .vert_count=cols*rows, .constraints=links, .gravity={0,-9.81f,0}, .damping=0.002f};
    if (!buffers(&grid))
        return false;
    *c = grid;
    for (uint32_t y = 0; y < rows; ++y) {
        for (uint32_t x = 0; x < cols; ++x) {
            uint32_t i = y*cols+x;
            pos[i] = prev[i] = (Vec){(float)(x*(double)s), (float)(-(double)y*s), 0};
            vel[i] = (Vec){0};
            weights[i] = (float)(1.0/mass);
            grid_links(c, x, y, cols, rows, s, stretch, bend);
        }
    }
    return true;
}

bool zcl_cloth_pin(Cloth *c, uint32_t i, bool pin, float weight)
{
    if (!buffers(c) || i >= c->vert_count || !finite_vec(c->pos[i]) ||
        !nonnegative(weight) || (!pin && weight == 0))
        return false;
    c->inv_mass[i] = pin ? 0 : weight;
    c->prev_pos[i] = c->pos[i];
    c->vel[i] = (Vec){0};
    return true;
}

bool zcl_cloth_compute_bounds(const Cloth *c, Vec *lo, Vec *hi)
{
    if (!c || !c->pos || !c->vert_count || !fits(c->vert_count, sizeof(Vec)) ||
        !lo || !hi || lo == hi)
        return false;
    Vec a = c->pos[0], b = a;
    for (uint32_t i = 0; i < c->vert_count; ++i) {
        Vec v = c->pos[i];
        if (!finite_vec(v))
            return false;
        a = (Vec){fminf(a.x,v.x), fminf(a.y,v.y), fminf(a.z,v.z)};
        b = (Vec){fmaxf(b.x,v.x), fmaxf(b.y,v.y), fmaxf(b.z,v.z)};
    }
    *lo = a;
    *hi = b;
    return true;
}
