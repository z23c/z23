/* SPDX-License-Identifier: Apache-2.0 */
#include "internal6.h"

static uint32_t root(struct zphys_node *nodes, uint32_t i)
{
    while (nodes[i].parent != i) {
        nodes[i].parent = nodes[nodes[i].parent].parent;
        i = nodes[i].parent;
    }
    return i;
}

static void join(World *w, struct zphys_pair pair)
{
    struct zphys_node *nodes = w->nodes;
    if (fixed(&w->bodies[pair.a]) || fixed(&w->bodies[pair.b]))
        return;
    uint32_t a = root(nodes,pair.a), b = root(nodes,pair.b);
    if (a == b)
        return;
    if (nodes[a].rank < nodes[b].rank)
        nodes[a].parent = b;
    else {
        nodes[b].parent = a;
        nodes[a].rank += nodes[a].rank == nodes[b].rank;
    }
}

static void wake(Body6 *b)
{
    b->sleeping = false;
    b->sleep_timer = 0;
}

void zphys_body6_wake(World *w, uint32_t index)
{
    if (index >= w->count || fixed(&w->bodies[index]))
        return;
    uint32_t id = w->bodies[index].island_id;
    for (size_t i = 0; i < w->count; ++i)
        if (i == index || (id && w->bodies[i].island_id == id))
            wake(&w->bodies[i]);
}

void zp_islands(World *w)
{
    for (size_t i = 0; i < w->count; ++i)
        w->nodes[i] = (struct zphys_node){.parent=(uint32_t)i, .ready=true};
    for (size_t i = 0; i < w->cache.count; ++i)
        join(w,w->cache.current[i].pair);
    for (size_t i = 0; i < w->count; ++i) {
        Body6 *b = &w->bodies[i];
        uint32_t id = root(w->nodes,(uint32_t)i);
        b->island_id = fixed(b) ? 0 : id+1;
        if (!b->sleeping || inner(b->vel,b->vel) || inner(b->omega,b->omega))
            w->nodes[id].awake = true;
    }
    for (size_t i = 0; i < w->count; ++i) {
        Body6 *b = &w->bodies[i];
        if (b->sleeping && b->island_id && w->nodes[b->island_id-1].awake)
            wake(b);
    }
}

static bool quiet(const World *w, const Body6 *b)
{
    double inertia[3][3], angular = 0;
    zp_tensor(b,false,inertia);
    for (int k = 0; k < 3; ++k)
        angular += b->omega[k]*inner(inertia[k],b->omega);
    return inner(b->vel,b->vel) <= 2*b->inv_mass*w->linear_energy &&
           angular <= 2*w->angular_energy;
}

void zp_sleep(World *w, double dt)
{
    if (w->sleep_delay <= 0)
        return;
    for (size_t i = 0; i < w->count; ++i) {
        Body6 *b = &w->bodies[i];
        if (fixed(b) || b->sleeping)
            continue;
        b->sleep_timer = quiet(w,b) ? (float)(b->sleep_timer+dt) : 0;
        if (b->sleep_timer < w->sleep_delay)
            w->nodes[b->island_id-1].ready = false;
    }
    for (size_t i = 0; i < w->count; ++i) {
        Body6 *b = &w->bodies[i];
        if (fixed(b) || !w->nodes[b->island_id-1].ready)
            continue;
        b->sleeping = true;
        for (int k = 0; k < 3; ++k)
            b->vel[k] = b->omega[k] = 0;
    }
}
