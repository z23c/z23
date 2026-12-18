/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Brute-force ray oracle, included once by test_zportal.c: rays walk the
 * room boxes and doors without using the library projection.
 */
static uint32_t rng_state = 12345u;

static float unit_rand(void)
{
    rng_state = rng_state * 1664525u + 1013904223u;
    return (float)(rng_state >> 8) / 16777216.0f;
}

/* Exit parameter of the ray from a box along one axis. */
static float slab_exit(float o, float d, float lo, float hi)
{
    if (fabsf(d) < 1e-9f)
        return INFINITY;
    return ((d > 0 ? hi : lo) - o) / d;
}

/* Door (if any) of `room` that contains the ray's exit point. */
static int exit_door(const world *w, uint32_t room, zprt_vec3 hit)
{
    for (uint32_t i = 0; i < w->g.portal_count; i++) {
        const zprt_portal_desc *d = &w->portals[i].desc;
        const zprt_aabb *b = &w->portals[i].bounds;
        if (!d->open || (d->cell_a != room && d->cell_b != room))
            continue;
        if (hit.x >= b->min.x - 1e-5f && hit.x <= b->max.x + 1e-5f &&
            hit.y >= b->min.y && hit.y <= b->max.y &&
            hit.z >= b->min.z - 1e-5f && hit.z <= b->max.z + 1e-5f)
            return (int)i;
    }
    return -1;
}

/* Returns rooms reached; counts those missing from the library's answer. */
static int trace(const world *w, const pose *p, uint32_t room, float u,
                 float v, int *missed)
{
    zprt_vec3 o = p->cam.eye, f = p->fwd, r = p->right, q = p->up;
    float a = u * p->tan_x, b = v * p->tan_y;
    zprt_vec3 d = {f.x + a * r.x + b * q.x, f.y + a * r.y + b * q.y,
                   f.z + a * r.z + b * q.z};
    int reached = 0;
    for (; reached < 8; reached++) {
        const zprt_aabb *box = &w->cells[room].bounds;
        float t = fminf(slab_exit(o.x, d.x, box->min.x, box->max.x),
                        slab_exit(o.z, d.z, box->min.z, box->max.z));
        t = fminf(t, slab_exit(o.y, d.y, box->min.y, box->max.y));
        zprt_vec3 hit = {o.x + t * d.x, o.y + t * d.y, o.z + t * d.z};
        int id = exit_door(w, room, hit);
        if (id < 0)
            break;
        const zprt_portal_desc *pd = &w->portals[id].desc;
        room = pd->cell_a == room ? pd->cell_b : pd->cell_a;
        const zprt_room_vis *rv = &w->vis[room];
        if (!rv->visible || u < rv->rect.min_x || u > rv->rect.max_x ||
            v < rv->rect.min_y || v > rv->rect.max_y)
            (*missed)++;
    }
    return reached;
}

/* door_z: distance from the origin of the door on the x == 0 wall. */
static void test_oracle(void (*build)(world *), float door_z)
{
    world w;
    build(&w);
    int missed = 0, crossings = 0, culled = 0;
    for (int n = 0; n < 200; n++) {
        for (uint32_t i = 0; i < 4; i++)
            zprt_set_portal_open(&w.g, i, unit_rand() < 0.85f);
        float x = 0.2f + 7.6f * unit_rand(), z = 0.2f + 7.6f * unit_rand();
        if (n % 4 == 0) /* hug the doorway */
            x = 0.002f * unit_rand(), z = door_z - 0.9f + 1.8f * unit_rand();
        float ey = 0.3f + 3.0f * unit_rand();
        float yaw = 6.2832f * unit_rand();
        float pitch = unit_rand() - 0.5f;
        pose p = make_pose(-x, ey, -z, yaw, pitch);
        check(walk(&w, &p, 0, 32) == ZPRT_OK, "oracle walk");
        culled += w.res.visible_count < 4;
        for (int i = 0; i < 41 * 31; i++)
            crossings += trace(&w, &p, 0, -0.999f + 0.04995f * (float)(i % 41),
                               -0.999f + 0.0666f * (float)(i / 41), &missed);
    }
    check(missed == 0, "zero false culls");
    check(crossings > 5000 && culled > 50, "oracle is not vacuous");
    printf("oracle: %d crossings, %d false culls, %d poses culled\n",
           crossings, missed, culled);
}
