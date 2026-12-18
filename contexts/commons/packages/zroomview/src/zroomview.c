/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "view_internal.h"

#include <string.h>

typedef struct {
    const zprt_graph *graph;
    const zrv_visibility *vis;
    zprt_room_vis *rooms;
    uint32_t *next, count, depth;
    bool probe;
} room_walk;

static bool in_range(float v, float min, float max)
{
    return v >= min && v <= max;
}

static bool valid_bounds(zprt_aabb b)
{
    return isfinite(b.min.x) && isfinite(b.min.y) && isfinite(b.min.z) &&
           isfinite(b.max.x) && isfinite(b.max.y) && isfinite(b.max.z) &&
           b.min.x <= b.max.x && b.min.y <= b.max.y && b.min.z <= b.max.z;
}

static bool valid_graph(const zprt_graph *g, const zrv_workspace *w)
{
    if (!g || !g->cells || !g->cell_count || g->cell_count > ZPRT_MAX_ITEMS ||
        g->cell_count > g->cell_cap || !g->portals || g->portal_count > g->portal_cap)
        return false;
    return w && w->queue && w->queue_capacity / 2 >= g->cell_count &&
           w->portal_depth > 0 && w->portal_depth <= ZPRT_MAX_DEPTH;
}

static bool valid_scene(const zrv_scene *s, const zrv_workspace *w)
{
    if (!s || !valid_graph(s->graph, w) ||
        (s->object_count && !s->objects) || (s->reflector_count && !s->reflectors))
        return false;
    for (uint32_t i = 0; i < s->object_count; ++i)
        if (s->objects[i].room >= s->graph->cell_count || !valid_bounds(s->objects[i].bounds))
            return false;
    return true;
}

static bool valid_reflectors(const zrv_scene *s)
{
    for (uint32_t i = 0; i < s->reflector_count; ++i) {
        const zrv_reflector *r = &s->reflectors[i];
        zprt_portal quad;
        if (r->room >= s->graph->cell_count || !in_range(r->roughness, 0, 1) ||
            !in_range(r->planar_max_roughness, 0, 1) || !zrv_reflector_portal(r, &quad))
            return false;
    }
    return true;
}

static bool rigid_view(const float m[16], zprt_vec3 eye)
{
    if (m[3] != 0 || m[7] != 0 || m[11] != 0 || m[15] != 1)
        return false;
    zref_vec p = {eye.x, eye.y, eye.z};
    for (unsigned i = 0; i < 3; ++i) {
        zref_vec row = {m[i], m[i + 4], m[i + 8]};
        double tolerance = 1e-5 * (1 + fabs(m[i + 12]));
        if (!(fabs(zrv_dot(row, p) + m[i + 12]) <= tolerance))
            return false;
        for (unsigned j = 0; j <= i; ++j) {
            zref_vec other = {m[j], m[j + 4], m[j + 8]};
            if (!(fabs(zrv_dot(row, other) - (i == j)) <= 1e-5))
                return false;
        }
    }
    return true;
}

static bool perspective(const float *p)
{
    double area = (double)p[0] * p[5] - (double)p[1] * p[4];
    return isfinite(area) && area != 0 && p[3] == 0 && p[7] == 0 && p[11] < 0 &&
           p[12] == 0 && p[13] == 0 && p[14] != 0 && p[15] == 0;
}

static bool valid_camera(const zrv_camera *cam)
{
    const zprt_rect r = cam->viewport;
    return isfinite(cam->near_margin) && cam->near_margin > 0 &&
           in_range(r.min_x, -1, 1) && in_range(r.max_x, -1, 1) &&
           in_range(r.min_y, -1, 1) && in_range(r.max_y, -1, 1) &&
           r.min_x < r.max_x && r.min_y < r.max_y &&
           perspective(cam->matrices.proj) &&
           rigid_view(cam->matrices.view, cam->eye);
}

static bool valid_pass(const zrv_scene *s, const zrv_pass *pass)
{
    return pass->rooms && (!s->object_count || pass->objects);
}

static bool passable(const zprt_portal *p, const zprt_camera *cam, bool from_a)
{
    if (!p->desc.open)
        return false;
    zref_plane plane = {{p->normal.x, p->normal.y, p->normal.z}, -p->offset};
    double side = zrv_side(plane, cam->eye);
    if ((from_a ? side : -side) > cam->near_margin)
        return false;
    if (p->desc.max_view_dist == 0)
        return true;
    zprt_vec3 eye = cam->eye;
    zprt_aabb b = p->bounds;
    double x = fmax(fmax((double)b.min.x - eye.x, (double)eye.x - b.max.x), 0);
    double y = fmax(fmax((double)b.min.y - eye.y, (double)eye.y - b.max.y), 0);
    double z = fmax(fmax((double)b.min.z - eye.z, (double)eye.z - b.max.z), 0);
    double limit = p->desc.max_view_dist;
    return x * x + y * y + z * z <= limit * limit;
}

static bool grow(zprt_room_vis *room, zprt_rect r, uint32_t depth, bool probe)
{
    if (!room->visible) {
        if (!probe)
            *room = (zprt_room_vis){.rect = r, .depth = depth, .visible = true};
        return true;
    }

    zprt_rect *old = &room->rect;
    bool changed = r.min_x < old->min_x || r.min_y < old->min_y ||
                   r.max_x > old->max_x || r.max_y > old->max_y;
    if (!probe && changed)
        *old = (zprt_rect){fminf(old->min_x, r.min_x), fminf(old->min_y, r.min_y),
                          fmaxf(old->max_x, r.max_x), fmaxf(old->max_y, r.max_y)};
    return changed;
}

static bool expand(room_walk *walk, uint32_t from)
{
    const zprt_graph *g = walk->graph;
    uint32_t id = g->cells[from].first_portal;
    while (id != UINT32_MAX) {
        const zprt_portal *p = &g->portals[id];
        bool from_a = p->desc.cell_a == from;
        uint32_t to = from_a ? p->desc.cell_b : p->desc.cell_a;
        id = from_a ? p->next_a : p->next_b;
        zprt_rect rect;
        if (!passable(p, &walk->vis->portal, from_a) ||
            !zrv_project(walk->vis, p, &walk->rooms[from].rect, &rect))
            continue;

        zprt_room_vis *room = &walk->rooms[to];
        if (!grow(room, rect, walk->depth, walk->probe))
            continue;
        if (walk->probe)
            return true;
        if (!room->queued) {
            room->queued = true;
            walk->next[walk->count++] = to;
        }
    }
    return false;
}

static void traverse(const zprt_graph *g, const zrv_visibility *vis, uint32_t start,
                     const zrv_workspace *work, zrv_pass *pass)
{
    memset(pass->rooms, 0, g->cell_count * sizeof(*pass->rooms));
    pass->rooms[start] = (zprt_room_vis){.rect = vis->portal.viewport, .visible = true};
    uint32_t *current = work->queue;
    current[0] = start;
    uint32_t count = 1;
    room_walk walk = {.graph = g, .vis = vis, .rooms = pass->rooms,
                      .next = current + g->cell_count};
    for (walk.depth = 1; count && walk.depth <= work->portal_depth; ++walk.depth) {
        walk.count = 0;
        for (uint32_t i = 0; i < count; ++i)
            expand(&walk, current[i]);
        for (uint32_t i = 0; i < walk.count; ++i)
            pass->rooms[walk.next[i]].queued = false;
        uint32_t *previous = current;
        current = walk.next;
        walk.next = previous;
        count = walk.count;
    }
    pass->portal_limit_hit = false;
    walk.probe = true;
    for (uint32_t i = 0; i < count; ++i)
        if (expand(&walk, current[i])) {
            pass->portal_limit_hit = true;
            break;
        }
}

static bool visibility(const zrv_scene *s, const zrv_camera *cam, uint32_t start,
                       const zrv_workspace *work, zrv_pass *pass, zrv_visibility *vis)
{
    if (!zrv_prepare(pass, cam, vis))
        return false;

    traverse(s->graph, vis, start, work, pass);
    for (uint32_t i = 0; i < s->object_count; ++i) {
        const zrv_object *obj = &s->objects[i];
        const zprt_room_vis *room = &pass->rooms[obj->room];
        pass->objects[i] = room->visible && zrv_box_visible(vis, &room->rect, obj->bounds);
    }
    return true;
}

static zrv_reflection_tier reflection_tier(const zrv_pass *pass, const zrv_result *out,
                                           const zrv_reflector *r)
{
    if (!zrv_front(r->plane, pass->camera.eye) || pass->depth >= out->reflection_depth ||
        out->pass_count > out->reflection_budget || out->pass_count == out->pass_capacity)
        return ZRV_FALLBACK_PROBE;
    if (r->roughness > r->planar_max_roughness)
        return out->allow_ssr ? ZRV_FALLBACK_SSR : ZRV_FALLBACK_PROBE;
    return ZRV_REFLECTOR_PLANAR;
}

static bool add_child(zrv_pass *child, const zrv_pass *parent, const float *projection,
                      const zrv_reflector *r, zprt_rect rect, uint32_t source)
{
    zrv_camera reflected;
    zrv_visibility vis = {0};
    if (!zrv_reflected(&parent->camera, projection, r->plane, rect, &reflected) ||
        !zrv_prepare(child, &reflected, &vis))
        return false;
    child->depth = parent->depth + 1;
    child->flip_winding = !parent->flip_winding;
    child->source_reflector = source;
    return true;
}

static void choose_children(const zrv_scene *s, zrv_result *out, zrv_pass *pass,
                            const zrv_visibility *vis, const float *projection)
{
    for (uint32_t i = 0; i < s->reflector_count; ++i) {
        const zrv_reflector *r = &s->reflectors[i];
        const zprt_room_vis *room = &pass->rooms[r->room];
        zrv_reflection *choice = &pass->reflectors[i];
        *choice = (zrv_reflection){.pass = UINT32_MAX};
        zprt_portal aperture;
        if (i == pass->source_reflector || !room->visible || !zrv_reflector_portal(r, &aperture) ||
            !zrv_box_visible(vis, &room->rect, aperture.bounds) ||
            !zrv_project(vis, &aperture, &room->rect, &choice->aperture))
            continue;
        choice->tier = reflection_tier(pass, out, r);
        if (choice->tier != ZRV_REFLECTOR_PLANAR)
            continue;

        zrv_pass *child = &out->passes[out->pass_count];
        if (add_child(child, pass, projection, r, choice->aperture, i))
            choice->pass = out->pass_count++;
        else
            choice->tier = ZRV_FALLBACK_PROBE;
    }
}

static bool valid_output(const zrv_scene *s, const zrv_result *out)
{
    if (!out || !out->passes || !out->pass_capacity)
        return false;
    for (uint32_t i = 0; i < out->pass_capacity; ++i)
        if (!valid_pass(s, &out->passes[i]) || (s->reflector_count && !out->passes[i].reflectors))
            return false;
    return true;
}

static bool render_pass(const zrv_scene *s, const zrv_camera *input, const zrv_workspace *work,
                        zrv_result *out, uint32_t index, uint32_t primary_room)
{
    zrv_pass *pass = &out->passes[index];
    const zrv_reflector *source = index ? &s->reflectors[pass->source_reflector] : NULL;
    zrv_visibility vis = {.clip = source ? &source->plane : NULL};
    zrv_camera camera = pass->camera;
    if (!visibility(s, &camera, source ? source->room : primary_room, work, pass, &vis))
        return false;
    for (uint32_t obj = 0; obj < s->object_count; ++obj)
        if (pass->objects[obj])
            zrv_shadow_mark(out->shadow, s->objects[obj].bounds);
    choose_children(s, out, pass, &vis, input->matrices.proj);
    return true;
}

bool zrv_solve_view(const zrv_scene *s, const zrv_camera *cam,
                    const zrv_workspace *work, zrv_result *out)
{
    if (!valid_scene(s, work) || !cam || !valid_camera(cam) ||
        !valid_output(s, out) || !valid_reflectors(s))
        return false;

    uint32_t primary_room;
    if (zprt_locate_cell(s->graph, cam->eye, &primary_room) != ZPRT_OK || !zrv_shadow_begin(out->shadow))
        return false;

    out->pass_count = 1;
    zrv_pass *primary = &out->passes[0];
    primary->camera = *cam;
    primary->depth = 0;
    primary->flip_winding = false;
    primary->source_reflector = UINT32_MAX;
    for (uint32_t i = 0; i < out->pass_count; ++i)
        if (!render_pass(s, cam, work, out, i, primary_room))
            return false;
    return true;
}

static bool crossing(const zprt_portal *p, zprt_vec3 a, zprt_vec3 b, bool forward)
{
    zref_vec n = {p->normal.x, p->normal.y, p->normal.z};
    zref_plane plane = {n, -p->offset};
    double x = zrv_side(plane, a), y = zrv_side(plane, b);
    if (!(forward ? x < 0 && y > 0 : x > 0 && y < 0))
        return false;
    double t = x / (x - y);
    zprt_vec3 mid = {(float)((1 - t) * a.x + t * b.x), (float)((1 - t) * a.y + t * b.y),
                     (float)((1 - t) * a.z + t * b.z)};
    const zprt_vec3 *v = p->desc.verts;
    uint32_t count = p->desc.vert_count;
    bool positive = false, negative = false;
    for (uint32_t i = 0; i < count; ++i) {
        double side = zrv_dot(n, zrv_cross_edges(v[i], v[(i + 1) % count], mid));
        positive |= side > 0;
        negative |= side < 0;
    }
    return positive != negative;
}

static bool check_pair(const zrv_scene *s, const zrv_camera pair[2], const zrv_workspace *work,
                       zrv_pass buffers[2], const uint32_t cells[2])
{
    for (unsigned i = 0; i < 2; ++i) {
        uint32_t cell;
        zrv_visibility vis = {0};
        if (!valid_pass(s, &buffers[i]) || !valid_camera(&pair[i]) ||
            zprt_locate_cell(s->graph, pair[i].eye, &cell) != ZPRT_OK || cell != cells[i] ||
            !visibility(s, &pair[i], cell, work, &buffers[i], &vis) || buffers[i].portal_limit_hit)
            return false;
    }
    return true;
}

bool zrv_check_doorway_continuity(const zrv_scene *s, uint32_t portal,
                                const zrv_camera samples[2][2], const zrv_workspace *work,
                                zrv_pass buffers[2], zrv_continuity *out)
{
    if (!valid_scene(s, work) || !samples || !buffers || !out || portal >= s->graph->portal_count)
        return false;
    const zprt_portal *p = &s->graph->portals[portal];
    if (!p->desc.open)
        return false;

    zrv_continuity result = {.continuous = true};
    for (unsigned dir = 0; dir < 2; ++dir) {
        uint32_t cells[2] = {dir ? p->desc.cell_b : p->desc.cell_a,
                             dir ? p->desc.cell_a : p->desc.cell_b};
        if (!crossing(p, samples[dir][0].eye, samples[dir][1].eye, dir == 0) ||
            !check_pair(s, samples[dir], work, buffers, cells))
            return false;
        for (uint32_t i = 0; i < s->graph->cell_count; ++i)
            result.room_changes[dir] += buffers[0].rooms[i].visible != buffers[1].rooms[i].visible;
        for (uint32_t i = 0; i < s->object_count; ++i)
            result.object_changes[dir] += buffers[0].objects[i] != buffers[1].objects[i];
        result.continuous &= result.room_changes[dir] == 0 && result.object_changes[dir] == 0;
    }
    *out = result;
    return true;
}
