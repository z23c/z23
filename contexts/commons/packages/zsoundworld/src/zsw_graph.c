/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsw_internal.h"

#include <string.h>

static int span_ok(double a, double b)
{
    double d = b - a;
    return a < b && d < 4000.0 && d > 1e-3;
}

static int room_box(const zsw_room_desc *room)
{
    if (!room || !zsw_v3_ok(room->min_pt) || !zsw_v3_ok(room->max_pt)) return 0;
    if (!span_ok(room->min_pt.x, room->max_pt.x)) return 0;
    if (!span_ok(room->min_pt.y, room->max_pt.y)) return 0;
    if (!span_ok(room->min_pt.z, room->max_pt.z)) return 0;
    return 1;
}

static int room_face(const zsw_room_desc *room)
{
    if ((unsigned)room->surface > (unsigned)ZSW_WATER) return 0;
    if (!zsw_num_ok(room->outdoor)) return 0;
    return room->outdoor >= 0.0 && room->outdoor <= 1.0;
}

static zsw_status map_cell(zprt_status st)
{
    if (st == ZPRT_OK) return ZSW_OK;
    if (st == ZPRT_ERR_FULL) return ZSW_ERR_FULL;
    if (st == ZPRT_ERR_NONFINITE) return ZSW_ERR_ARG;
    return ZSW_ERR_RANGE;
}

zsw_status zsw_find_room(zsw_world *w, zsw_v3 p, uint32_t *id)
{
    zprt_vec3 q;
    zprt_status st;
    if (!id || !zsw_v3_ok(p)) return ZSW_ERR_ARG;
    zsw_seat(w);
    q = (zprt_vec3){(float)p.x, (float)p.y, (float)p.z};
    st = zprt_locate_cell(&w->graph, q, id);
    return map_cell(st);
}

zsw_status zsw_add_room(zsw_world *w, const zsw_room_desc *room, uint32_t *id)
{
    zprt_aabb box;
    zprt_status st;
    zsw_status ready = zsw_ready(w);
    if (ready != ZSW_OK) return ready;
    if (!id || !room_box(room) || !room_face(room)) return ZSW_ERR_ARG;
    box.min = (zprt_vec3){(float)room->min_pt.x, (float)room->min_pt.y,
                          (float)room->min_pt.z};
    box.max = (zprt_vec3){(float)room->max_pt.x, (float)room->max_pt.y,
                          (float)room->max_pt.z};
    st = zprt_add_cell(&w->graph, &box, id);
    if (st != ZPRT_OK) return map_cell(st);
    w->rooms[*id] = *room;
    w->room_count = w->graph.cell_count;
    return ZSW_OK;
}

static int gain_band(const double g[ZSW_BANDS])
{
    uint32_t i;
    if (!g) return 0;
    for (i = 0; i < ZSW_BANDS; ++i) {
        if (!zsw_num_ok(g[i]) || g[i] < 0.0 || g[i] > 1.0) return 0;
    }
    return 1;
}

static int door_span(const zsw_portal_desc *door)
{
    if (!zsw_num_ok(door->plane) || !zsw_num_ok(door->aperture)) return 0;
    if (door->axis < 0 || door->axis > 2) return 0;
    if (!(door->u0 < door->u1) || !(door->v0 < door->v1)) return 0;
    if (door->aperture < 0.0 || door->aperture > 1.0) return 0;
    return door->u1 - door->u0 > 1e-3 && door->v1 - door->v0 > 1e-3;
}

static int door_rooms(const zsw_world *w, const zsw_portal_desc *door)
{
    if (door->room_a >= w->room_count || door->room_b >= w->room_count)
        return 0;
    return door->room_a != door->room_b;
}

static void corner(int axis, double plane, double u, double v, zprt_vec3 *out)
{
    if (axis == 0) *out = (zprt_vec3){(float)plane, (float)u, (float)v};
    else if (axis == 1) *out = (zprt_vec3){(float)v, (float)plane, (float)u};
    else *out = (zprt_vec3){(float)u, (float)v, (float)plane};
}

static void fill_door(const zsw_portal_desc *door, zprt_portal_desc *desc)
{
    memset(desc, 0, sizeof *desc);
    desc->vert_count = 4;
    desc->cell_a = door->room_a;
    desc->cell_b = door->room_b;
    desc->open = door->aperture > 0.0;
    desc->max_view_dist = 0.0f;
    corner(door->axis, door->plane, door->u0, door->v0, &desc->verts[0]);
    corner(door->axis, door->plane, door->u1, door->v0, &desc->verts[1]);
    corner(door->axis, door->plane, door->u1, door->v1, &desc->verts[2]);
    corner(door->axis, door->plane, door->u0, door->v1, &desc->verts[3]);
}

zsw_status zsw_add_portal(zsw_world *w, const zsw_portal_desc *door, uint32_t *id)
{
    zprt_portal_desc desc;
    zprt_status st;
    zsw_status ready = zsw_ready(w);
    if (ready != ZSW_OK) return ready;
    if (!id || !door || !door_span(door) || !gain_band(door->wall_gain))
        return ZSW_ERR_ARG;
    if (!door_rooms(w, door)) return ZSW_ERR_ID;
    fill_door(door, &desc);
    st = zprt_add_portal(&w->graph, &desc, id);
    if (st == ZPRT_ERR_FULL) return ZSW_ERR_FULL;
    if (st == ZPRT_ERR_INDEX) return ZSW_ERR_ID;
    if (st != ZPRT_OK) return ZSW_ERR_RANGE;
    w->portals[*id] = *door;
    w->portal_count = w->graph.portal_count;
    return ZSW_OK;
}

zsw_status zsw_set_aperture(zsw_world *w, uint32_t id, double aperture)
{
    zsw_status ready = zsw_ready(w);
    if (ready != ZSW_OK) return ready;
    if (!zsw_num_ok(aperture)) return ZSW_ERR_ARG;
    if (aperture < 0.0 || aperture > 1.0) return ZSW_ERR_RANGE;
    if (id >= w->portal_count) return ZSW_ERR_ID;
    w->portals[id].aperture = aperture;
    if (zprt_set_portal_open(&w->graph, id, aperture > 0.0) != ZPRT_OK)
        return ZSW_ERR_STATE;
    return ZSW_OK;
}

static int basis_ok(const zsw_listener *ear)
{
    zspa_ear probe;
    if (!ear || !zsw_v3_ok(ear->pos) || !zsw_v3_ok(ear->vel)) return 0;
    if (!zsw_v3_ok(ear->forward) || !zsw_v3_ok(ear->up)) return 0;
    memset(&probe, 0, sizeof probe);
    probe.pos.x = ear->pos.x;
    probe.pos.y = ear->pos.y;
    probe.pos.z = ear->pos.z;
    probe.vel.x = ear->vel.x;
    probe.vel.y = ear->vel.y;
    probe.vel.z = ear->vel.z;
    probe.forward.x = ear->forward.x;
    probe.forward.y = ear->forward.y;
    probe.forward.z = ear->forward.z;
    probe.up.x = ear->up.x;
    probe.up.y = ear->up.y;
    probe.up.z = ear->up.z;
    return zspa_basis_ok(&probe);
}

zsw_status zsw_set_listener(zsw_world *w, const zsw_listener *ear)
{
    uint32_t room;
    zsw_status st = zsw_ready(w);
    if (st != ZSW_OK) return st;
    if (!basis_ok(ear)) return ZSW_ERR_ARG;
    st = zsw_find_room(w, ear->pos, &room);
    if (st != ZSW_OK) return st;
    w->ear = *ear;
    w->listener_room = (int)room;
    return ZSW_OK;
}

static int motion_ok(const zsw_emitter_desc *em)
{
    if (!zsw_v3_ok(em->pos) || !zsw_v3_ok(em->vel)) return 0;
    if (!zsw_num_ok(em->rpm) || em->rpm < 0.0 || em->rpm > 12000.0) return 0;
    if (!zsw_num_ok(em->throttle) || em->throttle < 0.0 || em->throttle > 1.0)
        return 0;
    if (!zsw_num_ok(em->gain) || em->gain < 0.0 || em->gain > 4.0) return 0;
    return 1;
}

int zsw_emitter_ok(const zsw_emitter_desc *em)
{
    if (!em || (em->active != 0 && em->active != 1)) return 0;
    if ((unsigned)em->kind > (unsigned)ZSW_VOICE) return 0;
    if ((unsigned)em->surface > (unsigned)ZSW_WATER) return 0;
    return motion_ok(em);
}

static void clear_voice(zsw_world *w, uint32_t id)
{
    w->step_at[id] = 0;
    w->step_n[id] = 0;
    w->voice_at[id] = 0;
    w->noise[id] = 0xA5A5u ^ (id * 0x9E3779B9u);
}

zsw_status zsw_add_emitter(zsw_world *w, const zsw_emitter_desc *em, uint32_t *id)
{
    uint32_t room;
    zsw_status st = zsw_ready(w);
    if (st != ZSW_OK) return st;
    if (!id || !zsw_emitter_ok(em)) return ZSW_ERR_ARG;
    if (w->emitter_count >= ZSW_MAX_EMITTERS) return ZSW_ERR_FULL;
    st = zsw_find_room(w, em->pos, &room);
    if (st != ZSW_OK) return st;
    *id = w->emitter_count;
    w->emitters[*id] = *em;
    clear_voice(w, *id);
    w->emitter_count += 1;
    return ZSW_OK;
}

zsw_status zsw_set_emitter(zsw_world *w, uint32_t id, const zsw_emitter_desc *em)
{
    uint32_t room;
    zsw_status st = zsw_ready(w);
    if (st != ZSW_OK) return st;
    if (!zsw_emitter_ok(em)) return ZSW_ERR_ARG;
    if (id >= w->emitter_count) return ZSW_ERR_ID;
    st = zsw_find_room(w, em->pos, &room);
    if (st != ZSW_OK) return st;
    w->emitters[id] = *em;
    return ZSW_OK;
}
