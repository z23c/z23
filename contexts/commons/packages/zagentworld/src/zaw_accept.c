/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zagentworld/zagentworld.h"
#include "zcontract/zcontract.h"

static int accept_flags(const zaw_demo_report *r)
{
    if (!r->names_ok || !r->denied_ok || !r->dry_ok)
        return 0;
    return r->json_ok && r->opcode_undo_ok;
}

static int accept_counts(const zaw_demo_report *r)
{
    if (r->created != ZAW_DEMO_CREATED || r->modified != ZAW_DEMO_MODIFIED || r->deleted != 0)
        return 0;
    if (!r->terrain_dirty || !r->weather_dirty || r->terrain_cells != ZAW_DEMO_CELLS)
        return 0;
    if (r->entities != ZAW_DEMO_ENTITIES || r->query_buildings != ZAW_DEMO_BUILDINGS)
        return 0;
    if (r->scene_nodes != ZAW_DEMO_ENTITIES || r->pre_entities != 0)
        return 0;
    return accept_flags(r);
}

static int accept_motion(const zaw_demo_report *r)
{
    if (r->visible_before <= r->visible_after || r->delta_entities >= 0)
        return 0;
    if (r->pose_sum == 0 || r->match_milli >= 1000 || !r->sim_changed)
        return 0;
    if (r->checksum_before == r->checksum_after || r->digest_after == r->digest_before)
        return 0;
    if (r->digest_undo != r->digest_before || r->entities_undo != 0)
        return 0;
    if (r->scene_nodes_undo != 0 || r->undo_sun_milli != ZAW_DEMO_SUN_UNDO)
        return 0;
    if (r->committed_sun_milli != ZAW_DEMO_SUN_COMMIT)
        return 0;
    return r->committed_height_milli == ZAW_DEMO_HEIGHT_COMMIT && r->undo_height_milli == 0;
}

int zaw_demo_accept(const zaw_demo_report *r)
{
    if (!r || !accept_counts(r))
        return 0;
    return accept_motion(r);
}

uint64_t zaw_demo_digest(const zaw_demo_report *r)
{
    struct zcontract_digest digest;
    if (!r)
        return 0;
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, r, sizeof *r);
    return zcontract_digest_finish(&digest);
}
