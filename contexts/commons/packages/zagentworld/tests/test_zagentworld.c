/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zagentworld/zagentworld.h"

#include <inttypes.h>
#include <stdio.h>

static int expect_world(const zaw_demo_report *r)
{
    if (r->created != ZAW_DEMO_CREATED)
        return 0;
    if (r->modified != ZAW_DEMO_MODIFIED)
        return 0;
    if (r->deleted != 0)
        return 0;
    if (r->terrain_cells != ZAW_DEMO_CELLS)
        return 0;
    if (r->entities != ZAW_DEMO_ENTITIES)
        return 0;
    if (r->query_buildings != ZAW_DEMO_BUILDINGS)
        return 0;
    if (r->scene_nodes != ZAW_DEMO_ENTITIES)
        return 0;
    return r->pre_entities == 0;
}

static int expect_undo(const zaw_demo_report *r)
{
    if (r->digest_undo != r->digest_before)
        return 0;
    if (r->digest_after == r->digest_before)
        return 0;
    if (r->entities_undo != 0 || r->scene_nodes_undo != 0)
        return 0;
    if (r->undo_sun_milli != ZAW_DEMO_SUN_UNDO)
        return 0;
    if (r->committed_sun_milli != ZAW_DEMO_SUN_COMMIT)
        return 0;
    if (r->committed_height_milli != ZAW_DEMO_HEIGHT_COMMIT)
        return 0;
    return r->undo_height_milli == 0;
}

static int expect_motion(const zaw_demo_report *r)
{
    if (r->visible_before <= r->visible_after)
        return 0;
    if (r->delta_entities >= 0)
        return 0;
    if (r->pose_sum == 0)
        return 0;
    if (r->match_milli >= 1000)
        return 0;
    if (r->checksum_before == r->checksum_after)
        return 0;
    return r->sim_changed && r->terrain_dirty && r->weather_dirty;
}

static int expect_gate(const zaw_demo_report *r)
{
    if (!r->denied_ok || !r->dry_ok)
        return 0;
    if (!r->names_ok || !r->json_ok)
        return 0;
    return r->opcode_undo_ok;
}

int main(void)
{
    zaw_demo_report report;
    uint64_t digest;
    if (zaw_run_neighborhood(&report) != ZAW_OK)
        return 1;
    if (!expect_world(&report) || !expect_undo(&report))
        return 2;
    if (!expect_motion(&report) || !expect_gate(&report))
        return 3;
    if (!zaw_demo_accept(&report))
        return 4;
    digest = zaw_demo_digest(&report);
    if (printf("%016" PRIx64 "\n", digest) < 0)
        return 5;
    if (digest != UINT64_C(0x0c7e04d53f49467a))
        return 6;
    if (!zaw_self_check())
        return 7;
    return 0;
}
