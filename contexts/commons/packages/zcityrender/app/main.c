/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcityrender/zcityrender.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static struct zcity_road_node app_nodes[64];
static struct zcity_road_edge app_edges[128];
static struct zcity_block app_blocks[16];
static struct zcity_building app_buildings[256];
static struct zcity_room app_rooms[4096];
static struct zcity_lane app_lanes[256];
static struct zcity_lot app_lots[256];

static zrm_vertex app_rm_verts[4096];
static zrm_triangle app_rm_tris[4096];
static zrm_bounds app_rm_bounds[512];
static zrm_lane app_rm_lanes[32];
static zrm_waypoint app_rm_way[512];
static znvm_polygon app_rm_nav[512];
static zrm_span app_rm_spans[64];
static zrm_portal app_rm_portals[16];
static zs_node app_rm_arc[256];
static zrm_segment_work app_rm_work[8];

static struct zcrn_lamp_anchor app_lamps[64];
static struct zcrn_cell_state app_cells[ZCRN_MAX_CELLS];
static struct zcrn_gpu_vertex app_city_verts[65536];
static uint32_t app_city_indices[131072];
static struct zcrn_gpu_vertex app_truck_verts[4096];
static uint32_t app_truck_indices[8192];

static void setup_ws(struct zcrn_city_workspace *ws)
{
    memset(ws, 0, sizeof(*ws));
    ws->layout.plan.nodes = app_nodes;       ws->layout.plan.node_cap = 64;
    ws->layout.plan.edges = app_edges;       ws->layout.plan.edge_cap = 128;
    ws->layout.plan.blocks = app_blocks;     ws->layout.plan.block_cap = 16;
    ws->layout.plan.buildings = app_buildings; ws->layout.plan.building_cap = 256;
    ws->layout.plan.rooms = app_rooms;       ws->layout.plan.room_cap = 4096;
    ws->layout.lanes = app_lanes;            ws->layout.lane_cap = 256;
    ws->layout.lots = app_lots;              ws->layout.lot_cap = 256;
    ws->road_mesh.vertices = app_rm_verts;   ws->road_mesh.vertex_cap = 4096;
    ws->road_mesh.triangles = app_rm_tris;   ws->road_mesh.triangle_cap = 4096;
    ws->road_mesh.bounds = app_rm_bounds;    ws->road_mesh.bounds_cap = 512;
    ws->road_mesh.lanes = app_rm_lanes;      ws->road_mesh.lane_cap = 32;
    ws->road_mesh.waypoints = app_rm_way;    ws->road_mesh.waypoint_cap = 512;
    ws->road_mesh.nav = app_rm_nav;          ws->road_mesh.nav_cap = 512;
    ws->road_mesh.spans = app_rm_spans;      ws->road_mesh.span_cap = 64;
    ws->road_mesh.portals = app_rm_portals;  ws->road_mesh.portal_cap = 16;
    ws->road_mesh.arc = app_rm_arc;          ws->road_mesh.arc_cap = 256;
    ws->road_mesh.work = app_rm_work;        ws->road_mesh.work_cap = 8;
    ws->lamps = app_lamps;                   ws->lamp_cap = 64;
    ws->cells = app_cells;                   ws->cell_cap = ZCRN_MAX_CELLS;
}

int main(void)
{
    struct zcrn_city_cfg cfg;
    zcrn_default_city_cfg(&cfg);
    struct zcrn_city_workspace ws;
    setup_ws(&ws);

    struct zcrn_mesh_buf city_mesh = {
        .vertices = app_city_verts, .vertex_cap = 65536,
        .indices = app_city_indices, .index_cap = 131072
    };
    if (zcrn_bake_city(&cfg, &ws, &city_mesh) != ZCONTRACT_OK) {
        fprintf(stderr, "zcityrender: city bake failed\n");
        return 1;
    }

    struct zcrn_truck_controls ctrl;
    zcrn_default_truck_controls(&ctrl);
    ctrl.root_pos[0] = 54.0f;
    ctrl.root_pos[2] = 40.0f;
    ctrl.steer_rad = 0.22f;
    ctrl.plow_lift_m = 0.25f;
    ctrl.plow_yaw_rad = 0.40f;
    ctrl.beacon_l_rad = 1.1f;
    ctrl.beacon_r_rad = 4.24f;
    ctrl.wiper_rad = 0.35f;

    struct zcrn_truck_rig rig;
    if (zcrn_truck_eval(&ctrl, &rig) != ZCONTRACT_OK) {
        fprintf(stderr, "zcityrender: truck eval failed\n");
        return 1;
    }

    struct zcrn_mesh_buf truck_mesh = {
        .vertices = app_truck_verts, .vertex_cap = 4096,
        .indices = app_truck_indices, .index_cap = 8192
    };
    zcrn_mesh_reset(&truck_mesh);
    if (zcrn_bake_truck(&rig, &ctrl, &truck_mesh) != ZCONTRACT_OK) {
        fprintf(stderr, "zcityrender: truck bake failed\n");
        return 1;
    }

    uint64_t city_dig = zcrn_mesh_digest(&city_mesh);
    uint64_t truck_dig = zcrn_mesh_digest(&truck_mesh);
    if (city_dig != UINT64_C(0xae959dc9212f65b3) ||
        truck_dig != UINT64_C(0xfe37d0856e56c6a6)) {
        fprintf(stderr, "zcityrender: golden digest drift\n");
        return 1;
    }
    printf("zcityrender cells=%u lamps=%u city_v=%u city_i=%u truck_nodes=%d "
           "city_digest=0x%016" PRIx64 " truck_digest=0x%016" PRIx64 "\n",
           ws.cell_count, ws.lamp_count, city_mesh.vertex_count,
           city_mesh.index_count, ZCRN_TRUCK_NODE_COUNT, city_dig, truck_dig);
    return 0;
}
