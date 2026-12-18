/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "zcityrender/zcityrender.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

/* Caller-owned static storage (zero malloc/free). */
static struct zcity_road_node g_nodes[64];
static struct zcity_road_edge g_edges[128];
static struct zcity_block g_blocks[16];
static struct zcity_building g_buildings[256];
static struct zcity_room g_rooms[4096];
static struct zcity_lane g_lanes[256];
static struct zcity_lot g_lots[256];

static zrm_vertex g_rm_verts[4096];
static zrm_triangle g_rm_tris[4096];
static zrm_bounds g_rm_bounds[512];
static zrm_lane g_rm_lanes[32];
static zrm_waypoint g_rm_way[512];
static znvm_polygon g_rm_nav[512];
static zrm_span g_rm_spans[64];
static zrm_portal g_rm_portals[16];
static zs_node g_rm_arc[256];
static zrm_segment_work g_rm_work[8];

static struct zcrn_lamp_anchor g_lamps[64];
static struct zcrn_cell_state g_cells[ZCRN_MAX_CELLS];
static struct zcrn_gpu_vertex g_city_verts[65536];
static uint32_t g_city_indices[131072];
static struct zcrn_gpu_vertex g_truck_verts[4096];
static uint32_t g_truck_indices[8192];

static void init_workspace(struct zcrn_city_workspace *ws)
{
    memset(ws, 0, sizeof(*ws));
    ws->layout.plan.nodes = g_nodes;
    ws->layout.plan.node_cap = 64;
    ws->layout.plan.edges = g_edges;
    ws->layout.plan.edge_cap = 128;
    ws->layout.plan.blocks = g_blocks;
    ws->layout.plan.block_cap = 16;
    ws->layout.plan.buildings = g_buildings;
    ws->layout.plan.building_cap = 256;
    ws->layout.plan.rooms = g_rooms;
    ws->layout.plan.room_cap = 4096;
    ws->layout.lanes = g_lanes;
    ws->layout.lane_cap = 256;
    ws->layout.lots = g_lots;
    ws->layout.lot_cap = 256;

    ws->road_mesh.vertices = g_rm_verts;
    ws->road_mesh.vertex_cap = 4096;
    ws->road_mesh.triangles = g_rm_tris;
    ws->road_mesh.triangle_cap = 4096;
    ws->road_mesh.bounds = g_rm_bounds;
    ws->road_mesh.bounds_cap = 512;
    ws->road_mesh.lanes = g_rm_lanes;
    ws->road_mesh.lane_cap = 32;
    ws->road_mesh.waypoints = g_rm_way;
    ws->road_mesh.waypoint_cap = 512;
    ws->road_mesh.nav = g_rm_nav;
    ws->road_mesh.nav_cap = 512;
    ws->road_mesh.spans = g_rm_spans;
    ws->road_mesh.span_cap = 64;
    ws->road_mesh.portals = g_rm_portals;
    ws->road_mesh.portal_cap = 16;
    ws->road_mesh.arc = g_rm_arc;
    ws->road_mesh.arc_cap = 256;
    ws->road_mesh.work = g_rm_work;
    ws->road_mesh.work_cap = 8;

    ws->lamps = g_lamps;
    ws->lamp_cap = 64;
    ws->cells = g_cells;
    ws->cell_cap = ZCRN_MAX_CELLS;
}

static void make_ortho_frustum(float cx, float cy, float cz,
                               float half_w, float half_h, float half_d,
                               struct zcrn_frustum *out)
{
    /* Orthographic view_proj centered on (cx, cy, cz) with half-extents. */
    float vp[16] = {0};
    vp[0] = 1.0f / half_w;
    vp[5] = 1.0f / half_h;
    vp[10] = -1.0f / half_d;
    vp[12] = -cx / half_w;
    vp[13] = -cy / half_h;
    vp[14] = cz / half_d;
    vp[15] = 1.0f;
    assert(zcrn_frustum_from_vp(vp, false, out) == ZCONTRACT_OK);
}

static void test_city_bake_and_streaming(void)
{
    struct zcrn_city_cfg cfg;
    zcrn_default_city_cfg(&cfg);
    struct zcrn_city_workspace ws;
    init_workspace(&ws);

    struct zcrn_mesh_buf mesh = {
        .vertices = g_city_verts, .vertex_cap = 65536,
        .indices = g_city_indices, .index_cap = 131072
    };
    assert(zcrn_bake_city(&cfg, &ws, &mesh) == ZCONTRACT_OK);
    assert(ws.cell_count == 4);
    assert(ws.lamp_count == 16);
    assert(ws.road_mesh.triangle_count > 16);
    assert(mesh.vertex_count > 500);
    assert(mesh.index_count > 1000);
    assert(sizeof(struct zcrn_gpu_vertex) == 64);

    /* Verify strict 3-tier LOD reduction per cell: LOD0 > LOD1 > LOD2 > 0. */
    for (uint32_t c = 0; c < ws.cell_count; ++c) {
        assert(ws.cells[c].index_count[ZCRN_LOD0_HIGH] >
               ws.cells[c].index_count[ZCRN_LOD1_MEDIUM]);
        assert(ws.cells[c].index_count[ZCRN_LOD1_MEDIUM] >
               ws.cells[c].index_count[ZCRN_LOD2_LOW]);
        assert(ws.cells[c].index_count[ZCRN_LOD2_LOW] > 0);
    }

    /* Verify cell residency streaming + AABB culling + draw emission. */
    struct zcrn_stream_cfg scfg;
    zcrn_default_stream_cfg(&scfg);
    struct zcrn_frustum fr;
    make_ortho_frustum(60.0f, 20.0f, 60.0f, 100.0f, 80.0f, 200.0f, &fr);
    float cam_near[3] = {24.0f, 6.0f, 24.0f};
    struct zcrn_draw_cmd draws[ZCRN_MAX_CELLS];
    struct zcrn_stream_stats st;

    for (uint64_t frame = 1; frame <= 4; ++frame) {
        assert(zcrn_stream_update(ws.cells, ws.cell_count, &scfg,
                                  cam_near, &fr, frame, draws,
                                  ZCRN_MAX_CELLS, &st) == ZCONTRACT_OK);
    }
    assert(st.resident_cells == 4);
    assert(st.visible_cells == 4);
    assert(st.draw_count == 4);
    assert(st.total_triangles > 200);

    /* Move camera and frustum far outside eviction radius and advance past grace frames. */
    float cam_far[3] = {600.0f, 50.0f, 600.0f};
    struct zcrn_frustum fr_far;
    make_ortho_frustum(600.0f, 50.0f, 600.0f, 80.0f, 60.0f, 120.0f, &fr_far);
    for (uint64_t frame = 5; frame <= 20; ++frame) {
        assert(zcrn_stream_update(ws.cells, ws.cell_count, &scfg,
                                  cam_far, &fr_far, frame, draws,
                                  ZCRN_MAX_CELLS, &st) == ZCONTRACT_OK);
    }
    assert(st.culled_cells == 4);
    assert(st.resident_cells == 0);

    uint64_t digest = zcrn_mesh_digest(&mesh);
    assert(digest == UINT64_C(0xae959dc9212f65b3));
    assert(digest == zcrn_mesh_digest(&mesh));
    printf("zcityrender city golden digest: 0x%016" PRIx64 " (v=%u i=%u)\n",
           digest, mesh.vertex_count, mesh.index_count);
}

static void test_truck_24_nodes_and_bake(void)
{
    static const char *const k_expected_names[ZCRN_TRUCK_NODE_COUNT] = {
        "Chassis", "Cab", "Wheel_FL", "Wheel_FR", "Wheel_ML", "Wheel_MR",
        "Wheel_RL", "Wheel_RR", "Blade_Pivot", "Blade_Lift", "Blade_Angle",
        "Hydraulic_L", "Hydraulic_R", "Salt_Hopper", "Salt_Spreader",
        "Steering_Wheel", "Wiper_L", "Wiper_R", "Beacon_L", "Beacon_R",
        "Headlight_L", "Headlight_R", "Driver_Seat", "Camera_Cabin"
    };
    for (uint32_t i = 0; i < ZCRN_TRUCK_NODE_COUNT; ++i) {
        assert(strcmp(zcrn_truck_node_name(i), k_expected_names[i]) == 0);
    }
    assert(zcrn_truck_node_name(ZCRN_TRUCK_NODE_COUNT) == NULL);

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
    assert(zcrn_truck_eval(&ctrl, &rig) == ZCONTRACT_OK);

    /* Blade_Angle inherits lift from Blade_Lift; Camera_Cabin sits inside Cab. */
    struct zcrn_truck_controls ctrl_low = ctrl;
    ctrl_low.plow_lift_m = 0.0f;
    struct zcrn_truck_rig rig_low;
    assert(zcrn_truck_eval(&ctrl_low, &rig_low) == ZCONTRACT_OK);
    float dy = rig.nodes[ZCRN_NODE_BLADE_ANGLE].world_mat[13] -
               rig_low.nodes[ZCRN_NODE_BLADE_ANGLE].world_mat[13];
    assert(fabsf(dy - 0.25f) < 1e-4f);
    assert(rig.nodes[ZCRN_NODE_CAMERA_CABIN].parent == ZCRN_NODE_CAB);
    assert(rig.nodes[ZCRN_NODE_CAMERA_CABIN].world_mat[13] >
           rig.nodes[ZCRN_NODE_DRIVER_SEAT].world_mat[13]);

    struct zcrn_mesh_buf tmesh = {
        .vertices = g_truck_verts, .vertex_cap = 4096,
        .indices = g_truck_indices, .index_cap = 8192
    };
    zcrn_mesh_reset(&tmesh);
    assert(zcrn_bake_truck(&rig, &ctrl, &tmesh) == ZCONTRACT_OK);
    assert(tmesh.vertex_count == (ZCRN_TRUCK_NODE_COUNT - 1u) * 24u);
    assert(tmesh.index_count == (ZCRN_TRUCK_NODE_COUNT - 1u) * 36u);

    uint64_t rdig = zcrn_rig_digest(&rig);
    uint64_t mdig = zcrn_mesh_digest(&tmesh);
    assert(rdig == UINT64_C(0x3f916c9a0dc93892));
    assert(mdig == UINT64_C(0xfe37d0856e56c6a6));
    printf("zcityrender truck golden digests: rig=0x%016" PRIx64 " mesh=0x%016" PRIx64 "\n",
           rdig, mdig);
}

static void test_hardening_and_midblock_lamps(void)
{
    /* NaN truck control must be rejected cleanly. */
    struct zcrn_truck_controls bad_ctrl;
    zcrn_default_truck_controls(&bad_ctrl);
    bad_ctrl.steer_rad = NAN;
    struct zcrn_truck_rig rig;
    assert(zcrn_truck_eval(&bad_ctrl, &rig) == ZCONTRACT_INVALID_ARG);

    /* 6 streetlamps per block must place lamps 4-5 at distinct mid-block positions
     * and out-of-range wetness must clamp to [0, 1]. */
    struct zcrn_city_cfg cfg;
    zcrn_default_city_cfg(&cfg);
    cfg.streetlamps_per_block = 6;
    cfg.wetness = 5.0f;
    struct zcrn_city_workspace ws;
    init_workspace(&ws);
    struct zcrn_mesh_buf mesh = {
        .vertices = g_city_verts, .vertex_cap = 65536,
        .indices = g_city_indices, .index_cap = 131072
    };
    assert(zcrn_bake_city(&cfg, &ws, &mesh) == ZCONTRACT_OK);
    assert(ws.lamp_count == 24);
    for (uint32_t i = 0; i < 6; ++i) {
        for (uint32_t j = i + 1; j < 6; ++j) {
            float dx = ws.lamps[i].pos[0] - ws.lamps[j].pos[0];
            float dz = ws.lamps[i].pos[2] - ws.lamps[j].pos[2];
            assert(dx * dx + dz * dz > 1.0f);
        }
    }
    assert(mesh.vertices[0].rough_metal_emissive_mat[0] >= 0.0f &&
           mesh.vertices[0].rough_metal_emissive_mat[0] <= 1.0f);
}

int main(void)
{
    test_city_bake_and_streaming();
    test_truck_24_nodes_and_bake();
    test_hardening_and_midblock_lamps();
    puts("test_zcityrender: PASS");
    return 0;
}
