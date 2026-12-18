/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROADMESH_SCENARIO_H
#define ZROADMESH_SCENARIO_H

#include "zroadmesh/zroadmesh.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define ZRM_COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define ZRM_GOLDEN_DIGEST UINT64_C(0x6b34eb24c25e724b)

static zrm_vertex fixture_vertices[8192];
static zrm_triangle fixture_triangles[4096];
static zrm_bounds fixture_bounds[512];
static zrm_lane fixture_lanes[24];
static zrm_waypoint fixture_waypoints[1024];
static znvm_polygon fixture_nav[1024];
static zrm_span fixture_spans[256];
static zrm_portal fixture_portals[32];
static zs_node fixture_arc[512];
static zrm_segment_work fixture_work[4];

static zrm_output fixture_mesh(void)
{
    return (zrm_output){
        .vertices = fixture_vertices, .vertex_cap = ZRM_COUNT(fixture_vertices),
        .triangles = fixture_triangles, .triangle_cap = ZRM_COUNT(fixture_triangles),
        .bounds = fixture_bounds, .bounds_cap = ZRM_COUNT(fixture_bounds),
        .lanes = fixture_lanes, .lane_cap = ZRM_COUNT(fixture_lanes),
        .waypoints = fixture_waypoints, .waypoint_cap = ZRM_COUNT(fixture_waypoints),
        .nav = fixture_nav, .nav_cap = ZRM_COUNT(fixture_nav),
        .spans = fixture_spans, .span_cap = ZRM_COUNT(fixture_spans),
        .portals = fixture_portals, .portal_cap = ZRM_COUNT(fixture_portals),
        .arc = fixture_arc, .arc_cap = ZRM_COUNT(fixture_arc),
        .work = fixture_work, .work_cap = ZRM_COUNT(fixture_work),
    };
}

static ztr_grid fixture_terrain(void)
{
    static double heights[129 * 129];
    ztr_grid grid = {heights, ZRM_COUNT(heights), 129, 1};
    for (size_t z = 0; z < grid.n; ++z) {
        for (size_t x = 0; x < grid.n; ++x) {
            double relief = fmax(0, 1 - fabs((double)z - 40) / 16);
            double valley = fmax(0, 4 - 0.5 * fabs((double)x - 12));
            double hill = fmax(0, 10 - 0.8 * fabs((double)x - 73));
            heights[z * grid.n + x] = 4 + relief * (hill - valley);
        }
    }
    return grid;
}

static zrm_segment_desc fixture_road(zs_curve curve, uint32_t from, uint32_t to,
                                    uint32_t length_mm, uint32_t speed)
{
    return (zrm_segment_desc){
        .centerline = curve, .edge = {from, to, length_mm, speed, 2, 1}, .forward_lanes = 1,
        .lane_width = 3, .shoulder_width = 0.25, .curb_width = 0.25,
        .curb_height = 0.15, .sidewalk_width = 1.25, .station_step = 2,
        .clearance = 1, .skirt_width = 0.75, .tunnel_height = 3,
    };
}

static uint64_t hash_word(uint64_t hash, uint64_t word)
{
    for (unsigned byte = 0; byte < 8; ++byte) {
        hash ^= (uint8_t)(word >> (8 * byte));
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t hash_real(uint64_t hash, double value)
{
    /* Quantize before hashing to discard platform-dependent low bits. */
    return hash_word(hash, (uint64_t)(int64_t)llround(value * 1000000));
}

static uint64_t hash_vec(uint64_t hash, zs_vec point)
{
    hash = hash_real(hash, point.x);
    hash = hash_real(hash, point.y);
    return hash_real(hash, point.z);
}

static uint64_t geometry_digest(const zrm_output *mesh)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = hash_word(hash, mesh->vertex_count);
    for (size_t i = 0; i < mesh->vertex_count; ++i) {
        const zrm_vertex *vertex = &mesh->vertices[i];
        hash = hash_vec(hash, vertex->position);
        hash = hash_vec(hash, vertex->normal);
        hash = hash_real(hash, vertex->u);
        hash = hash_real(hash, vertex->v);
    }
    hash = hash_word(hash, mesh->triangle_count);
    for (size_t i = 0; i < mesh->triangle_count; ++i) {
        const zrm_triangle *triangle = &mesh->triangles[i];
        for (size_t k = 0; k < 3; ++k) hash = hash_word(hash, triangle->index[k]);
        hash = hash_word(hash, triangle->kind);
        hash = hash_word(hash, triangle->structure);
        hash = hash_word(hash, triangle->lane_id);
    }
    return hash;
}

static bool span_matches(const zrm_span *span, ztr_grid terrain, double clearance)
{
    if (span->segment == 2) return span->structure == ZRM_GRADE;
    double x = (span->segment == 0 ? 8 : 46) + (span->s0 + span->s1) / 2;
    double ground;
    if (!ztr_height(terrain, x, 40, &ground)) return false;
    double gap = 4 - ground;
    if (gap > clearance)
        return span->structure == ZRM_BRIDGE && fabs(span->foundation.y - ground) < 1e-9;
    if (gap < -clearance) return span->structure == ZRM_TUNNEL;
    return span->structure == ZRM_GRADE;
}

static bool same_point(zs_vec a, zs_vec b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z) < 1e-9;
}

static bool check_portal(const zrm_portal *portal, size_t index)
{
    const double station = index == 0 ? 16 : 30;
    const double direction = index == 0 ? -1 : 1;
    return portal->segment == 1 && fabs(portal->station - station) < 1e-9 &&
        fabs(portal->width - 9.5) < 1e-9 && fabs(portal->height - 2.85) < 1e-9 &&
        same_point(portal->center, (zs_vec){46 + station, 4.15 + 0.5 * 2.85, 40}) &&
        same_point(portal->outward, (zs_vec){direction, 0, 0});
}

static bool check_structures(const zrm_output *mesh, ztr_grid terrain,
                             double clearance, uint64_t *hash)
{
    unsigned found = 0;
    for (size_t i = 0; i < mesh->span_count; ++i) {
        const zrm_span *span = &mesh->spans[i];
        if (!span_matches(span, terrain, clearance)) return false;
        found |= 1u << span->structure;
        *hash = hash_word(*hash, span->segment);
        *hash = hash_word(*hash, span->structure);
        *hash = hash_real(*hash, span->s0);
        *hash = hash_real(*hash, span->s1);
        *hash = hash_vec(*hash, span->deck);
        *hash = hash_vec(*hash, span->foundation);
    }
    if (found != 7 || mesh->portal_count != 2) return false;
    for (size_t i = 0; i < mesh->portal_count; ++i) {
        const zrm_portal *portal = &mesh->portals[i];
        if (!check_portal(portal, i)) return false;
        *hash = hash_real(*hash, portal->width);
        *hash = hash_real(*hash, portal->height);
        *hash = hash_real(*hash, portal->station);
        *hash = hash_vec(*hash, portal->center);
        *hash = hash_vec(*hash, portal->outward);
    }
    return true;
}

static bool check_bank(const zrm_output *mesh, zrm_segment_desc curve)
{
    size_t count = 0;
    if (!(zs_curvature(zs_eval(curve.centerline, 1)) > 0.01)) return false;
    for (size_t i = 0; i < mesh->lane_count; ++i) {
        const zrm_lane *lane = &mesh->lanes[i];
        if (lane->segment != 2) continue;
        bool outbound = lane->from == curve.edge.to;
        size_t outer = lane->first + (outbound ? lane->count - 1 : 0);
        size_t inner = lane->first + (outbound ? 0 : lane->count - 1);
        double offset = mesh->waypoints[outer].position.y - 4;
        double expected = (outbound ? -0.5 : 0.5) * curve.lane_width * sin(curve.roll_start);
        if (fabs(offset - expected) > 1e-9) return false;
        if (fabs(mesh->waypoints[inner].position.y - 4) > 1e-9) return false;
        ++count;
    }
    zs_sample start = zs_eval(curve.centerline, 0);
    zs_frame frame = zs_start(start.d1, (zs_vec){0, 1, 0});
    double x = start.p.x + frame.tangent.x + frame.binormal.x;
    double z = start.p.z + frame.tangent.z + frame.binormal.z;
    zrm_surface surface;
    if (count != 2 || !frame.ok || !zrm_sample_surface(mesh, x, z, &surface)) return false;
    double lateral = surface.normal.x * frame.binormal.x +
        surface.normal.z * frame.binormal.z;
    return fabs(lateral + sin(curve.roll_start)) < 0.015 &&
        fabs(surface.normal.y - cos(curve.roll_start)) < 0.015;
}

static bool lane_joins(const zrm_output *mesh, const zrm_lane *lane)
{
    if (lane->segment != ZRM_NONE) return true;
    if (lane->inbound_lane >= mesh->lane_count || lane->outbound_lane >= mesh->lane_count)
        return false;
    const zrm_lane *in = &mesh->lanes[lane->inbound_lane];
    const zrm_lane *out = &mesh->lanes[lane->outbound_lane];
    const zrm_waypoint *way = mesh->waypoints;
    return in->segment != out->segment && in->to == out->from &&
        same_point(way[in->first + in->count - 1].position, way[lane->first].position) &&
        same_point(way[lane->first + lane->count - 1].position, way[out->first].position);
}

static bool check_lanes(const zrm_output *mesh, uint64_t *hash)
{
    if (mesh->lane_count != 12) return false;
    for (size_t i = 0; i < mesh->lane_count; ++i) {
        const zrm_lane *lane = &mesh->lanes[i];
        struct ztrf_idm_params params = {
            .a_max = 1.5, .b_comf = 2, .b_max = 6, .s0 = 2, .headway = 1.5,
        };
        struct ztrf_car car = {0, 0, 4};
        if (lane->count < 2 || lane->first > mesh->waypoint_count ||
            lane->count > mesh->waypoint_count - lane->first) return false;
        if (!lane_joins(mesh, lane) || !zrm_traffic_params(lane, &params)) return false;
        if (params.v0 != lane->speed_m_s ||
            ztrf_lane_step(&params, &car, 1, NULL, 0.2, NULL) != ZTRF_OK) return false;
        if (!(car.pos > 0 && car.pos < lane->length)) return false;
        *hash = hash_word(*hash, lane->segment);
        *hash = hash_word(*hash, lane->from);
        *hash = hash_word(*hash, lane->to);
        *hash = hash_real(*hash, params.v0);
        *hash = hash_real(*hash, car.pos);
        for (size_t k = 0; k < lane->count; ++k) {
            const zrm_waypoint *waypoint = &mesh->waypoints[lane->first + k];
            *hash = hash_vec(*hash, waypoint->position);
            *hash = hash_real(*hash, waypoint->distance);
        }
    }
    return true;
}

static bool triangle_normal_matches(zs_vec a, zs_vec b, zs_vec c, zs_vec normal)
{
    zs_vec edge = {b.x - a.x, b.y - a.y, b.z - a.z};
    zs_vec side = {c.x - a.x, c.y - a.y, c.z - a.z};
    zs_vec cross = {edge.y * side.z - edge.z * side.y,
                    edge.z * side.x - edge.x * side.z,
                    edge.x * side.y - edge.y * side.x};
    double magnitude = hypot(hypot(cross.x, cross.y), cross.z);
    return magnitude > 0 && same_point(normal, (zs_vec){cross.x / magnitude,
                                                      cross.y / magnitude,
                                                      cross.z / magnitude});
}

static bool finite_vec(zs_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}
static bool check_faces(const zrm_output *mesh)
{
    for (size_t i = 0; i < mesh->vertex_count; ++i) {
        const zrm_vertex *v = &mesh->vertices[i];
        if (!finite_vec(v->position) || !finite_vec(v->normal) ||
            !isfinite(v->u) || !isfinite(v->v)) return false;
    }
    for (size_t i = 0; i < mesh->triangle_count; ++i) {
        const zrm_triangle *tri = &mesh->triangles[i];
        for (size_t k = 0; k < 3; ++k)
            if (tri->index[k] >= mesh->vertex_count) return false;
        const zrm_vertex *a = &mesh->vertices[tri->index[0]];
        const zrm_vertex *b = &mesh->vertices[tri->index[1]];
        const zrm_vertex *c = &mesh->vertices[tri->index[2]];
        if (!triangle_normal_matches(a->position, b->position, c->position, a->normal) ||
            !same_point(a->normal, b->normal) || !same_point(a->normal, c->normal))
            return false;
        if (tri->kind != ZRM_TUNNEL_LINER && tri->kind != ZRM_EMBANKMENT && a->normal.y <= 0)
            return false;
    }
    return true;
}

static bool check_samples(const zrm_output *mesh, uint64_t *hash)
{
    size_t checked = 0;
    unsigned found = 0;
    for (size_t i = 0; i < mesh->triangle_count; ++i) {
        const zrm_triangle *tri = &mesh->triangles[i];
        if (tri->kind == ZRM_TUNNEL_LINER || tri->kind == ZRM_EMBANKMENT) continue;
        zs_vec a = mesh->vertices[tri->index[0]].position;
        zs_vec b = mesh->vertices[tri->index[1]].position;
        zs_vec c = mesh->vertices[tri->index[2]].position;
        double wb = 0.16 + 0.025 * (double)(checked % 7);
        double wc = 0.21 + 0.02 * (double)(checked % 5);
        zs_vec p = {a.x + wb * (b.x - a.x) + wc * (c.x - a.x),
                    a.y + wb * (b.y - a.y) + wc * (c.y - a.y),
                    a.z + wb * (b.z - a.z) + wc * (c.z - a.z)};
        zrm_surface surface;
        if (!zrm_sample_surface(mesh, p.x, p.z, &surface)) return false;
        if (fabs(surface.height - p.y) > 1e-8 || surface.structure != tri->structure ||
            surface.kind != tri->kind)
            return false;
        if (tri->lane_id != ZRM_NONE && surface.lane_id != tri->lane_id) return false;
        if (!triangle_normal_matches(a, b, c, surface.normal)) return false;
        *hash = hash_real(*hash, surface.height);
        *hash = hash_vec(*hash, surface.normal);
        found |= 1u << surface.kind;
        ++checked;
    }
    unsigned expected = (1u << ZRM_ASPHALT) | (1u << ZRM_BRIDGE_DECK) |
        (1u << ZRM_CURB) | (1u << ZRM_SIDEWALK) | (1u << ZRM_CROSSWALK);
    return checked >= 50 && (found & expected) == expected &&
        !zrm_sample_surface(mesh, 0, 0, &(zrm_surface){0});
}

static bool crosswalk_strip(const znvm_polygon *poly)
{
    /* Select the western crossing and its two sidewalks for one nav tile. */
    if (poly->count != 3) return false;
    for (size_t i = 0; i < poly->count; ++i) {
        znvm_vec p = poly->v[i];
        if (p.x < 24 - 1e-8 || p.x > 26 + 1e-8 || p.y < 35 || p.y > 45)
            return false;
    }
    return true;
}

static bool seam_point(zs_vec a, zs_vec b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z) < 1e-12;
}

static bool sidewalk_edge(const zrm_output *mesh, zrm_bounds band, zs_vec edge[2])
{
    for (size_t i = band.first; i < band.first + band.count; ++i) {
        const zrm_triangle *tri = &mesh->triangles[i];
        if (tri->kind != ZRM_SIDEWALK) continue;
        const zs_vec *a = NULL, *b = NULL;
        for (size_t k = 0; k < 3; ++k) {
            const zs_vec *p = &mesh->vertices[tri->index[k]].position;
            if (seam_point(*p, edge[0])) a = p;
            if (seam_point(*p, edge[1])) b = p;
        }
        if (a && b) {
            edge[0] = *a;
            edge[1] = *b;
            return true;
        }
    }
    return false;
}

static bool check_mouth(const zrm_output *mesh, const zrm_segment_desc *road,
                        zrm_arm arm, zrm_bounds approach)
{
    double u = arm.at_end ? (double)zs_spans(road->centerline) : 0;
    zs_sample end = zs_eval(road->centerline, u);
    zs_frame frame = zs_start(end.d1, (zs_vec){0, 1, 0});
    if (!end.ok || !frame.ok) return false;
    const double lanes[] = {road->edge.lanes - road->forward_lanes, road->forward_lanes};
    zrm_bounds mouth = mesh->bounds[mesh->span_count];
    for (size_t i = 0; i < ZRM_COUNT(lanes); ++i) {
        double inner = (2 * (double)i - 1) *
            (lanes[i] * road->lane_width + road->shoulder_width + road->curb_width);
        double outer = inner + copysign(road->sidewalk_width, inner);
        zs_vec p = end.p, n = frame.binormal;
        zs_vec edge[] = {
            {p.x + n.x * inner, p.y + n.y * inner, p.z + n.z * inner},
            {p.x + n.x * outer, p.y + n.y * outer, p.z + n.z * outer},
        };
        if (!sidewalk_edge(mesh, approach, edge) || !sidewalk_edge(mesh, mouth, edge))
            return false;
    }
    return true;
}

static bool check_mouths(const zrm_output *mesh, const zrm_segment_desc *roads,
                         const zrm_intersection_desc *junction)
{
    size_t first = 0;
    for (size_t i = 0; i < junction->arm_count; ++i) {
        zrm_arm arm = junction->arms[i];
        size_t end = first;
        while (end < mesh->span_count && mesh->spans[end].segment == arm.segment) ++end;
        if (end == first || !check_mouth(mesh, &roads[arm.segment], arm,
                                         mesh->bounds[arm.at_end ? end - 1 : first]))
            return false;
        first = end;
    }
    return first == mesh->span_count;
}

static znvm_vec polygon_center(znvm_polygon poly)
{
    znvm_vec center = {0};
    for (size_t i = 0; i < poly.count; ++i) {
        center.x += poly.v[i].x / (double)poly.count;
        center.y += poly.v[i].y / (double)poly.count;
    }
    return center;
}

static bool append_shifted(znvm_tile *tile, znvm_polygon poly)
{
    if (tile->count == ZNVM_POLYS) return false;
    /* Translate the western mouth at x=26 to the tile boundary at x=32. */
    for (size_t i = 0; i < poly.count; ++i) poly.v[i].x += 6;
    tile->poly[tile->count++] = poly;
    return true;
}

static bool south_mouth(const znvm_polygon *poly)
{
    bool inner = false, outer = false;
    for (size_t i = 0; i < poly->count; ++i) {
        znvm_vec p = poly->v[i];
        if (p.x != 26) continue;
        inner |= p.y == 36.5;
        outer |= p.y == 35.25;
    }
    return inner && outer;
}

static bool path_tiles(const zrm_output *mesh, znvm_tile *strip, znvm_tile *mouth,
                       znvm_tile *sidewalks)
{
    for (size_t i = 0; i < mesh->nav_count; ++i) {
        const znvm_polygon *poly = &mesh->nav[i];
        bool in_strip = crosswalk_strip(poly);
        if (!in_strip && !south_mouth(poly)) continue;
        znvm_vec center = polygon_center(*poly);
        zrm_surface surface;
        if (!zrm_sample_surface(mesh, center.x, center.y, &surface)) return false;
        if (!in_strip) {
            if (surface.kind != ZRM_SIDEWALK || !append_shifted(mouth, *poly)) return false;
            continue;
        }
        if (surface.kind != ZRM_SIDEWALK && surface.kind != ZRM_CROSSWALK) return false;
        if (surface.kind == ZRM_SIDEWALK && !append_shifted(sidewalks, *poly)) return false;
        if (!append_shifted(strip, *poly)) return false;
    }
    return mouth->count == 1 && strip->count == 6 && sidewalks->count == 4;
}

static bool check_path(const zrm_output *mesh, uint64_t *hash)
{
    static znvm_mesh navmesh;
    znvm_tile strip = {.tx = 1, .ty = 2}, mouth = {.tx = 2, .ty = 2};
    znvm_tile sidewalks = strip;
    if (!path_tiles(mesh, &strip, &mouth, &sidewalks)) return false;
    znvm_vec start = polygon_center(mouth.poly[0]), goal = {31, 44.25};
    navmesh = (znvm_mesh){0};
    znvm_search search;
    znvm_route route;
    if (znvm_attach(&navmesh, &mouth) != ZNVM_OK ||
        znvm_attach(&navmesh, &sidewalks) != ZNVM_OK ||
        znvm_path(&navmesh, start, goal, &search, &route) != ZNVM_ERR_NO_PATH ||
        znvm_detach(&navmesh, strip.tx, strip.ty) != ZNVM_OK ||
        znvm_attach(&navmesh, &strip) != ZNVM_OK ||
        znvm_path(&navmesh, start, goal, &search, &route) != ZNVM_OK) return false;
    if (route.count < 2 || route.length < hypot(goal.x - start.x, goal.y - start.y) - 1e-9)
        return false;
    *hash = hash_word(*hash, route.count);
    *hash = hash_real(*hash, route.length);
    for (size_t i = 0; i < route.count; ++i) {
        *hash = hash_real(*hash, route.points[i].x);
        *hash = hash_real(*hash, route.points[i].y);
    }
    return true;
}

static const char *run_fixture(uint64_t *digest)
{
    static const zs_vec west[] = {{8, 4, 40}, {26, 4, 40}};
    static const zs_vec east[] = {{46, 4, 40}, {76, 4, 40}};
    static const zs_vec north[] = {{15, 4, 74}, {25, 4, 72}, {36, 4, 66},
                                  {36, 4, 58}, {36, 4, 54}, {36, 4, 50}};
    zrm_segment_desc roads[] = {
        fixture_road((zs_curve){.points = west, .count = 2}, 0, 1, 18000, 17),
        fixture_road((zs_curve){.points = east, .count = 2}, 1, 2, 30000, 20),
        fixture_road((zs_curve){.points = north, .count = 6, .kind = ZS_CLAMPED}, 3, 1, 36000, 13),
    };
    roads[2].roll_start = 0.24;
    roads[2].roll_end = 5e-10;
    zrm_intersection_desc junction = {
        .center = {36, 4, 40}, .node = 1, .arms = {{0, true}, {1, false}, {2, true}},
        .arm_count = 3, .fillet = 0.25, .crosswalk_width = 2,
    };
    ztr_grid terrain = fixture_terrain();
    zrm_output mesh = fixture_mesh();
    if (!zrm_generate_road(roads, ZRM_COUNT(roads), &junction, 1, &terrain, &mesh))
        return "generation";
    if (!check_faces(&mesh)) return "triangle geometry";
    uint64_t hash = geometry_digest(&mesh);
    if (!check_structures(&mesh, terrain, roads[0].clearance, &hash)) return "structures";
    if (!check_lanes(&mesh, &hash)) return "lane connectivity or traffic";
    if (!check_bank(&mesh, roads[2])) return "curve banking";
    if (!check_mouths(&mesh, roads, &junction)) return "sidewalk mouth seams";
    if (!check_samples(&mesh, &hash)) return "triangle sampling";
    if (!check_path(&mesh, &hash)) return "sidewalk and crosswalk route";
    *digest = hash;
    return NULL;
}

#endif
