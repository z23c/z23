/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Optional fixture executable. cgltf is a build-time input only for this test. */
#define CGLTF_IMPLEMENTATION
#include <cgltf.h>
#include <zinstancegrid/zinstancegrid.h>
#include <stdio.h>
#include <inttypes.h>
#include <math.h>
#include <string.h>
#include <time.h>

enum { capacity = 1024, bins = capacity * 4, repeats = 2000 };
static const cgltf_primitive *source[capacity];
static zins_bound objects[capacity];
static zins_geometry geometry[bins];
static uint32_t order[capacity], ids[capacity], cursor[bins], keys[bins], indices;
static uint64_t scratch[capacity], triangles;
static zins_hull hull[capacity];
static struct zins_item items[capacity];
static zins_draw_indirect commands[bins];
static zins_stream stream = {.bounds=objects, .order=order, .pages=hull, .geometry=geometry};
static zins_output output = {
    .capacity=capacity, .buckets=bins, .ids=ids, .items=items,
    .cursor=cursor, .draw_key=keys, .draw=commands
};

static bool stationary(const cgltf_node *n)
{
    while (n->parent)
        n = n->parent;
    return n->name && (strncmp(n->name, "Downtown", 8) == 0 ||
        strncmp(n->name, "StreetFurniture", 15) == 0 ||
        strncmp(n->name, "Elm", 3) == 0 || strncmp(n->name, "Skyline", 7) == 0);
}

static bool sphere(const cgltf_node *node, const cgltf_primitive *p, zins_sphere *s)
{
    const cgltf_accessor *a = cgltf_find_accessor(p, cgltf_attribute_type_position, 0);
    if (!a || !a->has_min || !a->has_max || a->type != cgltf_type_vec3)
        return false;
    float m[16], center[3], extent[3];
    cgltf_node_transform_world(node, m);
    for (unsigned i = 0; i < 3; ++i) {
        center[i] = m[12+i];
        extent[i] = 0;
        for (unsigned j = 0; j < 3; ++j) {
            center[i] += m[4*j+i]*(a->min[j]+a->max[j])*0.5f;
            extent[i] += fabsf(m[4*j+i])*(a->max[j]-a->min[j])*0.5f;
        }
    }
    *s = (zins_sphere){center[0], center[1], center[2],
        hypotf(hypotf(extent[0], extent[1]), extent[2])+0.001f};
    return true;
}

static bool append(const cgltf_node *node, const cgltf_primitive *p)
{
    if (p->material && p->material->alpha_mode != cgltf_alpha_mode_opaque)
        return true;
    if (stream.count == capacity || p->type != cgltf_primitive_type_triangles ||
        !p->indices || p->indices->count%3 || p->indices->count > UINT32_MAX-indices)
        return false;
    uint32_t family = 0, count = (uint32_t)p->indices->count;
    while (family < stream.families && source[family] != p)
        ++family;
    if (family == stream.families) {
        source[stream.families++] = p;
        for (unsigned i = 0; i < 4; ++i)
            geometry[4*family+i] = (zins_geometry){count, indices, 0};
        indices += count;
    }
    triangles += count/3;
    zins_bound *b = &objects[stream.count++];
    b->family = family;
    b->mask = 1;
    b->far_distance = 100000;
    return sphere(node, p, &b->sphere);
}

static bool collect(const cgltf_data *data)
{
    for (size_t i = 0; i < data->nodes_count; ++i) {
        const cgltf_node *node = &data->nodes[i];
        if (!node->mesh || !stationary(node))
            continue;
        for (size_t j = 0; j < node->mesh->primitives_count; ++j)
            if (!append(node, &node->mesh->primitives[j]))
                return false;
    }
    stream.fixed = stream.count;
    return stream.count == 670 && triangles == 208322;
}

static bool verify(void)
{
    bool seen[capacity] = {0};
    uint64_t total = 0;
    if (output.draws > 222 || output.visible != stream.count)
        return false;
    for (uint32_t i = 0; i < output.draws; ++i) {
        zins_draw_indirect d = commands[i];
        if (keys[i] >= stream.families*4 || d.first_index != geometry[keys[i]].first_index ||
            d.vertex_offset != geometry[keys[i]].vertex_offset)
            return false;
        if (d.first_instance > output.visible || d.instance_count > output.visible-d.first_instance)
            return false;
        for (uint32_t j = 0; j < d.instance_count; ++j) {
            uint32_t id = ids[d.first_instance+j];
            if (id >= stream.count || seen[id] || objects[id].family*4 != keys[i])
                return false;
            seen[id] = true;
            if (d.index_count != source[keys[i]/4]->indices->count)
                return false;
            total += d.index_count/3;
        }
    }
    return total == triangles && total == output.submitted_triangles;
}

static bool measure(uint32_t group)
{
    stream.group = group;
    clock_t start = clock();
    if (!zigrid_visibility_pages(objects, stream.fixed, group, true, scratch, order, hull))
        return false;
    clock_t built = clock();
    zins_pass view = {.mask=1, .bias=1, .far_distance=100000, .lod={10000,20000,30000}};
    for (unsigned i = 0; i < repeats; ++i)
        if (!zins_classify(&stream, &view, &output))
            return false;
    clock_t end = clock();
    if (!verify())
        return false;
    printf("group=%u pages=%u commands=%u->%u triangles=%" PRIu64
           " build_us=%.2f frame_us=%.3f (%u iterations)\n",
           group, (stream.fixed+group-1)/group, stream.count, output.draws, triangles,
           (built-start)*1e6/CLOCKS_PER_SEC, (end-built)*1e6/CLOCKS_PER_SEC/repeats, repeats);
    return true;
}

int main(int argc, char **argv)
{
    cgltf_options options = {0};
    cgltf_data *data = NULL;
    if (argc != 2 || cgltf_parse_file(&options, argv[1], &data) != cgltf_result_success) {
        fputs("Expected readable Cedar Street GLB path\n", stderr);
        return 1;
    }
    bool ok = cgltf_load_buffers(&options, data, argv[1]) == cgltf_result_success &&
              cgltf_validate(data) == cgltf_result_success && collect(data);
    for (unsigned group = 8; group <= 64 && ok; group *= 2)
        ok = measure(group);
    if (!ok)
        fprintf(stderr, "Cedar verification failed at %u placements, %" PRIu64 " triangles\n",
                stream.count, triangles);
    cgltf_free(data);
    return !ok;
}
