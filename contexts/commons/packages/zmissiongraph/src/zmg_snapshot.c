/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmg_internal.h"

#include "zcontract/zcontract.h"

#include <float.h>
#include <limits.h>
#include <string.h>

enum { HEADER_SIZE = 16, NODE_SIZE = 31, EDGE_SIZE = 9, CHECKSUM_SIZE = 8 };
static_assert(CHAR_BIT == 8 && sizeof(double) == sizeof(uint64_t) &&
              FLT_RADIX == 2 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);
static_assert(ZMG_BLOB_MAX == HEADER_SIZE + NODE_SIZE * ZMG_MAX_NODES +
              EDGE_SIZE * ZMG_MAX_EDGES + CHECKSUM_SIZE);

static const uint8_t magic[] = {0x5a, 0x4d, 0x47, 0x00};

bool zmg_save_checkpoint(const zmg_graph *graph, zmg_checkpoint *checkpoint)
{
    if (!graph || !checkpoint || zmg_overlap(graph, sizeof(*graph), checkpoint, sizeof(*checkpoint)) ||
        !zmg_validate(graph)) return false;
    memcpy(&checkpoint->graph, graph, sizeof(*graph));
    return true;
}

bool zmg_restore_checkpoint(zmg_graph *graph, const zmg_checkpoint *checkpoint)
{
    if (!graph || !checkpoint || zmg_overlap(graph, sizeof(*graph), checkpoint, sizeof(*checkpoint)) ||
        !zmg_validate(&checkpoint->graph)) return false;
    memcpy(graph, &checkpoint->graph, sizeof(*graph));
    return true;
}

static void write_uint(uint8_t *out, uint64_t value, size_t size)
{
    for (size_t i = 0; i < size; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t read_uint(const uint8_t *bytes, size_t size)
{
    uint64_t value = 0;
    for (size_t i = size; i > 0; --i) value = (value << 8) | bytes[i - 1];
    return value;
}

static void write_time(uint8_t *out, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof(bits));
    write_uint(out, bits, 8);
}

static double read_time(const uint8_t *bytes)
{
    uint64_t bits = read_uint(bytes, 8);
    double value;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

static uint64_t checksum(const uint8_t *data, size_t size)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, data, size);
    return zcontract_digest_finish(&digest);
}

static size_t blob_size(size_t nodes, size_t edges)
{
    return HEADER_SIZE + nodes * NODE_SIZE + edges * EDGE_SIZE + CHECKSUM_SIZE;
}

static void write_node(uint8_t *out, const zmg_node *node)
{
    write_uint(out, node->node_id, 4);
    out[4] = (uint8_t)node->kind;
    write_uint(out + 5, node->target_count, 4);
    write_uint(out + 9, node->current_count, 4);
    write_time(out + 13, node->time_limit_s);
    write_time(out + 21, node->elapsed_s);
    out[29] = (uint8_t)node->state;
    out[30] = node->require_all_prereqs;
}

static bool read_node(zmg_node *node, const uint8_t *bytes)
{
    if (bytes[30] > 1) return false;
    node->node_id = (uint32_t)read_uint(bytes, 4);
    node->kind = (zmg_kind)bytes[4];
    node->target_count = (uint32_t)read_uint(bytes + 5, 4);
    node->current_count = (uint32_t)read_uint(bytes + 9, 4);
    node->time_limit_s = read_time(bytes + 13);
    node->elapsed_s = read_time(bytes + 21);
    node->state = (zmg_state)bytes[29];
    node->require_all_prereqs = bytes[30] != 0;
    return true;
}

size_t zmg_encode(const zmg_graph *graph, uint8_t *out, size_t capacity)
{
    if (!graph || !out || zmg_overlap(graph, sizeof(*graph), out, capacity) ||
        !zmg_validate(graph)) return 0;
    size_t size = blob_size(graph->node_count, graph->edge_count);
    if (capacity < size) return 0;
    memcpy(out, magic, sizeof(magic));
    out[4] = 1;
    out[5] = graph->started;
    out[6] = (uint8_t)graph->status;
    out[7] = 0;
    write_uint(out + 8, graph->node_count, 4);
    write_uint(out + 12, graph->edge_count, 4);
    uint8_t *cursor = out + HEADER_SIZE;
    for (size_t i = 0; i < graph->node_count; ++i, cursor += NODE_SIZE)
        write_node(cursor, &graph->nodes[i]);
    for (size_t i = 0; i < graph->edge_count; ++i, cursor += EDGE_SIZE) {
        const zmg_edge *edge = &graph->edges[i];
        write_uint(cursor, edge->from_id, 4);
        write_uint(cursor + 4, edge->to_id, 4);
        cursor[8] = (uint8_t)edge->kind;
    }
    write_uint(cursor, checksum(out, size - CHECKSUM_SIZE), CHECKSUM_SIZE);
    return size;
}

static bool read_header(zmg_graph *graph, const uint8_t *bytes, size_t size)
{
    if (size < HEADER_SIZE + CHECKSUM_SIZE || memcmp(bytes, magic, sizeof(magic)) != 0 ||
        bytes[4] != 1 || bytes[5] > 1 || bytes[6] > ZMG_MISSION_FAILED || bytes[7] != 0)
        return false;
    uint64_t nodes = read_uint(bytes + 8, 4);
    uint64_t edges = read_uint(bytes + 12, 4);
    if (nodes > ZMG_MAX_NODES || edges > ZMG_MAX_EDGES || size != blob_size(nodes, edges))
        return false;
    size_t payload = size - CHECKSUM_SIZE;
    if (read_uint(bytes + payload, CHECKSUM_SIZE) != checksum(bytes, payload)) return false;
    graph->node_count = (size_t)nodes;
    graph->edge_count = (size_t)edges;
    graph->started = bytes[5] != 0;
    graph->status = (zmg_status)bytes[6];
    return true;
}

bool zmg_decode(zmg_graph *graph, const uint8_t *bytes, size_t size)
{
    if (!graph || !bytes || zmg_overlap(graph, sizeof(*graph), bytes, size)) return false;
    zmg_graph staged;
    memset(&staged, 0, sizeof(staged));
    if (!read_header(&staged, bytes, size)) return false;
    const uint8_t *cursor = bytes + HEADER_SIZE;
    for (size_t i = 0; i < staged.node_count; ++i, cursor += NODE_SIZE) {
        if (!read_node(&staged.nodes[i], cursor)) return false;
    }
    for (size_t i = 0; i < staged.edge_count; ++i, cursor += EDGE_SIZE) {
        staged.edges[i].from_id = (uint32_t)read_uint(cursor, 4);
        staged.edges[i].to_id = (uint32_t)read_uint(cursor + 4, 4);
        staged.edges[i].kind = (zmg_edge_kind)cursor[8];
    }
    if (!zmg_validate(&staged)) return false;
    memcpy(graph, &staged, sizeof(*graph));
    return true;
}
