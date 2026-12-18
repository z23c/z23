/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

enum { HEADER = 48, EDGE_RECORD = 88, GOSSIP_RECORD = 72, CHECKSUM = 8 };
static const uint8_t magic[8] = {'Z', 'N', 'P', 'C', 'S', 'O', 'C', 'L'};

static void store32(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) out[i] = (uint8_t)(value >> (8 * i));
}

static void store64(uint8_t *out, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) out[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t load32(const uint8_t *in)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= (uint32_t)in[i] << (8 * i);
    return value;
}

static uint64_t load64(const uint8_t *in)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)in[i] << (8 * i);
    return value;
}

static void store_double(uint8_t *out, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    store64(out, bits);
}

static double load_double(const uint8_t *in)
{
    uint64_t bits = load64(in);
    double value;
    memcpy(&value, &bits, sizeof value);
    return value;
}

static uint64_t checksum(const uint8_t *data, size_t size)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ data[i]) * UINT64_C(1099511628211);
    return hash;
}

static bool blob_size(size_t edges, size_t gossip, size_t *out)
{
    size_t size = HEADER + CHECKSUM;
    if (edges > (SIZE_MAX - size) / EDGE_RECORD) return false;
    size += edges * EDGE_RECORD;
    if (gossip > (SIZE_MAX - size) / GOSSIP_RECORD) return false;
    *out = size + gossip * GOSSIP_RECORD;
    return true;
}

struct header_values {
    size_t edges, gossip, size;
    uint64_t next_id;
    double time;
};

static znsoc_err parse_header(const uint8_t *data, size_t size, struct header_values *out)
{
    size_t expected;
    if (size < HEADER + CHECKSUM) return ZNSOC_CORRUPT;
    if (checksum(data, size - CHECKSUM) != load64(data + size - CHECKSUM))
        return ZNSOC_CORRUPT;
    if (memcmp(data, magic, sizeof magic) != 0) return ZNSOC_CORRUPT;
    if (load32(data + 8) != ZNSOC_FORMAT_VERSION) return ZNSOC_UNSUPPORTED;
    if (load32(data + 12) != HEADER || load32(data + 16) != EDGE_RECORD ||
        load32(data + 20) != GOSSIP_RECORD) return ZNSOC_UNSUPPORTED;
    out->edges = load32(data + 24);
    out->gossip = load32(data + 28);
    out->next_id = load64(data + 32);
    out->time = load_double(data + 40);
    if (!blob_size(out->edges, out->gossip, &expected)) return ZNSOC_OVERFLOW;
    if (expected != size) return ZNSOC_CORRUPT;
    if (!out->next_id || !isfinite(out->time) || out->time < 0.0) return ZNSOC_CORRUPT;
    return ZNSOC_OK;
}

static void encode_edge(uint8_t *out, const znsoc_edge *edge)
{
    memset(out, 0, EDGE_RECORD);
    store64(out, edge->from_id);
    store64(out + 8, edge->to_id);
    store_double(out + 16, edge->affinity);
    store_double(out + 24, edge->trust);
    store_double(out + 32, edge->respect);
    store_double(out + 40, edge->familiarity);
    store_double(out + 48, edge->last_interaction_s);
    store64(out + 56, edge->interaction_count);
    store32(out + 64, (uint32_t)edge->bond_kind);
    store32(out + 68, edge->role_flags);
    store32(out + 72, edge->repeat_count);
    store32(out + 76, edge->last_event_kind);
}

static znsoc_edge decode_edge(const uint8_t *in)
{
    znsoc_edge edge;
    edge.from_id = load64(in);
    edge.to_id = load64(in + 8);
    edge.affinity = load_double(in + 16);
    edge.trust = load_double(in + 24);
    edge.respect = load_double(in + 32);
    edge.familiarity = load_double(in + 40);
    edge.last_interaction_s = load_double(in + 48);
    edge.interaction_count = load64(in + 56);
    edge.bond_kind = (znsoc_bond_kind)load32(in + 64);
    edge.role_flags = load32(in + 68);
    edge.repeat_count = load32(in + 72);
    edge.last_event_kind = load32(in + 76);
    return edge;
}

static void encode_gossip(uint8_t *out, const znsoc_gossip *rumor)
{
    memset(out, 0, GOSSIP_RECORD);
    store64(out, rumor->id);
    store64(out + 8, rumor->knower_id);
    store64(out + 16, rumor->subject_id);
    store64(out + 24, rumor->origin_id);
    store_double(out + 32, rumor->affinity_delta);
    store_double(out + 40, rumor->trust_delta);
    store_double(out + 48, rumor->respect_delta);
    store_double(out + 56, rumor->created_s);
    store32(out + 64, rumor->hop_count);
}

static znsoc_gossip decode_gossip(const uint8_t *in)
{
    znsoc_gossip rumor;
    rumor.id = load64(in);
    rumor.knower_id = load64(in + 8);
    rumor.subject_id = load64(in + 16);
    rumor.origin_id = load64(in + 24);
    rumor.affinity_delta = load_double(in + 32);
    rumor.trust_delta = load_double(in + 40);
    rumor.respect_delta = load_double(in + 48);
    rumor.created_s = load_double(in + 56);
    rumor.hop_count = load32(in + 64);
    return rumor;
}

static bool disjoint_storage(const znsoc_graph *g, const void *out, size_t bytes,
                             const void *written, size_t written_bytes)
{
    if (znsoc__alias(out, bytes, g, sizeof *g) ||
        znsoc__alias(written, written_bytes, g, sizeof *g)) return false;
    if (znsoc__alias(out, bytes, g->edges, g->edge_capacity * sizeof *g->edges) ||
        znsoc__alias(written, written_bytes, g->edges,
                     g->edge_capacity * sizeof *g->edges)) return false;
    if (znsoc__alias(out, bytes, g->gossip, g->gossip_capacity * sizeof *g->gossip) ||
        znsoc__alias(written, written_bytes, g->gossip,
                     g->gossip_capacity * sizeof *g->gossip)) return false;
    return !znsoc__alias(out, bytes, written, written_bytes);
}

znsoc_err znsoc_encode_size(const znsoc_graph *g, size_t *out_size)
{
    size_t size;
    if (!znsoc__graph_valid(g) || !out_size) return ZNSOC_INVALID_ARG;
    if (g->edge_count > UINT32_MAX || g->gossip_count > UINT32_MAX) return ZNSOC_OVERFLOW;
    if (!blob_size(g->edge_count, g->gossip_count, &size)) return ZNSOC_OVERFLOW;
    if (!disjoint_storage(g, out_size, sizeof *out_size, NULL, 0)) return ZNSOC_INVALID_ARG;
    *out_size = size;
    return ZNSOC_OK;
}

znsoc_err znsoc_encode(const znsoc_graph *g, uint8_t *out, size_t capacity,
                       size_t *out_written)
{
    znsoc_err error;
    size_t size, offset = HEADER;
    if (!znsoc__graph_valid(g) || !out || !out_written) return ZNSOC_INVALID_ARG;
    error = znsoc_encode_size(g, &size);
    if (error != ZNSOC_OK) return error;
    if (capacity < size) return ZNSOC_CAPACITY;
    if (!disjoint_storage(g, out, size, out_written, sizeof *out_written))
        return ZNSOC_INVALID_ARG;
    memset(out, 0, size);
    memcpy(out, magic, sizeof magic);
    store32(out + 8, ZNSOC_FORMAT_VERSION);
    store32(out + 12, HEADER);
    store32(out + 16, EDGE_RECORD);
    store32(out + 20, GOSSIP_RECORD);
    store32(out + 24, (uint32_t)g->edge_count);
    store32(out + 28, (uint32_t)g->gossip_count);
    store64(out + 32, g->next_gossip_id);
    store_double(out + 40, g->time_s);
    for (size_t i = 0; i < g->edge_count; ++i) {
        encode_edge(out + offset, &g->edges[i]);
        offset += EDGE_RECORD;
    }
    for (size_t i = 0; i < g->gossip_count; ++i) {
        encode_gossip(out + offset, &g->gossip[i]);
        offset += GOSSIP_RECORD;
    }
    store64(out + offset, checksum(out, offset));
    *out_written = size;
    return ZNSOC_OK;
}

static bool edge_sequence_valid(const uint8_t *data, const struct header_values *header)
{
    for (size_t i = 0; i < header->edges; ++i) {
        znsoc_edge edge = decode_edge(data + HEADER + i * EDGE_RECORD);
        if (!znsoc__edge_valid(&edge) || edge.last_interaction_s > header->time ||
            load64(data + HEADER + i * EDGE_RECORD + 80) != 0) return false;
        for (size_t j = 0; j < i; ++j) {
            znsoc_edge prior = decode_edge(data + HEADER + j * EDGE_RECORD);
            if (prior.from_id == edge.from_id && prior.to_id == edge.to_id) return false;
        }
    }
    return true;
}

static bool gossip_sequence_valid(const uint8_t *data, const struct header_values *header)
{
    size_t start = HEADER + header->edges * EDGE_RECORD;
    uint64_t largest = 0;
    for (size_t i = 0; i < header->gossip; ++i) {
        znsoc_gossip rumor = decode_gossip(data + start + i * GOSSIP_RECORD);
        if (!znsoc__gossip_valid(&rumor) || rumor.created_s > header->time ||
            load32(data + start + i * GOSSIP_RECORD + 68) != 0) return false;
        if (rumor.id > largest) largest = rumor.id;
        for (size_t j = 0; j < i; ++j) {
            znsoc_gossip prior = decode_gossip(data + start + j * GOSSIP_RECORD);
            if (prior.id == rumor.id && prior.knower_id == rumor.knower_id) return false;
        }
    }
    return header->next_id > largest;
}

static bool decode_disjoint(const znsoc_graph *g, const znsoc_edge *edges,
                            size_t edge_capacity, const znsoc_gossip *gossip,
                            size_t gossip_capacity, const uint8_t *data, size_t size)
{
    size_t edge_bytes = edge_capacity * sizeof *edges;
    size_t gossip_bytes = gossip_capacity * sizeof *gossip;
    if (znsoc__alias(g, sizeof *g, edges, edge_bytes) ||
        znsoc__alias(g, sizeof *g, gossip, gossip_bytes) ||
        znsoc__alias(edges, edge_bytes, gossip, gossip_bytes)) return false;
    if (znsoc__alias(data, size, g, sizeof *g) ||
        znsoc__alias(data, size, edges, edge_bytes) ||
        znsoc__alias(data, size, gossip, gossip_bytes)) return false;
    return true;
}

static znsoc_err validate_decode_storage(const znsoc_graph *g, const znsoc_edge *edges,
                                         size_t edge_capacity, const znsoc_gossip *gossip,
                                         size_t gossip_capacity, const uint8_t *data, size_t size)
{
    if (!g || !edges || !gossip || !data || !edge_capacity || !gossip_capacity)
        return ZNSOC_INVALID_ARG;
    if (edge_capacity > SIZE_MAX / sizeof *edges ||
        gossip_capacity > SIZE_MAX / sizeof *gossip) return ZNSOC_OVERFLOW;
    if (!decode_disjoint(g, edges, edge_capacity, gossip, gossip_capacity, data, size))
        return ZNSOC_INVALID_ARG;
    return ZNSOC_OK;
}

znsoc_err znsoc_decode(znsoc_graph *g, znsoc_edge *edges, size_t edge_capacity,
                       znsoc_gossip *gossip, size_t gossip_capacity,
                       const uint8_t *data, size_t size)
{
    struct header_values header;
    znsoc_err error = validate_decode_storage(g, edges, edge_capacity, gossip,
                                              gossip_capacity, data, size);
    size_t offset;
    if (error != ZNSOC_OK) return error;
    error = parse_header(data, size, &header);
    if (error != ZNSOC_OK) return error;
    if (header.edges > edge_capacity || header.gossip > gossip_capacity)
        return ZNSOC_CAPACITY;
    if (!edge_sequence_valid(data, &header) || !gossip_sequence_valid(data, &header))
        return ZNSOC_CORRUPT;
    offset = HEADER;
    for (size_t i = 0; i < header.edges; ++i) {
        edges[i] = decode_edge(data + offset);
        offset += EDGE_RECORD;
    }
    for (size_t i = 0; i < header.gossip; ++i) {
        gossip[i] = decode_gossip(data + offset);
        offset += GOSSIP_RECORD;
    }
    *g = (znsoc_graph){.edges = edges, .edge_count = header.edges,
                       .edge_capacity = edge_capacity, .gossip = gossip,
                       .gossip_count = header.gossip, .gossip_capacity = gossip_capacity,
                       .next_gossip_id = header.next_id, .time_s = header.time};
    return ZNSOC_OK;
}
