// SPDX-License-Identifier: Apache-2.0
#ifndef ZCELLGOSSIP_H
#define ZCELLGOSSIP_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZCG_CELLS = 27, ZCG_PEERS = 256, ZCG_CACHE = 256,
    ZCG_WORDS = (ZCG_PEERS + 63u) / 64u,
    ZCG_D_LOW = 4, ZCG_D_TARGET = 6, ZCG_D_HIGH = 8,
    ZCG_LOCAL = ZCG_PEERS
};

typedef struct { int32_t x, y, z; } zcg_cell;
typedef struct {
    zcg_cell cell;
    uint64_t id;
    size_t bytes;
    uint8_t ttl;
} zcg_message;

typedef enum {
    ZCG_SUBSCRIBE, ZCG_UNSUBSCRIBE, ZCG_GRAFT, ZCG_PRUNE,
    ZCG_PUSH, ZCG_IHAVE, ZCG_IWANT
} zcg_kind;

// Synchronous, non-reentrant. ZCG_LOCAL identifies a local topic change.
typedef void (*zcg_emit)(void *context, zcg_kind kind, unsigned peer, zcg_message msg);

// Fixed peer bitset: slot p is bit p % 64 of word p / 64. Never heap-backed.
typedef struct { uint64_t word[ZCG_WORDS]; } zcg_mask;
typedef struct { zcg_cell cell; zcg_mask members, mesh; } zcg_topic;
typedef struct { int score; uint8_t group; } zcg_peer;
typedef struct {
    zcg_emit emit;
    void *context;
    size_t eager_threshold_bytes;
    bool spatial;
    unsigned count, next, used, request;
    zcg_topic topics[ZCG_CELLS];
    zcg_peer peers[ZCG_PEERS];
    uint64_t seen[ZCG_CACHE];
    zcg_message pending[ZCG_CACHE];
} zcg_router;

// Caller owns storage. Treat fields as read-only after successful initialization.
bool zcg_init(zcg_router *r, bool spatial, size_t threshold, zcg_emit emit, void *context);
bool zcg_set_neighborhood(zcg_router *r, int32_t x, int32_t y, int32_t z, unsigned radius);
// Peer slots 0..255 default to score and diversity group zero.
bool zcg_set_peer(zcg_router *r, unsigned peer, int score, uint8_t group);
bool zcg_subscribe(zcg_router *r, zcg_cell cell, unsigned peer, bool joined);
bool zcg_graft(zcg_router *r, zcg_cell cell, unsigned peer);
void zcg_maintain_mesh(zcg_router *r);
unsigned zcg_degree(const zcg_router *r, zcg_cell cell);

// Supply authenticated metadata. The transport owns and verifies payloads.
bool zcg_publish(zcg_router *r, zcg_message msg);
bool zcg_receive(zcg_router *r, unsigned from, zcg_message msg);
bool zcg_ihave(zcg_router *r, unsigned from, zcg_message msg);
bool zcg_cancel(zcg_router *r, uint64_t id);
#endif
