/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMEDIA_H
#define ZMEDIA_H
#include <stddef.h>
#include <stdint.h>

enum { ZMEDIA_TILE = 16, ZMEDIA_HEADER = 32, ZMEDIA_FRAGMENTS = 8192 };
/* Packed RGBA8. A null previous frame requests every tile. Zero reports that the frame did not fit. */
size_t zmedia_encode(const uint8_t *frame, const uint8_t *previous, unsigned width, unsigned height,
                     uint8_t *out, size_t capacity);
/* Applies a delta onto the frame buffer. */
bool zmedia_decode(uint8_t *frame, unsigned width, unsigned height, const uint8_t *delta,
                   size_t size);

typedef struct {
    uint64_t pts, dts;
} zmedia_time;
typedef struct {
    zmedia_time time;
    uint32_t size;
    uint16_t stride, received;
    uint8_t seen[ZMEDIA_FRAGMENTS / 8];
} zmedia_rx;
typedef enum { ZMEDIA_INVALID = -1, ZMEDIA_MORE, ZMEDIA_COMPLETE } zmedia_result;
size_t zmedia_packets(size_t size, size_t mtu);
size_t zmedia_packet(const uint8_t *data, size_t size, zmedia_time time, size_t index, uint8_t *out,
                     size_t mtu);
/* Zero initialize once. Keep the same output buffer throughout each frame. */
zmedia_result zmedia_receive(zmedia_rx *rx, const uint8_t *packet, size_t length, uint8_t *out,
                             size_t capacity);

enum { ZMEDIA_H264 = 1, ZMEDIA_HEVC = 2, ZMEDIA_AV1 = 4, ZMEDIA_VP9 = 8, ZMEDIA_OPUS = 16 };
typedef struct {
    unsigned hw_encode, hw_decode, max_width, max_height;
} zmedia_caps;
bool zmedia_supports(zmedia_caps caps, unsigned codec, bool encode, unsigned width,
                     unsigned height);

enum {
    ZIDENTITY_NET = 1,
    ZIDENTITY_VOICE = 2,
    ZIDENTITY_PUBLISH = 4,
    ZIDENTITY_COMPUTE = 8,
    ZIDENTITY_STORAGE = 16,
    ZIDENTITY_ADMIN = 32,
    ZIDENTITY_ALL = 63
};
typedef struct {
    uint64_t id;
    char name[48];
} zidentity_profile;
typedef struct {
    uint64_t subject, scope, issued, expires, permissions, tag;
} zidentity_grant;
bool zidentity_issue(zidentity_grant *grant, const zidentity_profile *user, uint64_t scope,
                     unsigned permissions, uint64_t now, uint64_t ttl, const uint8_t key[16]);
bool zidentity_verify(const zidentity_grant *grant, const zidentity_profile *user, uint64_t scope,
                      unsigned required, uint64_t now, const uint8_t key[16]);
bool zidentity_display(const zidentity_profile *user, char *out, size_t capacity);

enum { ZCOMPUTE_MAX = 16 };
typedef struct {
    uint16_t cpu, gpu, vram, bandwidth, cost;
    uint8_t load;
    bool trusted, local;
} zcompute_node;
typedef struct {
    size_t node;
    uint64_t begin, end;
} zcompute_shard;
size_t zcompute_plan(uint64_t items, const zcompute_node *nodes, size_t count,
                     zcompute_shard out[ZCOMPUTE_MAX]);

enum { ZDELIVERY_CHUNK = 256, ZDELIVERY_MAX = 64, ZDELIVERY_DEPTH = 6, ZDELIVERY_CACHE = 8 };
typedef struct {
    uint8_t bytes[32];
} zdelivery_hash;
typedef struct {
    zdelivery_hash nodes[128];
    size_t size;
} zdelivery_tree;
typedef struct {
    zdelivery_hash siblings[ZDELIVERY_DEPTH];
} zdelivery_proof;
typedef struct {
    zdelivery_hash root;
    size_t size;
    uint64_t missing;
} zdelivery_resume;
typedef struct {
    zdelivery_hash root;
    size_t index, length;
    uint8_t data[ZDELIVERY_CHUNK];
} zdelivery_entry;
typedef struct {
    zdelivery_entry entries[ZDELIVERY_CACHE];
} zdelivery_cache;
bool zdelivery_build(zdelivery_tree *tree, const uint8_t *data, size_t size);
bool zdelivery_prove(const zdelivery_tree *tree, size_t index, zdelivery_proof *proof);
bool zdelivery_verify(const zdelivery_hash *root, size_t size, size_t index, const uint8_t *chunk,
                      size_t length, const zdelivery_proof *proof);
bool zdelivery_start(zdelivery_resume *resume, const zdelivery_hash *root, size_t size);
bool zdelivery_accept(zdelivery_resume *resume, size_t index, const uint8_t *chunk, size_t length,
                      const zdelivery_proof *proof, zdelivery_cache *cache);
size_t zdelivery_get(zdelivery_cache *cache, const zdelivery_hash *root, size_t index, uint8_t *out,
                     size_t capacity);
#endif
