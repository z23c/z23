/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Demo: cold cook, warm cook, one texture edit, then budgeted streaming.
 */
#include "zcook/zcook.h"
#include <inttypes.h>
#include <stdio.h>

enum { TEXTURE = 1, MESH, MATERIAL, SCENE, AUDIO };

static struct zcook_dag dag;
static struct zcook_stream stream;
static struct zcook_frame frame;
static struct zcook_cache_entry entries[16];

/* Stand-in importer: the output identity is the recipe key. */
static bool import_asset(void *ctx, const struct zcook_node *node,
                         const struct zcook_hash *key, struct zcook_cooked *out)
{
    (void)ctx;
    *out = (struct zcook_cooked){*key, node->id * 1024u, node->id * 512u};
    return true;
}

static bool add(uint32_t id, enum zcook_kind kind, const uint32_t *deps, uint32_t n)
{
    struct zcook_hash source;
    uint8_t tag = (uint8_t)id;
    return zcook_hash_bytes(&tag, 1, &source) == ZCOOK_OK &&
           zcook_dag_add(&dag, id, kind, &source, deps, n) == ZCOOK_OK;
}

static bool build_graph(void)
{
    const uint32_t texture[] = {TEXTURE}, scene[] = {MESH, MATERIAL};
    zcook_dag_init(&dag);
    return add(SCENE, ZCOOK_KIND_SCENE, scene, 2) &&
           add(MATERIAL, ZCOOK_KIND_MATERIAL, texture, 1) &&
           add(TEXTURE, ZCOOK_KIND_TEXTURE, nullptr, 0) &&
           add(MESH, ZCOOK_KIND_MESH, nullptr, 0) && add(AUDIO, ZCOOK_KIND_AUDIO, nullptr, 0);
}

static bool cook(const struct zcook_build *build, const char *label)
{
    struct zcook_report report;
    if (zcook_build_run(build, &report) != ZCOOK_OK)
        return false;
    printf("%s cooked=%" PRIu32 " skipped=%" PRIu32 "\n", label, report.cooked,
           report.skipped);
    return true;
}

static bool stream_demo(void)
{
    struct zcook_view view = {.velocity = {10, 0, 0}, .forward = {1, 0, 0},
                              .lookahead_ticks = 60};
    if (zcook_stream_init(&stream, 4u << 20, 100000, 500) != ZCOOK_OK ||
        zcook_stream_submit(&stream, TEXTURE, ZCOOK_TIER_NEAR_VISIBLE,
                            (struct zcook_vec3){900, 0, 0}, 6u << 20) != ZCOOK_OK ||
        zcook_stream_submit(&stream, AUDIO, ZCOOK_TIER_BACKGROUND,
                            (struct zcook_vec3){100, 0, 0}, 1u << 20) != ZCOOK_OK)
        return false;
    for (unsigned n = 1; stream.count; ++n) {
        if (zcook_stream_frame(&stream, &view, &frame) != ZCOOK_OK)
            return false;
        printf("frame %u bytes=%" PRIu64 " uploads=%" PRIu32 "\n", n, frame.bytes,
               frame.upload_count);
    }
    return true;
}

int main(void)
{
    struct zcook_cache cache;
    struct zcook_hash edited, digest;
    struct zcook_build build = {&dag, &cache, import_asset, nullptr, 1, 1};
    if (!build_graph() ||
        zcook_cache_init(&cache, entries, 16, 1u << 20, 1u << 20) != ZCOOK_OK ||
        !cook(&build, "cold") || !cook(&build, "warm") ||
        zcook_hash_bytes("edit", 4, &edited) != ZCOOK_OK ||
        zcook_dag_set_source(&dag, TEXTURE, &edited, nullptr) != ZCOOK_OK ||
        !cook(&build, "texture edit") || !stream_demo() ||
        zcook_digest(&dag, &cache, &stream, &digest) != ZCOOK_OK)
        return 1;
    printf("digest=");
    for (unsigned i = 0; i < ZCOOK_HASH_BYTES; ++i)
        printf("%02x", digest.b[i]);
    printf("\n");
    return 0;
}
