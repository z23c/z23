/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgeomstream/zgeomstream.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct demo {
    struct zgs_streamer streamer;
    unsigned uploads;
    unsigned releases;
};

static bool read_begin(void *context, uint64_t id, uint8_t *dst, size_t capacity)
{
    (void)context;
    memset(dst, (int)id, capacity);
    return true;
}

static enum zgs_io_result read_poll(void *context, uint64_t id)
{
    (void)context;
    (void)id;
    return ZGS_IO_COMPLETE;
}

static bool decompress(void *context, uint64_t id, const uint8_t *src, size_t sn,
                       uint8_t *dst, size_t dn)
{
    (void)context;
    (void)id;
    if (sn != dn) return false;
    memcpy(dst, src, dn);
    return true;
}

static bool upload(void *context, uint64_t id, const uint8_t *src, size_t bytes,
                   uint64_t fence)
{
    struct demo *demo = context;
    (void)id;
    (void)src;
    (void)bytes;
    (void)fence;
    ++demo->uploads;
    return true;
}

static bool retire(void *context, uint64_t id, uint64_t fence)
{
    (void)context;
    (void)id;
    (void)fence;
    return true;
}

static void release(void *context, uint64_t id)
{
    struct demo *demo = context;
    (void)id;
    ++demo->releases;
}

static struct zgs_page_desc page(uint64_t id, uint64_t parent, double error,
                                 bool pinned)
{
    return (struct zgs_page_desc){
        .page_id = id, .parent_page_id = parent, .compressed_bytes = 64,
        .uncompressed_vram_bytes = 64, .screen_error_metric = error,
        .center = {(double)id * 4, 0, 16}, .radius = 1, .pinned = pinned
    };
}

int main(void)
{
    struct demo demo = {0};
    struct zgs_page pages[4];
    struct zgs_job jobs[3] = {0};
    uint8_t compressed[3][64], uncompressed[3][64];
    for (size_t i = 0; i < 3; ++i) {
        jobs[i].compressed = compressed[i];
        jobs[i].uncompressed = uncompressed[i];
        jobs[i].compressed_capacity = 64;
        jobs[i].uncompressed_capacity = 64;
    }
    struct zgs_callbacks callbacks = {
        .context = &demo, .read_begin = read_begin, .read_poll = read_poll,
        .decompress = decompress, .upload = upload, .retire = retire, .release = release
    };
    if (zgs_streamer_init(&demo.streamer, pages, 4, jobs, 3, 192, &callbacks) != ZGS_OK)
        return 1;
    for (uint64_t i = 1; i <= 4; ++i) {
        struct zgs_page_desc desc = page(i, i == 1 ? 0 : 1, 20 - 2 * i, i == 1);
        if (zgs_register_page(&demo.streamer, &desc) != ZGS_OK) return 1;
    }
    for (uint64_t frame = 0; frame < 10; ++frame) {
        struct zgs_view view = {
            .position = {(double)frame, 0, 0}, .velocity = {1, 0, 0},
            .projection_scale = 100, .prediction_seconds = 0.5,
            .error_threshold = 0.01
        };
        size_t started = 0;
        if (zgs_update_view(&demo.streamer, &view) != ZGS_OK ||
            zgs_schedule_budgeted(&demo.streamer, 3, 64, &started) != ZGS_OK ||
            zgs_pump(&demo.streamer, 64, demo.streamer.next_fence - 1) != ZGS_OK) return 1;
        if (printf("frame=%" PRIu64 " started=%zu active=%" PRIu64
                   " retiring=%" PRIu64 " uploads=%u releases=%u\n",
                   frame, started, demo.streamer.active_vram_bytes,
                   demo.streamer.retiring_vram_bytes, demo.uploads,
                   demo.releases) < 0) return 1;
    }
    uint64_t digest = zgs_residency_digest(&demo.streamer);
    if (printf("residency digest: %016" PRIx64 "\n", digest) < 0) return 1;
    const struct zgs_page *root = zgs_find_page(&demo.streamer, 1);
    return !root || root->state != ZGS_PAGE_RESIDENT || !demo.releases || !digest;
}
