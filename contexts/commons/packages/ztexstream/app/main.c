/* SPDX-License-Identifier: Apache-2.0 */
#include "ztexstream/ztexstream.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zts_manager manager;
    zts_texture textures[2];
    zts_mip mips[4];
    zts_ticket tickets[2];
    zts_upload uploads[2];
    zts_config config = {12, 8, 4};
    if (ztexstream_init(&manager, config, textures, 2, mips, 4, tickets, 2) != ZTS_OK)
        return 1;
    const uint64_t bytes[] = {4, 2};
    for (uint32_t id = 1; id <= 2; ++id) {
        zts_texture_desc desc = {id, 2, 2, 2, 1, bytes};
        if (ztexstream_register(&manager, &desc) != ZTS_OK) return 2;
    }
    zts_feedback feedback = {2, 0, 800};
    if (ztexstream_feedback(&manager, 1, &feedback, 1) != ZTS_OK) return 3;
    size_t count = 0;
    if (ztexstream_tick(&manager, 1, 0, uploads, 2, &count) != ZTS_OK) return 4;
    for (size_t i = 0; i < count; ++i) {
        printf("upload texture=%" PRIu32 " mip=%" PRIu32 " bytes=%" PRIu64
               " offset=%" PRIu64 " fence=%" PRIu64 "\n",
               uploads[i].texture_id, uploads[i].mip, uploads[i].bytes,
               uploads[i].offset, uploads[i].fence);
    }
    printf("active=%" PRIu64 " resident=%" PRIu64 " digest=%016" PRIx64 "\n",
           manager.active_vram_bytes, manager.resident_vram_bytes,
           ztexstream_digest(&manager));
    return 0;
}
