/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Summarise the .glb on standard input. */
#include "zgltfload/zgltfload.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static uint8_t buf[16u << 20];
    static zglb_layout layout;
    zglb_container file;
    size_t len = fread(buf, 1, sizeof(buf), stdin);
    if (fgetc(stdin) != EOF || ferror(stdin)) {
        fprintf(stderr, "zgltfload: unreadable or over 16 MiB\n");
        return 1;
    }
    if (!zglb_parse_container(buf, len, &file) ||
        !zglb_parse_mesh_layout(&file, &layout)) {
        fprintf(stderr, "zgltfload: not a supported binary glTF 2.0 mesh\n");
        return 1;
    }
    printf("vertices=%" PRIu32 " indices=%" PRIu32 " morph_targets=%" PRIu32 " skinned=%d\n",
           layout.vertex_count, layout.index_count, layout.target_count,
           layout.joints != ZGLB_NONE);
    return 0;
}
