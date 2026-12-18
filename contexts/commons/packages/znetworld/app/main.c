// SPDX-License-Identifier: Apache-2.0
#include "znetworld/znetworld.h"
#include <stdio.h>

int main(void)
{
    znw_entity e;
    znw_link link;
    znw_world w;
    znw_root digest;
    znw_edit edits[] = {
        { .region_id=7, .peer_id=2, .edit_seq=1, .operation=ZNW_PERM_EDIT_TERRAIN, .value=22 },
        { .region_id=7, .peer_id=1, .edit_seq=1, .operation=ZNW_PERM_EDIT_TERRAIN, .value=11 }
    };
    if (znw_own(&e, 42, 1, 6, 3) || znw_offer(&e, 1, 1, 2, 7, 4) ||
        znw_ack(&e, 2, 7, 1) || znw_commit(&e, 1, 1) || znw_write(&e, 2, 2, 22)) {
        fputs("handoff failed\n", stderr);
        return 1;
    }
    if (znw_connect(&link, 2, 6000, 60000) || znw_sample(&link, 2, 250, 0.15) ||
        znw_open(&w, 7) || znw_permit(&w, 1, ZNW_PERM_EDIT_TERRAIN) ||
        znw_permit(&w, 2, ZNW_PERM_EDIT_TERRAIN) ||
        znw_apply(&w, edits, 2) || znw_digest(&w, &digest)) {
        fputs("snapshot or edit failed\n", stderr);
        return 1;
    }
    printf("owner=%llu epoch=%llu hz=%u digest=", (unsigned long long)e.owner_peer_id,
           (unsigned long long)e.auth_epoch, (unsigned)link.hz);
    for (size_t i = 0; i < 32; ++i)
        printf("%02x", (unsigned)digest.bytes[i]);
    putchar('\n');
    return 0;
}
