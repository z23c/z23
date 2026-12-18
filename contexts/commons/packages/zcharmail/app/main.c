/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Demonstration only: the fixed key below is not a secret. */
#include "zcharmail/zcharmail.h"
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const uint8_t key[ZCM_KEY_LEN] = { 1 };
    static struct zcm_box box;
    struct zcm_message msg = { .from_game = "openworld", .to_game = "*",
                               .msg_seq = 1, .subject = "Hello",
                               .body = "See you in the sky." };
    struct zcm_envelope env;
    char addr[ZCM_ADDR_CAP];
    size_t idx[1];

    memset(msg.from_id, 0x11, sizeof msg.from_id);
    memset(msg.to_id, 0x22, sizeof msg.to_id);
    if (!zcm_box_init(&box, msg.to_id, NULL, 0) ||
        !zcm_seal(key, &msg, &env) || !zcm_box_deliver(&box, key, &env) ||
        zcm_box_filter_game(&box, "skycombat", idx, 1) != 1 ||
        !zcm_addr_format(box.msg[idx[0]].from_id, addr))
        return 1;
    printf("%s: %s\n", addr, box.msg[idx[0]].subject);
    return 0;
}
