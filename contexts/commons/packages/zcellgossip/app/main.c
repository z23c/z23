// SPDX-License-Identifier: Apache-2.0
#include "zcellgossip/zcellgossip.h"
#include <stdio.h>

static void report(void *context, zcg_kind kind, unsigned peer, zcg_message m)
{
    (void)context;
    static const char *const names[] = {
        "SUBSCRIBE", "UNSUBSCRIBE", "GRAFT", "PRUNE", "PUSH", "IHAVE", "IWANT"
    };
    printf("%s peer=%u id=%llu ttl=%u\n", names[kind], peer,
           (unsigned long long)m.id, (unsigned)m.ttl);
}

int main(void)
{
    zcg_router r;
    zcg_cell cell = {0};
    if (!zcg_init(&r, false, 128, report, NULL) ||
        !zcg_set_neighborhood(&r, 0, 0, 0, 1)) return 1;
    for (unsigned p = 0; p < 8; ++p)
        if (!zcg_subscribe(&r, cell, p, true)) return 1;
    zcg_maintain_mesh(&r);
    if (!zcg_publish(&r, (zcg_message){cell, 1, 128, 3}) ||
        !zcg_publish(&r, (zcg_message){cell, 2, 4096, 3}) ||
        !zcg_ihave(&r, 7, (zcg_message){cell, 3, 512, 2})) return 1;
    return fflush(stdout) == EOF || ferror(stdout);
}
