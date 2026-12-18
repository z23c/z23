#include "zrelaymesh/zrelaymesh.h"

#include <stdio.h>

int main(void)
{
    static zrm_mesh mesh;
    zrm_peer a = {.id = 1, .family = 4, .address = {192, 0, 2, 1},
                  .asn = 64500, .nat = ZRM_SYMMETRIC};
    zrm_peer b = {.id = 2, .family = 4, .address = {198, 51, 100, 2},
                  .asn = 64501, .nat = ZRM_SYMMETRIC};
    uint32_t ids[2];
    if (!zrm_init(&mesh, 4096, 2) || !zrm_register(&mesh, &a) ||
        !zrm_register(&mesh, &b) || zrm_select_diverse_peers(&mesh, 0, 2, 1, ids) != 2)
        return 1;
    uint64_t h = zrm_punch_begin(&mesh, ids[0], ids[1], 0);
    if (!zrm_punch_step(&mesh, h, 0).probe_both ||
        !zrm_punch_step(&mesh, h, 250).probe_both ||
        zrm_punch_step(&mesh, h, 500).state != ZRM_RELAY)
        return 1;
    if (!zrm_contribute(&mesh, a.id, 1024) ||
        !zrm_relay_admit_bytes(&mesh, h, a.id, 512, 501) ||
        !zrm_punch_step(&mesh, h, 5500).probe_both ||
        !zrm_punch_ack(&mesh, h, 5501))
        return 1;
    puts("Simulation: paired probes timed out, 512 relay bytes admitted, direct path confirmed.");
    return 0;
}
