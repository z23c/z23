// SPDX-License-Identifier: Apache-2.0
#include "zterrainpatch/zterrainpatch.h"

#include <stdio.h>

int main(void)
{
    ztp_entry entries[2], restored_entries[2];
    ztp_layer layer, restored;
    const ztp_stamp pad = {
        .kind = ZTP_FLATTEN_PAD, .p0 = {20, 10, 20}, .radius_m = 3, .skirt_m = 4
    };
    const ztp_stamp paint = {
        .kind = ZTP_PAINT_MATERIAL, .p0 = {20, 0, 20}, .radius_m = 3, .material = 7
    };
    zcontract_handle handle;
    uint8_t bytes[180];
    double height;
    uint32_t material;

    if (!ztp_init(&layer, entries, 2) || !ztp_init(&restored, restored_entries, 2)
        || !ztp_append(&layer, &pad, &handle) || !ztp_append(&layer, &paint, &handle))
        return 1;
    const size_t size = ztp_encode(&layer, bytes, sizeof(bytes));
    if (!size || !ztp_decode(&restored, bytes, size)
        || !ztp_eval_height(&restored, 9.0, 20.0, 20.0, &height, &material)
        || height != 10.0 || material != 7)
        return 1;
    printf("Restored pad at %.1f metres with material %u\n", height, (unsigned)material);
    return 0;
}
