/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zgamemodule/zgamemodule.h>
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zgm_deploy_receipt baseline = {1, 100, 3, 4, 5, 6, 7, 0, false, 0};
    struct zgm_deploy_receipt current = baseline;
    current.compile_us = 121;
    current.dropped_frames = 1;
    current.digest = zgm_receipt_digest(&current);
    uint32_t flags;
    if (zgm_check_latency_regression(&baseline, &current, 1.20, &flags) != ZGM_OK ||
        flags != (ZGM_REG_COMPILE | ZGM_REG_DROPPED) ||
        current.digest != UINT64_C(0x0298f1835d93afad))
        return 1;
    printf("%016" PRIx64 "\n", current.digest);
    return 0;
}
