/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
#include <math.h>

static void timings(const struct zgm_deploy_receipt *r, uint64_t values[7])
{
    values[0] = r->request_ack_us;
    values[1] = r->compile_us;
    values[2] = r->shadow_verify_us;
    values[3] = r->swap_us;
    values[4] = r->r1_proof_us;
    values[5] = r->frame_p95_us;
    values[6] = r->frame_p99_us;
}

uint64_t zgm_receipt_digest(const struct zgm_deploy_receipt *r)
{
    if (!r)
        return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    uint64_t values[7];
    timings(r, values);
    for (unsigned i = 0; i < 7; ++i)
        zgm_fold(&d, values[i]);
    zgm_fold(&d, r->dropped_frames);
    uint8_t flag = r->rolled_back;
    zcontract_digest_update(&d, &flag, 1);
    return zcontract_digest_finish(&d);
}

enum zgm_status zgm_check_latency_regression(const struct zgm_deploy_receipt *baseline,
    const struct zgm_deploy_receipt *current, double ratio, uint32_t *out)
{
    if (!zgm_separate(ZGM_OBJECT(out), ZGM_OBJECT(baseline)) ||
        !zgm_separate(ZGM_OBJECT(out), ZGM_OBJECT(current)) || !isfinite(ratio) || ratio < 1)
        return ZGM_ERR_INVALID;
    uint64_t before[7], after[7];
    timings(baseline, before);
    timings(current, after);
    uint32_t flags = current->dropped_frames ? ZGM_REG_DROPPED : 0;
    for (unsigned i = 0; i < 7; ++i) {
        if (after[i] > before[i] && (ratio == 1 || !before[i] ||
            (double)after[i] / (double)before[i] > ratio))
            flags |= 1u << i;
    }
    *out = flags;
    return ZGM_OK;
}
