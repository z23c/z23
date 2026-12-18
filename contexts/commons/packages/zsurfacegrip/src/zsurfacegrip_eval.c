/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip_internal.h"

enum zcontract_err zsg_evaluate(const struct zsg_request *req, struct zsg_grip *out)
{
    struct zsg_grip next;

    if (!req || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zsg_request_ok(req))
        return ZCONTRACT_OUT_OF_RANGE;
    zsg_compose(req, &next);
    if (!zsg_grip_sane(&next))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = next;
    return ZCONTRACT_OK;
}
