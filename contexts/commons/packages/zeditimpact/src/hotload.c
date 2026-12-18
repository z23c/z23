/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zhotload_status inputs_ok(zhotload *m, const zei_buffers *b, const zei_plan *p,
                               const zhotload_candidate *candidates, size_t count)
{
    const zei_span spans[] = {
        ZEI_OBJECT(m), ZEI_ARRAY(m->slots, m->slot_capacity),
        ZEI_ARRAY(m->revisions, m->revision_capacity),
        ZEI_ARRAY(m->staged, m->staged_capacity),
        ZEI_ARRAY(m->dependencies, m->dependency_capacity),
        ZEI_OBJECT(b), ZEI_OBJECT(p), ZEI_ARRAY(b->hotload, b->hotload_capacity),
        ZEI_ARRAY(candidates, count),
    };
    size_t n = sizeof spans / sizeof spans[0];
    enum zcontract_err status = zei_disjoint(spans, n);
    if (status != ZCONTRACT_OK)
        return status == ZCONTRACT_OVERFLOW ? ZHOTLOAD_ERR_OVERFLOW : ZHOTLOAD_ERR_ALIAS;
    for (size_t i = 0; i < count; ++i) {
        if (candidates[i].asset_id != b->hotload[i]) return ZHOTLOAD_ERR_INVALID;
        /* Dependencies may share immutable storage across candidates. */
        zei_span with_deps[] = {spans[0], spans[1], spans[2], spans[3], spans[4],
            ZEI_ARRAY(candidates[i].dependencies, candidates[i].dependency_count)};
        status = zei_disjoint(with_deps, sizeof with_deps / sizeof with_deps[0]);
        if (status != ZCONTRACT_OK)
            return status == ZCONTRACT_OVERFLOW ? ZHOTLOAD_ERR_OVERFLOW : ZHOTLOAD_ERR_ALIAS;
    }
    return ZHOTLOAD_OK;
}

zhotload_status zei_stage_hotload(zhotload *manager, const zei_buffers *buffers,
                                 const zei_plan *plan,
                                 const zhotload_candidate *candidates,
                                 size_t count, zhotload_validator validator,
                                 void *context)
{
    if (!manager || !buffers || !plan || !candidates || !validator || !buffers->hotload)
        return ZHOTLOAD_ERR_NULL;
    if (!count || count != plan->hotload_count || count > buffers->hotload_capacity)
        return ZHOTLOAD_ERR_INVALID;
    zhotload_status status = inputs_ok(manager, buffers, plan, candidates, count);
    if (status != ZHOTLOAD_OK) return status;
    status = zhotload_tx_begin(manager);
    if (status != ZHOTLOAD_OK) return status;
    for (size_t i = 0; i < count; ++i) {
        status = zhotload_stage(manager, &candidates[i]);
        if (status != ZHOTLOAD_OK) {
            zhotload_tx_abort(manager);
            return status;
        }
    }
    return zhotload_tx_validate(manager, validator, context);
}
