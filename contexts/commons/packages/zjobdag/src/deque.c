/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zjd_internal.h"
#include <string.h>

static size_t slot(const zjd_deque *deque, size_t logical)
{
    size_t wrap = deque->capacity - deque->top;
    return logical >= wrap ? logical - wrap : deque->top + logical;
}

static bool output_ok(const zjd_deque *deque, const zjd_work *work)
{
    size_t bytes = 0;
    if (!work || !zjd_bytes(deque->capacity, sizeof *deque->slots, &bytes))
        return false;
    return !zjd_overlaps(work, sizeof *work, deque, sizeof *deque) &&
           !zjd_overlaps(work, sizeof *work, deque->slots, bytes);
}

zjd_status zjd_deque_init(zjd_deque *deque, zjd_work *slots, size_t capacity)
{
    size_t bytes;
    if (!deque || !slots || !capacity)
        return ZJD_ERR_ARGUMENT;
    if (!zjd_bytes(capacity, sizeof *slots, &bytes))
        return ZJD_ERR_OVERFLOW;
    if (zjd_overlaps(deque, sizeof *deque, slots, bytes))
        return ZJD_ERR_ARGUMENT;
    memset(deque, 0, sizeof *deque);
    deque->slots = slots;
    deque->capacity = capacity;
    deque->marker = ZJD_DEQUE_MARK;
    return ZJD_OK;
}

zjd_status zjd_deque_push(zjd_deque *deque, zjd_work work)
{
    if (!zjd_deque_ok(deque) || !work.worker_affinity_mask)
        return ZJD_ERR_ARGUMENT;
    if (deque->length == deque->capacity)
        return ZJD_ERR_FULL;
    deque->slots[slot(deque, deque->length)] = work;
    ++deque->length;
    return ZJD_OK;
}

zjd_status zjd_deque_pop(zjd_deque *deque, zjd_work *work)
{
    if (!zjd_deque_ok(deque) || !output_ok(deque, work))
        return ZJD_ERR_ARGUMENT;
    if (!deque->length)
        return ZJD_ERR_EMPTY;
    zjd_work result = deque->slots[slot(deque, deque->length - 1)];
    --deque->length;
    *work = result;
    return ZJD_OK;
}

zjd_status zjd_deque_steal(zjd_deque *deque, size_t worker, zjd_work *work)
{
    if (!zjd_deque_ok(deque) || worker >= ZJD_MAX_WORKERS ||
        !output_ok(deque, work))
        return ZJD_ERR_ARGUMENT;
    if (!deque->length)
        return ZJD_ERR_EMPTY;
    uint64_t bit = UINT64_C(1) << worker;
    for (size_t i = 0; i < deque->length; ++i) {
        zjd_work result = deque->slots[slot(deque, i)];
        if (!(result.worker_affinity_mask & bit))
            continue;
        for (size_t j = i + 1; j < deque->length; ++j)
            deque->slots[slot(deque, j - 1)] = deque->slots[slot(deque, j)];
        --deque->length;
        *work = result;
        return ZJD_OK;
    }
    return ZJD_ERR_AFFINITY;
}

size_t zjd_deque_size(const zjd_deque *deque)
{
    return zjd_deque_ok(deque) ? deque->length : 0;
}
