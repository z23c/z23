/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTEXSTREAM_INTERNAL_H
#define ZTEXSTREAM_INTERNAL_H

#include "ztexstream/ztexstream.h"

typedef struct {
    const void *data;
    size_t count, width;
} zts_span;

bool zts_spans_disjoint(const zts_span *spans, size_t count);
bool zts_external_disjoint(const zts_manager *manager, zts_span a, zts_span b);
bool zts_manager_valid(const zts_manager *manager);
size_t zts_lower_bound(const zts_manager *manager, uint32_t texture_id);
size_t zts_texture_index(const zts_manager *manager, uint32_t texture_id);
zts_mip *zts_mip_at(zts_manager *manager, size_t texture_index, uint32_t mip);
const zts_mip *zts_mip_at_const(const zts_manager *manager, size_t texture_index,
                                uint32_t mip);
void zts_apply_feedback(zts_manager *manager);

#endif
