// SPDX-License-Identifier: Apache-2.0
#ifndef ZVTX_INTERNAL_H
#define ZVTX_INTERNAL_H
#include "zvtex/zvtex.h"

typedef struct {
    const void *data;
    size_t count, width;
} zvtx_span;

bool zvtx_disjoint(const zvtx_cache *cache, zvtx_span a, zvtx_span b, zvtx_span c);
bool zvtx_valid(const zvtx_cache *cache, zvtx_tile tile);
size_t zvtx_index(const zvtx_cache *cache, zvtx_tile tile);
zvtx_mapping zvtx_location(const zvtx_cache *cache, size_t index, uint32_t mip);
#endif
