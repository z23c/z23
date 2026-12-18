/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEI_INTERNAL_H
#define ZEI_INTERNAL_H

#include "zeditimpact/zeditimpact.h"

typedef struct {
    const void *data;
    size_t count, width;
} zei_span;

#define ZEI_OBJECT(p) { (p), 1, sizeof *(p) }
#define ZEI_ARRAY(p, n) { (p), (n), sizeof *(p) }
#define ZEI_BYTES(p, n) { (p), (n), 1 }

enum zcontract_err zei_disjoint(const zei_span *spans, size_t count);
bool zei_slice_valid(zei_slice slice, size_t count);
enum zcontract_err zei_validate(const zei_request *r, const zei_buffers *b,
                               zei_plan *plan);
enum zcontract_err zei_capture(const zei_request *r, const zei_buffers *b);
enum zcontract_err zei_graph_error(zag_status status);
uint64_t zei_digest(const zei_buffers *b, const zei_plan *p);

#endif
