/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDC_INTERNAL_H
#define ZDC_INTERNAL_H

#include "zdistcook/zdistcook.h"

#include <string.h>

#define ZDC_SESSION_STATE UINT32_C(0x5a644331)
#define ZDC_CAS_STATE UINT32_C(0x5a644341)
#define ZDC_CAS_DOMAIN UINT64_C(0x5a444341)

size_t zdc_task_index(const zdc_session *session, uint32_t task_id);
size_t zdc_worker_index(const zdc_session *session, uint32_t worker_id);
bool zdc_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
bool zdc_external_ok(const zdc_session *session, const void *ptr, size_t bytes);
zdc_err zdc_session_valid(const zdc_session *session);
zdc_err zdc_dag_order(const zdc_session *session, size_t order[ZDC_MAX_TASKS]);
zdc_err zdc_key_parts(const zdc_task *task, const uint64_t *dep_digests,
                      uint64_t *out);
void zdc_set_node_content(zag_asset *asset, uint64_t source_digest);

#endif
