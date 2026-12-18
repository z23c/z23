/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJE_SCHEDULE_H
#define ZJE_SCHEDULE_H

#include "zjobexec/zjobexec.h"

uint64_t zje_now_ns(void);
void zje_batch_finished(zje_batch *batch);
/* Called with the pool mutex held, by owner when owner is non-null. */
void zje_enqueue(zje_pool *pool, zje_worker *owner, uint32_t index);

#endif
