/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdc_internal.h"

static_assert((uint32_t)ZDC_MAX_TASKS == (uint32_t)ZCOMP_MAX_JOBS,
              "task and placement bounds agree");
static_assert((uint32_t)ZDC_MAX_WORKERS == (uint32_t)ZCOMP_MAX_WORKERS,
              "worker bounds agree");
static_assert(sizeof(((zdc_session *)0)->graph_work) == 520,
              "graph workspace covers 64 nodes");
