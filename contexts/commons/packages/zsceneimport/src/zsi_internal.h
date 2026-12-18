/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSI_INTERNAL_H
#define ZSI_INTERNAL_H

#include "zsceneimport/zsceneimport.h"

zsi_status zsi_publish(zsi_pipeline *p, uint64_t frame, uint64_t fence);

#endif
