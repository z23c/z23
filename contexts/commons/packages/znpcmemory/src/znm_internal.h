/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNM_INTERNAL_H
#define ZNM_INTERNAL_H

#include "znpcmemory/znpcmemory.h"

bool znm_episode_valid_(const znm_episode *episode);
bool znm_store_valid_(const znm_store *store);
bool znm_overlap_(const void *a, size_t a_size, const void *b, size_t b_size);

#endif
