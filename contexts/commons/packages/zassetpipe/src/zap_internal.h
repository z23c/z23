/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAP_INTERNAL_H
#define ZAP_INTERNAL_H

#include "zassetpipe/zassetpipe.h"

#include <stdbool.h>

#define ZAP_MAGIC UINT32_C(0x5a415031)

bool zap_overlap(const void *a, size_t an, const void *b, size_t bn);
bool zap_hash_ok(const struct zap_hash *hash);
bool zap_same_recipe(const struct zap_node *a, const struct zap_node *b);
bool zap_terminal(enum zap_state state);
bool zap_valid(const struct zap *pipe);
uint16_t zap_closure(const struct zap *pipe, zap_id root,
                     zap_id out[ZAP_MAX_NODES]);
void zap_settle(struct zap *pipe);

#endif
