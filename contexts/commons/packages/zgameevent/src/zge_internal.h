/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGE_INTERNAL_H
#define ZGE_INTERNAL_H

#include "zgameevent/zgameevent.h"

#define ZGE_MAGIC UINT32_C(0x5a474556)
#define ZGE_HANDLE_TYPE UINT8_C(0x47)

bool zge_ready(const struct zge_bus *bus);
bool zge_overlap(const void *a, size_t a_bytes,
                 const void *b, size_t b_bytes);
bool zge_bus_alias(const struct zge_bus *bus,
                   const void *memory, size_t bytes);
void zge_settle_subscriptions(struct zge_bus *bus);
void zge_digest_event(struct zge_bus *bus,
                      const struct zge_event *event);

#endif
