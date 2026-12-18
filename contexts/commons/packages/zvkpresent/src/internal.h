/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVP_INTERNAL_H
#define ZVP_INTERNAL_H
#include "zvkpresent/zvkpresent.h"

enum zvp_status zvp_vk(struct zvp_presenter *, VkResult);
enum zvp_status zvp_ring_status(struct zvp_presenter *, enum zvk_status);
enum zvp_status zvp_refresh(struct zvp_presenter *);
void zvp_drop_chain(struct zvp_presenter *);
enum zvp_status zvp_idle(struct zvp_presenter *);
enum zvp_status zvp_acquire(struct zvp_presenter *, uint32_t *, bool *);
enum zvp_status zvp_present(struct zvp_presenter *, uint32_t);
enum zvp_status zvp_preflight(const struct zvp_presenter *, const struct zvp_frame *);
enum zvp_status zvp_record(struct zvp_presenter *, const struct zvp_frame *, uint32_t,
                           struct zvp_result *);
#endif
