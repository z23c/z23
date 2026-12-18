/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Select the host network change subscription adapter.
 */
#ifndef ZCL_ADAPTERS_NETWORK_CHANGE_H
#define ZCL_ADAPTERS_NETWORK_CHANGE_H

#include "ports/network_change_port.h"

/* An empty port means the host has no native subscription adapter. */
struct network_change_port network_change_default(void);

#if defined(_WIN32) && defined(ZCL_NETWORK_CHANGE_ACCEPTANCE)
void network_change_win_inject(void *self, uint32_t events);
bool network_change_win_batch_processed(void *self);
void *network_change_win_power_context(void *self);
bool network_change_win_power_callback(void *context, void *entered, void *release);
void network_change_win_power_drain_event(void *event);
void network_change_win_fail_power_unregister(unsigned attempts);
#endif

#endif
