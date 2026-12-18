/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWEB_INTERNAL_H
#define ZWEB_INTERNAL_H

#include "zworldevent/zworldevent.h"

bool zweb_valid_spec(const zweb_spec *spec);
bool zweb_valid_chain(const zweb_scheduler *world, zcontract_handle event,
                      zcontract_handle prerequisite);
const zweb_event *zweb_lookup(const zweb_scheduler *world, zcontract_handle handle);
bool zweb_overlap(const zweb_spec *a, const zweb_spec *b);
bool zweb_blocked(const zweb_scheduler *world, const zweb_event *event);
bool zweb_next_window(const zweb_event *event, zweb_time *next);
uint32_t zweb_phase_at(const zweb_event *event, zweb_time now);
void zweb_record(zweb_scheduler *world, const zweb_event *event);
void zweb_settle(zweb_scheduler *world);

#endif
