/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVW_INTERNAL_H
#define ZVW_INTERNAL_H

#include "zvehiclewear/zvehiclewear.h"

bool zvwi_vehicle_ok(const struct zvw_vehicle *vehicle);
bool zvwi_input_ok(const struct zvw_input *input);
void zvwi_integrate(struct zvw_vehicle *vehicle, const struct zvw_input *input);

#endif
