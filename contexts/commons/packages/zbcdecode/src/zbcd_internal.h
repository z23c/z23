/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Package-local prototypes. Not installed.
 */
#ifndef ZBCD_INTERNAL_H
#define ZBCD_INTERNAL_H

#include "zbcdecode/zbcdecode.h"

/* force_four selects the four-color palette even when c0 <= c1. */
int zbd_bc1_decode(const uint8_t *block, uint8_t *rgba, int force_four);

#endif
