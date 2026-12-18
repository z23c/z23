/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMUN_INTERNAL_H
#define ZMUN_INTERNAL_H

#include "zmunicipal/zmunicipal.h"

#define ZMUN_OPS_MAGIC UINT32_C(0x5A4D554E)
#define ZMUN_AUDIO_MAGIC UINT32_C(0x5A4D4155)
#define ZMUN_SNAP_MAGIC UINT32_C(0x4E554D5A)
#define ZMUN_SNAP_VERSION UINT32_C(1)
#define ZMUN_PI2 6.28318530717958647692

double zmun_clamp(double v, double lo, double hi);
enum zcontract_err zmun_validate_loadout(const zmun_loadout *l);
enum zcontract_err zmun_validate_segment(const zmun_segment *s);
enum zcontract_err zmun_validate_mission(const zmun_mission *m, uint32_t seg_count);
void zmun_eval_missions(zmun_ops *ops);

#endif
