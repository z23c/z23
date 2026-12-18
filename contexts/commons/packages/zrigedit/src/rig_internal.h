/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRG_RIG_INTERNAL_H
#define ZRG_RIG_INTERNAL_H

#include "zrigedit/zrigedit.h"

bool zrg_index_valid(const zrg_rig *rig, int32_t index);
bool zrg_rest_valid(const float pos[3], const float quat[4]);
bool zrg_limits_valid(const float swing[2], float twist_min, float twist_max);
bool zrg_tree_valid(const zrg_rig *rig, uint32_t *root);
bool zrg_pair_valid(const zrg_rig *rig, uint32_t source);
void zrg_reflect_rest(const zrg_bone *source, float pos[3], float quat[4]);
bool zrg_history_ready(const zrg_history *history);
zrg_status zrg_record_edit(zrg_history *history);

#endif
