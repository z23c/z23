/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZQST_INTERNAL_H
#define ZQST_INTERNAL_H

#include "zquest/zquest.h"

/* Definition for a nonzero item id, or null. */
const zqst_item *zqst_find_item(const zqst_inventory *inv, uint32_t id);
/* Bounds, stack limits and references are consistent. */
bool zqst_inventory_sane(const zqst_inventory *inv);
bool zqst_quests_sane(const zqst_quests *log);

#endif
