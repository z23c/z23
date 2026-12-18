// SPDX-License-Identifier: Apache-2.0
// purpose: Shared page packing state.
#ifndef ZATL_INTERNAL_H
#define ZATL_INTERNAL_H
#include "zatlas/zatlas.h"

typedef struct {
    zatl_space *items;
    size_t used, cap;
} zatl_list;

bool zatl_valid_config(zatl_config cfg);
void zatl_sort(zatl_placement *items, size_t count);
zatl_status zatl_place(zatl_list *list, zatl_config cfg, uint32_t page,
                       zatl_placement *p);
#endif
