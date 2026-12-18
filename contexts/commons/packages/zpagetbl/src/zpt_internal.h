// SPDX-License-Identifier: Apache-2.0
#ifndef ZPT_INTERNAL_H
#define ZPT_INTERNAL_H
#include <stdbool.h>
#include <zpagetbl/zpagetbl.h>

typedef struct {
  const void *ptr;
  size_t bytes;
} zpt_span;
bool zpt_disjoint(zpt_span a, zpt_span b);
bool zpt_table_output(const zpt_table *t, zpt_span out);
bool zpt_index_output(const zpt_index *idx, zpt_span out);
#endif
