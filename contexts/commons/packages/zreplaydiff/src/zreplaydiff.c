/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrd_internal.h"

#include <stdint.h>

int zrd_overlap(const void *a, size_t an, const void *b, size_t bn) {
  uintptr_t x, y, xe, ye;
  if (!a || !b || an == 0 || bn == 0)
    return 0;
  x = (uintptr_t)a;
  y = (uintptr_t)b;
  if (an > UINTPTR_MAX - x || bn > UINTPTR_MAX - y)
    return 1;
  xe = x + an;
  ye = y + bn;
  return x < ye && y < xe;
}

uint64_t zrd_digest(const void *data, size_t n) { return zrd_fnv64(data, n); }

const char *zrd_status_name(zrd_status st) {
  switch (st) {
  case ZRD_OK:
    return "ok";
  case ZRD_ARG:
    return "arg";
  case ZRD_BOUND:
    return "bound";
  case ZRD_TRUNC:
    return "trunc";
  case ZRD_ORDER:
    return "order";
  case ZRD_CRC:
    return "crc";
  case ZRD_ALIAS:
    return "alias";
  case ZRD_FORMAT:
    return "format";
  case ZRD_RANGE:
    return "range";
  }
  return "status";
}
