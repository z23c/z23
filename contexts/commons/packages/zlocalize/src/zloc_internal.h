/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLOC_INTERNAL_H
#define ZLOC_INTERNAL_H

#include "zlocalize/zlocalize.h"

#include <stdbool.h>

/* FNV-1a 64 offset basis. */
enum : uint64_t { ZLOC_FNV_BASIS = 0xcbf29ce484222325u };

uint64_t zloc_fnv(uint64_t h, const void *data, size_t n);
bool zloc_ascii_alpha(char c);
bool zloc_ascii_alnum(char c);

#endif /* ZLOC_INTERNAL_H */
