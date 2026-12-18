/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGLBPACK_INTERNAL_H
#define ZGLBPACK_INTERNAL_H

#include "zglbpack/zglbpack.h"

int zglbpack_buffer_length(const uint8_t *json, size_t len, size_t *payload);
int zglbpack_json_payload(const uint8_t *data, size_t len, size_t *payload);
int zglbpack_bin_payload(const uint8_t *json, size_t json_len, const uint8_t *data, size_t len,
                         size_t *payload);

#endif
