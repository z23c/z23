/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zglbpack_internal.h"

int zglbpack_bin_payload(const uint8_t *json, size_t json_len, const uint8_t *data, size_t len,
                         size_t *payload)
{
    size_t blen = len;
    if (!json || !data || !payload) return ZGLBPACK_ERR_ARG;
    if ((len & 3u) != 0) return ZGLBPACK_ERR_ALIGN;
    int rc = zglbpack_buffer_length(json, json_len, &blen);
    if (rc) return rc;
    if (blen > len) return ZGLBPACK_ERR_RANGE;
    if (len - blen > 3u) return ZGLBPACK_ERR_PAD;
    for (size_t i = blen; i < len; i++) {
        if (data[i] != 0) return ZGLBPACK_ERR_PAD;
    }
    *payload = blen;
    return ZGLBPACK_OK;
}
