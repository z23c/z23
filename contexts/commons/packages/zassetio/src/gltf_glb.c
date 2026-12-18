/* SPDX-License-Identifier: Apache-2.0 */
#include "gltf_internal.h"

static bool chunk(const uint8_t *b, size_t n, uint32_t type, const uint8_t **data, size_t *len)
{
    if (n < 8 || zio_word(b + 4) != type)
        return false;
    *len = zio_word(b);
    *data = b + 8;
    return *len && !(*len % 4) && *len <= n - 8;
}

bool zassetio_glb_unpack(const uint8_t *b, size_t n, struct zassetio_glb_view *out)
{
    struct zassetio_glb_view v = {0};
    if (!out)
        return false;
    *out = v;
    if (!b || n < 12 || zio_word(b) != 0x46546c67 || zio_word(b + 4) != 2 || zio_word(b + 8) != n)
        return false;
    if (!chunk(b + 12, n - 12, 0x4e4f534a, &v.json, &v.json_length))
        return false;
    size_t off = 20 + v.json_length;
    if (off < n && (!chunk(b + off, n - off, 0x004e4942, &v.bin, &v.bin_length) ||
                    v.bin_length != n - off - 8))
        return false;
    *out = v;
    return true;
}
