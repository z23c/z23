// SPDX-License-Identifier: Apache-2.0
#include "zfacial/zfacial.h"

uint64_t zfac_digest(const void *data, size_t size)
{
    const unsigned char *bytes = data;
    uint64_t h = UINT64_C(14695981039346656037);
    if (!bytes && size)
        return 0;
    for (size_t i = 0; i < size; ++i)
        h = (h ^ bytes[i]) * UINT64_C(1099511628211);
    return h;
}
