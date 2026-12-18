/* SPDX-License-Identifier: Apache-2.0
 * Purpose: shared checked arithmetic, telemetry hashing, and status text. */
#include "zvram_internal.h"

#include <string.h>

bool zvr_power_of_two_u64(uint64_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

bool zvr_power_of_two_size(size_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

bool zvr_align_u64(uint64_t value, uint64_t alignment, uint64_t *out)
{
    if (!out || !zvr_power_of_two_u64(alignment)) return false;
    if (value > UINT64_MAX - (alignment - 1)) return false;
    *out = (value + alignment - 1) & ~(alignment - 1);
    return true;
}

bool zvr_align_size(size_t value, size_t alignment, size_t *out)
{
    if (!out || !zvr_power_of_two_size(alignment)) return false;
    if (value > SIZE_MAX - (alignment - 1)) return false;
    *out = (value + alignment - 1) & ~(alignment - 1);
    return true;
}

uint64_t zvr_hash_bytes(uint64_t hash, const void *bytes, size_t count)
{
    const unsigned char *p = bytes;
    for (size_t i = 0; i < count; ++i) {
        hash ^= p[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

uint64_t zvr_hash_u64(uint64_t hash, uint64_t value)
{
    unsigned char encoded[8];
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        encoded[i] = (unsigned char)value;
        value >>= 8;
    }
    return zvr_hash_bytes(hash, encoded, sizeof(encoded));
}

const char *zvram_status_string(enum zvram_status status)
{
    switch (status) {
    case ZVR_OK: return "ok";
    case ZVR_ERR_INVALID: return "invalid argument";
    case ZVR_ERR_NOT_FOUND: return "not found";
    case ZVR_ERR_NO_SPACE: return "no allocator space";
    case ZVR_ERR_RING_FULL: return "staging ring full";
    case ZVR_ERR_BUDGET: return "residency budget exceeded";
    case ZVR_ERR_STATE: return "invalid state";
    case ZVR_ERR_CONTENT: return "content hash mismatch";
    }
    return "unknown status";
}
