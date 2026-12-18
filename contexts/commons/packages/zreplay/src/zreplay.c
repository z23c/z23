/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

uint64_t zrp_fold(uint64_t hash, const uint8_t *data, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i)
        hash = (hash ^ data[i]) * UINT64_C(1099511628211);
    return hash;
}

size_t zrp_frames(uint32_t ticks, uint32_t interval)
{
    return ticks ? 1u + (ticks - 1u) / interval : 0;
}

bool zrp_fits(const zrp_log *log, uint32_t ticks, uint32_t runs)
{
    return log && log->interval && log->state_bytes &&
           ticks <= log->storage.hash_capacity && runs <= log->storage.run_capacity &&
           zrp_frames(ticks, log->interval) <= log->storage.frame_bytes / log->state_bytes;
}

bool zrp_init(zrp_log *log, zrp_storage storage, uint32_t interval, uint32_t state_bytes)
{
    zrp_log empty = {.storage = storage, .interval = interval, .state_bytes = state_bytes};
    if (!log || !storage.runs || !storage.frames || !storage.hashes || !zrp_fits(&empty, 1, 1))
        return false;
    *log = empty;
    return true;
}

uint64_t zreplay_fnv1a64(const void *data, uint32_t len) {
    const uint8_t *p = data;
    if (data == NULL) {
        if (len == 0) {
            return ZRP_SEED;
        }
        return 0;
    }
    return zrp_fold(ZRP_SEED, p, len);
}
