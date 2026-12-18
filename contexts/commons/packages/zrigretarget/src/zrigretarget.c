/* SPDX-License-Identifier: Apache-2.0 */
#include "zrr_internal.h"
#include <float.h>
#include <string.h>
static_assert(sizeof(double) == 8 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);

uint64_t zrr_digest(const zrr_pose *poses, size_t count) {
    if (!poses || !count || count > ZRR_MAX_JOINTS)
        return 0;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; i++) {
        zrr_vec v = poses[i].position;
        zrr_quat q = poses[i].rotation;
        if (!valid(v) || !unit(q))
            return 0;
        double fields[] = {v.x, v.y, v.z, q.x, q.y, q.z, q.w};
        for (size_t j = 0; j < 7; j++) {
            uint64_t bits;
            memcpy(&bits, &fields[j], sizeof bits);
            for (unsigned k = 0; k < 64; k += 8) {
                h ^= (bits >> k) & 255;
                h *= UINT64_C(1099511628211);
            }
        }
    }
    return h ? h : 1;
}
