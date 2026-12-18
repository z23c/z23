// SPDX-License-Identifier: Apache-2.0
#include "zfem_internal.h"
#include <string.h>

bool fem_moduli(zfem_material m, moduli *out)
{
    double v = m.poisson;
    if (!(m.young > 0) || !(v >= 0 && v < 0.499))
        return false;
    out->mu = m.young/(2*(1+v));
    out->lambda = out->mu/(1-2*v);
    return out->mu > 0 && isfinite(out->mu) && isfinite(out->lambda);
}

uint64_t zfem_digest(const zfem_node *nodes, size_t count)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!nodes)
        return 0;
    for (size_t i = 0; i < count; ++i) {
        vec p = nodes[i].position, v = nodes[i].velocity;
        double fields[] = {p.x,p.y,p.z,v.x,v.y,v.z,nodes[i].mass};
        for (int j = 0; j < 7; ++j) {
            uint64_t bits;
            memcpy(&bits, &fields[j], sizeof bits);
            for (int b = 0; b < 8; ++b) {
                hash ^= bits & 255;
                hash *= UINT64_C(1099511628211);
                bits >>= 8;
            }
        }
    }
    return hash;
}
