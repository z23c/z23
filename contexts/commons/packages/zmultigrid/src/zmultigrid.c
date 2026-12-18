// SPDX-License-Identifier: Apache-2.0
#include "zmultigrid/zmultigrid.h"

// CRC-64 over scalar representations, excluding any structure padding.
// Local replay diagnostic only, never an authentication mechanism.
static uint64_t checksum(uint64_t crc, const double *x, size_t count)
{
    const unsigned char *bytes=(const unsigned char *)x;
    for (size_t i=0; i<count*sizeof *x; ++i) {
        crc^=(uint64_t)bytes[i]<<56;
        for (int j=0; j<8; ++j)
            crc=(crc<<1)^((crc>>63)*UINT64_C(0x42f0e1eba9ea3693));
    }
    return crc;
}

uint64_t zmg_digest(const zmg_particle *p, size_t count)
{
    uint64_t crc=0;
    if (!p) return 0;
    for (size_t i=0; i<count; ++i) {
        crc=checksum(crc,p[i].x,2);
        crc=checksum(crc,p[i].v,2);
        crc=checksum(crc,p[i].c[0],2);
        crc=checksum(crc,p[i].c[1],2);
        crc=checksum(crc,&p[i].mass,1);
    }
    return crc;
}
