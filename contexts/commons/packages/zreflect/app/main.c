// SPDX-License-Identifier: Apache-2.0
#include <zreflect/zreflect.h>
#include <stdio.h>

int main(void)
{
    zref_pair pair;
    double f0;
    zref_matrix mirror;
    uint8_t digest[32];
    if (!zref_dielectric(1,1,1.5,&f0) || !zref_brdf(.6,.35,4096,&pair) ||
        !zref_mirror((zref_plane){{0,1,0},-1},&mirror) ||
        !zref_digest(mirror.m,sizeof(mirror.m),digest)) return 1;
    printf("Reflected radiance %.8f\nMirror SHA3-256 ",f0*pair.scale+pair.bias);
    for (int i = 0; i < 32; ++i) printf("%02x",(unsigned)digest[i]);
    return puts("") < 0;
}
