// SPDX-License-Identifier: Apache-2.0
#include "zoptics/zoptics.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest;
    double ev, gain;
    if (!zopt_reference(&digest) || !zopt_ev100(16, 0.01f, 100, &ev)
        || !zopt_multiplier(ev, &gain)) {
        fputs("Optical reference evaluation failed\n", stderr);
        return 1;
    }
    printf("EV100 %.6f  multiplier %.10g  zopt_digest %016" PRIx64 "\n",
           ev, gain, digest);
    return 0;
}
