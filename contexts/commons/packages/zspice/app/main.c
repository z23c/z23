// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <stdlib.h>
#include <zspice/zspice.h>

int main(void)
{
    zsp_circuit c = {};
    if (zsp_add(&c, 'V', 1, 0, 5) || zsp_add(&c, 'R', 1, 2, 1000) ||
        zsp_add(&c, 'D', 2, 0, 1e-12) || zsp_solve_dc(&c)) {
        fputs("Diode operating point failed.\n", stderr);
        return EXIT_FAILURE;
    }
    printf("Diode voltage %.9g V, current %.9g A, max imbalance %.3g A\n",
           c.voltage[2], c.current[2], c.kcl_max);
    return EXIT_SUCCESS;
}
