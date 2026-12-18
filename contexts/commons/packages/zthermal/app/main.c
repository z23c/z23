#include "zthermal/zthermal.h"

#include <stdio.h>

int main(void)
{
    zthermal net = {};
    if (zthermal_add_node(&net, 300, 120, 24, false) != 0 ||
        zthermal_add_node(&net, 300, 0, 0, true) != 1 ||
        !zthermal_convection(&net, 0, 1, 10, 0.2)) {
        fputs("Cannot construct thermal model\n", stderr);
        return 1;
    }
    puts("time_s,temperature_K,residual_W,energy_J");
    for (int s = 0; s <= 300; s += 30) {
        double residual, energy;
        if ((s && !zthermal_step(&net, 30)) ||
            !zthermal_residual(&net, &residual) ||
            !zthermal_energy(&net, &energy)) {
            fprintf(stderr, "Calculation failed at %d s\n", s);
            return 1;
        }
        printf("%d,%.8f,%.8f,%.8f\n", s, net.node[0].kelvin, residual, energy);
    }
    return ferror(stdout) ? 1 : 0;
}
