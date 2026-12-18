/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zcodemkt/zcodemkt.h>

#include <stdio.h>

int main(void)
{
    const double shares[] = {0, 0};
    double p[2];
    if (zcm_probabilities(shares, 2, 1, p) != ZCONTRACT_OK)
        return 1;
    return printf("Opening probabilities %.6f %.6f\n", p[0], p[1]) < 0;
}
