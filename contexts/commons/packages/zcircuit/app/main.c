/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcircuit/zcircuit.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t fnv1a64(const char *text, size_t count)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t i;
    for (i = 0; i < count; ++i) {
        hash ^= (unsigned char)text[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

int main(void)
{
    struct zcir_component components[] = {
        {.id = 10, .refdes = "R1", .kind = ZCIR_RES, .pins = {1, 2},
         .pin_count = 2, .value = 1000.0, .tolerance_frac = 0.01,
         .tempco_ppm_per_k = 100.0, .max_rating_val = 0.25},
        {.id = 20, .refdes = "M1", .kind = ZCIR_MOSFET, .pins = {4, 3, 0},
         .pin_count = 3, .value = 2.0, .max_rating_val = 60.0},
        {.id = 30, .refdes = "V1", .kind = ZCIR_VSRC, .pins = {5, 0},
         .pin_count = 2, .value = 12.0},
        {.id = 40, .refdes = "C1", .kind = ZCIR_CAP, .pins = {3, 0},
         .pin_count = 2, .value = 1.0e-6, .tolerance_frac = 0.05},
        {.id = 50, .refdes = "U1", .kind = ZCIR_REGULATOR, .pins = {5, 1, 0},
         .pin_count = 3, .value = 5.0, .max_rating_val = 15.0},
        {.id = 60, .refdes = "R4", .kind = ZCIR_RES, .pins = {5, 4},
         .pin_count = 2, .value = 100.0, .max_rating_val = 0.25},
        {.id = 70, .refdes = "R2", .kind = ZCIR_RES, .pins = {2, 3},
         .pin_count = 2, .value = 10000.0, .max_rating_val = 0.25}
    };
    const struct zcir_netlist netlist = {
        components, sizeof components / sizeof components[0], ZCIR_GROUND_NET
    };
    char text[1024];
    double drifted;
    size_t count = zcir_export_spice(&netlist, text, sizeof text);
    if (count == 0 || zcir_erc(&netlist, NULL, 0) != 0)
        return 1;
    if (!zcir_value_at_temp(&components[0], 348.15, &drifted)
        || fabs(drifted - 1005.0) > 1.0e-9)
        return 2;
    fputs(text, stdout);
    printf("digest=%016" PRIx64 "\n", fnv1a64(text, count));
    return 0;
}
