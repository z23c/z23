/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* The capsule builds only this test file; the suites are included headers. */
#include "zavatar/zavatar.h"

#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zav_legacy_support.h"
#include "zav_legacy_cases.h"
#include "zavt_cases.h"

int main(void)
{
    test_custom_inventory();
    test_roundtrip();
    test_corrupt_and_truncated();
    test_height_and_name_rejection();
    test_numeric_rejection();
    test_structural_rejection();
    test_quantity_overflow();
    test_slot_and_mass_limits();
    test_initialization_and_output_zeroing();
    test_revision_overflow_is_atomic();
    test_zavt_all();
    puts("zavatar tests passed");
    return 0;
}
