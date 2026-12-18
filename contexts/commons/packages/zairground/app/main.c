/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenarios.h"

int main(void)
{
    struct zag_results at60 = {0}, at120 = {0};
    bool pass60 = zag_scenarios(60, &at60);
    bool pass120 = zag_scenarios(120, &at120);
    return pass60 && pass120 ? 0 : 1;
}
