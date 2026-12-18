/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* zcontactmotion demo: run the acceptance scenarios, print every measured
 * bound and a deterministic FNV-1a/64 digest of the simulated motion. */
#include "zcontactmotion/zcontactmotion.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "../tests/scenarios.h"

static void print_scenario(const char *name, const struct zcm_check *checks,
                           unsigned count, unsigned first, unsigned last)
{
    unsigned failed = 0;
    printf("[%-9s]\n", name);
    for (unsigned i = first; i < last && i < count; ++i) {
        int ok = checks[i].value >= checks[i].lo && checks[i].value <= checks[i].hi;
        failed += ok ? 0u : 1u;
        printf("  %-24s %14.9g  in [%g, %g]  %s\n", checks[i].name, checks[i].value,
               checks[i].lo, checks[i].hi, ok ? "ok" : "FAIL");
    }
    printf("  -> %u bound(s) violated\n", failed);
}

int main(void)
{
    struct zcm_report report;
    struct zcm_check checks[32];
    unsigned count, violated = 0;
    zcm_scenarios_run(&report);
    if (!report.ok) {
        fprintf(stderr, "zcontactmotion: a scenario did not complete\n");
        return 2;
    }
    count = zcm_report_checks(&report, checks);
    print_scenario("wall", checks, count, 0, 5);
    print_scenario("stairs", checks, count, 5, 14);
    print_scenario("platform", checks, count, 14, 23);
    print_scenario("leg IK", checks, count, 23, count);
    for (unsigned i = 0; i < count; ++i)
        violated += !(checks[i].value >= checks[i].lo && checks[i].value <= checks[i].hi);
    if (report.digest != ZCM_GOLDEN_DIGEST) {
        fprintf(stderr, "zcontactmotion: expected digest %016" PRIx64 "\n", ZCM_GOLDEN_DIGEST);
        ++violated;
    }
    printf("ticks=%u digest=%016" PRIx64 " violated=%u\n", report.ticks, report.digest,
           violated);
    return violated ? 1 : 0;
}
