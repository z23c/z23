/* SPDX-License-Identifier: Apache-2.0 */
#include "ztelemetry/ztelemetry.h"
#include <stdio.h>

int main(void)
{
    ztlm_frame frames[2];
    ztlm_ring ring;
    ztlm_summary summary;
    const ztlm_pass passes[] = {
        { 3000, 5000, 20, 200, 15000, 100 },
        { 2000, 4000, 10, 100, 8000, 0 }
    };
    char report[640];
    if (!ztlm_init(&ring, frames, 2) || !ztlm_record(&ring, passes, 2) ||
        !ztlm_summarize(&ring, 16667, &summary) ||
        !ztlm_report(&summary, report, sizeof report)) {
        fputs("Unable to produce frame summary\n", stderr);
        return 1;
    }
    return puts(report) < 0;
}
