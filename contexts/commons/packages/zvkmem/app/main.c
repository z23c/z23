/* SPDX-License-Identifier: Apache-2.0 */
#include "../tests/workload.h"

int main(void)
{
    printf("%016" PRIx64 "\n", zvkm_workload());
    return 0;
}
