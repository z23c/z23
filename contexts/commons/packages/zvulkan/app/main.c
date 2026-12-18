/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvulkan/zvulkan.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int probe(void)
{
    struct zvk_host_report report;
    enum zvk_status status = zvk_probe_host(NULL, &report);
    if (printf("zvulkan host probe: %s (status=%d, devices=%zu)\n",
               zvk_status_string(status), (int)status, report.device_count) < 0) return 1;
    if (status == ZVK_OK) {
        const struct zvk_caps *caps = &report.selection.caps;
        if (printf("device=%s vendor=%d vram_bytes=%" PRIu64 " api=0x%08x\n",
                   caps->device_name, (int)caps->vendor, caps->vram_bytes, report.api_version) < 0)
            return 1;
        if (printf("queues: graphics=%u compute=%u transfer=%u dedicated_compute=%d "
                   "dedicated_transfer=%d\n", report.selection.queues.graphics_family,
                   report.selection.queues.compute_family, report.selection.queues.transfer_family,
                   report.selection.queues.dedicated_compute,
                   report.selection.queues.dedicated_transfer) < 0) return 1;
    } else if (status == ZVK_ERR_NO_LOADER) {
        if (puts("no Vulkan proc loader supplied; this CLI links none and loads no library") < 0)
            return 1;
    }
    if (fflush(stdout) != 0) return 1;
    return status == ZVK_OK || status == ZVK_ERR_NO_LOADER || status == ZVK_ERR_NO_DEVICE ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 1 || (argc == 2 && strcmp(argv[1], "probe") == 0)) return probe();
    fputs("usage: zvulkan [probe]\n", stderr);
    return 2;
}
