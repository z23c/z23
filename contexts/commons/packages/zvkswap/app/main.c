/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../tests/zvs_fake.h"

#include <inttypes.h>
#include <stdio.h>

static bool run_probe(void)
{
    zvs_probe probe;
    zvs_result result = zvs_probe_runtime(NULL, &probe);
    if (result == ZVS_NO_ICD) {
        puts("Vulkan device cycle skipped: no usable ICD");
        return true;
    }
    printf("Vulkan API %u.%u, WSI extensions 0x%x, %u physical devices, submit/fence %s (%d)\n",
           probe.api_version >> 22, (probe.api_version >> 12) & 0x3ff,
           probe.extensions, probe.physical_devices, probe.submitted ? "passed" : "failed", result);
    return result == ZVS_SUCCESS;
}

static void inject(zvs_fake *fake, zvs_swap *swap, unsigned tick)
{
    switch (tick) {
    case 14: zvs_resize(swap, (zvs_extent){0, 0}); break;
    case 20: zvs_resize(swap, (zvs_extent){1280, 720}); break;
    case 32: fake->acquire_result = ZVS_SUBOPTIMAL; break;
    case 46: fake->present_result = ZVS_OUT_OF_DATE; break;
    case 70: fake->submit_result = ZVS_DEVICE_LOST; break;
    case 96: fake->acquire_result = ZVS_SURFACE_LOST; break;
    default: break;
    }
}

static bool step(zvs_fake *fake, zvs_swap *swap, unsigned tick)
{
    uint64_t due = tick * 17 * ZVS_NS_PER_MS;
    if (fake->now < due) fake->now = due;
    fake->image = tick % 3;
    inject(fake, swap, tick);
    zvs_frame frame;
    zvs_result result = zvs_begin_frame(swap, fake->now, &frame);
    if (result == ZVS_SUCCESS || result == ZVS_SUBOPTIMAL) {
        fake->now += (tick % 13 ? 8 : 26) * ZVS_NS_PER_MS;
        result = zvs_end_frame(swap, NULL, fake->now);
    }
    switch (result) {
    case ZVS_SUCCESS:
    case ZVS_SUBOPTIMAL:
    case ZVS_SUSPENDED:
    case ZVS_RETRY:
    case ZVS_OUT_OF_DATE:
    case ZVS_DEVICE_LOST:
    case ZVS_SURFACE_LOST:
        return true;
    default:
        fprintf(stderr, "simulated frame %u failed: %d\n", tick, result);
        return false;
    }
}

static void print_stats(const zvs_pacing_tracker *pacing)
{
    static const char *const names[] = {"CPU frame", "GPU", "Acquire", "Present delta"};
    for (unsigned i = 0; i < ZVS_METRICS; ++i) {
        zvs_pacing_stats s = zvs_pacing_get(pacing, i);
        printf("%s (%u samples): p50=%" PRIu64 " p95=%" PRIu64 " p99=%" PRIu64
               " ns, >16.7 ms=%u >25 ms=%u\n",
               names[i], s.count, s.p50_ns, s.p95_ns, s.p99_ns, s.over_16_7_ms, s.over_25_ms);
    }
}

int main(void)
{
    if (!run_probe()) return 1;
    zvs_fake fake = {0};
    zvs_swap swap;
    fake_init(&fake, &swap);
    bool ok = true;
    for (unsigned tick = 0; tick < 120 && ok; ++tick) ok = step(&fake, &swap, tick);
    zvs_result shutdown = zvs_shutdown(&swap);
    printf("120 simulated frame opportunities, %u presents, %u swapchain handoffs, "
           "%u recoveries, %u live objects after shutdown\n",
           fake.presents, fake.handoffs, fake.recoveries, fake.live);
    print_stats(&swap.pacing);
    return ok && shutdown == ZVS_SUCCESS && !fake.live ? 0 : 1;
}
