/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvs_fake.h"

#include <math.h>
#include <stdio.h>

#undef assert
#define assert(check) do { if (!(check)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #check); return false; } } while (0)

static bool test_formats(void)
{
    const zvs_format formats[] = {
        {ZVS_FORMAT_RGBA8_SRGB, ZVS_COLOR_SRGB},
        {ZVS_FORMAT_A2B10G10R10, ZVS_COLOR_HDR10},
        {ZVS_FORMAT_BGRA8_SRGB, ZVS_COLOR_SRGB},
    };
    assert(zvs_choose_surface_format(formats, 3, true).format == ZVS_FORMAT_A2B10G10R10);
    assert(zvs_choose_surface_format(formats, 3, false).format == ZVS_FORMAT_BGRA8_SRGB);
    assert(zvs_choose_surface_format(formats, 1, true).format == ZVS_FORMAT_RGBA8_SRGB);
    zvs_format undefined = {ZVS_FORMAT_UNDEFINED, ZVS_COLOR_HDR10};
    assert(zvs_choose_surface_format(&undefined, 1, true).format == ZVS_FORMAT_A2B10G10R10);
    assert(!zvs_choose_surface_format(NULL, 0, true).format);
    return true;
}

static bool test_modes(void)
{
    const int32_t modes[] = {ZVS_PRESENT_IMMEDIATE, ZVS_PRESENT_FIFO, ZVS_PRESENT_MAILBOX};
    zvs_preferences prefs = {.mailbox = true};
    assert(zvs_choose_present_mode(modes, 3, prefs) == ZVS_PRESENT_MAILBOX);
    assert(zvs_choose_present_mode(modes, 2, prefs) == ZVS_PRESENT_FIFO);
    prefs.immediate = true;
    assert(zvs_choose_present_mode(modes, 2, prefs) == ZVS_PRESENT_IMMEDIATE);
    assert(zvs_choose_present_mode(modes, 3, prefs) == ZVS_PRESENT_MAILBOX);
    assert(zvs_choose_present_mode(NULL, 0, prefs) == ZVS_PRESENT_FIFO);
    return true;
}

static bool test_caps(void)
{
    zvs_caps caps = {.min_images = 2, .current = {UINT32_MAX, UINT32_MAX},
                     .min_extent = {16, 32}, .max_extent = {2048, 4096}};
    zvs_extent size = zvs_choose_extent(caps, (zvs_extent){1, 5000});
    assert(size.width == 16 && size.height == 4096);
    caps.current = (zvs_extent){640, 480};
    size = zvs_choose_extent(caps, (zvs_extent){800, 600});
    assert(size.width == 640 && size.height == 480);
    size = zvs_choose_extent(caps, (zvs_extent){0, 600});
    assert(!size.width && !size.height);
    assert(zvs_choose_image_count(caps) == 3);
    caps.max_images = 2;
    assert(zvs_choose_image_count(caps) == 2);
    caps.min_images = UINT32_MAX;
    caps.max_images = 0;
    assert(zvs_choose_image_count(caps) == UINT32_MAX);
    return true;
}

static bool test_rings(void)
{
    zvs_fake fake = {0};
    zvs_swap swap;
    zvs_frame first, second, third;
    fake_init(&fake, &swap);
    assert(zvs_begin_frame(&swap, 0, &first) == ZVS_SUCCESS);
    assert(zvs_begin_frame(&swap, 0, &first) == ZVS_INVALID);
    assert(zvs_end_frame(&swap, NULL, 0) == ZVS_SUCCESS);
    zvs_handle done = fake.last_done;
    assert(zvs_begin_frame(&swap, fake.now, &second) == ZVS_SUCCESS);
    assert(second.slot == 1 && second.image == first.image);
    assert(!swap.live.owner[first.index] && !swap.live.slots[first.slot].pending);
    assert(zvs_end_frame(&swap, NULL, fake.now) == ZVS_SUCCESS && fake.last_done == done);
    assert(swap.live.owner[first.index] == second.slot + 1);
    fake.image = 1;
    assert(zvs_begin_frame(&swap, fake.now, &third) == ZVS_SUCCESS && third.slot == 2);
    assert(zvs_end_frame(&swap, NULL, fake.now) == ZVS_SUCCESS && fake.last_done != done);
    assert(zvs_shutdown(&swap) == ZVS_SUCCESS && !fake.live);
    assert(zvs_pacing_get(&swap.pacing, ZVS_GPU).count == 3);
    assert(zvs_pacing_get(&swap.pacing, ZVS_PRESENT).count == 2);
    assert(zvs_pacing_get(&swap.pacing, ZVS_ACQUIRE).p99_ns == 250000);
    return true;
}

static bool test_resize(void)
{
    zvs_fake fake = {0};
    zvs_swap swap;
    zvs_frame frame;
    fake_init(&fake, &swap);
    zvs_resize(&swap, (zvs_extent){0, 0});
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SUSPENDED && !fake.live);
    zvs_resize(&swap, (zvs_extent){800, 600});
    fake.acquire_result = ZVS_SUBOPTIMAL;
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SUBOPTIMAL && frame.generation == 1);
    assert(zvs_end_frame(&swap, NULL, 0) == ZVS_SUCCESS);
    fake.acquire_result = ZVS_OUT_OF_DATE;
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_OUT_OF_DATE && fake.submits == 1);
    zvs_resize(&swap, (zvs_extent){1920, 1080});
    fake.create_result = ZVS_OUT_OF_DATE;
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_OUT_OF_DATE && !fake.live);
    assert(fake.handoffs == 2 && fake.retires == 2);
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SUCCESS && frame.extent.width == 1920);
    fake.present_result = ZVS_OUT_OF_DATE;
    assert(zvs_end_frame(&swap, NULL, 0) == ZVS_OUT_OF_DATE);
    assert(zvs_shutdown(&swap) == ZVS_SUCCESS && !fake.live && fake.retires == 3);
    return true;
}

static bool test_partial_replacement(void)
{
    zvs_fake fake = {0};
    zvs_swap swap;
    zvs_frame frame;
    fake_init(&fake, &swap);
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SUCCESS);
    assert(zvs_end_frame(&swap, NULL, 0) == ZVS_SUCCESS);
    zvs_resize(&swap, (zvs_extent){1600, 900});
    fake.sync_result = ZVS_DEVICE_LOST;
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_DEVICE_LOST);
    assert(!fake.live && fake.handoffs == 1 && fake.retires == 1);
    assert(zvs_shutdown(&swap) == ZVS_SUCCESS);
    return true;
}

static bool test_recovery(void)
{
    zvs_fake fake = {0};
    zvs_swap swap;
    zvs_frame frame;
    fake_init(&fake, &swap);
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SUCCESS);
    fake.submit_result = ZVS_DEVICE_LOST;
    assert(zvs_end_frame(&swap, NULL, 0) == ZVS_DEVICE_LOST);
    uint64_t deadline = swap.retry_at_ns;
    assert(zvs_begin_frame(&swap, deadline - 1, &frame) == ZVS_RETRY && !fake.recoveries);
    fake.recovery_result = ZVS_DEVICE_LOST;
    fake.drain_result = ZVS_DEVICE_LOST;
    assert(zvs_begin_frame(&swap, deadline, &frame) == ZVS_RETRY && fake.recoveries == 1);
    assert(!fake.live && swap.retry_at_ns == deadline + 100 * ZVS_NS_PER_MS);
    fake.now = swap.retry_at_ns;
    fake.recovery_result = ZVS_SUCCESS;
    assert(zvs_begin_frame(&swap, fake.now, &frame) == ZVS_SUCCESS);
    assert(fake.reason == ZVS_DEVICE_LOST && frame.generation == 2);
    assert(zvs_end_frame(&swap, NULL, fake.now) == ZVS_SUCCESS && !swap.attempts);
    assert(zvs_shutdown(&swap) == ZVS_SUCCESS && !fake.live);
    return true;
}

static bool test_exhaustion(void)
{
    zvs_fake fake = {.acquire_result = ZVS_SURFACE_LOST, .recovery_result = ZVS_SURFACE_LOST};
    zvs_swap swap;
    zvs_frame frame;
    fake_init(&fake, &swap);
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SURFACE_LOST);
    for (unsigned i = 1; i < ZVS_RECOVERY_ATTEMPTS; ++i)
        assert(zvs_begin_frame(&swap, swap.retry_at_ns, &frame) == ZVS_RETRY);
    assert(zvs_begin_frame(&swap, swap.retry_at_ns, &frame) == ZVS_EXHAUSTED);
    assert(zvs_begin_frame(&swap, fake.now, &frame) == ZVS_EXHAUSTED);
    assert(zvs_begin_frame(&swap, UINT64_MAX, &frame) == ZVS_EXHAUSTED);
    assert(fake.recoveries == ZVS_RECOVERY_ATTEMPTS && fake.reason == ZVS_SURFACE_LOST && !fake.live);
    assert(zvs_shutdown(&swap) == ZVS_SUCCESS);
    return true;
}

static bool test_abandoned_acquire(void)
{
    zvs_fake fake = {0};
    zvs_swap swap;
    zvs_frame frame;
    fake_init(&fake, &swap);
    fake.acquire_result = ZVS_TIMEOUT;
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_TIMEOUT && !swap.recreate);
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SUCCESS);
    assert(zvs_handle_result(&swap, ZVS_RETRY, fake.now) == ZVS_RETRY && swap.recreate);
    assert(zvs_end_frame(&swap, NULL, 0) == ZVS_INVALID);
    assert(zvs_begin_frame(&swap, 0, &frame) == ZVS_SUCCESS && frame.generation == 2);
    fake.drain_result = ZVS_TIMEOUT;
    assert(zvs_shutdown(&swap) == ZVS_TIMEOUT && fake.live);
    assert(zvs_shutdown(&swap) == ZVS_SUCCESS && !fake.live);
    return true;
}

static bool test_pacing(void)
{
    zvs_pacing_tracker tracker = {0};
    assert(!zvs_pacing_get(&tracker, ZVS_GPU).count);
    for (unsigned i = 1; i <= 100; ++i) zvs_pacing_add(&tracker, ZVS_CPU, i * ZVS_NS_PER_MS);
    zvs_pacing_stats stats = zvs_pacing_get(&tracker, ZVS_CPU);
    assert(stats.p50_ns == 50 * ZVS_NS_PER_MS && stats.p95_ns == 95 * ZVS_NS_PER_MS);
    assert(stats.p99_ns == 99 * ZVS_NS_PER_MS && stats.over_16_7_ms == 84 && stats.over_25_ms == 75);
    for (unsigned i = 0; i < ZVS_PACING_SAMPLES; ++i) zvs_pacing_add(&tracker, ZVS_CPU, 16700000);
    stats = zvs_pacing_get(&tracker, ZVS_CPU);
    assert(stats.count == ZVS_PACING_SAMPLES && stats.p99_ns == 16700000 && !stats.over_16_7_ms);
    return true;
}

static bool test_timestamps(void)
{
    uint64_t ns = 0;
    assert(zvs_timestamp_elapsed(250, 5, 8, 2.5, &ns) && ns == 27);
    assert(zvs_timestamp_elapsed(UINT64_MAX, 2, 64, 1.0, &ns) && ns == 3);
    assert(!zvs_timestamp_elapsed(0, 1, 0, 1.0, &ns));
    assert(!zvs_timestamp_elapsed(0, 1, 65, 1.0, &ns));
    assert(!zvs_timestamp_elapsed(0, 1, 64, NAN, &ns));
    assert(!zvs_timestamp_elapsed(0, UINT64_MAX, 64, 2.0, &ns));
    return true;
}

static zvs_proc ZVS_VK_CALL stub_resolver(void *instance, const char *name)
{
    (void)instance;
    (void)name;
    return NULL;
}

static bool test_runtime(void)
{
    zvs_loader loader;
    assert(zvs_loader_open(NULL, NULL) == ZVS_INVALID);
    assert(zvs_loader_open(&loader, NULL) == ZVS_NO_ICD);
    assert(zvs_loader_open(&loader, stub_resolver) == ZVS_SUCCESS);
    assert(loader.instance_proc == stub_resolver);
    zvs_loader_close(&loader);
    assert(loader.instance_proc == NULL);

    zvs_probe probe;
    assert(zvs_probe_runtime(NULL, NULL) == ZVS_INVALID);
    zvs_result result = zvs_probe_runtime(NULL, &probe);
    assert(result == ZVS_NO_ICD);
    assert(!probe.loader_found && !probe.physical_devices && !probe.submitted);
    result = zvs_probe_runtime(stub_resolver, &probe);
    assert(result == ZVS_UNSUPPORTED && probe.loader_found && !probe.submitted);
    return true;
}

int main(void)
{
    bool (*const tests[])(void) = {
        test_formats, test_modes, test_caps, test_rings, test_resize, test_partial_replacement,
        test_recovery, test_exhaustion, test_abandoned_acquire, test_pacing, test_timestamps,
        test_runtime,
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(*tests); ++i)
        if (!tests[i]()) return 1;
    puts("zvkswap tests passed");
    return 0;
}
