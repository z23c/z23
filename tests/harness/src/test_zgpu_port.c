/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Test Vulkan capability tuning, live rendering parity and resource cleanup.
 */
#include "test/test_core.h"
#include "ports/zgpu_port.h"
#include "../../../platform/adapters/outbound/media/src/zgpu_vulkan_graphics.h"

#include <inttypes.h>
#include <string.h>

#if defined(__linux__) && !defined(__ANDROID__)
#include <dirent.h>
#include <stdlib.h>

static int fd_count(void)
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return -1;
    int count = 0;
    while (readdir(dir))
        ++count;
    closedir(dir);
    return count;
}
#endif

static int test_vendor_tuning(void)
{
    int failures = 0;
    TEST_CASE("Vulkan vendor defaults respect subgroup and device limits") {
        static const struct { uint32_t vendor, lanes, tile; } rows[] = {
            {0x10de, 128, 16}, {0x1002, 64, 16}, {0x8086, 64, 16},
            {0x106b, 128, 32}, {0x10005, 32, 8}, {0, 64, 16}
        };
        for (size_t i = 0; i < sizeof(rows) / sizeof(*rows); ++i) {
            struct zgpu_adapter_caps caps = {.supports_graphics = true, .supports_compute = true};
            zgpu_vk_recommend(rows[i].vendor, 1024, &caps);
            ASSERT_EQ(caps.recommended_workgroup_x, rows[i].lanes);
            ASSERT_EQ(caps.recommended_tile_px, rows[i].tile);
        }
        struct zgpu_adapter_caps caps = {.supports_compute = true, .subgroup_size = 32};
        zgpu_vk_recommend(0x10de, 100, &caps);
        ASSERT_EQ(caps.recommended_workgroup_x, 96);
        ASSERT_EQ(caps.recommended_tile_px, 0);
        zgpu_vk_recommend(0x10de, 16, &caps);
        ASSERT_EQ(caps.recommended_workgroup_x, 16);
    } TEST_END
    return failures;
}

static int test_invalid_inputs(void)
{
    int failures = 0;
    TEST_CASE("Graphics validation rejects incomplete and overflowing outputs") {
        uint8_t rgba[4] = {17, 18, 19, 20};
        uint64_t host = 1, gpu = 2;
        ASSERT_EQ(zgpu_port_query_caps(0, NULL), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, 1, 1, NULL, 4, &host, &gpu), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, 0, 1, rgba, 4, &host, &gpu), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, 1, 0, rgba, 4, &host, &gpu), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, 1, 1, rgba, 3, &host, &gpu), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, UINT32_MAX, UINT32_MAX, rgba, SIZE_MAX,
            &host, &gpu), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, 1, 1, rgba, 4, NULL, &gpu), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, 1, 1, rgba, 4, &host, NULL), ZGPU_PROBE_INVALID);
        ASSERT_EQ(zgpu_port_qualify_graphics(0, 1, 1, rgba, 4, &host, &host), ZGPU_PROBE_INVALID);
        ASSERT_EQ(host, 0);
        ASSERT_EQ(gpu, 0);
        ASSERT_EQ(rgba[0], 17);
    } TEST_END
    return failures;
}

#ifdef ZGPU_NATIVE_VULKAN
static int test_reference(void)
{
    int failures = 0;
    TEST_CASE("Graphics reference enforces color, depth ordering and one-LSB tolerance") {
        uint8_t pixels[] = {96, 32, 16, 255, 32, 96, 128, 255,
                            32, 159, 128, 255, 32, 159, 128, 255};
        struct zgpu_vk_graphics g = {
            .extent = {2, 2}, .viewport = {.width = 2, .height = 2}, .readback = {.mapped = pixels}
        };
        ASSERT(zgpu_vk_pixels_match(&g));
        pixels[1] = 31;
        ASSERT(zgpu_vk_pixels_match(&g));
        pixels[1] = 30;
        ASSERT(!zgpu_vk_pixels_match(&g));
        memcpy(pixels, pixels + 4, 4);
        ASSERT(!zgpu_vk_pixels_match(&g));
    } TEST_END
    return failures;
}

static int test_classic_render_pass(size_t index, const uint8_t *dynamic_pixels)
{
    int failures = 0;
    TEST_CASE("Vulkan 1.1 classic render pass agrees with the dynamic render") {
        uint8_t pixels[31 * 23 * 4];
        uint64_t host = 0, gpu = 0;
        ASSERT_EQ(zgpu_vk_qualify_graphics(index, (VkExtent2D){31, 23}, pixels, sizeof(pixels),
            &host, &gpu, VK_API_VERSION_1_1), ZGPU_PROBE_OK);
        for (size_t i = 0; i < sizeof(pixels); ++i) {
            int delta = (int)pixels[i] - dynamic_pixels[i];
            ASSERT(delta >= -1 && delta <= 1);
        }
    } TEST_END
    return failures;
}
#endif

static int test_adapter(size_t index, const struct zgpu_adapter_info *row)
{
    int failures = 0;
    TEST_CASE("A live adapter reports caps and renders indexed graphics with pixel parity") {
        struct zgpu_adapter_caps caps;
        int status = zgpu_port_query_caps(index, &caps);
        if ((row->api_version >> 29) || row->api_version < ((1u << 22) | (1u << 12))) {
            ASSERT_EQ(status, ZGPU_PROBE_UNSUPPORTED);
            return failures;
        }
        ASSERT_EQ(status, ZGPU_PROBE_OK);
        ASSERT_EQ(caps.supports_compute, row->supports_compute);
        ASSERT(caps.recommended_workgroup_x <= row->max_workgroup_x);
        ASSERT(caps.max_push_constant_bytes >= 128);
        uint64_t compute_us = 0;
        if (caps.supports_compute)
            ASSERT_EQ(zgpu_port_qualify_compute(index, &compute_us), ZGPU_PROBE_OK);
        if (!caps.supports_graphics)
            return failures;
        uint8_t pixels[31 * 23 * 4 + 1] = {0};
        uint64_t host = 0, gpu = 0;
        status = zgpu_port_qualify_graphics(index, 31, 23, pixels, sizeof(pixels), &host, &gpu);
        printf("zgpu graphics [%zu] %s vendor=%04x dynamic=%d status=%d host_us=%" PRIu64
            " gpu_ns=%" PRIu64 "\n", index, row->device_name, row->vendor_id,
            caps.supports_dynamic_rendering, status, host, gpu);
        ASSERT_EQ(status, ZGPU_PROBE_OK);
        ASSERT_EQ(pixels[3], 255);
        ASSERT_EQ(pixels[sizeof(pixels) - 1], 0);
#ifdef ZGPU_NATIVE_VULKAN
        if (caps.supports_dynamic_rendering)
            failures += test_classic_render_pass(index, pixels);
#endif
        ASSERT_EQ(zgpu_port_qualify_graphics(index, 1, 1, pixels, 4, &host, &gpu), ZGPU_PROBE_OK);
        ASSERT(pixels[0] >= 95 && pixels[0] <= 97);
    } TEST_END
    return failures;
}

static int test_live(void)
{
    int failures = 0;
    TEST_CASE("Vulkan probe and graphics calls release loader, device and file descriptors") {
#if defined(__linux__) && !defined(__ANDROID__)
        int before = fd_count();
#endif
        struct zgpu_adapter_info rows[256];
        size_t count = 0;
        int status = zgpu_port_probe(rows, sizeof(rows) / sizeof(*rows), &count);
        if (status == ZGPU_PROBE_UNAVAILABLE) {
            ASSERT_EQ(count, 0);
            puts("zgpu graphics skipped (no usable Vulkan loader or ICD)");
        } else {
            ASSERT_EQ(status, ZGPU_PROBE_OK);
            ASSERT(count > 0);
            struct zgpu_adapter_caps caps = {.supports_graphics = true};
            ASSERT_EQ(zgpu_port_query_caps(SIZE_MAX, &caps), ZGPU_PROBE_INVALID);
            ASSERT_EQ(caps.supports_graphics, false);
        }
        for (size_t i = 0; i < count; ++i)
            failures += test_adapter(i, &rows[i]);
#if defined(__linux__) && !defined(__ANDROID__)
        if (before >= 0)
            ASSERT_EQ(fd_count(), before);
#endif
    } TEST_END
    return failures;
}

/* Force a missing manifest in the isolated test process to exercise loader failure. */
static int test_no_driver(void)
{
    int failures = 0;
#if defined(__linux__) && !defined(__ANDROID__)
    TEST_CASE("An unavailable Vulkan driver leaves caller data intact") {
        const char *missing = "/nonexistent/z23-vulkan-icd.json";
        const char *previous = getenv("VK_DRIVER_FILES");
        const char *legacy = getenv("VK_ICD_FILENAMES");
        char *saved = previous ? strdup(previous) : NULL;
        char *saved_legacy = legacy ? strdup(legacy) : NULL;
        bool copied = (!previous || saved) && (!legacy || saved_legacy);
        if (!copied) {
            free(saved);
            free(saved_legacy);
        }
        ASSERT(copied);
        int set_status = setenv("VK_DRIVER_FILES", missing, 1);
        int set_legacy = setenv("VK_ICD_FILENAMES", missing, 1);
        struct zgpu_adapter_caps caps = {.supports_graphics = true};
        uint8_t pixel[4] = {19};
        uint64_t host = 1, gpu = 1;
        int caps_status = zgpu_port_query_caps(0, &caps);
        int graphics_status = zgpu_port_qualify_graphics(0, 1, 1, pixel, 4, &host, &gpu);
        int restored = saved ? setenv("VK_DRIVER_FILES", saved, 1) : unsetenv("VK_DRIVER_FILES");
        int restored_legacy = saved_legacy ? setenv("VK_ICD_FILENAMES", saved_legacy, 1)
                                          : unsetenv("VK_ICD_FILENAMES");
        free(saved);
        free(saved_legacy);
        ASSERT_EQ(set_status, 0);
        ASSERT_EQ(set_legacy, 0);
        ASSERT_EQ(restored, 0);
        ASSERT_EQ(restored_legacy, 0);
        ASSERT_EQ(caps_status, ZGPU_PROBE_UNAVAILABLE);
        ASSERT_EQ(caps.supports_graphics, false);
        ASSERT_EQ(graphics_status, ZGPU_PROBE_UNAVAILABLE);
        ASSERT_EQ(pixel[0], 19);
        ASSERT_EQ(host, 0);
        ASSERT_EQ(gpu, 0);
    } TEST_END
#endif
    return failures;
}

int test_zgpu_port(void)
{
    int failures = test_vendor_tuning() + test_invalid_inputs();
#ifdef ZGPU_NATIVE_VULKAN
    failures += test_reference();
#endif
    failures += test_live();
    failures += test_no_driver();
    return failures;
}
