/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef OPENWORLD_WSI_H
#define OPENWORLD_WSI_H
#include "zvulkan/zvulkan.h"

/* One serialized owner per window. Supply HINSTANCE/HWND, Display
 * and XID, or wl_display and wl_surface respectively. Headless explicitly
 * selects VK_EXT_headless_surface and never reports physical presentation. */
enum ow_backend { OW_WIN32, OW_XLIB, OW_WAYLAND, OW_HEADLESS };
struct ow_window {
    enum ow_backend backend;
    void *display;
    uintptr_t window;
    bool mailbox;
};
struct ow_wsi;
struct ow_frame {
    VkDevice device;
    PFN_vkGetDeviceProcAddr resolve;
    VkCommandBuffer command;
    VkBuffer pixels;
    uint32_t slot, width, height, format;
};
enum { OW_RGBA8 = 37, OW_BGRA8 = 44, OW_SLOTS = 2 };
/* Record writes to the entire tightly packed DEVICE_LOCAL storage/transfer
 * buffer in surface byte order. The command is already recording. The slot
 * fence has completed. Do not retain handles across resize or close. */
typedef bool (*ow_record)(const struct ow_frame *, void *);
enum ow_result { OW_FAILED = -1, OW_RETRY, OW_QUEUED };
struct ow_wsi *ow_open(struct ow_window window);
/* Pass drawable dimensions each frame, including zero when minimized.
 * Retry on the next event loop iteration. On failure close and reopen. */
enum ow_result ow_present(struct ow_wsi *, uint32_t width, uint32_t height, ow_record record,
                          void *user);
void ow_close(struct ow_wsi *);

/* Exact nearest ranks for up to 65536 intervals (over ten minutes at 105 Hz).
 * Additional samples are counted separately. Zero-initialize before use. */
struct ow_profile {
    uint64_t ns[65536], last, omitted;
    uint32_t count;
    bool started;
};
struct ow_stats {
    double avg_ns;
    uint64_t p50_ns, p95_ns, p99_ns, max_ns, omitted;
    uint32_t intervals, over_16_7ms, over_100ms;
};
bool ow_sample(struct ow_profile *, uint64_t monotonic_ns);
struct ow_stats ow_summary(struct ow_profile *); /* sorts samples in place */
struct ow_report {
    char adapter[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    uint32_t width, height;
    bool mailbox;
    uint64_t queued, rebuilds;
    struct ow_stats queue_returns; /* QPC or CLOCK_MONOTONIC */
    struct ow_stats displayed;     /* only VK_GOOGLE_display_timing actualPresentTime */
};
/* Poll delayed feedback before reporting. Missing feedback stays unknown. */
struct ow_report ow_measure(struct ow_wsi *);
#endif
