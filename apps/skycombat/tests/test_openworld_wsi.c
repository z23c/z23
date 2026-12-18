/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Include the implementation to exercise failure paths through its dispatch. */
#include "../src/openworld_wsi.c"
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <assert.h>
#include <stdio.h>

static void histogram(void)
{
    static struct ow_profile p;
    assert(!ow_summary(&p).intervals);
    uint64_t t = 0;
    assert(ow_sample(&p, t));
    for (unsigned i = 100; i; i--)
        assert(ow_sample(&p, t += i * 1000000));
    assert(!ow_sample(&p, t) && !ow_sample(&p, t - 1));
    struct ow_stats r = ow_summary(&p);
    assert(r.intervals == 100 && r.avg_ns == 50500000 && r.p50_ns == 50000000);
    assert(r.p95_ns == 95000000 && r.p99_ns == 99000000 && r.max_ns == 100000000);
    assert(r.over_16_7ms == 84 && !r.over_100ms);
    assert(ow_sample(&p, t += 16700000) && ow_sample(&p, t += 16700001) &&
           ow_sample(&p, t += 100000001));
    r = ow_summary(&p);
    assert(r.over_16_7ms == 86 && r.over_100ms == 1);
    while (p.count < 65536)
        assert(ow_sample(&p, ++t));
    assert(!ow_sample(&p, ++t) && p.omitted == 1);
}

static bool paint(const struct ow_frame *f, void *data)
{
    void(ZVK_CALL * fill)(VkCommandBuffer, VkBuffer, uint64_t, uint64_t, uint32_t);
    fill = (typeof(fill))f->resolve(f->device, "vkCmdFillBuffer");
    assert(fill && f->pixels && f->command && f->slot < OW_SLOTS);
    fill(f->command, f->pixels, 0, VK_WHOLE_SIZE, *(uint32_t *)data);
    return true;
}

/* Independent evidence of visible pixel changes on the virtual X server.
 * Readback serializes frames and is excluded from the queue benchmark. */
static void observe_pixels(struct ow_wsi *s, struct ow_window window)
{
    struct ow_profile *visible = calloc(1, sizeof *visible);
    assert(visible);
    for (uint32_t i = 1; i <= 32; i++) {
        uint32_t color = 0xff000000u | (i * 0x010101u);
        assert(ow_present(s, 128, 72, paint, &color) == OW_QUEUED);
        uint64_t start = now_ns();
        for (;;) {
            XImage *image = XGetImage(window.display, window.window, 64, 36, 1, 1, AllPlanes, ZPixmap);
            assert(image);
            uint64_t observed = now_ns();
            unsigned long rgb = XGetPixel(image, 0, 0) & 0xffffff;
            XDestroyImage(image);
            if (rgb == (color & 0xffffff)) {
                assert(ow_sample(visible, observed));
                break;
            }
            assert(observed - start < 2000000000);
        }
    }
    struct ow_stats r = ow_summary(visible);
    assert(r.intervals == 31);
    printf("Xvfb pixel observation ns n=%u avg=%.2f p50=%llu p95=%llu p99=%llu max=%llu >16.7ms=%u "
           ">100ms=%u\n",
           r.intervals, r.avg_ns, (unsigned long long)r.p50_ns, (unsigned long long)r.p95_ns,
           (unsigned long long)r.p99_ns, (unsigned long long)r.max_ns, r.over_16_7ms, r.over_100ms);
    free(visible);
}

static void check_isolation(struct ow_wsi *s)
{
    struct slot a = s->slots[0], b = s->slots[1];
    assert(a.memory && a.memory != b.memory && a.pixels != b.pixels);
    assert(a.cmd != b.cmd && a.pool != b.pool && a.fence != b.fence && a.acquired != b.acquired);
    for (unsigned i = 0; i < s->count; i++) {
        assert(s->ready[i] && s->ready[i] != a.acquired && s->ready[i] != b.acquired);
        for (unsigned j = 0; j < i; j++)
            assert(s->ready[i] != s->ready[j]);
    }
}
static void exercise(struct ow_window window)
{
    struct ow_wsi *s = ow_open(window);
    assert(s);
    uint32_t color = 0xff123456;
    assert(ow_present(s, 0, 10, paint, &color) == OW_RETRY);
    assert(!s->chain);
    for (unsigned i = 0; i < 120; i++) {
        color += 32;
        assert(ow_present(s, 160, 90, paint, &color) == OW_QUEUED);
        assert(s->index == (i + 1) % OW_SLOTS);
    }
    check_isolation(s);
    struct ow_report r = ow_measure(s);
    assert(r.queued == 120 && r.queue_returns.intervals == 119 && r.rebuilds == 1);
    assert(window.mailbox || !r.mailbox);
    if (s->headless)
        assert(!r.displayed.intervals);
    printf("%s %s %s %ux%u queued=120 display_intervals=%u queue_return_ns avg=%.2f p50=%llu p95=%llu "
           "p99=%llu max=%llu >16.7ms=%u >100ms=%u\n",
           r.adapter, s->headless ? "headless" : "Xlib", r.mailbox ? "Mailbox" : "FIFO", r.width,
           r.height, r.displayed.intervals, r.queue_returns.avg_ns,
           (unsigned long long)r.queue_returns.p50_ns, (unsigned long long)r.queue_returns.p95_ns,
           (unsigned long long)r.queue_returns.p99_ns, (unsigned long long)r.queue_returns.max_ns,
           r.queue_returns.over_16_7ms, r.queue_returns.over_100ms);
    assert(ow_present(s, 0, 0, paint, &color) == OW_RETRY);
    if (!s->headless) {
        XResizeWindow(window.display, window.window, 128, 72);
        XSync(window.display, False);
    }
    assert(ow_present(s, 128, 72, paint, &color) == OW_QUEUED);
    r = ow_measure(s);
    assert(r.width == 128 && r.height == 72 && r.rebuilds == 2 && r.queue_returns.intervals == 119);
    if (!s->headless)
        observe_pixels(s, window);
    ow_close(s);
}
static PFN_vkVoidFunction ZVK_CALL missing(VkInstance instance, const char *name)
{
    assert(!instance);
    assert(!strcmp(name, "vkEnumerateInstanceVersion") || !strcmp(name, "vkCreateInstance"));
    return NULL;
}
static VkResult ZVK_CALL feedback(VkDevice device, uint64_t chain, uint32_t *n, struct past *times)
{
    assert(device && chain && *n >= 3);
    times[0] = (struct past){.id = 1, .actual = 1000};
    times[1] = (struct past){.id = 3, .actual = 2000};
    times[2] = (struct past){.id = 4, .actual = 4000};
    *n = 3;
    return VK_SUCCESS;
}
static void contracts(void)
{
    static struct ow_wsi mock;
    struct ow_window headless = {.backend = OW_HEADLESS};
    assert(!open_instance(&mock, headless, NULL));
    assert(!open_instance(&mock, headless, missing));
    assert(!open_instance(&mock, (struct ow_window){.backend = OW_WAYLAND}, missing));
}
static VkResult ZVK_CALL outdated(VkDevice device, uint64_t chain, uint64_t timeout, VkSemaphore sem,
                                  VkFence fence, uint32_t *image)
{
    assert(device && chain && timeout && sem && !fence && image);
    return OUTDATED;
}
static VkResult ZVK_CALL failed_submit(VkQueue q, uint32_t n, const struct VkSubmitInfo2 *info,
                                       VkFence fence)
{
    assert(q && n == 1 && info->waitSemaphoreInfoCount == 1 && info->signalSemaphoreInfoCount == 1 &&
           fence);
    return VK_ERROR_DEVICE_LOST;
}
static VkResult(ZVK_CALL *real_present)(VkQueue, const struct present_info *);
static VkResult ZVK_CALL suboptimal(VkQueue q, const struct present_info *info)
{
    assert(real_present(q, info) == VK_SUCCESS);
    return SUBOPTIMAL;
}
static void transitions(void)
{
    struct ow_wsi *s = ow_open((struct ow_window){.backend = OW_HEADLESS});
    assert(s);
    uint32_t color = 0xff113355;
    typeof(s->AcquireNextImageKHR) acquire = s->AcquireNextImageKHR;
    s->AcquireNextImageKHR = outdated;
    assert(ow_present(s, 64, 48, paint, &color) == OW_RETRY);
    assert(!s->index && s->dirty && !s->report.queued);
    assert(s->loader.dispatch.vkWaitForFences(s->device, 1, &s->slots[0].fence, 1, 0) == VK_SUCCESS);
    s->AcquireNextImageKHR = acquire;
    real_present = s->QueuePresentKHR;
    s->QueuePresentKHR = suboptimal;
    assert(ow_present(s, 64, 48, paint, &color) == OW_QUEUED);
    assert(s->dirty && s->report.rebuilds == 2 && s->report.queued == 1);
    s->QueuePresentKHR = real_present;
    assert(ow_present(s, 64, 48, paint, &color) == OW_QUEUED);
    assert(!s->dirty && s->report.rebuilds == 3);
    assert(ow_present(s, 0, 0, paint, &color) == OW_RETRY);
    s->GetPastPresentationTimingGOOGLE = feedback;
    assert(rebuild(s, 64, 48) == OW_QUEUED);
    s->GetPastPresentationTimingGOOGLE = NULL;
    assert(!s->displayed.started && ow_sample(&s->displayed, 999999999));
    struct ow_report r = ow_measure(s);
    assert(r.displayed.intervals == 2 && r.displayed.avg_ns == 1500);
    s->loader.dispatch.vkQueueSubmit2 = failed_submit;
    assert(ow_present(s, 64, 48, paint, &color) == OW_FAILED);
    assert(s->failed && s->report.queued == 2);
    assert(ow_present(s, 64, 48, paint, &color) == OW_FAILED);
    ow_close(s);
}

int main(int argc, char **argv)
{
    (void)argv;
    if (argc == 1) {
        histogram();
        contracts();
        exercise((struct ow_window){.backend = OW_HEADLESS});
        transitions();
        puts("WSI contracts passed");
        return 0;
    }
    Display *d = XOpenDisplay(NULL);
    assert(d);
    for (unsigned i = 0; i < 2; i++) {
        Window w = XCreateSimpleWindow(d, DefaultRootWindow(d), 0, 0, 160, 90, 0, 0, 0);
        XMapWindow(d, w);
        XSync(d, False);
        exercise((struct ow_window){OW_XLIB, d, w, i != 0});
        XDestroyWindow(d, w);
    }
    XCloseDisplay(d);
}
