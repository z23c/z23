/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: silent deterministic AudioQueue adapter lifecycle and PCM test. */
#include "audio/playback.h"
#include "base/safe_alloc.h"
#include "platform/clock.h"
#include "audioqueue_fake.h"
#include <Block.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct fake_queue {
    dispatch_queue_t serial;
    AudioQueueOutputCallbackBlock callback;
    AudioQueueBufferRef pending[16];
    AudioQueueBufferRef allocated[3];
    unsigned head, count, allocated_count;
    bool running, fail_enqueue, fail_dispose;
    unsigned stop_polls, delayed_running, starts;
};
static struct fake_queue *current;
static uint64_t frames_seen, mismatch_seen;
static atomic_int stop_calls;
static atomic_bool block_callback, callback_live, stop_during_callback;
static dispatch_semaphore_t entered, proceed, wrote;
static atomic_bool signal_writes;
void aq_fake_wrote(void)
{
    if (atomic_load(&signal_writes)) dispatch_semaphore_signal(wrote);
}
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); return 1; } } while (0)

OSStatus aq_fake_new(AudioQueueRef *out, const AudioStreamBasicDescription *fmt, UInt32 flags,
                     dispatch_queue_t serial, AudioQueueOutputCallbackBlock callback)
{
    (void)flags;
    if (fmt->mChannelsPerFrame != 1 || fmt->mBitsPerChannel != 16 || !serial || !callback) return -1;
    struct fake_queue *q = zcl_calloc(1, sizeof(*q), "audio.fake.queue");
    if (!q) return -1;
    q->serial = serial; q->callback = Block_copy(callback); current = q; *out = (AudioQueueRef)q;
    return noErr;
}
OSStatus aq_fake_allocate(AudioQueueRef queue, UInt32 size, AudioQueueBufferRef *out)
{
    struct fake_queue *q = (void *)queue;
    if (q->allocated_count == 3) return -1;
    AudioQueueBufferRef b = zcl_calloc(1, sizeof(*b), "audio.fake.buffer");
    if (!b) return -1;
    void *data = zcl_calloc(1, size, "audio.fake.data");
    if (!data) { free(b); return -1; }
    const AudioQueueBuffer initial = {.mAudioData = data, .mAudioDataBytesCapacity = size};
    memcpy(b, &initial, sizeof(initial));
    q->allocated[q->allocated_count++] = b; *out = b; return noErr;
}
OSStatus aq_fake_enqueue(AudioQueueRef queue, AudioQueueBufferRef buffer, UInt32 packets,
                         const AudioStreamPacketDescription *descs)
{
    (void)packets; (void)descs;
    struct fake_queue *q = (void *)queue;
    pthread_mutex_lock(&lock);
    if (q->fail_enqueue || q->count == 16) { pthread_mutex_unlock(&lock); return -1; }
    q->pending[(q->head + q->count++) % 16] = buffer;
    pthread_mutex_unlock(&lock); return noErr;
}
OSStatus aq_fake_start(AudioQueueRef queue, const AudioTimeStamp *time)
{ (void)time; struct fake_queue *q = (void *)queue; ++q->starts; q->running = true; return noErr; }
OSStatus aq_fake_stop(AudioQueueRef queue, Boolean immediate)
{ struct fake_queue *q = (void *)queue; if (atomic_load(&callback_live)) atomic_store(&stop_during_callback, true); atomic_fetch_add(&stop_calls, 1); if (immediate) q->running = false; else q->stop_polls = 3; return noErr; }
OSStatus aq_fake_property(AudioQueueRef queue, AudioQueuePropertyID property, void *value, UInt32 *size)
{
    if (property != kAudioQueueProperty_IsRunning || *size < sizeof(UInt32)) return -1;
    struct fake_queue *q = (void *)queue;
    if (q->stop_polls && --q->stop_polls == 0) q->running = false;
    if (q->delayed_running) { --q->delayed_running; *(UInt32 *)value = 0; }
    else *(UInt32 *)value = q->running;
    *size = sizeof(UInt32); return noErr;
}
OSStatus aq_fake_dispose(AudioQueueRef queue, Boolean immediate)
{
    (void)immediate;
    struct fake_queue *q = (void *)queue;
    bool failed = q->fail_dispose;
    dispatch_sync(q->serial, ^{});
    for (unsigned i = 0; i < q->allocated_count; ++i) {
        free(q->allocated[i]->mAudioData); free(q->allocated[i]);
    }
    Block_release(q->callback); free(q); current = NULL; return failed ? -1 : noErr;
}

static bool pump(struct fake_queue *q)
{
    pthread_mutex_lock(&lock);
    if (!q->count) { pthread_mutex_unlock(&lock); return false; }
    AudioQueueBufferRef b = q->pending[q->head++ % 16]; --q->count;
    pthread_mutex_unlock(&lock);
    const int16_t *samples = b->mAudioData;
    for (size_t i = 0; i < b->mAudioDataByteSize / sizeof(*samples); ++i)
        { if (samples[i] != (int16_t)(frames_seen % 127)) ++mismatch_seen; ++frames_seen; }
    dispatch_sync(q->serial, ^{
        if (atomic_load(&block_callback)) {
            atomic_store(&callback_live, true);
            dispatch_semaphore_signal(entered);
            (void)dispatch_semaphore_wait(proceed, DISPATCH_TIME_FOREVER);
        }
        q->callback((AudioQueueRef)q, b);
        atomic_store(&callback_live, false);
    });
    return true;
}

struct worker { struct zapp_player *player; bool ok; bool drain; };
static void *finish(void *opaque)
{
    struct worker *w = opaque;
    w->ok = zapp_player_close(w->player, w->drain, NULL, NULL, 0);
    return NULL;
}

static void *pump_thread(void *opaque)
{
    (void)pump(opaque);
    return NULL;
}

static int64_t failed_clock(void *unused)
{
    (void)unused;
    return 0;
}

static int test_bulk_and_drain(void)
{
    struct zapp_player *p = NULL;
    char error[128];
    CHECK(!zapp_player_open(&p, 15999, error, sizeof(error)));
    CHECK(zapp_player_open(&p, 16000, error, sizeof(error)) && zapp_player_rate(p) == 16000);
    size_t count = 16000u * 20u;
    int16_t *samples = zcl_malloc(count * sizeof(*samples), "audio.fake.samples");
    CHECK(samples != NULL);
    for (size_t i = 0; i < count; ++i) samples[i] = (int16_t)(i % 127);
    CHECK(zapp_player_write(p, samples, count, NULL, error, sizeof(error)));
    const clock_iface_t zero_clock = {.now_monotonic_ns = failed_clock};
    clock_set_default(&zero_clock);
    bool clock_result = zapp_player_write(p, samples, 1, NULL, error, sizeof(error));
    clock_reset_default();
    CHECK(!clock_result && strcmp(error, "Playback stopped responding. Try again.") == 0);
    atomic_bool cancel = true;
    CHECK(!zapp_player_write(p, samples, 1, &cancel, error, sizeof(error)));
    CHECK(strcmp(error, "Playback cancelled.") == 0);
    struct fake_queue *q = current;
    struct worker w = {.player = p, .drain = true};
    dispatch_group_t group = dispatch_group_create();
    CHECK(group != NULL);
    struct worker *worker = &w;
    dispatch_group_async(group, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{ (void)finish(worker); });
    for (unsigned i = 0; i < 625; ++i) CHECK(pump(q));
    CHECK(dispatch_group_wait(group, DISPATCH_TIME_FOREVER) == 0 && w.ok);
    dispatch_release(group);
    CHECK(frames_seen == count && mismatch_seen == 0);
    free(samples);
    return 0;
}

static int test_delayed_start_refill(void)
{
    struct zapp_player *p = NULL;
    char error[128];
    CHECK(zapp_player_open(&p, 16000, error, sizeof(error)));
    struct fake_queue *q = current;
    q->delayed_running = 10;
    frames_seen = mismatch_seen = 0;
    int16_t fragments[] = {0, 1, 2};
    for (size_t i = 0; i < 3; ++i)
        CHECK(zapp_player_write(p, &fragments[i], 1, NULL, error, sizeof(error)));
    CHECK(q->starts == 1);
    CHECK(pump(q));
    CHECK(q->starts == 1 && q->count == 2); /* still zero through first completion */
    CHECK(pump(q) && pump(q));
    q->running = false;
    q->delayed_running = 0;
    int16_t next = 3;
    CHECK(zapp_player_write(p, &next, 1, NULL, error, sizeof(error)));
    CHECK(q->starts == 2 && pump(q));
    CHECK(frames_seen == 4 && mismatch_seen == 0);
    atomic_bool cancel = true;
    CHECK(!zapp_player_write(p, NULL, 0, &cancel, error, sizeof(error)));
    CHECK(zapp_player_close(p, false, NULL, error, sizeof(error)));
    return 0;
}

struct refill_worker { struct zapp_player *player; bool ok; };
static void *refill(void *opaque)
{
    struct refill_worker *w = opaque;
    const int16_t sample = 7;
    w->ok = zapp_player_write(w->player, &sample, 1, NULL, NULL, 0);
    return NULL;
}

static int test_refill_at_last_completion(void)
{
    struct zapp_player *p = NULL;
    char error[128];
    const int16_t sample = 3;
    CHECK(zapp_player_open(&p, 16000, error, sizeof(error)));
    struct fake_queue *q = current;
    q->delayed_running = 20;
    CHECK(zapp_player_write(p, &sample, 1, NULL, error, sizeof(error)));
    CHECK(q->starts == 1);
    entered = dispatch_semaphore_create(0); proceed = dispatch_semaphore_create(0);
    wrote = dispatch_semaphore_create(0);
    CHECK(entered && proceed && wrote);
    atomic_store(&block_callback, true);
    dispatch_group_t group = dispatch_group_create();
    CHECK(group != NULL);
    dispatch_group_async(group, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{ (void)pump_thread(q); });
    CHECK(dispatch_semaphore_wait(entered, dispatch_time(DISPATCH_TIME_NOW, 2000000000)) == 0);
    struct refill_worker w = {.player = p};
    atomic_store(&signal_writes, true);
    struct refill_worker *worker = &w;
    dispatch_group_async(group, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{ (void)refill(worker); });
    CHECK(dispatch_semaphore_wait(wrote, dispatch_time(DISPATCH_TIME_NOW, 2000000000)) == 0);
    dispatch_semaphore_signal(proceed);
    CHECK(dispatch_group_wait(group, DISPATCH_TIME_FOREVER) == 0 && w.ok);
    dispatch_release(group);
    CHECK(q->starts == 2 && q->count == 1);
    atomic_store(&signal_writes, false);
    atomic_store(&block_callback, false);
    CHECK(pump(q));
    CHECK(zapp_player_close(p, false, NULL, error, sizeof(error)));
    dispatch_release(entered); dispatch_release(proceed); dispatch_release(wrote);
    return 0;
}

static int test_allocation_failures(void)
{
    struct zapp_player *p = NULL;
    char error[128];
    zcl_alloc_fault_fail_next("audio.player");
    bool opened = zapp_player_open(&p, 16000, error, sizeof(error));
    zcl_alloc_fault_clear();
    CHECK(!opened && p == NULL && current == NULL);
    zcl_alloc_fault_fail_next("audio.ring");
    opened = zapp_player_open(&p, 16000, error, sizeof(error));
    zcl_alloc_fault_clear();
    CHECK(!opened && p == NULL && current == NULL);
    return 0;
}

static int test_failures_and_empty_close(void)
{
    struct zapp_player *p = NULL;
    char error[128];
    int16_t sample = 1;
    CHECK(zapp_player_open(&p, 16000, error, sizeof(error)));
    current->fail_enqueue = true;
    CHECK(!zapp_player_write(p, &sample, 1, NULL, error, sizeof(error)));
    CHECK(!zapp_player_close(p, true, NULL, error, sizeof(error)));
    CHECK(strcmp(error, "Playback stopped. The audio output changed.") == 0);
    CHECK(zapp_player_open(&p, 16000, error, sizeof(error)));
    current->fail_dispose = true;
    CHECK(!zapp_player_close(p, false, NULL, error, sizeof(error)));
    CHECK(current == NULL); /* SDK contract: no calls after dispose returns */
    atomic_store(&stop_calls, 0);
    CHECK(zapp_player_open(&p, 16000, error, sizeof(error)));
    CHECK(zapp_player_close(p, false, NULL, error, sizeof(error)));
    CHECK(atomic_load(&stop_calls) == 0);
    CHECK(zapp_player_rate(NULL) == 0 && zapp_player_close(NULL, false, NULL, NULL, 0));
    return 0;
}

static int test_close_waits_for_callback(void)
{
    struct zapp_player *p = NULL;
    char error[128];
    int16_t sample = 0;
    CHECK(zapp_player_open(&p, 16000, error, sizeof(error)));
    struct fake_queue *q = current;
    CHECK(zapp_player_write(p, &sample, 1, NULL, error, sizeof(error)));
    entered = dispatch_semaphore_create(0); proceed = dispatch_semaphore_create(0);
    CHECK(entered && proceed);
    atomic_store(&block_callback, true);
    dispatch_group_t group = dispatch_group_create();
    CHECK(group != NULL);
    dispatch_group_async(group, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{ (void)pump_thread(q); });
    CHECK(dispatch_semaphore_wait(entered, dispatch_time(DISPATCH_TIME_NOW, 2000000000)) == 0);
    struct worker w = {.player = p, .drain = false};
    atomic_store(&stop_calls, 0);
    struct worker *worker = &w;
    dispatch_group_async(group, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{ (void)finish(worker); });
    struct timespec delay = {.tv_nsec = 100000000}; nanosleep(&delay, NULL);
    CHECK(atomic_load(&stop_calls) == 0);
    dispatch_semaphore_signal(proceed);
    CHECK(dispatch_group_wait(group, DISPATCH_TIME_FOREVER) == 0 && w.ok);
    dispatch_release(group);
    CHECK(atomic_load(&stop_calls) == 1);
    CHECK(!atomic_load(&stop_during_callback));
    atomic_store(&block_callback, false);
    dispatch_release(entered); dispatch_release(proceed);
    return 0;
}

int main(void)
{
    if (test_bulk_and_drain() || test_delayed_start_refill() ||
        test_refill_at_last_completion() || test_allocation_failures() ||
        test_failures_and_empty_close() ||
        test_close_waits_for_callback())
        return 1;
    puts("macOS playback fake: PASS");
    return 0;
}
