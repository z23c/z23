/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: worker-owned AudioQueue implementation of bounded PCM playback. */
#include "audio/playback.h"
#include "base/safe_alloc.h"
#include "platform/clock.h"

#include <AudioToolbox/AudioToolbox.h>
#include <dispatch/dispatch.h>
#ifdef ZAPP_AUDIO_TESTING
#include "../tests/audioqueue_fake.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define QUEUE_SECONDS 20u
#define BUFFER_FRAMES 512u
#define BUFFER_COUNT 3u
#define WAIT_NS 20000000L
#define STALL_NS INT64_C(2000000000)

struct zapp_player {
    AudioQueueRef queue;
    dispatch_queue_t callback_queue;
    AudioQueueBufferRef buffers[BUFFER_COUNT];
    size_t buffered[BUFFER_COUNT]; /* serial-queue owned */
    bool queued[BUFFER_COUNT];
    int16_t *ring;
    size_t capacity;
    int rate;
    atomic_bool started;
    bool start_pending; /* callback_queue only */
    _Atomic uint64_t head, tail, completed;
    atomic_bool failed, closing;
};

static bool notice(char *error, size_t cap, const char *message)
{
    if (error && cap)
        (void)snprintf(error, cap, "%s", message);
    return false;
}

static bool cancelled(const atomic_bool *flag)
{
    return flag && atomic_load_explicit(flag, memory_order_relaxed);
}

static void pause_wait(void)
{
    struct timespec t = {.tv_nsec = WAIT_NS};
    (void)nanosleep(&t, NULL);
}

/* Called only on callback_queue. Never enqueue padding: every byte is PCM. */
static void schedule_pcm(struct zapp_player *p)
{
    if (atomic_load(&p->closing) || atomic_load(&p->failed)) return;
    for (size_t i = 0; i < BUFFER_COUNT; ++i) {
        if (p->queued[i]) continue;
        uint64_t tail = atomic_load_explicit(&p->tail, memory_order_relaxed);
        uint64_t head = atomic_load_explicit(&p->head, memory_order_acquire);
        if (tail == head) break;
        size_t n = head - tail < BUFFER_FRAMES ? (size_t)(head - tail) : BUFFER_FRAMES;
        int16_t *out = p->buffers[i]->mAudioData;
        for (size_t j = 0; j < n; ++j) out[j] = p->ring[(tail + j) % p->capacity];
        p->buffers[i]->mAudioDataByteSize = (UInt32)(n * sizeof(*out));
        p->buffered[i] = n;
        p->queued[i] = true;
        if (AudioQueueEnqueueBuffer(p->queue, p->buffers[i], 0, NULL) != noErr) {
            p->queued[i] = false; p->buffered[i] = 0;
            atomic_store(&p->failed, true); return;
        }
        atomic_store_explicit(&p->tail, tail + n, memory_order_release);
    }
    UInt32 running = 0, size = sizeof(running);
    if (AudioQueueGetProperty(p->queue, kAudioQueueProperty_IsRunning, &running, &size) != noErr) {
        atomic_store(&p->failed, true); return;
    }
    if (running) p->start_pending = false;
    if (!running && !p->start_pending &&
        atomic_load(&p->head) != atomic_load(&p->completed)) {
        if (AudioQueueStart(p->queue, NULL) != noErr) atomic_store(&p->failed, true);
        else { atomic_store(&p->started, true); p->start_pending = true; }
    }
}

static void audio_callback(void *context, AudioQueueRef queue,
                           AudioQueueBufferRef buffer)
{
    (void)queue;
    struct zapp_player *p = context;
    size_t slot = 0;
    while (slot < BUFFER_COUNT && p->buffers[slot] != buffer) ++slot;
    if (slot == BUFFER_COUNT || !p->queued[slot]) {
        atomic_store(&p->failed, true); return;
    }
    atomic_fetch_add_explicit(&p->completed, p->buffered[slot], memory_order_release);
    p->buffered[slot] = 0;
    p->queued[slot] = false;
    bool empty = true;
    for (size_t i = 0; i < BUFFER_COUNT; ++i)
        if (p->queued[i]) empty = false;
    if (empty) p->start_pending = false; /* all native slots have completed */
    schedule_pcm(p);
}

static bool player_wait(struct zapp_player *p, uint64_t limit,
                        const atomic_bool *cancel, char *error, size_t cap)
{
    uint64_t last = 0;
    int64_t progress = clock_now_monotonic_ns();
    for (;;) {
        uint64_t head = atomic_load_explicit(&p->head, memory_order_acquire);
        uint64_t tail = atomic_load_explicit(&p->completed, memory_order_acquire);
        int64_t now = clock_now_monotonic_ns();
        if (cancelled(cancel))
            return notice(error, cap, "Playback cancelled.");
        if (atomic_load(&p->failed))
            return notice(error, cap, "Playback stopped. The audio output changed.");
        if (head - tail <= limit)
            return true;
        if (tail != last) { last = tail; progress = now; }
        if (now <= 0 || progress <= 0 || now - progress >= STALL_NS)
            return notice(error, cap, "Playback stopped responding. Try again.");
        pause_wait();
    }
}

static bool release_player(struct zapp_player *p)
{
    bool ok = true;
    if (p->queue) {
        atomic_store_explicit(&p->closing, true, memory_order_release);
        dispatch_sync(p->callback_queue, ^{});
        if (atomic_load(&p->started) && AudioQueueStop(p->queue, true) != noErr) ok = false;
        if (AudioQueueDispose(p->queue, true) != noErr) ok = false;
        /* SDK says no further callbacks after dispose returns. Drain already
         * submitted blocks before releasing the callback context. */
        dispatch_sync(p->callback_queue, ^{});
    }
    volatile int16_t *samples = p->ring;
    for (size_t i = 0; i < p->capacity && samples; ++i)
        samples[i] = 0;
    free(p->ring);
    if (p->callback_queue) dispatch_release(p->callback_queue);
    free(p);
    return ok;
}

bool zapp_player_open(struct zapp_player **player, int sample_rate,
                      char *error, size_t error_cap)
{
    if (error && error_cap) error[0] = '\0';
    if (!player || sample_rate < 16000 || sample_rate > 48000)
        return notice(error, error_cap, "Audio is not available right now. Try again.");
    *player = NULL;
    struct zapp_player *p = zcl_calloc(1, sizeof(*p), "audio.player");
    if (!p) return notice(error, error_cap, "Audio is not available right now. Try again.");
    atomic_init(&p->head, 0);
    atomic_init(&p->tail, 0);
    atomic_init(&p->completed, 0);
    atomic_init(&p->failed, false);
    atomic_init(&p->closing, false);
    atomic_init(&p->started, false);

    p->rate = sample_rate;
    p->capacity = (size_t)sample_rate * QUEUE_SECONDS;
    p->ring = zcl_calloc(p->capacity, sizeof(*p->ring), "audio.ring");
    if (!p->ring) goto fail;
    AudioStreamBasicDescription format = {
        .mSampleRate = sample_rate, .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
        .mBytesPerPacket = sizeof(int16_t), .mFramesPerPacket = 1,
        .mBytesPerFrame = sizeof(int16_t), .mChannelsPerFrame = 1, .mBitsPerChannel = 16
    };
    p->callback_queue = dispatch_queue_create("org.z23.audio.playback", DISPATCH_QUEUE_SERIAL);
    if (!p->callback_queue) goto fail;
    if (AudioQueueNewOutputWithDispatchQueue(&p->queue, &format, 0, p->callback_queue,
            ^(AudioQueueRef queue, AudioQueueBufferRef buffer) {
                audio_callback(p, queue, buffer);
            }) != noErr) goto fail;
    for (size_t i = 0; i < BUFFER_COUNT; ++i) {
        if (AudioQueueAllocateBuffer(p->queue, BUFFER_FRAMES * sizeof(int16_t), &p->buffers[i]) != noErr)
            goto fail;
    }
    /* No queue is started and no silence is submitted before the first write. */
    *player = p;
    return true;
fail:
    (void)release_player(p);
    return notice(error, error_cap, "Audio is not available right now. Try again.");
}

int zapp_player_rate(const struct zapp_player *p) { return p ? p->rate : 0; }

bool zapp_player_write(struct zapp_player *p, const int16_t *samples, size_t count,
                       const atomic_bool *cancel, char *error, size_t error_cap)
{
    if (error && error_cap) error[0] = '\0';
    if (!p || (!samples && count))
        return notice(error, error_cap, "Audio is not available right now. Try again.");
    if (cancelled(cancel)) return notice(error, error_cap, "Playback cancelled.");
    if (atomic_load(&p->failed)) return notice(error, error_cap, "Playback stopped. The audio output changed.");
    for (size_t used = 0; used < count;) {
        if (!player_wait(p, p->capacity - 1, cancel, error, error_cap)) return false;
        uint64_t head = atomic_load_explicit(&p->head, memory_order_relaxed);
        uint64_t tail = atomic_load_explicit(&p->completed, memory_order_acquire);
        size_t space = p->capacity - (size_t)(head - tail);
        size_t n = count - used < space ? count - used : space;
        for (size_t i = 0; i < n; ++i) p->ring[(head + i) % p->capacity] = samples[used + i];
        atomic_store_explicit(&p->head, head + n, memory_order_release);
#ifdef ZAPP_AUDIO_TESTING
        aq_fake_wrote();
#endif
        dispatch_sync(p->callback_queue, ^{ schedule_pcm(p); });
        if (atomic_load(&p->failed))
            return notice(error, error_cap, "Playback stopped. The audio output changed.");
        used += n;
    }
    return true;
}

static bool drain_output(struct zapp_player *p, const atomic_bool *cancel,
                         char *error, size_t error_cap)
{
    if (!player_wait(p, 0, cancel, error, error_cap)) return false;
    atomic_store_explicit(&p->closing, true, memory_order_release);
    dispatch_sync(p->callback_queue, ^{});
    if (!atomic_load(&p->started)) return true;
    if (AudioQueueStop(p->queue, false) != noErr)
        return notice(error, error_cap, "Audio is not available right now. Try again.");
    int64_t start = clock_now_monotonic_ns();
    for (;;) {
        UInt32 running = 0, size = sizeof(running);
        if (AudioQueueGetProperty(p->queue, kAudioQueueProperty_IsRunning, &running, &size) != noErr)
            return notice(error, error_cap, "Audio is not available right now. Try again.");
        if (!running) { atomic_store(&p->started, false); return true; }
        if (cancelled(cancel)) return notice(error, error_cap, "Playback cancelled.");
        int64_t now = clock_now_monotonic_ns();
        if (now <= 0 || start <= 0 || now - start >= STALL_NS)
            return notice(error, error_cap, "Playback stopped responding. Try again.");
        pause_wait();
    }
}

bool zapp_player_close(struct zapp_player *p, bool drain, const atomic_bool *cancel,
                       char *error, size_t error_cap)
{
    if (!p) return true;
    bool ok = !drain || drain_output(p, cancel, error, error_cap);
    bool closed = release_player(p);
    if (ok && !closed)
        return notice(error, error_cap, "Audio is not available right now. Try again.");
    return ok;
}
