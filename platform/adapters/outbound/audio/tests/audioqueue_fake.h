/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: test-only names for the silent AudioQueue substitute. */
#ifndef Z23_AUDIOQUEUE_FAKE_H
#define Z23_AUDIOQUEUE_FAKE_H
#include <AudioToolbox/AudioToolbox.h>
#include <dispatch/dispatch.h>
void aq_fake_wrote(void);
OSStatus aq_fake_new(AudioQueueRef *, const AudioStreamBasicDescription *, UInt32,
                     dispatch_queue_t, AudioQueueOutputCallbackBlock);
OSStatus aq_fake_allocate(AudioQueueRef, UInt32, AudioQueueBufferRef *);
OSStatus aq_fake_enqueue(AudioQueueRef, AudioQueueBufferRef, UInt32, const AudioStreamPacketDescription *);
OSStatus aq_fake_start(AudioQueueRef, const AudioTimeStamp *);
OSStatus aq_fake_stop(AudioQueueRef, Boolean);
OSStatus aq_fake_dispose(AudioQueueRef, Boolean);
OSStatus aq_fake_property(AudioQueueRef, AudioQueuePropertyID, void *, UInt32 *);
#define AudioQueueNewOutputWithDispatchQueue aq_fake_new
#define AudioQueueAllocateBuffer aq_fake_allocate
#define AudioQueueEnqueueBuffer aq_fake_enqueue
#define AudioQueueStart aq_fake_start
#define AudioQueueStop aq_fake_stop
#define AudioQueueDispose aq_fake_dispose
#define AudioQueueGetProperty aq_fake_property
#endif
