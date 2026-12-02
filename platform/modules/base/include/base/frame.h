/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zcl_frame — scoped allocation. Everything taken from a frame is released
 * by one zcl_frame_free, so a function allocates and writes no free of its
 * own. A command handler's scratch comes from the reply frame
 * (zcl_reply_alloc) and dies with the call on every return path, failures
 * included. Memory that must outlive the call keeps an explicit owner and
 * never comes from a frame.
 *
 * A frame is valid when zero-initialized and is empty again after
 * zcl_frame_free. Every chunk is cleansed before it is released, so scratch
 * that carried key material leaves nothing behind. A frame belongs to one
 * caller and takes no lock. Each allocation carries its caller's label, so
 * fault injection by label still works and a failure names the caller's
 * file and line. */

#ifndef ZCL_BASE_FRAME_H
#define ZCL_BASE_FRAME_H

#include "base/safe_alloc.h"

#include <stddef.h>
#include <stdint.h>

/* Chunk size while a frame's own chunk is 0. */
#define ZCL_FRAME_CHUNK 4096u

struct zcl_frame_chunk;

struct zcl_frame {
    struct zcl_frame_chunk *chunks; /* most recent first */
    size_t nchunks;
    size_t chunk;                   /* 0 selects ZCL_FRAME_CHUNK */
    uint64_t total;                 /* bytes handed out, alignment-rounded, since the frame was last empty */
};

/* count x size zeroed bytes, aligned to _Alignof(max_align_t); never NULL
 * for a zero size. zcl_frame_alloc hands out the same kind of block without
 * promising zero (it is zero in practice: a chunk opens zeroed and only
 * bytes handed out are ever written). NULL when the label's fault is
 * injected, the size cannot be served or the frame cannot grow. */
void *zcl_frame_alloc_at(struct zcl_frame *frame, size_t size, const char *label,
                         const char *file, int line);
void *zcl_frame_calloc_at(struct zcl_frame *frame, size_t count, size_t size,
                          const char *label, const char *file, int line);
/* A copy of at most max bytes of s, always terminated; NULL for a NULL s. */
char *zcl_frame_strndup_at(struct zcl_frame *frame, const char *s, size_t max,
                           const char *label, const char *file, int line);
/* A new block of new_size bytes holding the first old_size bytes of old,
 * which may be NULL. The old block is not cleansed here: it is released
 * with the frame. NULL when old_size exceeds new_size or the frame cannot
 * grow. */
void *zcl_frame_grow_at(struct zcl_frame *frame, void *old, size_t old_size,
                        size_t new_size, const char *label, const char *file, int line);
/* Cleanses and releases every chunk; the frame is empty and reusable. */
void zcl_frame_free(struct zcl_frame *frame);

/* Test seams over the two effects of zcl_frame_free: what wipes a chunk's
 * used bytes (memory_cleanse by default) and what releases it (free). */
void zcl_frame_set_cleanse(void (*cleanse)(void *ptr, size_t len));
void zcl_frame_set_release(void (*release)(void *ptr));

/* Macros, not inline functions, so a refusal names the caller's file and
 * line, as zcl_malloc does. */
#define zcl_frame_alloc(frame, size, label) \
    zcl_frame_alloc_at(frame, size, label, __FILE__, __LINE__)
#define zcl_frame_calloc(frame, count, size, label) \
    zcl_frame_calloc_at(frame, count, size, label, __FILE__, __LINE__)
#define zcl_frame_strndup(frame, s, max, label) \
    zcl_frame_strndup_at(frame, s, max, label, __FILE__, __LINE__)
#define zcl_frame_grow(frame, old, old_size, new_size, label) \
    zcl_frame_grow_at(frame, old, old_size, new_size, label, __FILE__, __LINE__)

#endif
