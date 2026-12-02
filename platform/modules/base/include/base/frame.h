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
 * file and line.
 *
 * A loop takes a mark and releases to it: everything taken since the mark
 * is cleansed and collected and its memory is handed out again, so scratch
 * that is per item costs one item, not the whole run, and a secret lives
 * only until the end of the scope that used it. A mark is spent by its
 * release, so a loop takes its mark inside the loop body. A mark is
 * registered with its frame, so a release out of order (a mark already
 * collected, by its own earlier release or by an outer one) is refused
 * before anything is touched. Forgetting a release costs memory until the
 * frame is freed and nothing else. Using something taken since a mark
 * after releasing to it is the one way to go wrong, the same as after any
 * free. */

#ifndef ZCL_BASE_FRAME_H
#define ZCL_BASE_FRAME_H

#include "base/safe_alloc.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Chunk size while a frame's own chunk is 0. */
#define ZCL_FRAME_CHUNK 4096u

/* Marks a frame keeps open at once. Past it a mark is not registered: its
 * release collects nothing and the scope's scratch waits for the frame. */
#define ZCL_FRAME_SCOPES 8u

struct zcl_frame_chunk;

/* Where the frame ended when a mark was taken. */
struct zcl_frame_scope {
    struct zcl_frame_chunk *head;
    size_t nchunks;
    size_t used;
    uint64_t total;
    uint64_t seq;                   /* which mark this record is */
};

struct zcl_frame {
    struct zcl_frame_chunk *chunks; /* most recent first */
    size_t nchunks;
    size_t chunk;                   /* 0 selects ZCL_FRAME_CHUNK */
    uint64_t total;                 /* bytes live in the frame, alignment-rounded */
    struct zcl_frame_scope scopes[ZCL_FRAME_SCOPES]; /* open marks, outermost first */
    size_t nscopes;
    uint64_t scope_seq;             /* nonce of the newest mark */
};

/* Which open scope of which frame. A plain value: copy it freely. */
struct zcl_frame_mark {
    const struct zcl_frame *owner;
    size_t idx;
    uint64_t seq;
};

/* Records where the frame ends. Everything taken after this is collected
 * by zcl_frame_release_to with this mark. */
struct zcl_frame_mark zcl_frame_mark(struct zcl_frame *frame);
/* Collects everything taken since the mark, closing it and every mark
 * taken inside it, and hands the memory out again. A mark that is not
 * open on this frame (already collected, taken on another frame, or never
 * registered) is named on stderr and leaves the frame as it is. */
void zcl_frame_release_to(struct zcl_frame *frame, struct zcl_frame_mark mark);

/* count x size zeroed bytes, aligned to _Alignof(max_align_t); never NULL
 * for a zero size. zcl_frame_alloc hands out the same kind of block without
 * promising zero (it is zero in practice: a chunk opens zeroed and only
 * bytes handed out are ever written). A chunk opens zeroed and only bytes
 * handed out are ever written, so calloc takes without a memset until a
 * release hands memory out again; from then on it zeroes exactly the part
 * of the block that was handed out before. NULL when the label's fault is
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
