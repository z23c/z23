/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zcl_frame — a chunked bump allocator with one release point and marks
 * for the scopes inside it.
 * See platform/modules/base/include/base/frame.h for the contract. */

#include "base/frame.h"
#include "base/cleanse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZCL_FRAME_ALIGN (_Alignof(max_align_t))
#define ZCL_FRAME_CHUNK_LABEL "zcl_frame_chunk"

struct zcl_frame_chunk {
    struct zcl_frame_chunk *next;
    size_t used, cap;
    /* High-water mark of used. A chunk opens zeroed; below this a byte may
     * have been handed out before a release rolled the chunk back. */
    size_t written;
    /* Aligned in the struct, so a chunk from malloc hands out max-aligned
     * blocks at offset 0 of its payload. */
    _Alignas(max_align_t) unsigned char bytes[];
};

static void (*zcl_frame_cleanse)(void *, size_t) = memory_cleanse;
static void (*zcl_frame_release)(void *) = free;

void zcl_frame_set_cleanse(void (*cleanse)(void *ptr, size_t len))
{
    zcl_frame_cleanse = cleanse ? cleanse : memory_cleanse;
}

void zcl_frame_set_release(void (*release)(void *ptr))
{
    zcl_frame_release = release ? release : free;
}

static void *zcl_frame_refuse(bool injected, const char *what, size_t a, size_t b,
                              const char *label, const char *file, int line)
{
    fprintf(stderr, "zcl_frame_%s %s: %zu x %zu bytes for '%s' at %s:%d\n",
            what, injected ? "INJECTED FAILURE" : "FAILED", a, b,
            label ? label : "zcl_frame", file, line);
    zcl_alloc_note_failure();
    return NULL;
}

/* Room for need bytes at the head chunk, opening one when the head has no
 * room. A block larger than the chunk size opens a chunk of exactly its
 * size, so a large block wastes nothing. Chunks open zeroed and only bytes
 * handed out are ever written, so the untouched tail of a chunk is zero:
 * that is what makes zcl_frame_calloc a plain take, with no memset over
 * pages calloc left lazy. Memory a release handed back is the one
 * exception, and then only the part below the high-water mark is zeroed. */
static void *zcl_frame_take(struct zcl_frame *f, size_t need, bool zero,
                            const char *label, const char *file, int line)
{
    struct zcl_frame_chunk *c = f->chunks;
    unsigned char *p;
    if (!c || need > c->cap - c->used) {
        size_t cap = f->chunk ? f->chunk : ZCL_FRAME_CHUNK;
        if (need > cap)
            cap = need;
        if (need > SIZE_MAX - sizeof *c)
            return zcl_frame_refuse(false, "alloc", need, 1, label, file, line);
        /* zcl_calloc reports and notes a failure of its own. */
        c = zcl_calloc(1, sizeof *c + cap, ZCL_FRAME_CHUNK_LABEL);
        if (!c)
            return NULL;
        c->next = f->chunks;
        c->used = 0;
        c->cap = cap;
        f->chunks = c;
        f->nchunks++;
    }
    p = c->bytes + c->used;
    if (zero && (size_t)(p - c->bytes) < c->written)
        memset(p, 0, need);
    c->used += need;
    if (c->used > c->written)
        c->written = c->used;
    f->total += need;
    return p;
}

/* One block of size bytes, alignment-rounded; a zero size takes one byte. */
static void *zcl_frame_block(struct zcl_frame *f, size_t size, bool zero,
                             const char *label, const char *file, int line)
{
    if (!f)
        return NULL;
    if (size > SIZE_MAX - (ZCL_FRAME_ALIGN - 1))
        return zcl_frame_refuse(false, "alloc", size, 1, label, file, line);
    if (size == 0)
        size = 1;
    return zcl_frame_take(f, (size + (ZCL_FRAME_ALIGN - 1)) & ~(size_t)(ZCL_FRAME_ALIGN - 1),
                          zero, label, file, line);
}

void *zcl_frame_alloc_at(struct zcl_frame *f, size_t size, const char *label,
                         const char *file, int line)
{
    if (!f)
        return NULL;
    if (zcl_alloc_fault_should_fail(label ? label : "zcl_frame"))
        return zcl_frame_refuse(true, "alloc", size, 1, label, file, line);
    return zcl_frame_block(f, size, false, label, file, line);
}

void *zcl_frame_calloc_at(struct zcl_frame *f, size_t count, size_t size,
                          const char *label, const char *file, int line)
{
    if (count > 0 && size > 0 && zcl_alloc_fault_should_fail(label ? label : "zcl_frame"))
        return zcl_frame_refuse(true, "calloc", count, size, label, file, line);
    if (size > 0 && count > SIZE_MAX / size)
        return zcl_frame_refuse(false, "calloc", count, size, label, file, line);
    return zcl_frame_block(f, count * size, true, label, file, line);
}

char *zcl_frame_strndup_at(struct zcl_frame *f, const char *s, size_t max,
                           const char *label, const char *file, int line)
{
    size_t n = 0;
    char *p;
    if (!s)
        return NULL;
    while (n < max && s[n])
        n++;
    p = zcl_frame_alloc_at(f, n + 1, label, file, line);
    if (p) {
        memcpy(p, s, n);
        p[n] = 0;
    }
    return p;
}

void *zcl_frame_grow_at(struct zcl_frame *f, void *old, size_t old_size,
                        size_t new_size, const char *label, const char *file, int line)
{
    void *p;
    if (old_size > new_size)
        return zcl_frame_refuse(false, "grow", old_size, new_size, label, file, line);
    p = zcl_frame_alloc_at(f, new_size, label, file, line);
    if (p && old)
        memcpy(p, old, old_size);
    return p;
}

void zcl_frame_free(struct zcl_frame *f)
{
    struct zcl_frame_chunk *c;
    if (!f)
        return;
    while ((c = f->chunks) != NULL) {
        f->chunks = c->next;
        zcl_frame_cleanse(c->bytes, c->used);
        zcl_frame_release(c);
    }
    f->nchunks = 0;
    f->total = 0;
    /* Every mark named a chunk that is now gone. */
    f->nscopes = 0;
}

struct zcl_frame_mark zcl_frame_mark(struct zcl_frame *f)
{
    struct zcl_frame_mark m = { NULL, 0, 0 };
    struct zcl_frame_scope *s;
    if (!f)
        return m;
    if (f->nscopes == ZCL_FRAME_SCOPES) {
        fprintf(stderr, "zcl_frame_mark: %u marks are already open; this scope collects with the frame\n",
                ZCL_FRAME_SCOPES);
        return m;
    }
    s = &f->scopes[f->nscopes];
    s->head = f->chunks;
    s->nchunks = f->nchunks;
    s->used = f->chunks ? f->chunks->used : 0;
    s->total = f->total;
    s->seq = ++f->scope_seq;
    m.owner = f;
    m.idx = f->nscopes++;
    m.seq = s->seq;
    return m;
}

void zcl_frame_release_to(struct zcl_frame *f, struct zcl_frame_mark m)
{
    struct zcl_frame_chunk *c;
    struct zcl_frame_scope *s;
    if (!f)
        return;
    /* Checked before anything is touched: a mark whose scope an outer
     * release already collected must not roll back what was handed out
     * since. */
    if (m.owner != f || m.idx >= f->nscopes || f->scopes[m.idx].seq != m.seq) {
        fprintf(stderr, "zcl_frame_release_to: mark not open on this frame (already collected or never registered); frame left as it is\n");
        return;
    }
    s = &f->scopes[m.idx];
    /* Chunks opened since the mark go first, newest first. */
    while (f->nchunks > s->nchunks && (c = f->chunks) != NULL) {
        f->chunks = c->next;
        f->nchunks--;
        zcl_frame_cleanse(c->bytes, c->used);
        zcl_frame_release(c);
    }
    if (f->chunks != s->head) {
        fprintf(stderr, "zcl_frame_release_to: scope head mismatch; frame left as it is\n");
        return;
    }
    /* What is left is the head chunk of the mark, grown only at its end:
     * roll its end back, cleansing what it drops. The high-water mark
     * stays, so calloc zeroes what it hands out here again. */
    if (f->chunks && f->chunks->used > s->used) {
        zcl_frame_cleanse(f->chunks->bytes + s->used, f->chunks->used - s->used);
        f->chunks->used = s->used;
    }
    f->total = s->total;
    f->nscopes = m.idx;
}
