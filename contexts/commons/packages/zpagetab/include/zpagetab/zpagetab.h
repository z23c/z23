/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPAGETAB_H
#define ZPAGETAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Residency of one virtual page. UNMAPPED holds nothing. REQUESTED is a
 * queued or in-flight page fault without a frame. RESIDENT holds a frame
 * and accepts its token. EVICTING still holds its frame while a release is
 * in progress and refuses every access. */
enum zpt_state { ZPT_UNMAPPED = 0, ZPT_REQUESTED, ZPT_RESIDENT, ZPT_EVICTING };

/* ZPT_OK and the three fault outcomes report success. Every other value
 * says why a call changed nothing. Such calls clear their outputs, except
 * when the output pointer itself is null or aliases the table's storage. */
enum zpt_status {
    ZPT_OK = 0,
    ZPT_MISS,         /* zpt_fault: the page was unmapped and is now requested */
    ZPT_HIT,          /* zpt_fault: the resident page was touched */
    ZPT_PENDING,      /* zpt_fault: the page was already requested */
    ZPT_EMPTY,        /* the request queue is empty, or nothing is resident */
    ZPT_INVALID,      /* null, aliased or out-of-range argument */
    ZPT_STALE,        /* the token names a frame or generation the entry no longer holds */
    ZPT_NOT_RESIDENT, /* the entry holds no frame */
    ZPT_MID_EVICTION, /* the entry is EVICTING; commit or abort it first */
    ZPT_PINNED,       /* the entry is pinned and cannot be released */
    ZPT_STATE,        /* the operation does not apply to the entry's state */
    ZPT_CAPACITY,     /* the request queue or the physical pool is full */
    ZPT_ALL_PINNED,   /* the pool is full and no resident page is evictable */
    ZPT_BUDGET        /* the page would push active_bytes past byte_budget */
};

static_assert(ZPT_UNMAPPED == 0, "zero-filled storage is unmapped");

/* Capability for one residency of one page. Every installation issues a
 * token with a fresh generation. A token is accepted only while its page is
 * RESIDENT in the same frame with the same generation. Generation zero is
 * never issued, so an all-zero token is always rejected. */
struct zpt_token {
    uint64_t generation;
    uint32_t resource_id, page_index, frame;
};

/* One virtual page. generation, frame and bytes are zero unless the entry
 * holds a frame (RESIDENT or EVICTING). */
struct zpt_pte {
    uint64_t generation, bytes;
    uint32_t frame;
    enum zpt_state state;
};

/* One physical frame. A pin_count above zero makes the frame unevictable.
 * Unused frames are entirely zero. */
struct zpt_frame {
    uint64_t last_access; /* table tick of the most recent touch */
    uint32_t resource_id, page_index, pin_count;
    bool used;
};

/* Directory row: entries base .. base + count - 1 belong to the resource. */
struct zpt_resource {
    uint32_t base, count;
};

/* One queued page fault. */
struct zpt_request {
    uint32_t resource_id, page_index;
};

/* Result of zpt_lookup. token is zeroed unless the entry holds a frame. */
struct zpt_mapping {
    struct zpt_token token;
    enum zpt_state state;
};

struct zpt_config {
    const uint32_t *page_counts; /* resource_count page counts, each at least 1 */
    size_t resource_count;       /* virtual resources, at least 1 */
    size_t frame_count;          /* physical frames, at least 1 */
    size_t queue_capacity;       /* request slots, at least 1 */
    uint64_t byte_budget;        /* ceiling for active_bytes */
};

/* Storage the caller allocates and owns. Each array holds exactly the
 * stated count and must stay disjoint from the others, from the table and
 * from page_counts while the table lives. */
struct zpt_storage {
    struct zpt_resource *resources; /* resource_count rows */
    struct zpt_pte *entries;        /* zpt_entry_count(config) entries */
    struct zpt_frame *frames;       /* frame_count frames */
    struct zpt_request *queue;      /* queue_capacity requests */
};

/* Caller-owned value type. Read fields freely; only the calls below write
 * them. Serialize calls that share a table. After every call
 * resident_count + free_count == frame_count, active_bytes <= byte_budget,
 * evicting_count <= resident_count and queue_count <= requested_count. */
struct zpt_table {
    struct zpt_resource *resources;
    struct zpt_pte *entries;
    struct zpt_frame *frames;
    struct zpt_request *queue;
    size_t resource_count, entry_count, frame_count, queue_capacity;
    size_t queue_head, queue_count;  /* ring head and current FIFO length */
    size_t free_hint;                /* lowest frame index that may be free */
    size_t resident_count;  /* entries holding a frame, EVICTING included */
    size_t free_count;      /* unused frames */
    size_t requested_count; /* REQUESTED entries, queued or in flight */
    size_t evicting_count;  /* EVICTING entries */
    uint64_t byte_budget, active_bytes; /* bytes held by frame-holding entries */
    uint64_t tick;           /* advances on every touch; saturates at UINT64_MAX */
    uint64_t generation;     /* last generation issued; never reused */
    uint64_t faults, hits;   /* accepted zpt_fault calls, and the resident ones */
};

/* Entries the configuration needs, or SIZE_MAX for a null, zero or
 * overflowing configuration. */
size_t zpt_entry_count(const struct zpt_config *config);

/* Clears the managed arrays and writes the directory. ZPT_INVALID leaves a
 * cleared table that rejects every call. */
enum zpt_status zpt_init(struct zpt_table *table, const struct zpt_config *config,
                         const struct zpt_storage *storage);

/* Read-only. token names the held frame while the entry holds one. */
enum zpt_status zpt_lookup(const struct zpt_table *table, uint32_t resource_id,
                           uint32_t page_index, struct zpt_mapping *out);

/* Records a page fault: a miss becomes REQUESTED and joins the queue, a
 * resident page is touched and an existing request is reported as pending.
 * A full queue rejects the miss with ZPT_CAPACITY. */
enum zpt_status zpt_fault(struct zpt_table *table, uint32_t resource_id,
                          uint32_t page_index);

/* Makes an UNMAPPED or REQUESTED page resident in a free frame and issues
 * its token. ZPT_CAPACITY when no frame is free. */
enum zpt_status zpt_install(struct zpt_table *table, uint32_t resource_id,
                            uint32_t page_index, uint64_t page_bytes,
                            struct zpt_token *out);
/* As zpt_install, but replaces the least recently used unpinned RESIDENT
 * page when no frame is free; ZPT_ALL_PINNED when none is evictable. Both
 * reject a page that would exceed byte_budget with ZPT_BUDGET and evict
 * nothing in that case. */
enum zpt_status zpt_demand(struct zpt_table *table, uint32_t resource_id,
                           uint32_t page_index, uint64_t page_bytes,
                           struct zpt_token *out);

/* Touches the page and returns its frame index. */
enum zpt_status zpt_access(struct zpt_table *table, struct zpt_token token,
                           uint32_t *out_frame);
/* Adjust the pin count of a RESIDENT page. Recency is not refreshed. */
enum zpt_status zpt_pin(struct zpt_table *table, struct zpt_token token);
enum zpt_status zpt_unpin(struct zpt_table *table, struct zpt_token token);

/* Marks the least recently used unpinned RESIDENT page EVICTING and returns
 * its token. The frame stays held until zpt_evict_commit releases it or
 * zpt_evict_abort restores the page exactly as it was. */
enum zpt_status zpt_evict_begin(struct zpt_table *table, struct zpt_token *out_victim);
enum zpt_status zpt_evict_commit(struct zpt_table *table, struct zpt_token victim);
enum zpt_status zpt_evict_abort(struct zpt_table *table, struct zpt_token victim);

/* Drops a REQUESTED page from the fault system, or frees the frame of an
 * unpinned RESIDENT page. */
enum zpt_status zpt_unmap(struct zpt_table *table, uint32_t resource_id,
                          uint32_t page_index);

/* The queue holds distinct REQUESTED pages in first-fault order. Popping
 * leaves the page REQUESTED until it is installed or unmapped. */
enum zpt_status zpt_request_front(const struct zpt_table *table,
                                  struct zpt_request *out);
enum zpt_status zpt_request_pop(struct zpt_table *table,
                                struct zpt_request *out);

/* Deterministic FNV-1a-64 over the directory, entries, frames, queue and
 * counters in canonical order; 0 for a null or cleared table. A regression
 * checksum with no authentication role. */
uint64_t zpt_digest(const struct zpt_table *table);
const char *zpt_status_string(enum zpt_status status);

#endif
