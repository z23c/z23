/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGS_INTERNAL_H
#define ZGS_INTERNAL_H

#include "zgeomstream/zgeomstream.h"

bool zgs_can_fit(const struct zgs_streamer *s, const struct zgs_page *page);
bool zgs_better(const struct zgs_page *candidate, const struct zgs_page *current);
bool zgs_valid_streamer(const struct zgs_streamer *streamer);
bool zgs_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
size_t zgs_lower_bound(const struct zgs_page *pages, size_t count, uint64_t page_id);
struct zgs_page *zgs_find_mut(struct zgs_streamer *streamer, uint64_t page_id);
enum zgs_status zgs_take_fence(struct zgs_streamer *streamer, uint64_t *fence);
enum zgs_status zgs_make_room(struct zgs_streamer *streamer, uint64_t incoming);
uint64_t zgs_hash_u64(uint64_t hash, uint64_t value);

static inline bool zgs_valid_completion(const struct zgs_streamer *s, uint64_t completed)
{
    return completed >= s->completed_fence && completed < s->next_fence;
}

static inline void zgs_reset_job(struct zgs_job *job)
{
    job->page_id = 0;
    job->fence = 0;
    job->state = ZGS_JOB_EMPTY;
}

#endif
