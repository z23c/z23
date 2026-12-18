/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zws_internal.h"

#include <string.h>
#include <zcontract/zcontract.h>

static_assert(sizeof(double) == sizeof(uint64_t), "64-bit double required");
static_assert(sizeof(size_t) <= sizeof(uint64_t), "64-bit size_t limit exceeded");

static void zws_hash_u64(struct zcontract_digest *digest, uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (unsigned char)(value >> (i * 8));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void zws_hash_string(struct zcontract_digest *digest, const char *text,
                            size_t capacity)
{
    const char *end = memchr(text, '\0', capacity);
    size_t length = (size_t)(end - text);
    zws_hash_u64(digest, length);
    (void)zcontract_digest_update(digest, text, length);
}

static void zws_hash_double(struct zcontract_digest *digest, double value)
{
    uint64_t bits;
    if (value == 0.0)
        value = 0.0;
    memcpy(&bits, &value, sizeof bits);
    zws_hash_u64(digest, bits);
}

static void zws_hash_chapter(struct zcontract_digest *digest,
                             const struct zws_chapter *chapter)
{
    zws_hash_u64(digest, chapter->chapter_id);
    zws_hash_u64(digest, chapter->volume_id);
    zws_hash_u64(digest, chapter->target_loc);
    zws_hash_u64(digest, chapter->current_loc);
    zws_hash_u64(digest, chapter->package_count);
    zws_hash_string(digest, chapter->name, sizeof chapter->name);
}

static void zws_hash_file(struct zcontract_digest *digest,
                          const struct zws_file_entry *file)
{
    zws_hash_u64(digest, file->file_id);
    zws_hash_u64(digest, file->chapter_id);
    zws_hash_string(digest, file->path, sizeof file->path);
    zws_hash_u64(digest, file->alive_lines);
    zws_hash_u64(digest, file->dead_lines);
    zws_hash_double(digest, file->survival_30d);
    zws_hash_double(digest, file->mean_churn);
    zws_hash_double(digest, file->fixup_density);
    zws_hash_double(digest, file->market_risk_prob);
    zws_hash_u64(digest, file->open_markets);
    zws_hash_u64(digest, file->content_digest);
}

static void zws_hash_claim(struct zcontract_digest *digest,
                           const struct zws_claim *claim)
{
    zws_hash_u64(digest, claim->claim_id);
    zws_hash_u64(digest, claim->file_id);
    zws_hash_u64(digest, claim->line_start);
    zws_hash_u64(digest, claim->line_end);
    zws_hash_u64(digest, claim->claim_hash);
    zws_hash_u64(digest, claim->verified_digest);
    zws_hash_u64(digest, (unsigned)claim->status);
    zws_hash_string(digest, claim->summary, sizeof claim->summary);
}

uint64_t zws_index_digest(const struct zws_index *index)
{
    struct zcontract_digest digest;
    if (!zws_index_validate(index))
        return 0;
    zcontract_digest_init(&digest);
    (void)zcontract_digest_update(&digest, "ZWS1", 4);
    zws_hash_u64(&digest, index->chapter_count);
    zws_hash_u64(&digest, index->file_count);
    zws_hash_u64(&digest, index->claim_count);
    for (size_t i = 0; i < index->chapter_count; ++i)
        zws_hash_chapter(&digest, &index->chapters[i]);
    for (size_t i = 0; i < index->file_count; ++i)
        zws_hash_file(&digest, &index->files[i]);
    for (size_t i = 0; i < index->claim_count; ++i)
        zws_hash_claim(&digest, &index->claims[i]);
    return zcontract_digest_finish(&digest);
}
