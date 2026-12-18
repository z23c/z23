/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNM_TEST_EDGES_H
#define ZNM_TEST_EDGES_H

static void record_and_status_edges(void)
{
    znm_episode bank[2], before_bank[2];
    znm_store s, before;
    assert(znm_store_init(&s, bank, 2) == ZNM_OK);
    znm_episode favor = episode(1, ZNM_FAVOR, 0.25, 1.0);
    assert(znm_record(&s, &favor) == ZNM_OK);
    memcpy(&before, &s, sizeof(s));
    memcpy(before_bank, bank, sizeof(bank));

    znm_episode rumor = episode(2, ZNM_RUMOR, 0.75, 0.5);
    rumor.confidence = ZNM_RUMOR_CONFIDENCE_MAX;
    rumor.pinned_core = true;
    assert(znm_record(&s, &rumor) == ZNM_INVALID_ARG);
    assert(memcmp(&before, &s, sizeof(s)) == 0);
    assert(memcmp(before_bank, bank, sizeof(bank)) == 0);

    assert(znm_record(&s, &favor) == ZNM_DUPLICATE);
    assert(znm_rehearse(&s, rumor.episode_id, 0) == ZNM_NOT_FOUND);
    assert(znm_consolidate(&s, 0, 1.01) == ZNM_OUT_OF_RANGE);
    assert(memcmp(&before, &s, sizeof(s)) == 0);
    assert(memcmp(before_bank, bank, sizeof(bank)) == 0);
}

static void eviction_tie(void)
{
    const znm_episode tied[] = {
        episode(1, ZNM_FAVOR, 0.25, 1.0),
        episode(2, ZNM_FAVOR, 0.25, 1.0)
    };
    znm_episode stronger = episode(3, ZNM_FAVOR, 0.75, 1.0);
    for (size_t first = 0; first < 2; ++first) {
        znm_episode bank[2];
        znm_store s;
        assert(znm_store_init(&s, bank, 2) == ZNM_OK);
        assert(znm_record(&s, &tied[first]) == ZNM_OK);
        assert(znm_record(&s, &tied[1 - first]) == ZNM_OK);
        assert(znm_record(&s, &stronger) == ZNM_OK);
        assert(s.count == 2 && s.evicted == 1);
        assert(has_id(&s, 1) && !has_id(&s, 2) && has_id(&s, 3));
    }
}

static void query_tie(void)
{
    znm_episode bank[2], out[2], before_out[2];
    znm_store s;
    assert(znm_store_init(&s, bank, 2) == ZNM_OK);
    znm_episode higher = episode(2, ZNM_FAVOR, 0.25, -1.0);
    znm_episode lower = episode(1, ZNM_FAVOR, 0.25, 1.0);
    lower.subject_id = 0;
    assert(znm_record(&s, &higher) == ZNM_OK);
    assert(znm_record(&s, &lower) == ZNM_OK);

    size_t count = 0;
    assert(znm_query(&s, 0, 0, 7, ZNM_FAVOR, out, 2, &count) == ZNM_OK);
    assert(count == 2 && out[0].episode_id == 1 && out[1].episode_id == 2);
    double sentiment = 0.0;
    assert(znm_subject_sentiment(&s, 0, 0, &sentiment) == ZNM_OK);
    assert(sentiment == 0.25);

    memcpy(before_out, out, sizeof(out));
    count = 77;
    assert(znm_query(&s, 0, 0, 7, ZNM_KIND_ALL + 1u, out, 2, &count) ==
           ZNM_OUT_OF_RANGE);
    assert(count == 77 && memcmp(before_out, out, sizeof(out)) == 0);
}

static void rewrite_wire_checksum(uint8_t *blob, size_t size)
{
    const size_t checksum_offset = 24;
    uint64_t hash = FNV_BASIS;
    for (size_t i = 0; i < checksum_offset; ++i)
        hash = (hash ^ blob[i]) * FNV_PRIME;
    for (size_t i = ZNM_WIRE_HEADER_SIZE; i < size; ++i)
        hash = (hash ^ blob[i]) * FNV_PRIME;
    for (size_t i = checksum_offset; i < ZNM_WIRE_HEADER_SIZE; ++i) {
        blob[i] = (uint8_t)hash;
        hash >>= 8;
    }
}

static void expect_decode_failure(const uint8_t *blob, size_t size,
                                  size_t capacity, znm_status expected)
{
    znm_episode bank[2], before_bank[2];
    znm_store s, before;
    assert(znm_store_init(&s, bank, capacity) == ZNM_OK);
    znm_episode existing = episode(99, ZNM_CORE_FACT, 1.0, 0.5);
    existing.pinned_core = true;
    assert(znm_record(&s, &existing) == ZNM_OK);
    memcpy(&before, &s, sizeof(s));
    memcpy(before_bank, bank, capacity * sizeof(*bank));
    assert(znm_decode(&s, bank, capacity, blob, size) == expected);
    assert(memcmp(&before, &s, sizeof(s)) == 0);
    assert(memcmp(before_bank, bank, capacity * sizeof(*bank)) == 0);
}

static void persistence_edges(void)
{
    enum { KIND_OFFSET = 76, PIN_OFFSET = 77 };
    znm_episode bank[2], restored_bank[2];
    znm_store s, restored;
    assert(znm_store_init(&s, bank, 2) == ZNM_OK);
    znm_episode favor = episode(1, ZNM_FAVOR, 0.25, 1.0);
    znm_episode rumor = episode(2, ZNM_RUMOR, 0.75, 0.5);
    assert(znm_record(&s, &favor) == ZNM_OK);
    assert(znm_record(&s, &rumor) == ZNM_OK);

    uint8_t blob[ZNM_WIRE_HEADER_SIZE + 2 * ZNM_WIRE_EPISODE_SIZE +
                 ZNM_WIRE_TELEMETRY_SIZE];
    uint8_t altered[sizeof(blob)];
    size_t size = 0;
    assert(znm_encode(&s, blob, sizeof(blob), &size) == ZNM_OK);
    assert(size == sizeof(blob));
    memcpy(altered, blob, size);
    rewrite_wire_checksum(altered, size);
    assert(memcmp(altered, blob, size) == 0);
    assert(znm_decode(&restored, restored_bank, 2, altered, size) == ZNM_OK);
    expect_decode_failure(blob, size, 1, ZNM_CAPACITY);

    const size_t second = ZNM_WIRE_HEADER_SIZE + ZNM_WIRE_EPISODE_SIZE;
    memcpy(altered + second, blob + ZNM_WIRE_HEADER_SIZE, sizeof(uint64_t));
    rewrite_wire_checksum(altered, size);
    expect_decode_failure(altered, size, 2, ZNM_CORRUPT);

    const struct { size_t offset; uint8_t value; } corruptions[] = {
        {second + KIND_OFFSET, ZNM_FAVOR | ZNM_RUMOR},
        {ZNM_WIRE_HEADER_SIZE + PIN_OFFSET, 2},
        {second + PIN_OFFSET, 1}
    };
    for (size_t i = 0; i < sizeof(corruptions) / sizeof(corruptions[0]); ++i) {
        memcpy(altered, blob, size);
        altered[corruptions[i].offset] = corruptions[i].value;
        rewrite_wire_checksum(altered, size);
        expect_decode_failure(altered, size, 2, ZNM_CORRUPT);
    }

    bank[1].pinned_core = true;
    uint8_t guard[sizeof(altered)];
    memset(guard, 0x5a, sizeof(guard));
    memcpy(altered, guard, sizeof(guard));
    size_t bad_size = 777;
    assert(znm_encode(&s, altered, sizeof(altered), &bad_size) != ZNM_OK);
    assert(memcmp(altered, guard, sizeof(guard)) == 0);
    assert(bad_size == 777);
}

#endif
