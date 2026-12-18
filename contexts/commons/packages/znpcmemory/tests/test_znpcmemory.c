/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcmemory/znpcmemory.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define DAY 86400.0
#define FNV_BASIS UINT64_C(0xcbf29ce484222325)
#define FNV_PRIME UINT64_C(0x100000001b3)
#define ZNM_GOLDEN UINT64_C(0xc9228e32d5881011)

static uint64_t digest = FNV_BASIS;

static void mix_u64(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * FNV_PRIME;
        value >>= 8;
    }
}

static void mix_bytes(const uint8_t *bytes, size_t size)
{
    for (size_t i = 0; i < size; ++i) digest = (digest ^ bytes[i]) * FNV_PRIME;
}

static znm_episode episode(uint64_t id, znm_kind kind, double salience, double valence)
{
    return (znm_episode){
        .episode_id = id, .subject_id = 42, .location_id = 7,
        .valence = valence, .salience = salience, .half_life_s = DAY,
        .confidence = 1.0, .kind = kind
    };
}

static bool has_id(const znm_store *s, uint64_t id)
{
    for (size_t i = 0; i < s->count; ++i)
        if (s->episodes[i].episode_id == id) return true;
    return false;
}

static void bounded_capacity(void)
{
    znm_episode bank[8], before[8];
    znm_store s;
    assert(znm_store_init(&s, bank, 8) == ZNM_OK);
    znm_episode core = episode(1, ZNM_CORE_FACT, 0.01, -1.0);
    core.pinned_core = true;
    assert(znm_record(&s, &core) == ZNM_OK);
    for (unsigned i = 0; i < 7; ++i) {
        znm_episode e = episode(100 + i, ZNM_WITNESSED_EVENT, 0.1 + i * 0.01, 0.1);
        assert(znm_record(&s, &e) == ZNM_OK);
    }
    assert(s.count == 8);
    for (unsigned i = 0; i < 10; ++i) {
        znm_episode e = episode(200 + i, ZNM_WITNESSED_EVENT, 0.9, 0.2);
        e.timestamp_s = e.last_access_s = i;
        e.half_life_s = 7 * DAY;
        assert(znm_record(&s, &e) == ZNM_OK);
        assert(s.count <= 8 && has_id(&s, 1));
        if (i == 6)
            for (unsigned j = 0; j < 7; ++j) assert(!has_id(&s, 100 + j));
    }
    assert(s.count == 8 && s.evicted == 10 && s.recorded == 18);
    for (unsigned i = 0; i < 7; ++i) assert(!has_id(&s, 100 + i));
    memcpy(before, bank, sizeof(bank));
    znm_episode weak = episode(999, ZNM_WITNESSED_EVENT, 0.000001, 0.0);
    weak.timestamp_s = weak.last_access_s = 10;
    assert(znm_record(&s, &weak) == ZNM_DROPPED_LOW_SALIENCE);
    assert(s.count == 8 && s.dropped_low_salience == 1);
    assert(memcmp(before, bank, sizeof(bank)) == 0);
    znm_episode out[8];
    size_t count = 0;
    assert(znm_query(&s, 10, 0, 0, ZNM_CORE_FACT, out, 8, &count) == ZNM_OK);
    assert(count == 1 && out[0].episode_id == 1 && out[0].pinned_core);

    znm_episode only_bank[1];
    znm_store only;
    assert(znm_store_init(&only, only_bank, 1) == ZNM_OK);
    assert(znm_record(&only, &core) == ZNM_OK);
    znm_episode strong = episode(1000, ZNM_OFFENSE, 1.0, -1.0);
    assert(znm_record(&only, &strong) == ZNM_DROPPED_LOW_SALIENCE);
    assert(only.count == 1 && only_bank[0].episode_id == 1);
    mix_u64(s.recorded);
    mix_u64(s.evicted);
    mix_u64(s.dropped_low_salience);
    for (size_t i = 0; i < s.count; ++i) mix_u64(s.episodes[i].episode_id);
}

static void decay_rehearsal_and_rumors(void)
{
    znm_episode bank[4];
    znm_store s;
    assert(znm_store_init(&s, bank, 4) == ZNM_OK);
    znm_episode favor = episode(10, ZNM_FAVOR, 0.8, 0.8);
    znm_episode offense = episode(11, ZNM_OFFENSE, 0.8, -0.8);
    assert(znm_record(&s, &favor) == ZNM_OK && znm_record(&s, &offense) == ZNM_OK);
    double initial = 1.0, rehearsed = 0.0, later = 0.0;
    assert(znm_subject_sentiment(&s, 42, 0, &initial) == ZNM_OK);
    assert(fabs(initial) < 1e-12);
    for (unsigned i = 0; i < 3; ++i) assert(znm_rehearse(&s, 10, 0) == ZNM_OK);
    assert(znm_subject_sentiment(&s, 42, 0, &rehearsed) == ZNM_OK);
    assert(znm_subject_sentiment(&s, 42, 7 * DAY, &later) == ZNM_OK);
    double favor_strength = 0.0, offense_strength = 0.0;
    assert(znm_decay_eval(&s.episodes[0], 7 * DAY, &favor_strength) == ZNM_OK);
    assert(znm_decay_eval(&s.episodes[1], 7 * DAY, &offense_strength) == ZNM_OK);
    assert(s.episodes[0].rehearsals == 3 && favor_strength > offense_strength);
    assert(later > initial && later > rehearsed && later <= 1.0);
    assert(znm_consolidate(&s, 7 * DAY, 0.05) == ZNM_OK);
    assert(s.count == 1 && has_id(&s, 10) && s.consolidated == 1);
    double fading_now = 0.0, fading_later = 0.0;
    assert(znm_subject_sentiment(&s, 42, 7 * DAY, &fading_now) == ZNM_OK);
    assert(znm_subject_sentiment(&s, 42, 14 * DAY, &fading_later) == ZNM_OK);
    assert(fading_now > 0.0 && fabs(fading_later) < fabs(fading_now));
    mix_u64((uint64_t)llround(fading_now * 1e6));
    mix_u64((uint64_t)llround(fading_later * 1e6));

    znm_episode hop1_bank[4], hop2_bank[4];
    znm_store hop1, hop2;
    assert(znm_store_init(&hop1, hop1_bank, 4) == ZNM_OK);
    assert(znm_store_init(&hop2, hop2_bank, 4) == ZNM_OK);
    znm_episode source = episode(500, ZNM_WITNESSED_EVENT, 0.7, 0.8);
    assert(znm_share_rumor(&hop1, &source) == ZNM_OK);
    assert(hop1_bank[0].kind == ZNM_RUMOR && hop1_bank[0].confidence == 0.5);
    assert(hop1_bank[0].valence == 0.4);
    assert(znm_share_rumor(&hop2, &hop1_bank[0]) == ZNM_OK);
    assert(hop2_bank[0].confidence == 0.25 && hop2_bank[0].valence == 0.2);
    assert(znm_share_rumor(&hop2, &hop1_bank[0]) == ZNM_OK);
    assert(hop2.count == 1 && hop2_bank[0].confidence == 0.25);
    assert(hop2_bank[0].rehearsals == 1 && hop2.rumors_reinforced == 1);
    znm_episode direct = episode(501, ZNM_RUMOR, 0.5, 0.2);
    assert(znm_record(&hop1, &direct) == ZNM_OK && hop1_bank[1].confidence == 0.5);
    mix_u64((uint64_t)llround(favor_strength * 1e6));
    mix_u64((uint64_t)llround(offense_strength * 1e6));
    mix_u64((uint64_t)llround(initial * 1e6));
    mix_u64((uint64_t)llround(rehearsed * 1e6));
    mix_u64((uint64_t)llround(later * 1e6));
    mix_u64((uint64_t)llround(hop2_bank[0].confidence * 1e6));
}

static void persistence_round_trip(void)
{
    znm_episode bank[8], restored_bank[8], a[8], b[8];
    znm_store s, restored;
    assert(znm_store_init(&s, bank, 8) == ZNM_OK);
    for (unsigned i = 0; i < 4; ++i) {
        znm_episode e = episode(20 + i, (znm_kind)(1u << i), 0.3 + i * 0.1,
                                i & 1u ? -0.5 : 0.7);
        e.subject_id = 60 + i;
        assert(znm_record(&s, &e) == ZNM_OK);
    }
    assert(znm_rehearse(&s, 21, 12) == ZNM_OK);
    uint8_t blob[ZNM_WIRE_HEADER_SIZE + 4 * ZNM_WIRE_EPISODE_SIZE +
                 ZNM_WIRE_TELEMETRY_SIZE];
    uint8_t second[sizeof(blob)];
    size_t size = 0, second_size = 0;
    assert(znm_encoded_size(&s) == sizeof(blob));
    assert(znm_encode(&s, blob, sizeof(blob), &size) == ZNM_OK && size == sizeof(blob));
    assert(znm_decode(&restored, restored_bank, 8, blob, size) == ZNM_OK);
    size_t an = 0, bn = 0;
    assert(znm_query(&s, 2 * DAY, 0, 0, 0, a, 8, &an) == ZNM_OK);
    assert(znm_query(&restored, 2 * DAY, 0, 0, 0, b, 8, &bn) == ZNM_OK);
    assert(an == bn && memcmp(a, b, an * sizeof(*a)) == 0);
    assert(znm_encode(&restored, second, sizeof(second), &second_size) == ZNM_OK);
    assert(second_size == size && memcmp(blob, second, size) == 0);

    znm_store before_store = restored;
    znm_episode before_bank[8];
    memcpy(before_bank, restored_bank, sizeof(before_bank));
    blob[40] ^= 1u;
    assert(znm_decode(&restored, restored_bank, 8, blob, size) == ZNM_CORRUPT);
    assert(memcmp(&before_store, &restored, sizeof(restored)) == 0);
    assert(memcmp(before_bank, restored_bank, sizeof(before_bank)) == 0);
    blob[40] ^= 1u;
    assert(znm_decode(&restored, restored_bank, 8, blob, size - 1) == ZNM_CORRUPT);
    assert(memcmp(&before_store, &restored, sizeof(restored)) == 0);
    assert(memcmp(before_bank, restored_bank, sizeof(before_bank)) == 0);
    blob[4] ^= 1u;
    assert(znm_decode(&restored, restored_bank, 8, blob, size) == ZNM_UNSUPPORTED_VERSION);
    blob[4] ^= 1u;

    union { znm_episode episodes[8]; uint8_t bytes[sizeof(blob)]; } aliased;
    memset(&aliased, 0x5a, sizeof(aliased));
    memcpy(aliased.bytes, blob, size);
    znm_store alias_store, alias_before;
    memset(&alias_store, 0x5a, sizeof(alias_store));
    alias_before = alias_store;
    union { znm_episode episodes[8]; uint8_t bytes[sizeof(blob)]; } aliased_before;
    memcpy(&aliased_before, &aliased, sizeof(aliased));
    assert(znm_decode(&alias_store, aliased.episodes, 8, aliased.bytes, size) == ZNM_ALIAS);
    assert(memcmp(&alias_before, &alias_store, sizeof(alias_store)) == 0);
    assert(memcmp(&aliased_before, &aliased, sizeof(aliased)) == 0);
    mix_bytes(blob, size);
    for (size_t i = 0; i < an; ++i) mix_u64(a[i].episode_id);
}

enum bad_field { BAD_TIMESTAMP, BAD_ACCESS, BAD_VALENCE, BAD_SALIENCE,
                 BAD_HALF_LIFE, BAD_CONFIDENCE };

static void invalid_inputs(void)
{
    static const struct { enum bad_field field; double value; } cases[] = {
        {BAD_TIMESTAMP, NAN}, {BAD_TIMESTAMP, INFINITY}, {BAD_ACCESS, NAN},
        {BAD_VALENCE, -1.01}, {BAD_VALENCE, 1.01}, {BAD_VALENCE, NAN},
        {BAD_SALIENCE, -0.01}, {BAD_SALIENCE, 1.01}, {BAD_SALIENCE, INFINITY},
        {BAD_HALF_LIFE, 0.0}, {BAD_HALF_LIFE, -1.0}, {BAD_HALF_LIFE, INFINITY},
        {BAD_CONFIDENCE, -0.01}, {BAD_CONFIDENCE, 1.01}, {BAD_CONFIDENCE, NAN}
    };
    znm_episode bank[2], before_bank[2];
    znm_store s;
    assert(znm_store_init(&s, bank, 2) == ZNM_OK);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        znm_episode bad = episode(700, ZNM_FAVOR, 0.5, 0.5);
        switch (cases[i].field) {
        case BAD_TIMESTAMP: bad.timestamp_s = cases[i].value; break;
        case BAD_ACCESS: bad.last_access_s = cases[i].value; break;
        case BAD_VALENCE: bad.valence = cases[i].value; break;
        case BAD_SALIENCE: bad.salience = cases[i].value; break;
        case BAD_HALF_LIFE: bad.half_life_s = cases[i].value; break;
        case BAD_CONFIDENCE: bad.confidence = cases[i].value; break;
        }
        znm_store before = s;
        memcpy(before_bank, bank, sizeof(bank));
        assert(znm_record(&s, &bad) == ZNM_OUT_OF_RANGE);
        assert(memcmp(&before, &s, sizeof(s)) == 0);
        assert(memcmp(before_bank, bank, sizeof(bank)) == 0);
    }
    znm_episode valid = episode(700, ZNM_FAVOR, 0.5, 0.5);
    assert(znm_record(NULL, &valid) == ZNM_INVALID_ARG);
    assert(znm_record(&s, NULL) == ZNM_INVALID_ARG);
    assert(znm_record(&s, &valid) == ZNM_OK);
    znm_store before = s;
    memcpy(before_bank, bank, sizeof(bank));
    double output = 9.0;
    assert(znm_decay_eval(&valid, NAN, &output) == ZNM_OUT_OF_RANGE && output == 9.0);
    assert(znm_decay_eval(&valid, 0, &valid.salience) == ZNM_ALIAS);
    assert(valid.salience == 0.5);
    size_t count = 77, size = 88;
    assert(znm_query(&s, 0, 0, 0, 0, s.episodes, 2, &count) == ZNM_ALIAS);
    assert(count == 77 && memcmp(&before, &s, sizeof(s)) == 0);
    assert(znm_encode(&s, (uint8_t *)s.episodes, znm_encoded_size(&s), &size) == ZNM_ALIAS);
    assert(size == 88 && memcmp(before_bank, bank, sizeof(bank)) == 0);
    uint8_t byte = 0x5a;
    assert(znm_encode(&s, &byte, 1, &size) == ZNM_CAPACITY);
    assert(byte == 0x5a && size == 88);
    assert(znm_subject_sentiment(&s, 42, INFINITY, &output) == ZNM_OUT_OF_RANGE);
    assert(output == 9.0 && memcmp(&before, &s, sizeof(s)) == 0);
    mix_u64(sizeof(cases) / sizeof(cases[0]));
}

#include "test_edges.h"

int main(void)
{
    setbuf(stdout, NULL);
    bounded_capacity();
    decay_rehearsal_and_rumors();
    persistence_round_trip();
    invalid_inputs();
    record_and_status_edges();
    eviction_tie();
    query_tie();
    persistence_edges();
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    assert(digest == ZNM_GOLDEN);
    puts("PASS");
    return 0;
}
