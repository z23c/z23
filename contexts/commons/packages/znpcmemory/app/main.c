/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcmemory/znpcmemory.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static znm_episode episode(uint64_t id, znm_kind kind, double valence)
{
    return (znm_episode){
        .episode_id = id, .subject_id = 42, .location_id = 7,
        .valence = valence, .salience = 0.8, .half_life_s = 86400.0,
        .confidence = 1.0, .kind = kind
    };
}

int main(void)
{
    znm_episode bank[4], restored_bank[4], top[4], restored_top[4];
    znm_store store, restored;
    if (znm_store_init(&store, bank, 4) != ZNM_OK) return 1;
    znm_episode favor = episode(1, ZNM_FAVOR, 0.8);
    znm_episode offense = episode(2, ZNM_OFFENSE, -0.4);
    znm_episode witnessed = episode(3, ZNM_WITNESSED_EVENT, 0.6);
    if (znm_record(&store, &favor) != ZNM_OK ||
        znm_record(&store, &offense) != ZNM_OK ||
        znm_rehearse(&store, 1, 0.0) != ZNM_OK ||
        znm_rehearse(&store, 1, 0.0) != ZNM_OK ||
        znm_share_rumor(&store, &witnessed) != ZNM_OK) return 2;
    const double now_s = 7.0 * 86400.0;
    size_t count = 0, restored_count = 0;
    if (znm_query(&store, now_s, 0, 0, 0, top, 4, &count) != ZNM_OK) return 3;
    double sentiment = 0.0;
    if (znm_subject_sentiment(&store, 42, now_s, &sentiment) != ZNM_OK) return 4;
    uint8_t bytes[ZNM_WIRE_HEADER_SIZE + 4 * ZNM_WIRE_EPISODE_SIZE +
                  ZNM_WIRE_TELEMETRY_SIZE];
    size_t size = 0;
    if (znm_encode(&store, bytes, sizeof(bytes), &size) != ZNM_OK ||
        znm_decode(&restored, restored_bank, 4, bytes, size) != ZNM_OK) return 5;
    if (znm_query(&restored, now_s, 0, 0, 0, restored_top, 4,
                  &restored_count) != ZNM_OK) return 6;
    if (count != restored_count || memcmp(top, restored_top, count * sizeof(*top)) != 0)
        return 7;
    printf("episodes=%zu top=%" PRIu64 " sentiment=%.6f bytes=%zu\n",
           count, count ? top[0].episode_id : 0, sentiment, size);
    return 0;
}
