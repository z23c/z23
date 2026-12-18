/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNPCMEMORY_H
#define ZNPCMEMORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZNM_FORMAT_VERSION 1u
#define ZNM_RUMOR_CONFIDENCE_MAX 0.5
#define ZNM_WIRE_HEADER_SIZE 32u
#define ZNM_WIRE_EPISODE_SIZE 80u
#define ZNM_WIRE_TELEMETRY_SIZE 40u

typedef enum {
    ZNM_WITNESSED_EVENT = 1u << 0,
    ZNM_CONVERSATION = 1u << 1,
    ZNM_FAVOR = 1u << 2,
    ZNM_OFFENSE = 1u << 3,
    ZNM_TRADE = 1u << 4,
    ZNM_LOCATION_FACT = 1u << 5,
    ZNM_RUMOR = 1u << 6,
    ZNM_CORE_FACT = 1u << 7
} znm_kind;

#define ZNM_KIND_ALL UINT32_C(0xff)

typedef enum {
    ZNM_OK = 0,
    ZNM_INVALID_ARG,
    ZNM_OUT_OF_RANGE,
    ZNM_CAPACITY,
    ZNM_NOT_FOUND,
    ZNM_DROPPED_LOW_SALIENCE,
    ZNM_CORRUPT,
    ZNM_UNSUPPORTED_VERSION,
    ZNM_ALIAS,
    ZNM_DUPLICATE
} znm_status;

typedef struct {
    uint64_t episode_id;
    uint64_t subject_id;
    uint64_t location_id;
    double timestamp_s;
    double last_access_s;
    double valence;
    double salience;
    double half_life_s;
    double confidence;
    uint32_t rehearsals;
    znm_kind kind;
    bool pinned_core; /* Always false for ZNM_RUMOR. */
} znm_episode;

typedef struct {
    znm_episode *episodes;
    size_t capacity;
    size_t count;
    uint64_t recorded;
    uint64_t evicted;
    uint64_t dropped_low_salience;
    uint64_t rumors_reinforced;
    uint64_t consolidated;
} znm_store;

/* The store and its episode bank remain caller-owned. */
znm_status znm_store_init(znm_store *store, znm_episode *episodes, size_t capacity);

/* A full store keeps pinned episodes and rejects an incoming episode whose
 * strength is not greater than the weakest evictable strength.
 * A pinned rumor returns ZNM_INVALID_ARG without changing the store. */
znm_status znm_record(znm_store *store, const znm_episode *episode);
znm_status znm_decay_eval(const znm_episode *episode, double now_s,
                          double *out_strength);
znm_status znm_rehearse(znm_store *store, uint64_t episode_id, double now_s);

/* Sharing converts any kind to a rumor and halves confidence and valence.
 * Repeating an episode ID reinforces the existing rumor instead of adding it. */
znm_status znm_share_rumor(znm_store *store, const znm_episode *source);

/* Remove non-pinned episodes below the current strength floor. */
znm_status znm_consolidate(znm_store *store, double now_s, double strength_floor);

/* Zero subject, location, or mask means no filter for that dimension. */
znm_status znm_query(const znm_store *store, double now_s,
                     uint64_t subject_id, uint64_t location_id,
                     uint32_t kind_mask, znm_episode *out,
                     size_t out_capacity, size_t *out_count);
/* Match subject_id literally, including zero. */
znm_status znm_subject_sentiment(const znm_store *store, uint64_t subject_id,
                                 double now_s, double *out_sentiment);

/* The wire format is little-endian, versioned, and checksummed. */
size_t znm_encoded_size(const znm_store *store);
znm_status znm_encode(const znm_store *store, uint8_t *out, size_t capacity,
                      size_t *out_size);
/* An image containing a pinned rumor returns ZNM_CORRUPT without changing
 * the destination store or episode bank. */
znm_status znm_decode(znm_store *store, znm_episode *episodes,
                      size_t episode_capacity, const uint8_t *data, size_t size);

#endif
