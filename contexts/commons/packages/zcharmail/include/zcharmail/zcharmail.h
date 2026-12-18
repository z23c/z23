/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Cross-game character mail over shared-key SHA-3 primitives (HASH_PQ_ONLY).
 *
 * Keys are 32-byte secrets that the two parties already share; this package
 * does no key exchange. A tag proves that a holder of the key sealed the
 * envelope, not which holder. Replay state lives only as long as the mailbox.
 * Envelope metadata (ids, games, time, sequence, mode) is not encrypted.
 * ZCM_MODE_PUBLIC_BOARD leaves the payload readable and only authenticates it.
 * Outputs never alias inputs. Every failure zeroes the output. */
#ifndef ZCHARMAIL_H
#define ZCHARMAIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZCM_ID_LEN = 32,
    ZCM_KEY_LEN = 32,
    ZCM_TAG_LEN = 32,
    ZCM_GAME_CAP = 24,
    ZCM_SUBJECT_CAP = 64,
    ZCM_BODY_CAP = 512,
    ZCM_MAX_ASSETS = 2,
    ZCM_BOX_CAP = 32,
    ZCM_ADDR_CAP = 75,      /* "z23char://" + 64 hex + NUL */
    ZCM_ASSET_URI_CAP = 76, /* "z23://asset/" + 64 hex, without NUL */
    ZCM_ASSET_WIRE = 34,
    ZCM_PAYLOAD_LEN = ZCM_SUBJECT_CAP + ZCM_BODY_CAP +
                      ZCM_MAX_ASSETS * ZCM_ASSET_WIRE
};

enum zcm_mode { ZCM_MODE_PRIVATE = 0, ZCM_MODE_PUBLIC_BOARD = 1 };

enum zcm_asset_kind {
    ZCM_ASSET_NONE = 0,
    ZCM_ASSET_VIDEO,
    ZCM_ASSET_MODEL_GLB,
    ZCM_ASSET_BLUEPRINT,
    ZCM_ASSET_QUEST_INVITE
};

struct zcm_asset {
    bool has_asset;
    uint8_t asset_kind; /* enum zcm_asset_kind */
    uint8_t asset_root[ZCM_ID_LEN];
};

/* A zero-initialized mode is ZCM_MODE_PRIVATE. Game ids are 1..23 of
 * [a-z0-9_-]; to_game may also be "*". */
struct zcm_message {
    uint8_t from_id[ZCM_ID_LEN];
    uint8_t to_id[ZCM_ID_LEN];
    char from_game[ZCM_GAME_CAP];
    char to_game[ZCM_GAME_CAP];
    uint64_t sent_unix_s;
    uint64_t msg_seq;
    uint8_t privacy_mode; /* enum zcm_mode */
    char subject[ZCM_SUBJECT_CAP];
    char body[ZCM_BODY_CAP];
    struct zcm_asset assets[ZCM_MAX_ASSETS];
};

struct zcm_envelope {
    uint8_t from_id[ZCM_ID_LEN];
    uint8_t to_id[ZCM_ID_LEN];
    char from_game[ZCM_GAME_CAP];
    char to_game[ZCM_GAME_CAP];
    uint64_t sent_unix_s;
    uint64_t msg_seq;
    uint8_t privacy_mode;
    uint8_t nonce[ZCM_TAG_LEN]; /* synthetic: keyed digest of the plaintext */
    uint8_t payload[ZCM_PAYLOAD_LEN];
    uint8_t tag[ZCM_TAG_LEN];
};

/* A public-board message may carry an all-zero to_id (addressed to anyone). */
struct zcm_box {
    uint8_t owner_id[ZCM_ID_LEN];
    const uint8_t (*allow)[ZCM_ID_LEN]; /* caller-owned; NULL = any sender */
    size_t allow_count;
    size_t count;
    bool read[ZCM_BOX_CAP];
    struct zcm_message msg[ZCM_BOX_CAP];
};

/* KMAC256 (xof false) or KMACXOF256 (xof true), NIST SP 800-185.
 * False only for a NULL pointer with a nonzero length. */
bool zcm_kmac256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 const char *custom, bool xof, uint8_t *out, size_t out_len);

bool zcm_addr_format(const uint8_t id[ZCM_ID_LEN], char out[ZCM_ADDR_CAP]);
/* Accepts exactly "z23char://" + 64 lowercase hex digits. */
bool zcm_addr_parse(const char *addr, uint8_t id[ZCM_ID_LEN]);
/* Writes "z23://asset/<64 hex>". */
bool zcm_asset_uri(const uint8_t root[ZCM_ID_LEN],
                   char out[ZCM_ASSET_URI_CAP + 1]);

bool zcm_seal(const uint8_t key[ZCM_KEY_LEN], const struct zcm_message *msg,
              struct zcm_envelope *out);
/* The tag is checked in constant time before anything is decrypted. */
bool zcm_open(const uint8_t key[ZCM_KEY_LEN], const struct zcm_envelope *env,
              struct zcm_message *out);

/* allow may be NULL with allow_count 0 (any sender). A non-NULL list with
 * count 0 admits nobody. */
bool zcm_box_init(struct zcm_box *box, const uint8_t owner_id[ZCM_ID_LEN],
                  const uint8_t (*allow)[ZCM_ID_LEN], size_t allow_count);
/* Opens the envelope itself, so only verified mail is stored. Rejects other
 * recipients, unlisted senders, replayed (from_id, msg_seq) and a full box;
 * the box is unchanged on failure. */
bool zcm_box_deliver(struct zcm_box *box, const uint8_t key[ZCM_KEY_LEN],
                     const struct zcm_envelope *env);
/* Indices of unread mail for game or "*"; returns how many were written. */
size_t zcm_box_filter_game(const struct zcm_box *box, const char *game,
                           size_t *indices, size_t cap);
bool zcm_box_mark_read(struct zcm_box *box, size_t index);

#endif
