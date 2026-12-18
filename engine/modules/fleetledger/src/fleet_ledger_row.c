/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The row: its canonical bytes, its hash, its signature.
 *
 * There is exactly ONE encoding of a row. That is not tidiness — a
 * signature over bytes that could have been written two ways is a
 * signature over nothing in particular, so every degree of freedom is
 * closed here rather than left to a caller: pairs are ascending by key with
 * no repeats, the note carries no NUL and no control byte, unused bytes do
 * not exist because there is no padding, and a field outside its bound
 * refuses rather than being clamped.
 *
 * Decode is written as the exact inverse and is the ONLY way bytes from
 * another machine become a row. It never trusts a length it has not
 * checked against what is actually there.
 */

#include "fleetledger/fleet_ledger.h"
#include "fleet_ledger_row_priv.h"

#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/ed25519.h"
#include "sha3/sha3.h"

#include <stdatomic.h>
#include <string.h>

static _Atomic int g_fleet_crypto_policy = ZCL_FLEET_CRYPTO_COMPAT;

void zcl_fleet_crypto_policy_set(enum zcl_fleet_crypto_policy policy)
{
    int stored = (policy == ZCL_FLEET_CRYPTO_COMPAT)
                     ? ZCL_FLEET_CRYPTO_COMPAT
                     : ZCL_FLEET_CRYPTO_HASH_PQ_ONLY;
    atomic_store_explicit(&g_fleet_crypto_policy, stored, memory_order_release);
}

enum zcl_fleet_crypto_policy zcl_fleet_crypto_policy_get(void)
{
    int cur = atomic_load_explicit(&g_fleet_crypto_policy, memory_order_acquire);
    return (cur == ZCL_FLEET_CRYPTO_COMPAT) ? ZCL_FLEET_CRYPTO_COMPAT
                                            : ZCL_FLEET_CRYPTO_HASH_PQ_ONLY;
}

/* The domain tag is INSIDE every hash and every signature. A row's bytes
 * therefore mean something only in this protocol: they cannot be replayed
 * as a signature over some other structure that happens to share a prefix. */
static void domain_write(struct sha3_256_ctx *ctx)
{
    sha3_256_write(ctx, (const unsigned char *)ZCL_FLEET_DOMAIN,
                   sizeof(ZCL_FLEET_DOMAIN)); /* includes the NUL */
}

void zcl_fleet_row_hash(const uint8_t *encoded, size_t len,
                        uint8_t out[ZCL_FLEET_HASH_BYTES])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    domain_write(&ctx);
    if (encoded && len)
        sha3_256_write(&ctx, (const unsigned char *)encoded, len);
    sha3_256_finalize(&ctx, (unsigned char *)out);
}

/* A note is a task id, a lane name, a unit name — something a person reads.
 * Control bytes in it would let a row rewrite a terminal that prints it, so
 * they are refused at the boundary rather than escaped at every printer. */
static bool note_bytes_ok(const char *note, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)note[i];
        if (c < 0x20u || c == 0x7fu)
            return false;
    }
    return true;
}

/* The experiment enum keys seen while scanning the pairs. */
struct row_experiment_seen {
    bool task_class, model, harness, effort, outcome;
};

static void row_experiment_seen_mark(struct row_experiment_seen *seen,
                                     uint8_t key)
{
    if (key == ZCL_FLEET_PAIR_TASK_CLASS)
        seen->task_class = true;
    else if (key == ZCL_FLEET_PAIR_MODEL)
        seen->model = true;
    else if (key == ZCL_FLEET_PAIR_HARNESS)
        seen->harness = true;
    else if (key == ZCL_FLEET_PAIR_EFFORT)
        seen->effort = true;
    else if (key == ZCL_FLEET_PAIR_OUTCOME)
        seen->outcome = true;
}

/* The scalar fields and the two byte runs, in their fixed check order. */
static enum zcl_fleet_status
fields_validate_head(const struct zcl_fleet_row_fields *f)
{
    if (f->seq == 0)
        return ZCL_FLEET_SEQUENCE;
    if (!zcl_fleet_kind_name(f->kind))
        return ZCL_FLEET_KIND_UNKNOWN;
    if (!zcl_fleet_subject_name(f->kind, f->subject))
        return f->kind == ZCL_FLEET_KIND_VITALS ? ZCL_FLEET_VITAL_UNKNOWN
                                                : ZCL_FLEET_SUBJECT_UNKNOWN;
    if (f->pair_count > ZCL_FLEET_PAIRS_MAX)
        return ZCL_FLEET_MALFORMED;
    if (f->note_len > ZCL_FLEET_NOTE_MAX)
        return ZCL_FLEET_MALFORMED;
    if (f->note_len > 0 && (!f->note || !note_bytes_ok(f->note, f->note_len)))
        return ZCL_FLEET_MALFORMED;
    if (f->story_len > ZCL_FLEET_STORY_MAX)
        return ZCL_FLEET_MALFORMED;
    if (f->story_len > 0 &&
        (!f->story || !note_bytes_ok(f->story, f->story_len)))
        return ZCL_FLEET_MALFORMED;
    return ZCL_FLEET_OK;
}

static enum zcl_fleet_status
fields_validate_pairs(const struct zcl_fleet_row_fields *f,
                      struct row_experiment_seen *seen)
{
    if (f->pair_count > 0 && !f->pair)
        return ZCL_FLEET_MALFORMED;
    /* Ascending with no repeats: one canonical order, and a key can never
     * appear twice so a sum can never double-count one row. */
    for (size_t i = 0; i < f->pair_count; i++) {
        uint8_t key = f->pair[i].key;
        if (!zcl_fleet_pair_name(key))
            return ZCL_FLEET_PAIR_UNKNOWN;
        if (i > 0 && key <= f->pair[i - 1].key)
            return ZCL_FLEET_MALFORMED;
        if (zcl_fleet_experiment_enum_key(key)) {
            if (f->kind != ZCL_FLEET_KIND_EXPERIMENT)
                return ZCL_FLEET_PAIR_UNKNOWN;
            if (!zcl_fleet_experiment_enum_pair_ok(key, f->pair[i].value))
                return ZCL_FLEET_EXPERIMENT_ENUM;
            row_experiment_seen_mark(seen, key);
        }
    }
    return ZCL_FLEET_OK;
}

static enum zcl_fleet_status
fields_validate_experiment(const struct zcl_fleet_row_fields *f,
                           const struct row_experiment_seen *seen)
{
    /* The task_id is the note: two rows of one delegation link by it. */
    if (f->note_len == 0)
        return ZCL_FLEET_ARGUMENT;
    if (!seen->task_class || !seen->model)
        return ZCL_FLEET_EXPERIMENT_ENUM;
    if (f->subject == ZCL_FLEET_EXPERIMENT_PREDICT &&
        (!seen->harness || !seen->effort))
        return ZCL_FLEET_EXPERIMENT_ENUM;
    if (f->subject == ZCL_FLEET_EXPERIMENT_RESULT && !seen->outcome)
        return ZCL_FLEET_EXPERIMENT_ENUM;
    return ZCL_FLEET_OK;
}

enum zcl_fleet_status
zcl_fleet_row_validate_fields(const struct zcl_fleet_row_fields *fields)
{
    if (!fields)
        return ZCL_FLEET_ARGUMENT;
    enum zcl_fleet_status st = fields_validate_head(fields);
    if (st != ZCL_FLEET_OK)
        return st;
    struct row_experiment_seen seen = {0};
    st = fields_validate_pairs(fields, &seen);
    if (st != ZCL_FLEET_OK)
        return st;
    if (fields->kind == ZCL_FLEET_KIND_EXPERIMENT)
        return fields_validate_experiment(fields, &seen);
    return ZCL_FLEET_OK;
}

enum zcl_fleet_status zcl_fleet_row_validate(const struct zcl_fleet_row *row)
{
    if (!row)
        return ZCL_FLEET_ARGUMENT;
    if (row->version != ZCL_FLEET_ROW_VERSION_V1 &&
        row->version != ZCL_FLEET_ROW_VERSION)
        return ZCL_FLEET_MALFORMED;
    /* A version-1 row never carried the field: a nonzero story here can
     * only be a decode bug or a forged struct, never a real v1 row. */
    if (row->version == ZCL_FLEET_ROW_VERSION_V1 && row->story_len != 0)
        return ZCL_FLEET_MALFORMED;
    const struct zcl_fleet_row_fields fields = {
        .seq = row->seq,
        .kind = row->kind,
        .subject = row->subject,
        .pair_count = row->pair_count,
        .note_len = row->note_len,
        .story_len = row->story_len,
        .pair = row->pair,
        .note = row->note,
        .story = row->story,
    };
    return zcl_fleet_row_validate_fields(&fields);
}

static bool row_is_v2(const struct zcl_fleet_row *row)
{
    return row->version != ZCL_FLEET_ROW_VERSION_V1;
}

static size_t row_head_bytes(const struct zcl_fleet_row *row)
{
    return row_is_v2(row) ? ZCL_FLEET_ROW_HEAD_BYTES
                          : ZCL_FLEET_ROW_HEAD_BYTES_V1;
}

static size_t row_body_bytes(const struct zcl_fleet_row *row)
{
    size_t story_bytes = row_is_v2(row) ? (size_t)row->story_len : 0;
    return row_head_bytes(row) +
           (size_t)row->pair_count * ZCL_FLEET_ROW_PAIR_BYTES +
           (size_t)row->note_len + story_bytes;
}

/* Everything but the signature: what the signature is OVER, and the prefix
 * every encoded row starts with. Writes the row's OWN recorded version
 * (never unconditionally the build's current one), so a version-1 row
 * decoded from disk re-encodes byte-for-byte into what was actually
 * signed — required for `zcl_fleet_ledger_replicate` to carry an old row
 * on without altering the bytes its signature covers. */
static size_t row_write_body(const struct zcl_fleet_row *row, uint8_t *out)
{
    bool v2 = row_is_v2(row);
    size_t n = 0;
    out[n++] = row->version;
    out[n++] = row->kind;
    out[n++] = (uint8_t)(row->subject >> 8);
    out[n++] = (uint8_t)(row->subject & 0xffu);
    out[n++] = row->pair_count;
    out[n++] = row->note_len;
    if (v2)
        out[n++] = row->story_len;
    zcl_write_u64_be(out + n, row->seq);
    n += 8;
    zcl_write_u64_be(out + n, (uint64_t)row->ts_unix);
    n += 8;
    memcpy(out + n, row->box_id, ZCL_FLEET_ID_BYTES);
    n += ZCL_FLEET_ID_BYTES;
    memcpy(out + n, row->signer, ZCL_FLEET_ID_BYTES);
    n += ZCL_FLEET_ID_BYTES;
    memcpy(out + n, row->prev_hash, ZCL_FLEET_HASH_BYTES);
    n += ZCL_FLEET_HASH_BYTES;
    for (size_t i = 0; i < row->pair_count; i++) {
        out[n++] = row->pair[i].key;
        zcl_write_u64_be(out + n, (uint64_t)row->pair[i].value);
        n += 8;
    }
    if (row->note_len)
        memcpy(out + n, row->note, row->note_len);
    n += row->note_len;
    if (v2 && row->story_len) {
        memcpy(out + n, row->story, row->story_len);
        n += row->story_len;
    }
    return n;
}

size_t zcl_fleet_row_encode(const struct zcl_fleet_row *row, uint8_t *out,
                            size_t cap)
{
    if (!row || !out || zcl_fleet_row_validate(row) != ZCL_FLEET_OK)
        return 0;
    size_t body = row_body_bytes(row);
    if (cap < body + ZCL_FLEET_SIG_BYTES)
        return 0;
    size_t n = row_write_body(row, out);
    memcpy(out + n, row->sig, ZCL_FLEET_SIG_BYTES);
    return n + ZCL_FLEET_SIG_BYTES;
}

/* Read the fixed leading fields and bound the counts; *n is left at the
 * offset of the first field after them. */
static enum zcl_fleet_status row_decode_counts(const uint8_t *in,
                                               uint8_t wire_version, bool v2,
                                               struct zcl_fleet_row *out,
                                               size_t *n)
{
    out->version = wire_version;
    out->kind = in[1];
    out->subject = (uint16_t)(((uint16_t)in[2] << 8) | (uint16_t)in[3]);
    out->pair_count = in[4];
    out->note_len = in[5];
    if (out->pair_count > ZCL_FLEET_PAIRS_MAX ||
        out->note_len > ZCL_FLEET_NOTE_MAX)
        return ZCL_FLEET_MALFORMED;
    *n = 6;
    if (v2) {
        out->story_len = in[(*n)++];
        if (out->story_len > ZCL_FLEET_STORY_MAX)
            return ZCL_FLEET_MALFORMED;
    }
    return ZCL_FLEET_OK;
}

/* Copy the ids, hash, pairs, note, story and signature out of a buffer whose
 * length the caller has already checked; n is the offset after the seq and
 * timestamp fields. */
static void row_decode_tail(const uint8_t *in, size_t n, bool v2,
                            struct zcl_fleet_row *out)
{
    memcpy(out->box_id, in + n, ZCL_FLEET_ID_BYTES);
    n += ZCL_FLEET_ID_BYTES;
    memcpy(out->signer, in + n, ZCL_FLEET_ID_BYTES);
    n += ZCL_FLEET_ID_BYTES;
    memcpy(out->prev_hash, in + n, ZCL_FLEET_HASH_BYTES);
    n += ZCL_FLEET_HASH_BYTES;
    for (size_t i = 0; i < out->pair_count; i++) {
        out->pair[i].key = in[n++];
        out->pair[i].value = (int64_t)zcl_read_u64_be(in + n);
        n += 8;
    }
    if (out->note_len)
        memcpy(out->note, in + n, out->note_len);
    n += out->note_len;
    if (v2 && out->story_len) {
        memcpy(out->story, in + n, out->story_len);
        n += out->story_len;
    }
    memcpy(out->sig, in + n, ZCL_FLEET_SIG_BYTES);
}

enum zcl_fleet_status zcl_fleet_row_decode(const uint8_t *in, size_t len,
                                           struct zcl_fleet_row *out,
                                           size_t *consumed)
{
    if (!in || !out)
        return ZCL_FLEET_ARGUMENT;
    if (len < 1)
        return ZCL_FLEET_MALFORMED;
    uint8_t wire_version = in[0];
    if (wire_version != ZCL_FLEET_ROW_VERSION_V1 &&
        wire_version != ZCL_FLEET_ROW_VERSION)
        return ZCL_FLEET_MALFORMED;
    bool v2 = wire_version != ZCL_FLEET_ROW_VERSION_V1;
    size_t head = v2 ? ZCL_FLEET_ROW_HEAD_BYTES : ZCL_FLEET_ROW_HEAD_BYTES_V1;
    if (len < head + ZCL_FLEET_SIG_BYTES)
        return ZCL_FLEET_MALFORMED;

    memset(out, 0, sizeof(*out));
    size_t n = 0;
    if (row_decode_counts(in, wire_version, v2, out, &n) != ZCL_FLEET_OK)
        return ZCL_FLEET_MALFORMED;

    /* The length is derived from the counts and checked against what is
     * actually in the buffer BEFORE any of it is read. */
    size_t body = head + (size_t)out->pair_count * ZCL_FLEET_ROW_PAIR_BYTES +
                  (size_t)out->note_len +
                  (v2 ? (size_t)out->story_len : 0u);
    if (len < body + ZCL_FLEET_SIG_BYTES)
        return ZCL_FLEET_MALFORMED;

    out->seq = zcl_read_u64_be(in + n);
    n += 8;
    out->ts_unix = (int64_t)zcl_read_u64_be(in + n);
    n += 8;
    row_decode_tail(in, n, v2, out);

    enum zcl_fleet_status shape = zcl_fleet_row_validate(out);
    if (shape != ZCL_FLEET_OK)
        return shape;
    if (consumed)
        *consumed = body + ZCL_FLEET_SIG_BYTES;
    return ZCL_FLEET_OK;
}

/* The message a signature covers: the domain tag, then the body. The tag is
 * separate from the body rather than a prefix inside it, so no row content
 * can ever be arranged to look like the tag. */
static size_t sign_message(const struct zcl_fleet_row *row,
                           uint8_t out[sizeof(ZCL_FLEET_DOMAIN) +
                                       ZCL_FLEET_ROW_MAX_BYTES])
{
    memcpy(out, ZCL_FLEET_DOMAIN, sizeof(ZCL_FLEET_DOMAIN));
    size_t n = sizeof(ZCL_FLEET_DOMAIN);
    n += row_write_body(row, out + n);
    return n;
}

enum zcl_fleet_status zcl_fleet_row_sign(
    struct zcl_fleet_row *row, const uint8_t seed[ZCL_FLEET_SEED_BYTES])
{
    if (!row)
        return ZCL_FLEET_ARGUMENT;
    if (zcl_fleet_crypto_policy_get() != ZCL_FLEET_CRYPTO_COMPAT) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return ZCL_FLEET_CRYPTO_POLICY;
    }
    if (!seed) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return ZCL_FLEET_ARGUMENT;
    }
    enum zcl_fleet_status shape = zcl_fleet_row_validate(row);
    if (shape != ZCL_FLEET_OK) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return shape;
    }

    /* The row names the key it was signed by; this proves the seed agrees.
     * A row signed by a key it does not name would verify nowhere and would
     * be discovered only by the peer that received it. */
    uint8_t pk[32];
    uint8_t sk[32];
    zcl_ed25519_keypair(pk, sk, seed);
    if (memcmp(pk, row->signer, ZCL_FLEET_ID_BYTES) != 0) {
        memory_cleanse(sk, sizeof sk);
        memory_cleanse(row->sig, sizeof(row->sig));
        return ZCL_FLEET_SIG_INVALID;
    }

    uint8_t msg[sizeof(ZCL_FLEET_DOMAIN) + ZCL_FLEET_ROW_MAX_BYTES];
    size_t msg_len = sign_message(row, msg);
    zcl_ed25519_sign(row->sig, msg, msg_len, sk, pk);
    memory_cleanse(sk, sizeof sk);
    return ZCL_FLEET_OK;
}

enum zcl_fleet_status zcl_fleet_row_verify(const struct zcl_fleet_row *row)
{
    if (!row)
        return ZCL_FLEET_ARGUMENT;
    if (zcl_fleet_crypto_policy_get() != ZCL_FLEET_CRYPTO_COMPAT)
        return ZCL_FLEET_CRYPTO_POLICY;
    enum zcl_fleet_status shape = zcl_fleet_row_validate(row);
    if (shape != ZCL_FLEET_OK)
        return shape;
    uint8_t msg[sizeof(ZCL_FLEET_DOMAIN) + ZCL_FLEET_ROW_MAX_BYTES];
    size_t msg_len = sign_message(row, msg);
    if (!ed25519_verify(row->sig, msg, msg_len, row->signer))
        return ZCL_FLEET_SIG_INVALID;
    return ZCL_FLEET_OK;
}

uint32_t zcl_fleet_day_of(int64_t ts_unix)
{
    /* UTC day number since the epoch. A negative timestamp is not a time
     * this ledger records, so it lands in day 0 rather than wrapping. */
    if (ts_unix <= 0)
        return 0;
    return (uint32_t)(ts_unix / 86400);
}
