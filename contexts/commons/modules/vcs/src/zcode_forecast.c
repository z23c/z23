/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Passive, advisory-only zcl.forecast.v1 immutable CAS codec and
 * deterministic integer Brier / fixed-point milli-nat log-score calibration. */
#include "vcs/zcode_forecast.h"

#include "base/bytes.h"
#include "codec/cursor.h"
#include "crypto/sha3.h"
#include "vcs/vcs_object.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t forecast_magic[8] = {
    'Z', 'C', 'F', 'R', 'C', 'S', '1', '\n'
};

struct forecast_error_entry {
    enum vcs_zcode_forecast_error error;
    const char *name;
};

static const struct forecast_error_entry forecast_error_table[] = {
    {VCS_ZCODE_FORECAST_OK, "ok"},
    {VCS_ZCODE_FORECAST_NULL, "null"},
    {VCS_ZCODE_FORECAST_ALIAS, "alias"},
    {VCS_ZCODE_FORECAST_WIRE_SIZE, "wire-size"},
    {VCS_ZCODE_FORECAST_MAGIC, "magic"},
    {VCS_ZCODE_FORECAST_VERSION_ERROR, "version"},
    {VCS_ZCODE_FORECAST_RESERVED, "reserved"},
    {VCS_ZCODE_FORECAST_AUTHORITY, "authority"},
    {VCS_ZCODE_FORECAST_SUBJECT_KIND, "subject-kind"},
    {VCS_ZCODE_FORECAST_KIND, "forecast-kind"},
    {VCS_ZCODE_FORECAST_PROB_RANGE, "prob-range"},
    {VCS_ZCODE_FORECAST_TIMESTAMP, "timestamp"},
    {VCS_ZCODE_FORECAST_ROOT_ZERO, "root-zero"},
    {VCS_ZCODE_FORECAST_PREDICTOR, "predictor"},
    {VCS_ZCODE_FORECAST_RATIONALE, "rationale"},
    {VCS_ZCODE_FORECAST_BINDING, "binding"},
    {VCS_ZCODE_FORECAST_UNRESOLVED, "unresolved"},
    {VCS_ZCODE_FORECAST_POST_HOC, "post-hoc"},
    {VCS_ZCODE_FORECAST_EXPIRED, "expired"},
    {VCS_ZCODE_FORECAST_CAS, "cas"},
    {VCS_ZCODE_FORECAST_OVERFLOW, "overflow"},
};

const char *vcs_zcode_forecast_error_string(
    enum vcs_zcode_forecast_error error)
{
    for (size_t i = 0;
         i < sizeof(forecast_error_table) / sizeof(forecast_error_table[0]);
         i++) {
        if (forecast_error_table[i].error == error)
            return forecast_error_table[i].name;
    }
    return "unknown";
}

static bool forecast_spans_overlap(const void *a, size_t a_len,
                                   const void *b, size_t b_len)
{
    if (!a || !b || a_len == 0 || b_len == 0) return false;
    uintptr_t a_addr = (uintptr_t)a;
    uintptr_t b_addr = (uintptr_t)b;
    if (a_addr > UINTPTR_MAX - a_len || b_addr > UINTPTR_MAX - b_len)
        return true;
    return a_addr < b_addr + b_len && b_addr < a_addr + a_len;
}

static const size_t forecast_root_offsets[6] = {
    offsetof(struct vcs_zcode_forecast_v1, subject_root),
    offsetof(struct vcs_zcode_forecast_v1, focus_root),
    offsetof(struct vcs_zcode_forecast_v1, story_graph_root),
    offsetof(struct vcs_zcode_forecast_v1, attention_bid_root),
    offsetof(struct vcs_zcode_forecast_v1, resolved_basis_root),
    offsetof(struct vcs_zcode_forecast_v1, rationale_digest),
};

static bool forecast_validate_predictor_buf(const char *buf, size_t cap)
{
    if (!buf || cap == 0 || buf[0] == '\0') return false;
    bool ended = false;
    for (size_t i = 0; i < cap; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (ended) {
            if (c != 0) return false;
            continue;
        }
        if (c == 0) {
            ended = true;
            continue;
        }
        bool is_alnum = ((unsigned)(c - 'a') < 26u) |
            ((unsigned)(c - 'A') < 26u) | ((unsigned)(c - '0') < 10u);
        bool is_punct = (c == '.') | (c == '_') | (c == ':') |
            (c == '/') | (c == '-');
        if (!(is_alnum | is_punct)) return false;
    }
    return ended;
}

static bool forecast_validate_rationale_buf(const char *buf, size_t cap)
{
    if (!buf || cap == 0) return false;
    bool ended = false;
    for (size_t i = 0; i < cap; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (ended) {
            if (c != 0) return false;
            continue;
        }
        if (c == 0) {
            ended = true;
            continue;
        }
        if (c < 0x20u || c > 0x7eu) return false;
    }
    return ended;
}

void vcs_zcode_forecast_init(struct vcs_zcode_forecast_v1 *forecast)
{
    if (!forecast) return;
    memset(forecast, 0, sizeof(*forecast));
    forecast->schema_version = VCS_ZCODE_FORECAST_VERSION;
    forecast->forecast_kind = VCS_ZCODE_FORECAST_BINARY_OUTCOME;
    forecast->advisory_only = true;
    forecast->may_execute = false;
    forecast->may_accept = false;
    forecast->may_schedule = false;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_rationale_digest(
    const char *rationale, uint8_t out[32])
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!rationale) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_NULL;
    }
    size_t len = strlen(rationale);
    if (len >= VCS_ZCODE_FORECAST_RATIONALE_MAX) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_RATIONALE;
    }
    if (forecast_spans_overlap(rationale, len + 1u, out, 32))
        return VCS_ZCODE_FORECAST_ALIAS;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)rationale[i];
        if (c < 0x20u || c > 0x7eu) {
            memset(out, 0, 32);
            return VCS_ZCODE_FORECAST_RATIONALE;
        }
    }
    struct sha3_256_ctx sha;
    static const char domain[] = VCS_ZCODE_FORECAST_RATIONALE_DOMAIN;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    if (len > 0) sha3_256_write(&sha, (const uint8_t *)rationale, len);
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_set_rationale(
    struct vcs_zcode_forecast_v1 *forecast, const char *rationale)
{
    if (!forecast || !rationale) return VCS_ZCODE_FORECAST_NULL;
    size_t len = strlen(rationale);
    if (len >= VCS_ZCODE_FORECAST_RATIONALE_MAX)
        return VCS_ZCODE_FORECAST_RATIONALE;
    if (forecast_spans_overlap(forecast, sizeof(*forecast),
                               rationale, len + 1u))
        return VCS_ZCODE_FORECAST_ALIAS;
    uint8_t digest[32];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_rationale_digest(rationale, digest);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    memset(forecast->rationale, 0, sizeof(forecast->rationale));
    if (len > 0) memcpy(forecast->rationale, rationale, len);
    memcpy(forecast->rationale_digest, digest, 32);
    return VCS_ZCODE_FORECAST_OK;
}

static enum vcs_zcode_forecast_error forecast_validate_header_scalars(
    const struct vcs_zcode_forecast_v1 *forecast)
{
    if (forecast->schema_version != VCS_ZCODE_FORECAST_VERSION)
        return VCS_ZCODE_FORECAST_VERSION_ERROR;
    if (!forecast->advisory_only || forecast->may_execute ||
        forecast->may_accept || forecast->may_schedule)
        return VCS_ZCODE_FORECAST_AUTHORITY;
    if (forecast->subject_kind < VCS_ZCODE_FORECAST_SUBJECT_CLAIM ||
        forecast->subject_kind > VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE)
        return VCS_ZCODE_FORECAST_SUBJECT_KIND;
    if (forecast->forecast_kind < VCS_ZCODE_FORECAST_BINARY_OUTCOME ||
        forecast->forecast_kind > VCS_ZCODE_FORECAST_RANK_BEST)
        return VCS_ZCODE_FORECAST_KIND;
    if (forecast->target_story_step > VCS_ZCODE_FORECAST_MAX_STORY_STEP ||
        forecast->flags != 0)
        return VCS_ZCODE_FORECAST_RESERVED;
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_validate(
    const struct vcs_zcode_forecast_v1 *forecast)
{
    if (!forecast) return VCS_ZCODE_FORECAST_NULL;
    enum vcs_zcode_forecast_error err =
        forecast_validate_header_scalars(forecast);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    if (forecast->prob_bp > VCS_ZCODE_FORECAST_PROB_BP_MAX)
        return VCS_ZCODE_FORECAST_PROB_RANGE;
    if (forecast->created_unix <= 0 ||
        forecast->horizon_unix <= forecast->created_unix)
        return VCS_ZCODE_FORECAST_TIMESTAMP;
    if (!zcl_bytes_any_set(forecast->subject_root, 32) ||
        !zcl_bytes_any_set(forecast->resolved_basis_root, 32))
        return VCS_ZCODE_FORECAST_ROOT_ZERO;
    if (!forecast_validate_predictor_buf(
            forecast->predictor_id, sizeof(forecast->predictor_id)))
        return VCS_ZCODE_FORECAST_PREDICTOR;
    if (!forecast_validate_rationale_buf(
            forecast->rationale, sizeof(forecast->rationale)))
        return VCS_ZCODE_FORECAST_RATIONALE;
    return VCS_ZCODE_FORECAST_OK;
}

static bool forecast_write_body(struct zcl_codec_writer *w,
                                const struct vcs_zcode_forecast_v1 *forecast)
{
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    unsigned ok = 1u;
    ok &= (unsigned)zcl_codec_write_bytes(w, forecast_magic, 8);
    ok &= (unsigned)zcl_codec_write_u16le(w, forecast->schema_version);
    ok &= (unsigned)zcl_codec_write_u8(w, forecast->subject_kind);
    ok &= (unsigned)zcl_codec_write_u8(w, forecast->forecast_kind);
    ok &= (unsigned)zcl_codec_write_u8(w, forecast->target_story_step);
    ok &= (unsigned)zcl_codec_write_u8(
        w, VCS_ZCODE_FORECAST_AUTH_ADVISORY_ONLY);
    ok &= (unsigned)zcl_codec_write_bytes(w, zero4, 2);
    ok &= (unsigned)zcl_codec_write_u16le(w, forecast->prob_bp);
    ok &= (unsigned)zcl_codec_write_u16le(w, forecast->flags);
    ok &= (unsigned)zcl_codec_write_bytes(w, zero4, 4);
    ok &= (unsigned)zcl_codec_write_i64le(w, forecast->created_unix);
    ok &= (unsigned)zcl_codec_write_i64le(w, forecast->horizon_unix);
    for (size_t i = 0; i < 6; i++) {
        const uint8_t *rp = (const uint8_t *)forecast +
            forecast_root_offsets[i];
        ok &= (unsigned)zcl_codec_write_bytes(w, rp, 32);
    }
    ok &= (unsigned)zcl_codec_write_bytes(w, forecast->predictor_id,
                                          VCS_ZCODE_FORECAST_PREDICTOR_MAX);
    ok &= (unsigned)zcl_codec_write_bytes(w, forecast->rationale,
                                          VCS_ZCODE_FORECAST_RATIONALE_MAX);
    return ok != 0u;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_serialize(
    const struct vcs_zcode_forecast_v1 *forecast,
    uint8_t out[VCS_ZCODE_FORECAST_WIRE_BYTES])
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!forecast) {
        memset(out, 0, VCS_ZCODE_FORECAST_WIRE_BYTES);
        return VCS_ZCODE_FORECAST_NULL;
    }
    if (forecast_spans_overlap(forecast, sizeof(*forecast), out,
                               VCS_ZCODE_FORECAST_WIRE_BYTES))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, VCS_ZCODE_FORECAST_WIRE_BYTES);
    enum vcs_zcode_forecast_error err = vcs_zcode_forecast_validate(forecast);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, VCS_ZCODE_FORECAST_WIRE_BYTES);
    size_t written = 0;
    if (!forecast_write_body(&w, forecast) ||
        !zcl_codec_writer_finish(&w, &written) ||
        written != VCS_ZCODE_FORECAST_WIRE_BYTES) {
        memset(out, 0, VCS_ZCODE_FORECAST_WIRE_BYTES);
        return VCS_ZCODE_FORECAST_WIRE_SIZE;
    }
    return VCS_ZCODE_FORECAST_OK;
}

static bool forecast_read_body(struct zcl_codec_reader *r,
                               struct vcs_zcode_forecast_v1 *out,
                               uint8_t magic[8], uint8_t *auth_flags,
                               uint8_t res_hdr[2], uint8_t res_sc[4])
{
    unsigned ok = 1u;
    ok &= (unsigned)zcl_codec_read_bytes(r, magic, 8);
    ok &= (unsigned)zcl_codec_read_u16le(r, &out->schema_version);
    ok &= (unsigned)zcl_codec_read_u8(r, &out->subject_kind);
    ok &= (unsigned)zcl_codec_read_u8(r, &out->forecast_kind);
    ok &= (unsigned)zcl_codec_read_u8(r, &out->target_story_step);
    ok &= (unsigned)zcl_codec_read_u8(r, auth_flags);
    ok &= (unsigned)zcl_codec_read_bytes(r, res_hdr, 2);
    ok &= (unsigned)zcl_codec_read_u16le(r, &out->prob_bp);
    ok &= (unsigned)zcl_codec_read_u16le(r, &out->flags);
    ok &= (unsigned)zcl_codec_read_bytes(r, res_sc, 4);
    ok &= (unsigned)zcl_codec_read_i64le(r, &out->created_unix);
    ok &= (unsigned)zcl_codec_read_i64le(r, &out->horizon_unix);
    for (size_t i = 0; i < 6; i++) {
        uint8_t *rp = (uint8_t *)out + forecast_root_offsets[i];
        ok &= (unsigned)zcl_codec_read_bytes(r, rp, 32);
    }
    ok &= (unsigned)zcl_codec_read_bytes(r, out->predictor_id,
                                         VCS_ZCODE_FORECAST_PREDICTOR_MAX);
    ok &= (unsigned)zcl_codec_read_bytes(r, out->rationale,
                                         VCS_ZCODE_FORECAST_RATIONALE_MAX);
    ok &= (unsigned)zcl_codec_reader_finish(r);
    return ok != 0u;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_forecast_v1 *out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!wire) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_NULL;
    }
    if (wire_len != VCS_ZCODE_FORECAST_WIRE_BYTES) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_WIRE_SIZE;
    }
    if (forecast_spans_overlap(wire, wire_len, out, sizeof(*out)))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, sizeof(*out));

    struct zcl_codec_reader r;
    uint8_t magic[8], res_hdr[2], res_sc[4], auth_flags = 0;
    zcl_codec_reader_init(&r, wire, wire_len);
    if (!forecast_read_body(&r, out, magic, &auth_flags, res_hdr, res_sc)) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_WIRE_SIZE;
    }
    if (memcmp(magic, forecast_magic, 8) != 0) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_MAGIC;
    }
    if (res_hdr[0] != 0 || res_hdr[1] != 0 ||
        zcl_bytes_any_set(res_sc, sizeof(res_sc))) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_RESERVED;
    }
    if (auth_flags != VCS_ZCODE_FORECAST_AUTH_ADVISORY_ONLY) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_AUTHORITY;
    }
    out->advisory_only = true;
    out->may_execute = false;
    out->may_accept = false;
    out->may_schedule = false;
    enum vcs_zcode_forecast_error err = vcs_zcode_forecast_validate(out);
    if (err != VCS_ZCODE_FORECAST_OK) memset(out, 0, sizeof(*out));
    return err;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_root(
    const struct vcs_zcode_forecast_v1 *forecast, uint8_t out[32])
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!forecast) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_NULL;
    }
    if (forecast_spans_overlap(forecast, sizeof(*forecast), out, 32))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, 32);

    uint8_t wire[VCS_ZCODE_FORECAST_WIRE_BYTES];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_serialize(forecast, wire);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    struct sha3_256_ctx sha;
    static const char domain[] = VCS_ZCODE_FORECAST_DOMAIN;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, wire, sizeof(wire));
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_FORECAST_OK;
}

static bool forecast_verify_cas_readback(
    const char *workspace, const uint8_t expected_root[32],
    const uint8_t expected_wire[VCS_ZCODE_FORECAST_WIRE_BYTES])
{
    uint8_t *loaded = NULL;
    size_t loaded_len = 0;
    struct vcs_zcode_forecast_v1 checked;
    uint8_t checked_root[32];
    bool ok = vcs_object_load_raw_bounded(
            workspace, expected_root, VCS_ZCODE_FORECAST_WIRE_BYTES,
            &loaded, &loaded_len) == 0 &&
        loaded_len == VCS_ZCODE_FORECAST_WIRE_BYTES &&
        memcmp(loaded, expected_wire, VCS_ZCODE_FORECAST_WIRE_BYTES) == 0 &&
        vcs_zcode_forecast_parse(loaded, loaded_len, &checked) ==
            VCS_ZCODE_FORECAST_OK &&
        vcs_zcode_forecast_root(&checked, checked_root) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(checked_root, expected_root, 32) == 0;
    free(loaded);
    return ok;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_store(
    const char *workspace, const struct vcs_zcode_forecast_v1 *forecast,
    uint8_t root_out[32])
{
    if (!root_out) return VCS_ZCODE_FORECAST_NULL;
    if (!workspace || !forecast) {
        memset(root_out, 0, 32);
        return VCS_ZCODE_FORECAST_NULL;
    }
    size_t ws_len = strlen(workspace) + 1u;
    if (forecast_spans_overlap(root_out, 32, forecast, sizeof(*forecast)) ||
        forecast_spans_overlap(root_out, 32, workspace, ws_len))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(root_out, 0, 32);

    uint8_t wire[VCS_ZCODE_FORECAST_WIRE_BYTES];
    uint8_t root[32];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_serialize(forecast, wire);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    err = vcs_zcode_forecast_root(forecast, root);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    if (!vcs_object_store_init(workspace) ||
        !vcs_object_put_addressed(workspace, root, wire, sizeof(wire)) ||
        !forecast_verify_cas_readback(workspace, root, wire))
        return VCS_ZCODE_FORECAST_CAS;

    memcpy(root_out, root, 32);
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_load(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_forecast_v1 *out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!workspace || !expected_root) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_NULL;
    }
    size_t ws_len = strlen(workspace) + 1u;
    if (forecast_spans_overlap(out, sizeof(*out), expected_root, 32) ||
        forecast_spans_overlap(out, sizeof(*out), workspace, ws_len))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, sizeof(*out));

    if (!zcl_bytes_any_set(expected_root, 32))
        return VCS_ZCODE_FORECAST_ROOT_ZERO;

    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_object_load_raw_bounded(workspace, expected_root,
                                    VCS_ZCODE_FORECAST_WIRE_BYTES,
                                    &wire, &wire_len) != 0)
        return VCS_ZCODE_FORECAST_CAS;

    struct vcs_zcode_forecast_v1 parsed;
    uint8_t derived_root[32];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_parse(wire, wire_len, &parsed);
    free(wire);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    err = vcs_zcode_forecast_root(&parsed, derived_root);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    if (memcmp(derived_root, expected_root, 32) != 0)
        return VCS_ZCODE_FORECAST_BINDING;

    *out = parsed;
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_check_temporal(
    const struct vcs_zcode_forecast_v1 *forecast, int64_t resolved_unix)
{
    enum vcs_zcode_forecast_error err = vcs_zcode_forecast_validate(forecast);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    if (resolved_unix <= 0 || forecast->created_unix >= resolved_unix)
        return VCS_ZCODE_FORECAST_POST_HOC;
    if (resolved_unix > forecast->horizon_unix)
        return VCS_ZCODE_FORECAST_EXPIRED;
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_brier_e8(
    uint16_t prob_bp, bool outcome_true, uint64_t *brier_e8_out)
{
    if (!brier_e8_out) return VCS_ZCODE_FORECAST_NULL;
    *brier_e8_out = 0;
    if (prob_bp > VCS_ZCODE_FORECAST_PROB_BP_MAX)
        return VCS_ZCODE_FORECAST_PROB_RANGE;
    int64_t diff = (int64_t)prob_bp -
        (outcome_true ? (int64_t)VCS_ZCODE_FORECAST_PROB_BP_MAX : 0);
    *brier_e8_out = (uint64_t)(diff * diff);
    return VCS_ZCODE_FORECAST_OK;
}

/* Pure integer Q32 fixed-point -round(1000 * ln(eff_bp / 10000)).
 * Zero floating-point, zero libm: bit-identical across Linux x86_64,
 * Darwin arm64, and Windows UCRT.
 * Range reduction: 10000 / eff_bp = 2^pow2 * (num / den) with num/den in [1,2).
 * Series: ln(q) = 2 * sum_{k=1,3,...,15} t^k / k, where t = (q-1)/(q+1) in [0,1/3). */
enum vcs_zcode_forecast_error vcs_zcode_forecast_log_loss_mnat(
    uint16_t prob_bp, bool outcome_true, uint32_t *log_loss_mnat_out)
{
    if (!log_loss_mnat_out) return VCS_ZCODE_FORECAST_NULL;
    *log_loss_mnat_out = 0;
    if (prob_bp > VCS_ZCODE_FORECAST_PROB_BP_MAX)
        return VCS_ZCODE_FORECAST_PROB_RANGE;

    uint16_t eff_bp = outcome_true
        ? prob_bp
        : (uint16_t)(VCS_ZCODE_FORECAST_PROB_BP_MAX - prob_bp);
    if (eff_bp < VCS_ZCODE_FORECAST_LOG_CLAMP_MIN_BP)
        eff_bp = VCS_ZCODE_FORECAST_LOG_CLAMP_MIN_BP;
    if (eff_bp > VCS_ZCODE_FORECAST_LOG_CLAMP_MAX_BP)
        eff_bp = VCS_ZCODE_FORECAST_LOG_CLAMP_MAX_BP;

    uint64_t num = VCS_ZCODE_FORECAST_PROB_BP_MAX;
    uint64_t den = (uint64_t)eff_bp;
    uint32_t pow2 = 0;
    while (num >= (den << 1)) {
        den <<= 1;
        pow2++;
    }

    uint64_t t = ((num - den) << 32) / (num + den);
    uint64_t t2 = (t * t) >> 32;
    uint64_t term = t;
    uint64_t sum = 0;
    for (uint64_t k = 1; k <= 15; k += 2) {
        sum += term / k;
        term = (term * t2) >> 32;
    }

    /* round(ln(2) * 2^32) = 2977044472 */
    uint64_t total_q32 =
        (uint64_t)pow2 * UINT64_C(2977044472) + (sum << 1);
    *log_loss_mnat_out = (uint32_t)(
        (total_q32 * UINT64_C(1000) + (UINT64_C(1) << 31)) >> 32);
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_score_pair(
    const struct vcs_zcode_forecast_v1 *forecast,
    const struct vcs_zcode_forecast_outcome_v1 *outcome,
    struct vcs_zcode_forecast_score_v1 *score_out)
{
    if (!score_out) return VCS_ZCODE_FORECAST_NULL;
    memset(score_out, 0, sizeof(*score_out));
    score_out->advisory_only = true;
    score_out->may_execute = false;
    score_out->may_accept = false;
    score_out->may_schedule = false;
    if (!forecast || !outcome) return VCS_ZCODE_FORECAST_NULL;

    uint8_t forecast_root[32];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_root(forecast, forecast_root);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    if (memcmp(outcome->forecast_root, forecast_root, 32) != 0 ||
        memcmp(outcome->subject_root, forecast->subject_root, 32) != 0 ||
        memcmp(outcome->resolved_basis_root,
               forecast->resolved_basis_root, 32) != 0)
        return VCS_ZCODE_FORECAST_BINDING;

    if (outcome->outcome == VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED)
        return VCS_ZCODE_FORECAST_UNRESOLVED;
    if (outcome->outcome != VCS_ZCODE_FORECAST_OUTCOME_FALSE &&
        outcome->outcome != VCS_ZCODE_FORECAST_OUTCOME_TRUE)
        return VCS_ZCODE_FORECAST_BINDING;
    if (!zcl_bytes_any_set(outcome->evidence_root, 32))
        return VCS_ZCODE_FORECAST_ROOT_ZERO;

    err = vcs_zcode_forecast_check_temporal(forecast, outcome->resolved_unix);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    bool outcome_true = (outcome->outcome == VCS_ZCODE_FORECAST_OUTCOME_TRUE);
    uint64_t brier_e8 = 0;
    uint32_t log_mnat = 0;
    err = vcs_zcode_forecast_brier_e8(forecast->prob_bp, outcome_true,
                                      &brier_e8);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    err = vcs_zcode_forecast_log_loss_mnat(forecast->prob_bp, outcome_true,
                                           &log_mnat);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    score_out->prob_bp = forecast->prob_bp;
    score_out->outcome = outcome->outcome;
    score_out->brier_e8 = brier_e8;
    score_out->log_loss_mnat = log_mnat;
    return VCS_ZCODE_FORECAST_OK;
}

void vcs_zcode_forecast_calibration_init(
    struct vcs_zcode_forecast_calibration_v1 *cal)
{
    if (!cal) return;
    memset(cal, 0, sizeof(*cal));
    cal->advisory_only = true;
    cal->may_execute = false;
    cal->may_accept = false;
    cal->may_schedule = false;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_calibration_add(
    struct vcs_zcode_forecast_calibration_v1 *cal,
    const struct vcs_zcode_forecast_v1 *forecast,
    const struct vcs_zcode_forecast_outcome_v1 *outcome)
{
    if (!cal) return VCS_ZCODE_FORECAST_NULL;
    if (!cal->advisory_only || cal->may_execute ||
        cal->may_accept || cal->may_schedule)
        return VCS_ZCODE_FORECAST_AUTHORITY;

    cal->total_inputs++;
    struct vcs_zcode_forecast_score_v1 score;
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_score_pair(forecast, outcome, &score);
    if (err == VCS_ZCODE_FORECAST_UNRESOLVED) {
        cal->unresolved_count++;
        return err;
    }
    if (err == VCS_ZCODE_FORECAST_POST_HOC) {
        cal->rejected_post_hoc_count++;
        return err;
    }
    if (err == VCS_ZCODE_FORECAST_EXPIRED) {
        cal->rejected_expired_count++;
        return err;
    }
    if (err != VCS_ZCODE_FORECAST_OK) {
        cal->rejected_invalid_count++;
        return err;
    }

    size_t idx = score.prob_bp >= 9000u ? 9u : (size_t)(score.prob_bp / 1000u);
    struct vcs_zcode_forecast_bucket_v1 *b = &cal->buckets[idx];
    uint64_t hit = (score.outcome == VCS_ZCODE_FORECAST_OUTCOME_TRUE) ? 1u : 0u;
    b->count++;
    b->sum_prob_bp += score.prob_bp;
    b->sum_outcomes += hit;
    b->sum_brier_e8 += score.brier_e8;
    b->sum_log_mnat += score.log_loss_mnat;

    cal->scored_count++;
    cal->sum_brier_e8 += score.brier_e8;
    cal->sum_log_mnat += score.log_loss_mnat;
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_calibration_finalize(
    struct vcs_zcode_forecast_calibration_v1 *cal)
{
    if (!cal) return VCS_ZCODE_FORECAST_NULL;
    if (!cal->advisory_only || cal->may_execute ||
        cal->may_accept || cal->may_schedule)
        return VCS_ZCODE_FORECAST_AUTHORITY;

    uint64_t abs_err_sum = 0;
    for (size_t i = 0; i < VCS_ZCODE_FORECAST_DECILE_BUCKETS; i++) {
        struct vcs_zcode_forecast_bucket_v1 *b = &cal->buckets[i];
        if (b->count == 0) {
            b->mean_prob_bp = 0;
            b->empirical_rate_bp = 0;
            b->mean_brier_e8 = 0;
            b->mean_log_mnat = 0;
            continue;
        }
        uint64_t half = b->count / 2u;
        uint64_t real_sum = b->sum_outcomes * VCS_ZCODE_FORECAST_PROB_BP_MAX;
        b->mean_prob_bp = (uint16_t)((b->sum_prob_bp + half) / b->count);
        b->empirical_rate_bp = (uint16_t)((real_sum + half) / b->count);
        b->mean_brier_e8 = (b->sum_brier_e8 + half) / b->count;
        b->mean_log_mnat = (uint32_t)((b->sum_log_mnat + half) / b->count);
        abs_err_sum += b->sum_prob_bp >= real_sum
            ? (b->sum_prob_bp - real_sum) : (real_sum - b->sum_prob_bp);
    }

    if (cal->scored_count == 0) {
        cal->mean_brier_e8 = 0;
        cal->mean_log_mnat = 0;
        cal->ece_bp = 0;
        return VCS_ZCODE_FORECAST_OK;
    }

    uint64_t half = cal->scored_count / 2u;
    cal->mean_brier_e8 = (cal->sum_brier_e8 + half) / cal->scored_count;
    cal->mean_log_mnat = (uint32_t)(
        (cal->sum_log_mnat + half) / cal->scored_count);
    cal->ece_bp = (uint16_t)((abs_err_sum + half) / cal->scored_count);
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_calibrate(
    const struct vcs_zcode_forecast_v1 *forecasts,
    const struct vcs_zcode_forecast_outcome_v1 *outcomes,
    size_t count,
    struct vcs_zcode_forecast_calibration_v1 *cal_out)
{
    if (!cal_out) return VCS_ZCODE_FORECAST_NULL;
    vcs_zcode_forecast_calibration_init(cal_out);
    if (count == 0) return VCS_ZCODE_FORECAST_OK;
    if (!forecasts || !outcomes) return VCS_ZCODE_FORECAST_NULL;

    for (size_t i = 0; i < count; i++) {
        (void)vcs_zcode_forecast_calibration_add(
            cal_out, &forecasts[i], &outcomes[i]);
    }
    return vcs_zcode_forecast_calibration_finalize(cal_out);
}
