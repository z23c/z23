/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Passive advisory forecast market primitives — 5-domain question-ID
 * roots, 248-byte zcl.forecast.provenance.v1 CAS codec, pure-integer Kish
 * n_eff_bp correlation ensemble, and causal historical baseline evaluation. */
#include "vcs/zcode_forecast_market.h"

#include "base/bytes.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "codec/cursor.h"
#include "crypto/sha3.h"
#include "vcs/vcs_object.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t prov_magic[8] = {
    'Z', 'C', 'F', 'P', 'R', 'V', '1', '\n'
};

static bool market_buffers_disjoint(const void *dst, size_t dst_len,
                                    const void *src, size_t src_len)
{
    if (!dst || !src || dst_len == 0 || src_len == 0) return true;
    uintptr_t d0 = (uintptr_t)dst, s0 = (uintptr_t)src;
    if (d0 > UINTPTR_MAX - dst_len || s0 > UINTPTR_MAX - src_len) return false;
    return (d0 + dst_len <= s0) || (s0 + src_len <= d0);
}

static bool market_is_slug_char(unsigned char c)
{
    bool is_alnum = ((unsigned)(c - 'a') < 26u) |
        ((unsigned)(c - 'A') < 26u) | ((unsigned)(c - '0') < 10u);
    bool is_punct = (c == '_') | (c == '-');
    return is_alnum | is_punct;
}

static bool market_validate_platform_domain(const char *rest)
{
    if (!rest || rest[0] == '\0') return false;
    const char *dot = strchr(rest, '.');
    if (!dot || dot == rest || dot[1] == '\0') return false;
    if (strchr(dot + 1, '.') != NULL) return false;
    for (const char *p = rest; p < dot; p++)
        if (!market_is_slug_char((unsigned char)*p)) return false;
    for (const char *p = dot + 1; *p != '\0'; p++)
        if (!market_is_slug_char((unsigned char)*p)) return false;
    return true;
}

bool vcs_zcode_forecast_domain_parse(
    const char *domain_slug,
    enum vcs_zcode_forecast_domain *kind_out,
    uint8_t *default_subject_kind_out,
    uint8_t *default_pred_op_out)
{
    if (!domain_slug) return false;
    size_t len = strlen(domain_slug);
    if (len == 0 || len >= VCS_ZCODE_FORECAST_DOMAIN_SLUG_MAX) return false;

    enum vcs_zcode_forecast_domain kind = VCS_ZCODE_FORECAST_DOMAIN_UNKNOWN;
    uint8_t subj = 0, op = 0;
    if (strcmp(domain_slug, "land.accept.v1") == 0) {
        kind = VCS_ZCODE_FORECAST_DOMAIN_LAND_ACCEPT;
        subj = VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE;
        op = VCS_ZCODE_FORECAST_PRED_EQ_TRUE;
    } else if (strcmp(domain_slug, "proof.duration_ms") == 0) {
        kind = VCS_ZCODE_FORECAST_DOMAIN_PROOF_DURATION_MS;
        subj = VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE;
        op = VCS_ZCODE_FORECAST_PRED_LE_THRESHOLD;
    } else if (strcmp(domain_slug, "proof.cpu_ms") == 0) {
        kind = VCS_ZCODE_FORECAST_DOMAIN_PROOF_CPU_MS;
        subj = VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE;
        op = VCS_ZCODE_FORECAST_PRED_LE_THRESHOLD;
    } else if (strcmp(domain_slug, "bench.delta_bp") == 0) {
        kind = VCS_ZCODE_FORECAST_DOMAIN_BENCH_DELTA_BP;
        subj = VCS_ZCODE_FORECAST_SUBJECT_EXPERIMENT;
        op = VCS_ZCODE_FORECAST_PRED_GE_THRESHOLD;
    } else if (strncmp(domain_slug, "platform.pass.", 14) == 0 &&
               market_validate_platform_domain(domain_slug + 14)) {
        kind = VCS_ZCODE_FORECAST_DOMAIN_PLATFORM_PASS;
        subj = VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE;
        op = VCS_ZCODE_FORECAST_PRED_EQ_TRUE;
    } else {
        return false;
    }
    if (kind_out) *kind_out = kind;
    if (default_subject_kind_out) *default_subject_kind_out = subj;
    if (default_pred_op_out) *default_pred_op_out = op;
    return true;
}

const char *vcs_zcode_forecast_domain_default_resolver(
    enum vcs_zcode_forecast_domain kind)
{
    switch (kind) {
    case VCS_ZCODE_FORECAST_DOMAIN_LAND_ACCEPT: return "dev.land.outcomes.v1";
    case VCS_ZCODE_FORECAST_DOMAIN_PROOF_DURATION_MS: return "dev.proof.receipt.v1";
    case VCS_ZCODE_FORECAST_DOMAIN_PROOF_CPU_MS: return "dev.proof.cpu.v1";
    case VCS_ZCODE_FORECAST_DOMAIN_PLATFORM_PASS: return "r2gate.v2";
    case VCS_ZCODE_FORECAST_DOMAIN_BENCH_DELTA_BP: return "zcode.science.v2";
    default: return "";
    }
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_subject_root(
    uint8_t subject_kind, const uint8_t *canonical_subject_bytes,
    size_t canonical_len, uint8_t out[32])
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!canonical_subject_bytes || canonical_len == 0) {
        memset(out, 0, 32);
        return canonical_subject_bytes ? VCS_ZCODE_FORECAST_BINDING
                                       : VCS_ZCODE_FORECAST_NULL;
    }
    if (!market_buffers_disjoint(out, 32, canonical_subject_bytes, canonical_len))
        return VCS_ZCODE_FORECAST_ALIAS;
    if (subject_kind < VCS_ZCODE_FORECAST_SUBJECT_CLAIM ||
        subject_kind > VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_SUBJECT_KIND;
    }
    static const char domain[] = VCS_ZCODE_FORECAST_SUBJECT_ID_DOMAIN;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, &subject_kind, 1);
    sha3_256_write(&sha, canonical_subject_bytes, canonical_len);
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_question_root(
    const char *domain_slug, uint8_t predicate_op, int64_t threshold,
    const uint8_t extra_pin[32], const char *resolver_authority_slug,
    uint8_t out[32])
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!domain_slug) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_NULL;
    }
    enum vcs_zcode_forecast_domain kind = VCS_ZCODE_FORECAST_DOMAIN_UNKNOWN;
    if (!vcs_zcode_forecast_domain_parse(domain_slug, &kind, NULL, NULL)) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_BINDING;
    }
    if (predicate_op < VCS_ZCODE_FORECAST_PRED_EQ_TRUE ||
        predicate_op > VCS_ZCODE_FORECAST_PRED_GE_THRESHOLD) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_KIND;
    }
    const char *resolver = (resolver_authority_slug && resolver_authority_slug[0])
        ? resolver_authority_slug
        : vcs_zcode_forecast_domain_default_resolver(kind);
    size_t dlen = strlen(domain_slug);
    size_t rlen = strlen(resolver);
    if (rlen == 0 || rlen >= 64u) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_BINDING;
    }
    if (!market_buffers_disjoint(out, 32, domain_slug, dlen + 1u) ||
        !market_buffers_disjoint(out, 32, resolver, rlen + 1u) ||
        (extra_pin && !market_buffers_disjoint(out, 32, extra_pin, 32)))
        return VCS_ZCODE_FORECAST_ALIAS;

    static const char qdomain[] = VCS_ZCODE_FORECAST_QUESTION_ID_DOMAIN;
    static const uint8_t zero32[32] = {0};
    uint8_t thresh_le[8];
    zcl_write_i64_le(thresh_le, threshold);

    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)qdomain, sizeof(qdomain));
    sha3_256_write(&sha, (const uint8_t *)domain_slug, dlen + 1u);
    sha3_256_write(&sha, &predicate_op, 1);
    sha3_256_write(&sha, thresh_le, 8);
    sha3_256_write(&sha, extra_pin ? extra_pin : zero32, 32);
    sha3_256_write(&sha, (const uint8_t *)resolver, rlen + 1u);
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_check_ex_ante(
    const struct vcs_zcode_forecast_v1 *forecast,
    int64_t event_start_unix, int64_t resolved_unix)
{
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_check_temporal(forecast, resolved_unix);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    if (event_start_unix < 0) return VCS_ZCODE_FORECAST_TIMESTAMP;
    if (event_start_unix == 0) return VCS_ZCODE_FORECAST_OK;
    if (forecast->created_unix >= event_start_unix)
        return VCS_ZCODE_FORECAST_POST_HOC;
    if (event_start_unix > resolved_unix)
        return VCS_ZCODE_FORECAST_TIMESTAMP;
    return VCS_ZCODE_FORECAST_OK;
}

static int market_cmp_root32(const void *a, const void *b)
{
    return memcmp(a, b, 32);
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_evidence_set_root(
    const uint8_t (*roots)[32], size_t count,
    uint8_t out[32], uint16_t *unique_count_out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    memset(out, 0, 32);
    if (unique_count_out) *unique_count_out = 0;
    if (count == 0) return VCS_ZCODE_FORECAST_OK;
    if (!roots) return VCS_ZCODE_FORECAST_NULL;
    if (count > VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE)
        return VCS_ZCODE_FORECAST_BINDING;
    if (!market_buffers_disjoint(out, 32, roots, count * 32u))
        return VCS_ZCODE_FORECAST_ALIAS;

    uint8_t sorted[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE][32];
    size_t valid = 0;
    for (size_t i = 0; i < count; i++) {
        if (!zcl_bytes_any_set(roots[i], 32))
            return VCS_ZCODE_FORECAST_ROOT_ZERO;
        memcpy(sorted[valid++], roots[i], 32);
    }
    qsort(sorted, valid, 32, market_cmp_root32);
    size_t uniq = 0;
    for (size_t i = 0; i < valid; i++) {
        if (uniq == 0 || memcmp(sorted[uniq - 1u], sorted[i], 32) != 0)
            memcpy(sorted[uniq++], sorted[i], 32);
    }

    static const char domain[] = VCS_ZCODE_FORECAST_EVIDENCE_SET_DOMAIN;
    uint8_t count_le[4];
    zcl_write_u32_le(count_le, (uint32_t)uniq);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, count_le, 4);
    for (size_t i = 0; i < uniq; i++) sha3_256_write(&sha, sorted[i], 32);
    sha3_256_finalize(&sha, out);
    if (unique_count_out) *unique_count_out = (uint16_t)uniq;
    return VCS_ZCODE_FORECAST_OK;
}

static bool prov_validate_model_buf(const char *buf, size_t cap)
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
        bool is_alnum = ((unsigned)(c - 'a') < 26u) |
            ((unsigned)(c - 'A') < 26u) | ((unsigned)(c - '0') < 10u);
        bool is_punct = (c == '.') | (c == '_') | (c == ':') |
            (c == '/') | (c == '-');
        if (!(is_alnum | is_punct)) return false;
    }
    return ended;
}

void vcs_zcode_forecast_provenance_init(
    struct vcs_zcode_forecast_provenance_v1 *prov)
{
    if (!prov) return;
    memset(prov, 0, sizeof(*prov));
    prov->schema_version = VCS_ZCODE_FORECAST_PROVENANCE_VERSION;
}

static bool prov_has_identity(const struct vcs_zcode_forecast_provenance_v1 *p)
{
    return zcl_bytes_any_set(p->context_digest, 32) ||
        zcl_bytes_any_set(p->host_id, 32) ||
        zcl_bytes_any_set(p->parent_lineage_id, 32) ||
        p->model_family[0] != '\0';
}

static bool prov_observed_fields_ok(
    const struct vcs_zcode_forecast_provenance_v1 *p)
{
    bool obs_tok = (p->observed_mask & VCS_ZCODE_FORECAST_PROV_OBS_TOKENS) != 0;
    bool obs_lat = (p->observed_mask & VCS_ZCODE_FORECAST_PROV_OBS_LATENCY) != 0;
    bool obs_ev = (p->observed_mask & VCS_ZCODE_FORECAST_PROV_OBS_EVIDENCE) != 0;
    if (!obs_tok && (p->prompt_tokens != 0 || p->completion_tokens != 0))
        return false;
    if (!obs_lat && p->forecast_latency_ms != 0) return false;
    bool ev_set = zcl_bytes_any_set(p->evidence_set_root, 32);
    if (obs_ev) return p->evidence_root_count > 0 && ev_set;
    return p->evidence_root_count == 0 && !ev_set;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_validate(
    const struct vcs_zcode_forecast_provenance_v1 *prov)
{
    if (!prov) return VCS_ZCODE_FORECAST_NULL;
    if (prov->schema_version != VCS_ZCODE_FORECAST_PROVENANCE_VERSION)
        return VCS_ZCODE_FORECAST_VERSION_ERROR;
    if (prov->reserved != 0 || prov->reserved_tail != 0 ||
        (prov->observed_mask & ~VCS_ZCODE_FORECAST_PROV_OBS_MASK_ALL) != 0)
        return VCS_ZCODE_FORECAST_RESERVED;
    if (!zcl_bytes_any_set(prov->forecast_root, 32))
        return VCS_ZCODE_FORECAST_ROOT_ZERO;
    if (!prov_validate_model_buf(prov->model_family,
                                 sizeof(prov->model_family)))
        return VCS_ZCODE_FORECAST_PREDICTOR;
    if (!prov_has_identity(prov) || !prov_observed_fields_ok(prov))
        return VCS_ZCODE_FORECAST_BINDING;
    return VCS_ZCODE_FORECAST_OK;
}

static bool prov_write_body(struct zcl_codec_writer *w,
                            const struct vcs_zcode_forecast_provenance_v1 *p)
{
    static const uint8_t zero24[24] = {0};
    unsigned ok = 1u;
    ok &= (unsigned)zcl_codec_write_bytes(w, prov_magic, 8);
    ok &= (unsigned)zcl_codec_write_u16le(w, p->schema_version);
    ok &= (unsigned)zcl_codec_write_u16le(w, p->observed_mask);
    ok &= (unsigned)zcl_codec_write_u16le(w, p->evidence_root_count);
    ok &= (unsigned)zcl_codec_write_u16le(w, p->reserved);
    ok &= (unsigned)zcl_codec_write_bytes(w, p->forecast_root, 32);
    ok &= (unsigned)zcl_codec_write_bytes(w, p->context_digest, 32);
    ok &= (unsigned)zcl_codec_write_bytes(w, p->host_id, 32);
    ok &= (unsigned)zcl_codec_write_bytes(w, p->parent_lineage_id, 32);
    ok &= (unsigned)zcl_codec_write_bytes(w, p->evidence_set_root, 32);
    ok &= (unsigned)zcl_codec_write_bytes(w, p->model_family,
                                          VCS_ZCODE_FORECAST_PROVENANCE_MODEL_MAX);
    ok &= (unsigned)zcl_codec_write_u32le(w, p->prompt_tokens);
    ok &= (unsigned)zcl_codec_write_u32le(w, p->completion_tokens);
    ok &= (unsigned)zcl_codec_write_u32le(w, p->forecast_latency_ms);
    ok &= (unsigned)zcl_codec_write_u32le(w, p->reserved_tail);
    ok &= (unsigned)zcl_codec_write_bytes(w, zero24, sizeof(zero24));
    return ok != 0u;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_serialize(
    const struct vcs_zcode_forecast_provenance_v1 *prov,
    uint8_t out[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES])
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!prov) {
        memset(out, 0, VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES);
        return VCS_ZCODE_FORECAST_NULL;
    }
    if (!market_buffers_disjoint(out, VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES,
                                 prov, sizeof(*prov)))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES);
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_provenance_validate(prov);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES);
    size_t written = 0;
    if (!prov_write_body(&w, prov) ||
        !zcl_codec_writer_finish(&w, &written) ||
        written != VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES) {
        memset(out, 0, VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES);
        return VCS_ZCODE_FORECAST_WIRE_SIZE;
    }
    return VCS_ZCODE_FORECAST_OK;
}

static bool prov_read_body(struct zcl_codec_reader *r,
                           struct vcs_zcode_forecast_provenance_v1 *out,
                           uint8_t magic[8], uint8_t pad[24])
{
    unsigned ok = 1u;
    ok &= (unsigned)zcl_codec_read_bytes(r, magic, 8);
    ok &= (unsigned)zcl_codec_read_u16le(r, &out->schema_version);
    ok &= (unsigned)zcl_codec_read_u16le(r, &out->observed_mask);
    ok &= (unsigned)zcl_codec_read_u16le(r, &out->evidence_root_count);
    ok &= (unsigned)zcl_codec_read_u16le(r, &out->reserved);
    ok &= (unsigned)zcl_codec_read_bytes(r, out->forecast_root, 32);
    ok &= (unsigned)zcl_codec_read_bytes(r, out->context_digest, 32);
    ok &= (unsigned)zcl_codec_read_bytes(r, out->host_id, 32);
    ok &= (unsigned)zcl_codec_read_bytes(r, out->parent_lineage_id, 32);
    ok &= (unsigned)zcl_codec_read_bytes(r, out->evidence_set_root, 32);
    ok &= (unsigned)zcl_codec_read_bytes(
        r, out->model_family, VCS_ZCODE_FORECAST_PROVENANCE_MODEL_MAX);
    ok &= (unsigned)zcl_codec_read_u32le(r, &out->prompt_tokens);
    ok &= (unsigned)zcl_codec_read_u32le(r, &out->completion_tokens);
    ok &= (unsigned)zcl_codec_read_u32le(r, &out->forecast_latency_ms);
    ok &= (unsigned)zcl_codec_read_u32le(r, &out->reserved_tail);
    ok &= (unsigned)zcl_codec_read_bytes(r, pad, 24);
    ok &= (unsigned)zcl_codec_reader_finish(r);
    return ok != 0u;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_forecast_provenance_v1 *out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!wire) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_NULL;
    }
    if (wire_len != VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_WIRE_SIZE;
    }
    if (!market_buffers_disjoint(out, sizeof(*out), wire, wire_len))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, sizeof(*out));

    struct zcl_codec_reader r;
    uint8_t magic[8], pad[24];
    zcl_codec_reader_init(&r, wire, wire_len);
    if (!prov_read_body(&r, out, magic, pad)) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_WIRE_SIZE;
    }
    if (memcmp(magic, prov_magic, 8) != 0) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_MAGIC;
    }
    if (zcl_bytes_any_set(pad, sizeof(pad))) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_RESERVED;
    }
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_provenance_validate(out);
    if (err != VCS_ZCODE_FORECAST_OK) memset(out, 0, sizeof(*out));
    return err;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_root(
    const struct vcs_zcode_forecast_provenance_v1 *prov, uint8_t out[32])
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!prov) {
        memset(out, 0, 32);
        return VCS_ZCODE_FORECAST_NULL;
    }
    if (!market_buffers_disjoint(out, 32, prov, sizeof(*prov)))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, 32);

    uint8_t wire[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_provenance_serialize(prov, wire);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    static const char domain[] = VCS_ZCODE_FORECAST_PROVENANCE_DOMAIN;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, wire, sizeof(wire));
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_FORECAST_OK;
}

static bool prov_verify_cas_readback(
    const char *workspace, const uint8_t expected_root[32],
    const uint8_t expected_wire[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES])
{
    struct vcs_zcode_forecast_provenance_v1 checked;
    if (vcs_zcode_forecast_provenance_load(workspace, expected_root,
                                           &checked) != VCS_ZCODE_FORECAST_OK)
        return false;
    uint8_t reser[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES];
    return vcs_zcode_forecast_provenance_serialize(&checked, reser) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(reser, expected_wire, sizeof(reser)) == 0;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_store(
    const char *workspace,
    const struct vcs_zcode_forecast_provenance_v1 *prov,
    uint8_t root_out[32])
{
    if (!root_out) return VCS_ZCODE_FORECAST_NULL;
    if (!workspace || !prov) {
        memset(root_out, 0, 32);
        return VCS_ZCODE_FORECAST_NULL;
    }
    size_t ws_len = strlen(workspace) + 1u;
    if (!market_buffers_disjoint(root_out, 32, prov, sizeof(*prov)) ||
        !market_buffers_disjoint(root_out, 32, workspace, ws_len))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(root_out, 0, 32);

    uint8_t wire[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES];
    uint8_t root[32];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_provenance_serialize(prov, wire);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    err = vcs_zcode_forecast_provenance_root(prov, root);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    if (!vcs_object_store_init(workspace) ||
        !vcs_object_put_addressed(workspace, root, wire, sizeof(wire)) ||
        !prov_verify_cas_readback(workspace, root, wire))
        return VCS_ZCODE_FORECAST_CAS;

    memcpy(root_out, root, 32);
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_load(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_forecast_provenance_v1 *out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!workspace || !expected_root) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_NULL;
    }
    size_t ws_len = strlen(workspace) + 1u;
    if (!market_buffers_disjoint(out, sizeof(*out), expected_root, 32) ||
        !market_buffers_disjoint(out, sizeof(*out), workspace, ws_len))
        return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, sizeof(*out));
    if (!zcl_bytes_any_set(expected_root, 32))
        return VCS_ZCODE_FORECAST_ROOT_ZERO;

    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_object_load_raw_bounded(
            workspace, expected_root,
            VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES,
            &wire, &wire_len) != 0)
        return VCS_ZCODE_FORECAST_CAS;

    struct vcs_zcode_forecast_provenance_v1 parsed;
    uint8_t derived_root[32];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_provenance_parse(wire, wire_len, &parsed);
    free(wire);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    err = vcs_zcode_forecast_provenance_root(&parsed, derived_root);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    if (memcmp(derived_root, expected_root, 32) != 0)
        return VCS_ZCODE_FORECAST_BINDING;

    *out = parsed;
    return VCS_ZCODE_FORECAST_OK;
}

uint16_t vcs_zcode_forecast_pair_rho_bp(
    const struct vcs_zcode_forecast_provenance_v1 *a,
    const struct vcs_zcode_forecast_provenance_v1 *b,
    bool same_item)
{
    if (same_item || !a || !b) return VCS_ZCODE_FORECAST_RHO_BP_MAX;
    uint32_t rho = 0;
    if (zcl_bytes_any_set(a->parent_lineage_id, 32) &&
        memcmp(a->parent_lineage_id, b->parent_lineage_id, 32) == 0)
        rho += VCS_ZCODE_FORECAST_RHO_LINEAGE_BP;
    if (zcl_bytes_any_set(a->context_digest, 32) &&
        memcmp(a->context_digest, b->context_digest, 32) == 0)
        rho += VCS_ZCODE_FORECAST_RHO_CONTEXT_BP;
    if (a->model_family[0] != '\0' &&
        strcmp(a->model_family, b->model_family) == 0)
        rho += VCS_ZCODE_FORECAST_RHO_MODEL_BP;
    if (zcl_bytes_any_set(a->host_id, 32) &&
        memcmp(a->host_id, b->host_id, 32) == 0)
        rho += VCS_ZCODE_FORECAST_RHO_HOST_BP;
    return rho > VCS_ZCODE_FORECAST_RHO_BP_MAX
        ? VCS_ZCODE_FORECAST_RHO_BP_MAX : (uint16_t)rho;
}

static void market_mul_u64(uint64_t a, uint64_t b,
                           uint64_t *hi_out, uint64_t *lo_out)
{
    uint64_t a_lo = a & 0xffffffffu, a_hi = a >> 32;
    uint64_t b_lo = b & 0xffffffffu, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xffffffffu) + (p2 & 0xffffffffu);
    *lo_out = (p0 & 0xffffffffu) | (mid << 32);
    *hi_out = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

static uint64_t market_mul_div_round_u64(uint64_t a, uint64_t b, uint64_t d)
{
    if (d == 0) return 0;
    uint64_t hi = 0, lo = 0;
    market_mul_u64(a, b, &hi, &lo);
    uint64_t half = d >> 1;
    lo += half;
    if (lo < half) hi++;
    if (hi >= d) return UINT64_MAX;
    uint64_t q = 0, rem = hi;
    for (int bit = 63; bit >= 0; bit--) {
        bool carry = (rem >> 63) != 0;
        rem = (rem << 1) | ((lo >> bit) & 1u);
        if (carry || rem >= d) {
            rem -= d;
            q |= UINT64_C(1) << bit;
        }
    }
    return q;
}

static uint64_t market_isqrt_u64(uint64_t x)
{
    uint64_t res = 0;
    uint64_t bit = UINT64_C(1) << 62;
    while (bit > x) bit >>= 2;
    while (bit != 0) {
        if (x >= res + bit) {
            x -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    if (x > res) res++;
    return res;
}

static uint16_t market_iqr_u16(const uint16_t *vals, size_t n)
{
    if (n == 0) return 0;
    uint16_t tmp[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    memcpy(tmp, vals, n * sizeof(tmp[0]));
    for (size_t i = 1; i < n; i++) {
        uint16_t v = tmp[i];
        size_t j = i;
        while (j > 0 && tmp[j - 1u] > v) {
            tmp[j] = tmp[j - 1u];
            j--;
        }
        tmp[j] = v;
    }
    size_t r25 = (n * 25u + 99u) / 100u;
    size_t r75 = (n * 75u + 99u) / 100u;
    if (r25 < 1u) r25 = 1u;
    if (r75 < 1u) r75 = 1u;
    if (r25 > n) r25 = n;
    if (r75 > n) r75 = n;
    return (uint16_t)(tmp[r75 - 1u] - tmp[r25 - 1u]);
}

static enum vcs_zcode_forecast_error ensemble_validate_items(
    const struct vcs_zcode_forecast_ensemble_item_v1 *items, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        uint8_t froot[32];
        enum vcs_zcode_forecast_error err =
            vcs_zcode_forecast_root(&items[i].forecast, froot);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        if (i > 0 &&
            (memcmp(items[i].forecast.subject_root,
                    items[0].forecast.subject_root, 32) != 0 ||
             memcmp(items[i].forecast.resolved_basis_root,
                    items[0].forecast.resolved_basis_root, 32) != 0))
            return VCS_ZCODE_FORECAST_BINDING;
        if (items[i].evidence_count >
            VCS_ZCODE_FORECAST_MARKET_MAX_EVIDENCE_PER_ITEM)
            return VCS_ZCODE_FORECAST_BINDING;
        if (items[i].has_provenance) {
            err = vcs_zcode_forecast_provenance_validate(&items[i].provenance);
            if (err != VCS_ZCODE_FORECAST_OK) return err;
            if (memcmp(items[i].provenance.forecast_root, froot, 32) != 0)
                return VCS_ZCODE_FORECAST_BINDING;
        }
    }
    return VCS_ZCODE_FORECAST_OK;
}

static bool ensemble_same_cluster(
    const struct vcs_zcode_forecast_ensemble_item_v1 *a,
    const struct vcs_zcode_forecast_ensemble_item_v1 *b)
{
    if (!a->has_provenance && !b->has_provenance) return true;
    if (a->has_provenance != b->has_provenance) return false;
    return memcmp(a->provenance.parent_lineage_id,
                  b->provenance.parent_lineage_id, 32) == 0 &&
        memcmp(a->provenance.context_digest,
               b->provenance.context_digest, 32) == 0 &&
        strcmp(a->provenance.model_family, b->provenance.model_family) == 0;
}

static bool ensemble_root_seen(uint8_t seen[][32], size_t *seen_count,
                               size_t cap, const uint8_t root[32])
{
    if (!zcl_bytes_any_set(root, 32)) return true;
    for (size_t i = 0; i < *seen_count; i++)
        if (memcmp(seen[i], root, 32) == 0) return true;
    if (*seen_count < cap) memcpy(seen[(*seen_count)++], root, 32);
    return false;
}

static uint32_t ensemble_count_evidence(
    const struct vcs_zcode_forecast_ensemble_item_v1 *items, size_t count)
{
    uint8_t seen_roots[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE *
                       VCS_ZCODE_FORECAST_MARKET_MAX_EVIDENCE_PER_ITEM][32];
    uint8_t seen_sets[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE][32];
    size_t n_roots = 0, n_sets = 0;
    uint32_t distinct = 0;
    for (size_t i = 0; i < count; i++) {
        if (!items[i].has_provenance) continue;
        if (items[i].evidence_count > 0) {
            for (size_t k = 0; k < items[i].evidence_count; k++) {
                if (!ensemble_root_seen(seen_roots, &n_roots,
                                        sizeof(seen_roots) / 32u,
                                        items[i].evidence_roots[k]))
                    distinct++;
            }
        } else if ((items[i].provenance.observed_mask &
                    VCS_ZCODE_FORECAST_PROV_OBS_EVIDENCE) != 0 &&
                   !ensemble_root_seen(seen_sets, &n_sets,
                                       sizeof(seen_sets) / 32u,
                                       items[i].provenance.evidence_set_root)) {
            distinct += items[i].provenance.evidence_root_count;
        }
    }
    return distinct;
}

static void ensemble_clusters(
    const struct vcs_zcode_forecast_ensemble_item_v1 *items, size_t count,
    uint32_t *cluster_count_out, uint16_t *cluster_iqr_out,
    uint16_t *evidence_cov_out)
{
    size_t rep[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    uint64_t c_sum[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    uint32_t c_cnt[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    bool c_ev[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    size_t nc = 0;
    for (size_t i = 0; i < count; i++) {
        size_t cid = nc;
        for (size_t c = 0; c < nc; c++) {
            if (ensemble_same_cluster(&items[rep[c]], &items[i])) {
                cid = c;
                break;
            }
        }
        if (cid == nc) {
            rep[nc] = i; c_sum[nc] = 0; c_cnt[nc] = 0; c_ev[nc] = false;
            nc++;
        }
        c_sum[cid] += items[i].forecast.prob_bp;
        c_cnt[cid]++;
        if (items[i].has_provenance &&
            (items[i].evidence_count > 0 ||
             (items[i].provenance.observed_mask &
              VCS_ZCODE_FORECAST_PROV_OBS_EVIDENCE) != 0))
            c_ev[cid] = true;
    }
    uint16_t c_means[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    uint32_t ev_clusters = 0;
    for (size_t c = 0; c < nc; c++) {
        c_means[c] = (uint16_t)((c_sum[c] + c_cnt[c] / 2u) / c_cnt[c]);
        if (c_ev[c]) ev_clusters++;
    }
    *cluster_count_out = (uint32_t)nc;
    *cluster_iqr_out = market_iqr_u16(c_means, nc);
    *evidence_cov_out = nc > 0
        ? (uint16_t)((ev_clusters * UINT64_C(10000) + nc / 2u) / nc) : 0u;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_ensemble_compute(
    const struct vcs_zcode_forecast_ensemble_item_v1 *items, size_t count,
    struct vcs_zcode_forecast_ensemble_v1 *out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    memset(out, 0, sizeof(*out));
    out->advisory_only = true;
    if (!items) return VCS_ZCODE_FORECAST_NULL;
    if (count == 0 || count > VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE)
        return VCS_ZCODE_FORECAST_BINDING;

    enum vcs_zcode_forecast_error err = ensemble_validate_items(items, count);
    if (err != VCS_ZCODE_FORECAST_OK) return err;

    uint16_t rho[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE]
                [VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    uint64_t w[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    uint16_t probs[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE];
    uint64_t w_sum = 0, wp_sum = 0, raw_sum = 0;
    uint32_t unattested = 0;

    for (size_t i = 0; i < count; i++) {
        probs[i] = items[i].forecast.prob_bp;
        raw_sum += probs[i];
        if (!items[i].has_provenance) unattested++;
        uint64_t r_i = 0;
        const struct vcs_zcode_forecast_provenance_v1 *pa =
            items[i].has_provenance ? &items[i].provenance : NULL;
        for (size_t j = 0; j < count; j++) {
            const struct vcs_zcode_forecast_provenance_v1 *pb =
                items[j].has_provenance ? &items[j].provenance : NULL;
            rho[i][j] = vcs_zcode_forecast_pair_rho_bp(pa, pb, i == j);
            r_i += rho[i][j];
        }
        w[i] = UINT64_C(100000000) / r_i;
        w_sum += w[i];
        wp_sum += w[i] * probs[i];
    }

    uint64_t q_sum = 0;
    for (size_t i = 0; i < count; i++)
        for (size_t j = 0; j < count; j++)
            q_sum += w[i] * w[j] * rho[i][j];

    uint16_t w_mean = (uint16_t)((wp_sum + w_sum / 2u) / w_sum);
    uint16_t r_mean = (uint16_t)((raw_sum + count / 2u) / count);
    uint64_t w_var_num = 0, r_var_num = 0;
    for (size_t i = 0; i < count; i++) {
        int64_t dw = (int64_t)probs[i] - (int64_t)w_mean;
        int64_t dr = (int64_t)probs[i] - (int64_t)r_mean;
        w_var_num += w[i] * (uint64_t)(dw * dw);
        r_var_num += (uint64_t)(dr * dr);
    }

    out->raw_count = (uint32_t)count;
    out->unattested_count = unattested;
    out->n_eff_bp = (uint32_t)market_mul_div_round_u64(
        w_sum * w_sum, UINT64_C(100000000), q_sum);
    out->weighted_prob_bp = w_mean;
    out->raw_mean_prob_bp = r_mean;
    out->echo_shift_bp = w_mean >= r_mean
        ? (uint16_t)(w_mean - r_mean) : (uint16_t)(r_mean - w_mean);
    out->stdev_bp = (uint16_t)market_isqrt_u64(
        (w_var_num + w_sum / 2u) / w_sum);
    out->raw_stdev_bp = (uint16_t)market_isqrt_u64(
        (r_var_num + count / 2u) / count);
    out->iqr_bp = market_iqr_u16(probs, count);
    ensemble_clusters(items, count, &out->cluster_count,
                      &out->cluster_iqr_bp, &out->evidence_coverage_bp);
    out->distinct_evidence_roots = ensemble_count_evidence(items, count);
    return VCS_ZCODE_FORECAST_OK;
}

struct hist_sel {
    int64_t end_unix;
    size_t idx;
    bool outcome_true;
};

static int market_cmp_hist_desc(const void *a, const void *b)
{
    const struct hist_sel *ha = (const struct hist_sel *)a;
    const struct hist_sel *hb = (const struct hist_sel *)b;
    if (ha->end_unix != hb->end_unix)
        return ha->end_unix > hb->end_unix ? -1 : 1;
    return ha->idx > hb->idx ? -1 : (ha->idx < hb->idx ? 1 : 0);
}

static size_t market_filter_causal_history(
    const struct vcs_zcode_forecast_history_point_v1 *history,
    size_t history_count, int64_t cutoff_unix, struct hist_sel *elig)
{
    size_t n = 0;
    for (size_t i = 0; i < history_count; i++) {
        if (!history[i].valid || history[i].event_end_unix <= 0 ||
            history[i].event_end_unix >= cutoff_unix)
            continue;
        elig[n].end_unix = history[i].event_end_unix;
        elig[n].idx = i;
        elig[n].outcome_true = history[i].outcome_true;
        n++;
    }
    return n;
}

static bool market_h0_init_and_check(
    const struct vcs_zcode_forecast_history_point_v1 *history,
    size_t history_count, bool source_capped, uint64_t omitted_rows,
    int64_t cutoff_unix, uint32_t window_n, uint32_t min_samples,
    struct vcs_zcode_forecast_baseline_h0_v1 *out)
{
    memset(out, 0, sizeof(*out));
    window_n = window_n ? window_n : VCS_ZCODE_FORECAST_BASELINE_DEFAULT_WINDOW;
    if (window_n > VCS_ZCODE_FORECAST_BASELINE_MAX_WINDOW)
        window_n = VCS_ZCODE_FORECAST_BASELINE_MAX_WINDOW;
    min_samples = min_samples ? min_samples
                              : VCS_ZCODE_FORECAST_BASELINE_MIN_SAMPLES;
    out->window_n = window_n;
    out->min_samples = min_samples;

    return history && history_count > 0 && !source_capped &&
        omitted_rows == 0 && cutoff_unix > 0 && window_n >= min_samples;
}

void vcs_zcode_forecast_baseline_h0_compute(
    const struct vcs_zcode_forecast_history_point_v1 *history,
    size_t history_count, bool source_capped, uint64_t omitted_rows,
    int64_t cutoff_unix, uint32_t window_n, uint32_t min_samples,
    struct vcs_zcode_forecast_baseline_h0_v1 *out)
{
    if (!out) return;
    if (!market_h0_init_and_check(history, history_count, source_capped,
                                  omitted_rows, cutoff_unix, window_n,
                                  min_samples, out))
        return;

    struct hist_sel *elig = zcl_calloc(history_count, sizeof(*elig),
                                       "forecast_hist_sel");
    if (!elig) return;
    size_t n = market_filter_causal_history(history, history_count,
                                            cutoff_unix, elig);
    size_t take = n > out->window_n ? out->window_n : n;
    if (take < out->min_samples) {
        free(elig);
        return;
    }
    qsort(elig, n, sizeof(*elig), market_cmp_hist_desc);
    uint32_t hits = 0;
    for (size_t i = 0; i < take; i++) hits += (uint32_t)(elig[i].outcome_true != 0);
    free(elig);

    out->available = true;
    out->sample_count = (uint32_t)take;
    out->hits = hits;
    out->prob_bp = (uint16_t)((hits * UINT64_C(10000) + take / 2u) / take);
}

static int64_t market_skill_bp(uint64_t base_sum, uint64_t model_sum)
{
    if (base_sum == 0) return 0;
    bool nonneg = base_sum >= model_sum;
    uint64_t mag = nonneg ? (base_sum - model_sum) : (model_sum - base_sum);
    uint64_t q = market_mul_div_round_u64(mag, UINT64_C(10000), base_sum);
    if (nonneg) return q > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)q;
    return q > (uint64_t)INT64_MAX ? INT64_MIN : -(int64_t)q;
}

static bool baseline_bootstrap_ci(
    const uint64_t *bm, const uint64_t *bb, size_t matched,
    uint32_t resamples, int64_t *ci95_lo_out)
{
    if (matched < 2u || resamples == 0) return false;
    if (resamples > VCS_ZCODE_FORECAST_BOOTSTRAP_MAX_RESAMPLES)
        resamples = VCS_ZCODE_FORECAST_BOOTSTRAP_MAX_RESAMPLES;
    int64_t *samples = zcl_calloc(resamples, sizeof(*samples),
                                  "forecast_bootstrap_samples");
    if (!samples) return false;
    uint64_t rng = UINT64_C(0x5a32334643535431);
    size_t valid = 0;
    for (uint32_t r = 0; r < resamples; r++) {
        uint64_t sm = 0, sb = 0;
        for (size_t i = 0; i < matched; i++) {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            size_t idx = (size_t)((rng * UINT64_C(0x2545f4914f6cdd1d)) % matched);
            sm += bm[idx];
            sb += bb[idx];
        }
        if (sb > 0) samples[valid++] = market_skill_bp(sb, sm);
    }
    if (valid == 0) {
        free(samples);
        return false;
    }
    for (size_t i = 1; i < valid; i++) {
        int64_t v = samples[i];
        size_t j = i;
        while (j > 0 && samples[j - 1u] > v) {
            samples[j] = samples[j - 1u];
            j--;
        }
        samples[j] = v;
    }
    size_t idx_lo = (valid * 25u) / 1000u;
    if (idx_lo >= valid) idx_lo = valid - 1u;
    *ci95_lo_out = samples[idx_lo];
    free(samples);
    return true;
}

static enum vcs_zcode_forecast_error baseline_collect(
    const struct vcs_zcode_forecast_skill_item_v1 *items, size_t count,
    uint64_t *bm, uint64_t *bb, uint32_t *lm, uint32_t *lb,
    uint64_t *h0_prob_sum, size_t *matched_out)
{
    size_t m = 0;
    for (size_t i = 0; i < count; i++) {
        if (!items[i].h0_available) continue;
        enum vcs_zcode_forecast_error err = vcs_zcode_forecast_brier_e8(
            items[i].model_prob_bp, items[i].outcome_true, &bm[m]);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        err = vcs_zcode_forecast_brier_e8(
            items[i].h0_prob_bp, items[i].outcome_true, &bb[m]);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        err = vcs_zcode_forecast_log_loss_mnat(
            items[i].model_prob_bp, items[i].outcome_true, &lm[m]);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        err = vcs_zcode_forecast_log_loss_mnat(
            items[i].h0_prob_bp, items[i].outcome_true, &lb[m]);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        *h0_prob_sum += items[i].h0_prob_bp;
        m++;
    }
    *matched_out = m;
    return VCS_ZCODE_FORECAST_OK;
}

static void baseline_finish_eval(
    const uint64_t *bm, const uint64_t *bb,
    const uint32_t *lm, const uint32_t *lb,
    size_t m, uint64_t h0_prob_sum, uint32_t bootstrap_resamples,
    struct vcs_zcode_forecast_baseline_eval_v1 *out)
{
    uint64_t sum_bm = 0, sum_bb = 0, sum_lm = 0, sum_lb = 0;
    size_t worst_idx = 0;
    for (size_t i = 0; i < m; i++) {
        sum_bm += bm[i]; sum_bb += bb[i];
        sum_lm += lm[i]; sum_lb += lb[i];
        if (lm[i] > lm[worst_idx]) worst_idx = i;
    }
    uint64_t half = m / 2u;
    out->h0_available = true;
    out->matched_count = m;
    out->h0_prob_bp = (uint16_t)((h0_prob_sum + half) / m);
    out->model_mean_brier_e8 = (sum_bm + half) / m;
    out->h0_mean_brier_e8 = (sum_bb + half) / m;
    out->model_mean_log_mnat = (uint32_t)((sum_lm + half) / m);
    out->h0_mean_log_mnat = (uint32_t)((sum_lb + half) / m);
    if (sum_bb > 0) {
        out->bss_available = true;
        out->bss_bp = market_skill_bp(sum_bb, sum_bm);
        out->bootstrap_ci_available = baseline_bootstrap_ci(
            bm, bb, m, bootstrap_resamples, &out->bootstrap_bss_ci95_lo_bp);
    }
    if (sum_lb > 0) {
        out->lss_available = true;
        out->lss_mnat_delta = (int64_t)out->h0_mean_log_mnat -
            (int64_t)out->model_mean_log_mnat;
        out->lss_bp = market_skill_bp(sum_lb, sum_lm);
    }
    if (m >= 2u) {
        uint64_t tm = m - 1u, th = tm / 2u;
        uint64_t t_lm = ((sum_lm - lm[worst_idx]) + th) / tm;
        uint64_t t_lb = ((sum_lb - lb[worst_idx]) + th) / tm;
        out->trimmed1_available = true;
        out->lss_mnat_delta_trimmed1 = (int64_t)t_lb - (int64_t)t_lm;
    }
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_baseline_evaluate(
    const struct vcs_zcode_forecast_skill_item_v1 *items, size_t count,
    uint32_t window_n, uint32_t min_samples, uint32_t bootstrap_resamples,
    struct vcs_zcode_forecast_baseline_eval_v1 *out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    memset(out, 0, sizeof(*out));
    out->advisory_only = true;
    out->window_n = window_n ? window_n : VCS_ZCODE_FORECAST_BASELINE_DEFAULT_WINDOW;
    out->min_samples = min_samples ? min_samples : VCS_ZCODE_FORECAST_BASELINE_MIN_SAMPLES;
    if (count == 0) return VCS_ZCODE_FORECAST_OK;
    if (!items) return VCS_ZCODE_FORECAST_NULL;

    uint64_t *bm = zcl_calloc(count, sizeof(*bm), "forecast_bm");
    uint64_t *bb = zcl_calloc(count, sizeof(*bb), "forecast_bb");
    uint32_t *lm = zcl_calloc(count, sizeof(*lm), "forecast_lm");
    uint32_t *lb = zcl_calloc(count, sizeof(*lb), "forecast_lb");
    if (!bm || !bb || !lm || !lb) {
        free(bm); free(bb); free(lm); free(lb);
        return VCS_ZCODE_FORECAST_CAS;
    }

    uint64_t h0_prob_sum = 0;
    size_t m = 0;
    enum vcs_zcode_forecast_error err =
        baseline_collect(items, count, bm, bb, lm, lb, &h0_prob_sum, &m);
    if (err == VCS_ZCODE_FORECAST_OK && m > 0)
        baseline_finish_eval(bm, bb, lm, lb, m, h0_prob_sum,
                             bootstrap_resamples, out);
    free(bm); free(bb); free(lm); free(lb);
    return err;
}
