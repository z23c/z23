/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhcc_internal.h"

static enum zhcc_status req_validate_input(const struct zhcc_req_capsule *req,
                                           uint8_t src_digest[ZHCC_DIGEST_LEN])
{
    if (!req || req->abi_version != ZHCC_ABI_VERSION)
        return ZHCC_ERR_ABI;
    if (!zhcc_target_valid(req->target))
        return ZHCC_ERR_TARGET;
    if (!zhcc_module_name_valid(req->module_name))
        return ZHCC_ERR_INVALID;
    if (!req->source || req->source_len == 0 || req->source_len > ZHCC_MAX_SOURCE_BYTES)
        return ZHCC_ERR_BOUNDS;
    zsha256(req->source, req->source_len, src_digest);
    if (!zhcc_digest_is_zero(req->source_digest) &&
        zsha256_compare(req->source_digest, src_digest) != 0)
        return ZHCC_ERR_DIGEST;
    return ZHCC_OK;
}

enum zhcc_status zhcc_req_encode(const struct zhcc_req_capsule *req,
                                 uint8_t *out, size_t cap, size_t *out_len)
{
    if (!req || !out || !out_len)
        return ZHCC_ERR_INVALID;
    uint8_t src_digest[ZHCC_DIGEST_LEN];
    enum zhcc_status st = req_validate_input(req, src_digest);
    if (st != ZHCC_OK)
        return st;
    if (cap < ZHCC_REQ_OVERHEAD_BYTES ||
        (size_t)req->source_len > cap - ZHCC_REQ_OVERHEAD_BYTES)
        return ZHCC_ERR_BOUNDS;

    size_t pos = 0;
    memcpy(out + pos, ZHCC_REQ_MAGIC, ZHCC_MAGIC_LEN);
    pos += ZHCC_MAGIC_LEN;
    zhcc_put_u32_le(out + pos, req->abi_version);
    pos += 4u;
    zhcc_put_u32_le(out + pos, (uint32_t)req->target);
    pos += 4u;
    zhcc_put_u64_le(out + pos, req->generation);
    pos += 8u;
    memcpy(out + pos, req->abi_hash, ZHCC_DIGEST_LEN);
    pos += ZHCC_DIGEST_LEN;
    memcpy(out + pos, req->module_name, ZHCC_MODULE_NAME_MAX);
    pos += ZHCC_MODULE_NAME_MAX;
    zhcc_put_u32_le(out + pos, req->source_len);
    pos += 4u;
    memcpy(out + pos, req->source, req->source_len);
    pos += req->source_len;
    memcpy(out + pos, src_digest, ZHCC_DIGEST_LEN);
    pos += ZHCC_DIGEST_LEN;
    zsha256(out, pos, out + pos);
    pos += ZHCC_DIGEST_LEN;

    *out_len = pos;
    return ZHCC_OK;
}

static enum zhcc_status req_parse_header(const uint8_t *wire,
                                         struct zhcc_req_capsule *parsed)
{
    if (memcmp(wire, ZHCC_REQ_MAGIC, ZHCC_MAGIC_LEN) != 0)
        return ZHCC_ERR_MAGIC;
    uint32_t abi = zhcc_get_u32_le(wire + 8u);
    if (abi != ZHCC_ABI_VERSION)
        return ZHCC_ERR_ABI;
    uint32_t target_raw = zhcc_get_u32_le(wire + 12u);
    if (!zhcc_target_valid((enum zhcc_target)target_raw))
        return ZHCC_ERR_TARGET;
    parsed->abi_version = abi;
    parsed->target = (enum zhcc_target)target_raw;
    parsed->generation = zhcc_get_u64_le(wire + 16u);
    memcpy(parsed->abi_hash, wire + 24u, ZHCC_DIGEST_LEN);
    memcpy(parsed->module_name, wire + 56u, ZHCC_MODULE_NAME_MAX);
    if (!zhcc_module_name_valid(parsed->module_name))
        return ZHCC_ERR_CORRUPT;
    parsed->source_len = zhcc_get_u32_le(wire + 104u);
    if (parsed->source_len == 0 || parsed->source_len > ZHCC_MAX_SOURCE_BYTES)
        return ZHCC_ERR_BOUNDS;
    return ZHCC_OK;
}

enum zhcc_status zhcc_req_decode(const uint8_t *wire, size_t wire_len,
                                 struct zhcc_req_capsule *out)
{
    if (!wire || !out)
        return ZHCC_ERR_INVALID;
    if (wire_len < ZHCC_REQ_OVERHEAD_BYTES)
        return ZHCC_ERR_BOUNDS;

    struct zhcc_req_capsule tmp;
    memset(&tmp, 0, sizeof(tmp));
    enum zhcc_status st = req_parse_header(wire, &tmp);
    if (st != ZHCC_OK)
        return st;
    if (wire_len - ZHCC_REQ_OVERHEAD_BYTES != (size_t)tmp.source_len)
        return ZHCC_ERR_CORRUPT;

    size_t src_off = ZHCC_REQ_HEADER_BYTES;
    size_t src_dig_off = src_off + (size_t)tmp.source_len;
    size_t frame_dig_off = src_dig_off + ZHCC_DIGEST_LEN;

    uint8_t expect_frame[ZHCC_DIGEST_LEN];
    zsha256(wire, frame_dig_off, expect_frame);
    if (zsha256_compare(expect_frame, wire + frame_dig_off) != 0)
        return ZHCC_ERR_DIGEST;

    uint8_t expect_src[ZHCC_DIGEST_LEN];
    zsha256(wire + src_off, tmp.source_len, expect_src);
    if (zsha256_compare(expect_src, wire + src_dig_off) != 0)
        return ZHCC_ERR_DIGEST;

    tmp.source = wire + src_off;
    memcpy(tmp.source_digest, wire + src_dig_off, ZHCC_DIGEST_LEN);
    memcpy(tmp.frame_digest, wire + frame_dig_off, ZHCC_DIGEST_LEN);
    *out = tmp;
    return ZHCC_OK;
}

static enum zhcc_status bin_validate_input(const struct zhcc_bin_capsule *bin,
                                           uint8_t img_digest[ZHCC_DIGEST_LEN])
{
    if (!bin || bin->abi_version != ZHCC_ABI_VERSION)
        return ZHCC_ERR_ABI;
    if (!zhcc_target_valid(bin->target))
        return ZHCC_ERR_TARGET;
    if (!bin->binary || bin->binary_len == 0 || bin->binary_len > ZHCC_MAX_BINARY_BYTES)
        return ZHCC_ERR_BOUNDS;
    zsha256(bin->binary, bin->binary_len, img_digest);
    if (!zhcc_digest_is_zero(bin->image_digest) &&
        zsha256_compare(bin->image_digest, img_digest) != 0)
        return ZHCC_ERR_DIGEST;
    return ZHCC_OK;
}

enum zhcc_status zhcc_bin_encode(const struct zhcc_bin_capsule *bin,
                                 uint8_t *out, size_t cap, size_t *out_len)
{
    if (!bin || !out || !out_len)
        return ZHCC_ERR_INVALID;
    uint8_t img_digest[ZHCC_DIGEST_LEN];
    enum zhcc_status st = bin_validate_input(bin, img_digest);
    if (st != ZHCC_OK)
        return st;
    if (cap < ZHCC_BIN_OVERHEAD_BYTES ||
        (size_t)bin->binary_len > cap - ZHCC_BIN_OVERHEAD_BYTES)
        return ZHCC_ERR_BOUNDS;

    size_t pos = 0;
    memcpy(out + pos, ZHCC_BIN_MAGIC, ZHCC_MAGIC_LEN);
    pos += ZHCC_MAGIC_LEN;
    zhcc_put_u32_le(out + pos, bin->abi_version);
    pos += 4u;
    zhcc_put_u32_le(out + pos, (uint32_t)bin->target);
    pos += 4u;
    zhcc_put_u64_le(out + pos, bin->generation);
    pos += 8u;
    memcpy(out + pos, bin->abi_hash, ZHCC_DIGEST_LEN);
    pos += ZHCC_DIGEST_LEN;
    memcpy(out + pos, bin->source_digest, ZHCC_DIGEST_LEN);
    pos += ZHCC_DIGEST_LEN;
    memcpy(out + pos, img_digest, ZHCC_DIGEST_LEN);
    pos += ZHCC_DIGEST_LEN;
    zhcc_put_u64_le(out + pos, bin->compile_us);
    pos += 8u;
    zhcc_put_u64_le(out + pos, bin->link_us);
    pos += 8u;
    out[pos++] = bin->pch_hit ? 1u : 0u;
    out[pos++] = 0u;
    out[pos++] = 0u;
    out[pos++] = 0u;
    zhcc_put_u32_le(out + pos, bin->binary_len);
    pos += 4u;
    memcpy(out + pos, bin->binary, bin->binary_len);
    pos += bin->binary_len;
    zsha256(out, pos, out + pos);
    pos += ZHCC_DIGEST_LEN;

    *out_len = pos;
    return ZHCC_OK;
}

static enum zhcc_status bin_parse_header(const uint8_t *wire,
                                         struct zhcc_bin_capsule *parsed)
{
    if (memcmp(wire, ZHCC_BIN_MAGIC, ZHCC_MAGIC_LEN) != 0)
        return ZHCC_ERR_MAGIC;
    uint32_t abi = zhcc_get_u32_le(wire + 8u);
    if (abi != ZHCC_ABI_VERSION)
        return ZHCC_ERR_ABI;
    uint32_t target_raw = zhcc_get_u32_le(wire + 12u);
    if (!zhcc_target_valid((enum zhcc_target)target_raw))
        return ZHCC_ERR_TARGET;
    if (wire[136u] > 1u || wire[137u] != 0u || wire[138u] != 0u || wire[139u] != 0u)
        return ZHCC_ERR_CORRUPT;

    parsed->abi_version = abi;
    parsed->target = (enum zhcc_target)target_raw;
    parsed->generation = zhcc_get_u64_le(wire + 16u);
    memcpy(parsed->abi_hash, wire + 24u, ZHCC_DIGEST_LEN);
    memcpy(parsed->source_digest, wire + 56u, ZHCC_DIGEST_LEN);
    memcpy(parsed->image_digest, wire + 88u, ZHCC_DIGEST_LEN);
    parsed->compile_us = zhcc_get_u64_le(wire + 120u);
    parsed->link_us = zhcc_get_u64_le(wire + 128u);
    parsed->pch_hit = wire[136u] != 0u;
    parsed->binary_len = zhcc_get_u32_le(wire + 140u);
    if (parsed->binary_len == 0 || parsed->binary_len > ZHCC_MAX_BINARY_BYTES)
        return ZHCC_ERR_BOUNDS;
    return ZHCC_OK;
}

enum zhcc_status zhcc_bin_decode(const uint8_t *wire, size_t wire_len,
                                 struct zhcc_bin_capsule *out)
{
    if (!wire || !out)
        return ZHCC_ERR_INVALID;
    if (wire_len < ZHCC_BIN_OVERHEAD_BYTES)
        return ZHCC_ERR_BOUNDS;

    struct zhcc_bin_capsule tmp;
    memset(&tmp, 0, sizeof(tmp));
    enum zhcc_status st = bin_parse_header(wire, &tmp);
    if (st != ZHCC_OK)
        return st;
    if (wire_len - ZHCC_BIN_OVERHEAD_BYTES != (size_t)tmp.binary_len)
        return ZHCC_ERR_CORRUPT;

    size_t bin_off = ZHCC_BIN_HEADER_BYTES;
    size_t cap_dig_off = bin_off + (size_t)tmp.binary_len;

    uint8_t expect_cap[ZHCC_DIGEST_LEN];
    zsha256(wire, cap_dig_off, expect_cap);
    if (zsha256_compare(expect_cap, wire + cap_dig_off) != 0)
        return ZHCC_ERR_DIGEST;

    uint8_t expect_img[ZHCC_DIGEST_LEN];
    zsha256(wire + bin_off, tmp.binary_len, expect_img);
    if (zsha256_compare(expect_img, tmp.image_digest) != 0)
        return ZHCC_ERR_DIGEST;

    tmp.binary = wire + bin_off;
    memcpy(tmp.capsule_digest, wire + cap_dig_off, ZHCC_DIGEST_LEN);
    *out = tmp;
    return ZHCC_OK;
}

enum zhcc_status zhcc_stream_ingest_init(struct zhcc_stream_ingest *st,
                                         uint8_t *buf, size_t cap)
{
    if (!st || !buf || cap < ZHCC_REQ_OVERHEAD_BYTES)
        return ZHCC_ERR_INVALID;
    memset(st, 0, sizeof(*st));
    st->buf = buf;
    st->cap = cap;
    st->finished = false;
    return ZHCC_OK;
}

static enum zhcc_status ingest_fail(struct zhcc_stream_ingest *st,
                                    enum zhcc_status err)
{
    st->failed = true;
    st->last_err = err;
    return err;
}

static enum zhcc_status ingest_classify_magic(struct zhcc_stream_ingest *st)
{
    if (st->kind != ZHCC_INGEST_UNKNOWN || st->len < ZHCC_MAGIC_LEN)
        return ZHCC_OK;
    if (memcmp(st->buf, ZHCC_REQ_MAGIC, ZHCC_MAGIC_LEN) == 0) {
        st->kind = ZHCC_INGEST_REQUEST;
        return ZHCC_OK;
    }
    if (memcmp(st->buf, ZHCC_BIN_MAGIC, ZHCC_MAGIC_LEN) == 0) {
        st->kind = ZHCC_INGEST_BINARY;
        return ZHCC_OK;
    }
    return ingest_fail(st, ZHCC_ERR_MAGIC);
}

static enum zhcc_status ingest_try_header(struct zhcc_stream_ingest *st)
{
    if (st->header_parsed || st->kind == ZHCC_INGEST_UNKNOWN)
        return ZHCC_OK;
    if (st->kind == ZHCC_INGEST_REQUEST) {
        if (st->len < ZHCC_REQ_HEADER_BYTES)
            return ZHCC_OK;
        struct zhcc_req_capsule hdr;
        memset(&hdr, 0, sizeof(hdr));
        enum zhcc_status rc = req_parse_header(st->buf, &hdr);
        if (rc != ZHCC_OK)
            return ingest_fail(st, rc);
        st->expected_len = (size_t)ZHCC_REQ_OVERHEAD_BYTES + (size_t)hdr.source_len;
    } else {
        if (st->len < ZHCC_BIN_HEADER_BYTES)
            return ZHCC_OK;
        struct zhcc_bin_capsule hdr;
        memset(&hdr, 0, sizeof(hdr));
        enum zhcc_status rc = bin_parse_header(st->buf, &hdr);
        if (rc != ZHCC_OK)
            return ingest_fail(st, rc);
        st->expected_len = (size_t)ZHCC_BIN_OVERHEAD_BYTES + (size_t)hdr.binary_len;
    }
    if (st->expected_len > st->cap)
        return ingest_fail(st, ZHCC_ERR_BOUNDS);
    st->header_parsed = true;
    return ZHCC_OK;
}

static enum zhcc_status ingest_check_chunk_bounds(
    struct zhcc_stream_ingest *st,
    const uint8_t *chunk,
    size_t chunk_len)
{
    if (!chunk)
        return ingest_fail(st, ZHCC_ERR_INVALID);
    if (st->header_parsed && chunk_len > st->expected_len - st->len)
        return ingest_fail(st, ZHCC_ERR_CORRUPT);
    if (chunk_len > st->cap - st->len)
        return ingest_fail(st, ZHCC_ERR_BOUNDS);
    return ZHCC_OK;
}

enum zhcc_status zhcc_stream_ingest_chunk(struct zhcc_stream_ingest *st,
                                          const uint8_t *chunk,
                                          size_t chunk_len)
{
    if (!st || !st->buf)
        return ZHCC_ERR_INVALID;
    if (st->finished)
        return ZHCC_ERR_STATE;
    if (st->failed)
        return st->last_err;
    if (chunk_len == 0)
        return ZHCC_OK;

    enum zhcc_status rc = ingest_check_chunk_bounds(st, chunk, chunk_len);
    if (rc != ZHCC_OK)
        return rc;

    memcpy(st->buf + st->len, chunk, chunk_len);
    st->len += chunk_len;

    rc = ingest_classify_magic(st);
    if (rc != ZHCC_OK)
        return rc;
    rc = ingest_try_header(st);
    if (rc != ZHCC_OK)
        return rc;
    if (st->header_parsed && st->len > st->expected_len)
        return ingest_fail(st, ZHCC_ERR_CORRUPT);
    return ZHCC_OK;
}

enum zhcc_status zhcc_stream_ingest_finish(struct zhcc_stream_ingest *st,
                                           enum zhcc_ingest_kind *out_kind,
                                           struct zhcc_req_capsule *out_req,
                                           struct zhcc_bin_capsule *out_bin)
{
    if (!st || !st->buf || !out_kind)
        return ZHCC_ERR_INVALID;
    if (st->finished)
        return ZHCC_ERR_STATE;
    if (st->failed)
        return st->last_err;
    if (!st->header_parsed || st->len != st->expected_len)
        return ingest_fail(st, ZHCC_ERR_CORRUPT);

    enum zhcc_status rc;
    if (st->kind == ZHCC_INGEST_REQUEST) {
        if (!out_req)
            return ingest_fail(st, ZHCC_ERR_INVALID);
        rc = zhcc_req_decode(st->buf, st->len, out_req);
    } else {
        if (!out_bin)
            return ingest_fail(st, ZHCC_ERR_INVALID);
        rc = zhcc_bin_decode(st->buf, st->len, out_bin);
    }
    if (rc != ZHCC_OK)
        return ingest_fail(st, rc);

    st->finished = true;
    *out_kind = st->kind;
    return ZHCC_OK;
}
