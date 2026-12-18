/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: encode, decode and adjudicate a determinism receipt, field at a
 * time, so the bytes are the same at -O0 and -O2 and on every platform.
 *
 * A receipt is evidence, never permission. See determinism/receipt.h. */

#include "determinism/receipt.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "codec/cursor.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

static const uint8_t k_magic[4] = { 'Z', 'D', 'R', '1' };

void zcl_det_receipt_label_digest(const char *label,
                                  uint8_t out[ZCL_DET_DIGEST_LEN])
{
    if (!out) return;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    static const char domain[] = "zcl.determinism.label.v1";
    sha3_256_write(&ctx, (const unsigned char *)domain, sizeof(domain));
    if (label)
        sha3_256_write(&ctx, (const unsigned char *)label, strlen(label));
    sha3_256_finalize(&ctx, out);
}

bool zcl_det_receipt_set_commit(struct zcl_det_receipt *r, const char *hex)
{
    if (!r || !hex) LOG_FAIL("determinism", "null receipt or commit hex");
    size_t n = strnlen(hex, 65);
    if (n != 40 && n != 64)
        LOG_FAIL("determinism",
                 "Commit ID needs 40 or 64 hexadecimal characters; received %zu. Copy the full ID from git rev-parse HEAD", n);
    memset(r->commit, 0, sizeof(r->commit));
    /* zcl_hex_decode, not the _lower form: a commit id is operator-facing
     * and arrives from git, a paste, or a receipt someone else produced. */
    return zcl_hex_decode(hex, r->commit, n / 2);
}

/* A fixed-width text field: exactly `width` bytes, the string then NUL fill.
 * Reading it back requires the fill to be all-NUL, so the mapping between a
 * name and its bytes is one-to-one and a decoder cannot be handed two
 * different encodings of the same receipt. */
static bool fixed_text_valid(const char *s, size_t width)
{
    size_t n = strnlen(s, width);
    if (n == 0 || n == width) return false;
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)s[i] < 0x20 || (unsigned char)s[i] >= 0x7F)
            return false;
    for (size_t i = n; i < width; ++i)
        if (s[i] != '\0') return false;
    return true;
}

static bool write_fixed_text(struct zcl_codec_writer *w, const char *s,
                             size_t width)
{
    if (!fixed_text_valid(s, width)) return false;
    return zcl_codec_write_bytes(w, (const uint8_t *)s, width);
}

static bool read_fixed_text(struct zcl_codec_reader *rd, char *out,
                            size_t width)
{
    uint8_t field[ZCL_DET_GROUP_MAX];
    if (width > sizeof(field)) return false;
    if (!zcl_codec_read_bytes(rd, field, width)) return false;
    if (!fixed_text_valid((const char *)field, width)) return false;
    memcpy(out, field, width);
    return true;
}

static bool write_receipt_fields(struct zcl_codec_writer *w,
                                 const struct zcl_det_receipt *r)
{
    bool ok = zcl_codec_write_bytes(w, k_magic, sizeof(k_magic));
    ok = ok && zcl_codec_write_u16le(w, r->version);
    ok = ok && zcl_codec_write_bytes(w, r->commit, sizeof(r->commit));
    ok = ok && write_fixed_text(w, r->group, ZCL_DET_GROUP_MAX);
    ok = ok && zcl_codec_write_bytes(w, r->toolchain, sizeof(r->toolchain));
    ok = ok && zcl_codec_write_bytes(w, r->env_class, sizeof(r->env_class));
    ok = ok && zcl_codec_write_u8(w, r->verdict);
    ok = ok && zcl_codec_write_u8(w, r->reason);
    ok = ok && zcl_codec_write_u16le(w, r->perturbations);
    ok = ok && zcl_codec_write_u32le(w, r->split_mask);
    ok = ok && zcl_codec_write_u32le(w, r->check_count);
    ok = ok && zcl_codec_write_bytes(w, r->vector, sizeof(r->vector));
    ok = ok && zcl_codec_write_bytes(w, r->producer, sizeof(r->producer));
    return ok;
}

bool zcl_det_receipt_encode(const struct zcl_det_receipt *r, uint8_t *out,
                            size_t out_cap, size_t *out_len)
{
    if (!r || !out) LOG_FAIL("determinism", "null receipt or output buffer");
    if (out_cap < ZCL_DET_RECEIPT_SIZE)
        LOG_FAIL("determinism", "receipt buffer %zu < %u bytes", out_cap,
                 (unsigned)ZCL_DET_RECEIPT_SIZE);
    if (!fixed_text_valid(r->group, sizeof(r->group)))
        LOG_FAIL("determinism", "receipt group is not canonical text");

    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, ZCL_DET_RECEIPT_SIZE);

    bool ok = write_receipt_fields(&w, r);
    if (!ok) LOG_FAIL("determinism", "receipt encode: %s",
                      zcl_codec_error_string(w.error));

    size_t written = 0;
    if (!zcl_codec_writer_finish(&w, &written))
        LOG_FAIL("determinism", "receipt encode did not finish cleanly");
    if (written != ZCL_DET_RECEIPT_SIZE)
        LOG_FAIL("determinism",
                 "receipt encoded %zu bytes, the pinned layout is %u", written,
                 (unsigned)ZCL_DET_RECEIPT_SIZE);
    if (out_len) *out_len = written;
    return true;
}

static bool read_receipt_fields(struct zcl_codec_reader *rd,
                                struct zcl_det_receipt *r)
{
    bool ok = zcl_codec_read_bytes(rd, r->commit, sizeof(r->commit));
    ok = ok && read_fixed_text(rd, r->group, ZCL_DET_GROUP_MAX);
    ok = ok && zcl_codec_read_bytes(rd, r->toolchain, sizeof(r->toolchain));
    ok = ok && zcl_codec_read_bytes(rd, r->env_class, sizeof(r->env_class));
    ok = ok && zcl_codec_read_u8(rd, &r->verdict);
    ok = ok && zcl_codec_read_u8(rd, &r->reason);
    ok = ok && zcl_codec_read_u16le(rd, &r->perturbations);
    ok = ok && zcl_codec_read_u32le(rd, &r->split_mask);
    ok = ok && zcl_codec_read_u32le(rd, &r->check_count);
    ok = ok && zcl_codec_read_bytes(rd, r->vector, sizeof(r->vector));
    ok = ok && zcl_codec_read_bytes(rd, r->producer, sizeof(r->producer));
    return ok;
}

static bool receipt_reason_valid(const struct zcl_det_receipt *r)
{
    if (r->reason > ZCL_DET_UNKNOWN_PARTIAL)
        LOG_FAIL("determinism", "receipt reason %u out of range",
                 (unsigned)r->reason);
    /* A measured verdict may not carry an unknown-reason, and an UNKNOWN
     * verdict must carry one. Otherwise the record could say two things. */
    if (r->verdict == ZCL_DET_CLASS_UNKNOWN) {
        if (r->reason == ZCL_DET_UNKNOWN_NONE)
            LOG_FAIL("determinism", "UNKNOWN receipt with no reason");
    } else if (r->reason != ZCL_DET_UNKNOWN_NONE) {
        LOG_FAIL("determinism", "measured receipt carries an unknown-reason");
    }
    return true;
}

static bool receipt_verdict_valid(const struct zcl_det_receipt *r)
{
    if (r->check_count == 0 && r->verdict != ZCL_DET_CLASS_UNKNOWN)
        LOG_FAIL("determinism", "measured receipt covers no checks");
    if (r->verdict < ZCL_DET_CLASS_DETERMINISTIC ||
        r->verdict > ZCL_DET_CLASS_TIMING_SENSITIVE)
        LOG_FAIL("determinism", "receipt verdict %u out of range",
                 (unsigned)r->verdict);
    if (!receipt_reason_valid(r)) return false;
    /* Exactly the two verdicts that mean "it varied" may name a splitting
     * perturbation, and both MUST name one. A DETERMINISTIC or UNKNOWN
     * receipt carrying a cause, or a varying receipt carrying none, is a
     * record that says two things at once. */
    const bool names_a_cause =
        (r->verdict == ZCL_DET_CLASS_NONDETERMINISTIC ||
         r->verdict == ZCL_DET_CLASS_TIMING_SENSITIVE);
    if (!names_a_cause && r->split_mask != 0)
        LOG_FAIL("determinism", "non-empty split mask on a %s receipt",
                 zcl_det_class_name((enum zcl_det_class)r->verdict));
    if (names_a_cause && r->split_mask == 0)
        LOG_FAIL("determinism",
                 "%s receipt names no perturbation; "
                 "\"it varies\" is not a finding",
                 zcl_det_class_name((enum zcl_det_class)r->verdict));

    return true;
}

bool zcl_det_receipt_decode(const uint8_t *bytes, size_t len,
                            struct zcl_det_receipt *out)
{
    if (!bytes || !out) LOG_FAIL("determinism", "null receipt bytes or output");
    if (len != ZCL_DET_RECEIPT_SIZE)
        LOG_FAIL("determinism", "receipt is %zu bytes, the layout is %u", len,
                 (unsigned)ZCL_DET_RECEIPT_SIZE);

    struct zcl_codec_reader rd;
    zcl_codec_reader_init(&rd, bytes, len);

    uint8_t magic[4];
    if (!zcl_codec_read_bytes(&rd, magic, sizeof(magic)))
        LOG_FAIL("determinism", "receipt too short for its magic");
    if (memcmp(magic, k_magic, sizeof(k_magic)) != 0)
        LOG_FAIL("determinism", "receipt magic mismatch");

    struct zcl_det_receipt r;
    memset(&r, 0, sizeof(r));

    bool ok = zcl_codec_read_u16le(&rd, &r.version);
    if (!ok) LOG_FAIL("determinism", "receipt version unreadable");
    if (r.version != ZCL_DET_RECEIPT_VERSION)
        LOG_FAIL("determinism", "receipt version %u, this build speaks %u",
                 (unsigned)r.version, (unsigned)ZCL_DET_RECEIPT_VERSION);

    ok = read_receipt_fields(&rd, &r);
    if (!ok) LOG_FAIL("determinism", "receipt decode: %s",
                      zcl_codec_error_string(rd.error));

    if (!receipt_verdict_valid(&r)) return false;

    if (!zcl_codec_reader_finish(&rd))
        LOG_FAIL("determinism", "trailing bytes after the receipt");

    *out = r;
    return true;
}

static void say(char *why, size_t cap, const char *msg)
{
    if (!why || cap == 0) return;
    snprintf(why, cap, "%s", msg);
}

static bool receipt_identity_matches(
    const struct zcl_det_receipt *claim, const struct zcl_det_receipt *fresh,
    char *why, size_t why_cap)
{
    if (claim->check_count == 0 || fresh->check_count == 0) {
        say(why, why_cap, "one side covers no checks");
        return false;
    }
    if (claim->version != fresh->version) {
        say(why, why_cap, "receipt versions differ");
        return false;
    }
    if (strncmp(claim->group, fresh->group, ZCL_DET_GROUP_MAX) != 0) {
        say(why, why_cap, "the receipts are about different groups");
        return false;
    }
    if (memcmp(claim->commit, fresh->commit, sizeof(claim->commit)) != 0) {
        say(why, why_cap,
            "the commit the claim names is not the commit that was run");
        return false;
    }
    if (memcmp(claim->toolchain, fresh->toolchain,
               sizeof(claim->toolchain)) != 0) {
        say(why, why_cap,
            "the toolchain the claim names is not available here");
        return false;
    }
    if (memcmp(claim->env_class, fresh->env_class,
               sizeof(claim->env_class)) != 0) {
        say(why, why_cap, "the environment classes differ");
        return false;
    }
    return true;
}

enum zcl_det_corroboration zcl_det_receipt_check(
    const struct zcl_det_receipt *claim, const struct zcl_det_receipt *fresh,
    char *why, size_t why_cap)
{
    /* Everything below returns INDETERMINATE by default. The only paths to
     * CORROBORATED or REFUTED are the two explicit ones at the end. */
    say(why, why_cap, "no comparison was made");
    if (!claim || !fresh) {
        say(why, why_cap, "a receipt was absent");
        return ZCL_DET_INDETERMINATE;
    }
    if (!receipt_identity_matches(claim, fresh, why, why_cap))
        return ZCL_DET_INDETERMINATE;
    if (claim->verdict == ZCL_DET_CLASS_UNKNOWN ||
        fresh->verdict == ZCL_DET_CLASS_UNKNOWN) {
        say(why, why_cap,
            "one side could not be measured; an unmeasured run neither "
            "confirms nor refutes");
        return ZCL_DET_INDETERMINATE;
    }
    if (claim->verdict == fresh->verdict &&
        claim->check_count == fresh->check_count &&
        claim->split_mask == fresh->split_mask &&
        memcmp(claim->vector, fresh->vector, sizeof(claim->vector)) == 0) {
        say(why, why_cap, "same commit, same toolchain, same verdict vector");
        return ZCL_DET_CORROBORATED;
    }

    /* THE DIFFERENCE IS EXPLAINED BEFORE IT IS BLAMED.
     *
     * A group measured TIMING_SENSITIVE answers differently when the machine's
     * load differs, and load is not part of the environment class — it cannot
     * be, since it is a property of the moment rather than of the box. So for
     * such a group a differing vector is exactly what an honest re-runner on a
     * busier machine produces, and calling that REFUTED would manufacture a
     * false accusation against a producer who did nothing wrong and has no
     * evidence to offer in reply except "my box was quieter".
     *
     * REFUTED has to mean "these two disagree about something reproducible".
     * When either side carries this verdict, it does not, so the answer is
     * INDETERMINATE. This costs nothing in detection: a TIMING_SENSITIVE group
     * is barred from carrying a receipt in the first place, and this is the
     * backstop for a receipt produced before that was known. */
    if (claim->verdict == ZCL_DET_CLASS_TIMING_SENSITIVE ||
        fresh->verdict == ZCL_DET_CLASS_TIMING_SENSITIVE) {
        say(why, why_cap,
            "the group's verdict vector is known to move with machine load, "
            "so a difference here is not evidence against the claim");
        return ZCL_DET_INDETERMINATE;
    }

    say(why, why_cap,
        "same commit and toolchain, different verdict vector or verdict");
    return ZCL_DET_REFUTED;
}
