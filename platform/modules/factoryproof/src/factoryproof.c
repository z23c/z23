/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: encode, authenticate, and admit S72 hash-signed factory evidence. */
#include "factoryproof/factoryproof.h"

#include "base/cleanse.h"
#include "codec/cursor.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"

#include <string.h>

static_assert(FPROOF_PK == (int)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE);
static_assert(FPROOF_SK == (int)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE);
static_assert(FPROOF_SIG == (int)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE);
static_assert(FPROOF_HASH == SHA3_256_OUTPUT_SIZE);

static const uint8_t fproof_header[] = { 'Z', '2', '3', 'F', 'P', 1 };
static const uint8_t fproof_domain[] = "Z23/S72/object/v1";
static const uint8_t fproof_context[] = "Z23/S72/sign/v1";

static bool fproof_valid_id(const struct fproof_id *id)
{
    if (!id->len || id->len > FPROOF_ID_MAX)
        return false;
    for (size_t i = 0; i < id->len; ++i) {
        uint8_t c = id->bytes[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

/* Both operands have already passed fproof_valid_id. */
static bool fproof_same_id(const struct fproof_id *a, const struct fproof_id *b)
{
    if (a->len != b->len)
        return false;
    return memcmp(a->bytes, b->bytes, (size_t)a->len) == 0;
}

/* Exactly one cursor is active. Sharing the field traversal keeps both
 * directions in lockstep. Encoding traverses a private object copy. */
struct fproof_transfer {
    struct zcl_codec_reader *r;
    struct zcl_codec_writer *w;
};

static bool fproof_bytes(struct fproof_transfer t, uint8_t *p, size_t n)
{
    if (t.r)
        return zcl_codec_read_bytes(t.r, p, n);
    return zcl_codec_write_bytes(t.w, p, n);
}

static bool fproof_octet(struct fproof_transfer t, uint8_t *p)
{
    if (t.r)
        return zcl_codec_read_u8(t.r, p);
    return zcl_codec_write_u8(t.w, *p);
}

static bool fproof_identifier(struct fproof_transfer t, struct fproof_id *id)
{
    if (t.r)
        return zcl_codec_read_u16_bytes(t.r, id->bytes, sizeof id->bytes,
                                        &id->len) && fproof_valid_id(id);
    return fproof_valid_id(id) &&
           zcl_codec_write_u16_bytes(t.w, id->bytes, id->len);
}

static bool fproof_verdict(struct fproof_transfer t, uint8_t *value)
{
    return fproof_octet(t, value) && *value <= 1;
}

static bool fproof_fields(struct fproof_transfer t, struct fproof_object *o)
{
    switch (o->kind) {
    case FPROOF_CANDIDATE:
        return fproof_bytes(t, o->candidate.base_commit, FPROOF_HASH) &&
               fproof_identifier(t, &o->candidate.author_model);
    case FPROOF_RECEIPT:
        return fproof_identifier(t, &o->receipt.host_os) &&
               fproof_identifier(t, &o->receipt.host_arch) &&
               fproof_identifier(t, &o->receipt.gate_name) &&
               fproof_verdict(t, &o->receipt.verdict) &&
               fproof_bytes(t, o->receipt.output_digest, FPROOF_HASH);
    case FPROOF_AUDIT:
        return fproof_identifier(t, &o->audit.auditor_model) &&
               fproof_bytes(t, o->audit.exact_blob_merkle, FPROOF_HASH) &&
               fproof_verdict(t, &o->audit.verdict);
    default:
        return false;
    }
}

static bool fproof_body(struct fproof_transfer t, struct fproof_object *o)
{
    return fproof_octet(t, &o->kind) && fproof_bytes(t, o->candidate_root, FPROOF_HASH) &&
           fproof_fields(t, o) && fproof_bytes(t, o->pk, FPROOF_PK);
}

static void fproof_digest(const uint8_t *u, size_t n, uint8_t out[FPROOF_HASH])
{
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, fproof_domain, sizeof fproof_domain - 1);
    sha3_256_write(&hash, u, n);
    sha3_256_finalize(&hash, out);
}

static bool fproof_verify_digest(const uint8_t *pk, const uint8_t *d,
                             const uint8_t *sig)
{
    return zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_192S, pk, FPROOF_PK, d, FPROOF_HASH,
                             fproof_context, sizeof fproof_context - 1, sig, FPROOF_SIG)
           == ZCL_SLHDSA_OK;
}

/* Subtract in address order so neither end address can wrap. */
static bool fproof_overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    if (!a || !an || !b || !bn)
        return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}

static bool fproof_sign_alias(const struct fproof_object *o, const uint8_t *sk,
                          uint8_t *out, size_t cap, size_t *written)
{
    return fproof_overlaps(out, cap, o, sizeof *o) ||
           fproof_overlaps(out, cap, sk, FPROOF_SK) ||
           fproof_overlaps(out, cap, written, sizeof *written) ||
           fproof_overlaps(written, sizeof *written, o, sizeof *o) ||
           fproof_overlaps(written, sizeof *written, sk, FPROOF_SK);
}

static bool fproof_encode(struct fproof_object *o, uint8_t *out, size_t cap, size_t *n)
{
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, cap);
    return zcl_codec_write_bytes(&w, fproof_header, sizeof fproof_header) &&
           fproof_body((struct fproof_transfer){ .w = &w }, o) &&
           zcl_codec_writer_finish(&w, n);
}

bool fproof_sign(const struct fproof_object *object, const uint8_t sk[FPROOF_SK],
             uint8_t *out, size_t capacity, size_t *written)
{
    if (!written || fproof_sign_alias(object, sk, out, capacity, written))
        return false;
    *written = 0;
    if (!object || !sk || !out || capacity < FPROOF_SIG)
        return false;

    struct fproof_object copy = *object;
    uint8_t unsigned_part[FPROOF_WIRE_MAX - FPROOF_SIG];
    size_t n = 0;
    bool ok = fproof_encode(&copy, unsigned_part, sizeof unsigned_part, &n);
    if (!ok || n > capacity - FPROOF_SIG) {
        memory_cleanse(unsigned_part, sizeof unsigned_part);
        memory_cleanse(&copy, sizeof copy);
        return false;
    }
    memcpy(out, unsigned_part, n);
    memory_cleanse(unsigned_part, sizeof unsigned_part);
    uint8_t d[FPROOF_HASH];
    fproof_digest(out, n, d);
    ok = zcl_slhdsa_sign_deterministic(
                  ZCL_SLHDSA_SHAKE_192S, sk, FPROOF_SK, d, sizeof d,
                  fproof_context, sizeof fproof_context - 1, out + n, FPROOF_SIG)
              == ZCL_SLHDSA_OK;
    /* Also reject an embedded key that does not match the signing key. */
    ok = ok && fproof_verify_digest(copy.pk, d, out + n);
    memory_cleanse(d, sizeof d);
    memory_cleanse(&copy, sizeof copy);
    if (ok)
        *written = n + FPROOF_SIG;
    else
        memory_cleanse(out, n + FPROOF_SIG);
    return ok;
}

static bool fproof_decode(struct fproof_wire wire, struct fproof_object *o)
{
    if (!wire.data || wire.len < FPROOF_SIG || wire.len > FPROOF_WIRE_MAX)
        return false;
    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, wire.data, wire.len - FPROOF_SIG);
    const uint8_t *prefix = zcl_codec_take(&r, sizeof fproof_header);
    return prefix && memcmp(prefix, fproof_header, sizeof fproof_header) == 0 &&
           fproof_body((struct fproof_transfer){ .r = &r }, o) &&
           zcl_codec_reader_finish(&r);
}

static bool fproof_authentic(struct fproof_wire wire, const struct fproof_object *o)
{
    uint8_t d[FPROOF_HASH];
    size_t n = wire.len - FPROOF_SIG;
    fproof_digest(wire.data, n, d);
    bool ok = fproof_verify_digest(o->pk, d, wire.data + n);
    memory_cleanse(d, sizeof d);
    return ok;
}

enum fproof_result fproof_verify(struct fproof_wire wire, struct fproof_object *out)
{
    struct fproof_object o = {0};
    enum fproof_result result;
    if (!out || fproof_overlaps(out, sizeof *out, wire.data, wire.len) ||
        !fproof_decode(wire, &o))
        result = FPROOF_WIRE;
    else if (!fproof_authentic(wire, &o))
        result = FPROOF_SIGNATURE;
    else {
        *out = o;
        result = FPROOF_OK;
    }
    memory_cleanse(&o, sizeof o);
    return result;
}

static bool fproof_valid_pins(const struct fproof_policy *p)
{
    for (size_t i = 0; i < p->pin_count; ++i) {
        const struct fproof_pin *pin = &p->pins[i];
        if (!pin->roles || (pin->roles & ~7u) ||
            !fproof_valid_id(&pin->model) || !fproof_valid_id(&pin->family))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (memcmp(pin->pk, p->pins[j].pk, FPROOF_PK) == 0)
                return false;
    }
    return true;
}

static bool fproof_valid_policy(const struct fproof_policy *p)
{
    if (!p || !p->pins || !p->pin_count || p->pin_count > FPROOF_MAX_KEYS)
        return false;
    return fproof_valid_id(&p->gate_name) && p->min_runners && p->min_auditors &&
           p->min_platforms && p->min_runners <= p->pin_count &&
           p->min_auditors <= p->pin_count &&
           p->min_platforms <= p->pin_count && fproof_valid_pins(p);
}

static size_t fproof_find_pin(const struct fproof_policy *p, const uint8_t *pk)
{
    for (size_t i = 0; i < p->pin_count; ++i)
        if (memcmp(p->pins[i].pk, pk, FPROOF_PK) == 0)
            return i;
    return p->pin_count;
}

static void fproof_record(enum fproof_result *status, enum fproof_result error)
{
    if (error != FPROOF_OK && (*status == FPROOF_OK || error < *status))
        *status = error;
}

static bool fproof_earlier(struct fproof_wire a, struct fproof_wire b)
{
    if (!b.data)
        return true;
    size_t common = a.len < b.len ? a.len : b.len;
    int cmp = memcmp(a.data, b.data, common);
    return cmp < 0 || (cmp == 0 && a.len < b.len);
}

struct fproof_vote {
    struct fproof_wire receipt;
    struct fproof_id os, arch;
    bool audited;
};

struct fproof_admission {
    const struct fproof_policy *policy;
    size_t author; /* pin_count until a valid authorized author is known. */
    enum fproof_result status;
    struct fproof_vote votes[FPROOF_MAX_KEYS];
};

static void fproof_candidate_check(struct fproof_admission *a,
                               const struct fproof_object *o)
{
    const struct fproof_policy *p = a->policy;
    size_t i = fproof_find_pin(p, o->pk);
    if (i == p->pin_count || !(p->pins[i].roles & FPROOF_AUTHOR)) {
        fproof_record(&a->status, FPROOF_UNAUTHORIZED);
        return;
    }
    a->author = i;
    if (!fproof_same_id(&o->candidate.author_model, &p->pins[i].model) ||
        memcmp(o->candidate.base_commit, p->base_commit, FPROOF_HASH))
        fproof_record(&a->status, FPROOF_BINDING);
}

static void fproof_receipt_check(struct fproof_admission *a, size_t i,
                             const struct fproof_object *o, struct fproof_wire wire)
{
    if (!fproof_same_id(&o->receipt.gate_name, &a->policy->gate_name))
        fproof_record(&a->status, FPROOF_BINDING);
    if (!o->receipt.verdict)
        fproof_record(&a->status, FPROOF_FAIL);

    struct fproof_vote *v = &a->votes[i];
    if (fproof_earlier(wire, v->receipt)) {
        v->receipt = wire;
        v->os = o->receipt.host_os;
        v->arch = o->receipt.host_arch;
    }
}

static void fproof_audit_check(struct fproof_admission *a, size_t i,
                           const struct fproof_object *o)
{
    const struct fproof_policy *p = a->policy;
    if (!fproof_same_id(&o->audit.auditor_model, &p->pins[i].model) ||
        memcmp(o->audit.exact_blob_merkle, p->exact_blob_merkle, FPROOF_HASH))
        fproof_record(&a->status, FPROOF_BINDING);
    if (i == a->author)
        fproof_record(&a->status, FPROOF_SELF_AUDIT);
    if (p->distinct_audit_family && a->author < p->pin_count &&
        fproof_same_id(&p->pins[a->author].family, &p->pins[i].family))
        fproof_record(&a->status, FPROOF_FAMILY);
    if (!o->audit.verdict)
        fproof_record(&a->status, FPROOF_FAIL);
    a->votes[i].audited = true;
}

static void fproof_evidence_check(struct fproof_admission *a,
                              const struct fproof_object *o, struct fproof_wire wire)
{
    const struct fproof_policy *p = a->policy;
    size_t i = fproof_find_pin(p, o->pk);
    unsigned role = o->kind == FPROOF_RECEIPT ? FPROOF_RUNNER : FPROOF_AUDITOR;
    if (i == p->pin_count || !(p->pins[i].roles & role)) {
        fproof_record(&a->status, FPROOF_UNAUTHORIZED);
        return;
    }
    if (o->kind == FPROOF_RECEIPT)
        fproof_receipt_check(a, i, o, wire);
    else
        fproof_audit_check(a, i, o);
}

static void fproof_inspect(struct fproof_admission *a, struct fproof_wire wire,
                       bool candidate)
{
    struct fproof_object o = {0};
    if (!fproof_decode(wire, &o) || ((o.kind == FPROOF_CANDIDATE) != candidate)) {
        fproof_record(&a->status, FPROOF_WIRE);
    } else if (!fproof_authentic(wire, &o)) {
        fproof_record(&a->status, FPROOF_SIGNATURE);
    } else {
        if (memcmp(o.candidate_root, a->policy->candidate_root, FPROOF_HASH))
            fproof_record(&a->status, FPROOF_BINDING);
        if (candidate)
            fproof_candidate_check(a, &o);
        else
            fproof_evidence_check(a, &o, wire);
    }
    memory_cleanse(&o, sizeof o);
}

static bool fproof_first_platform(const struct fproof_vote *votes, size_t i)
{
    for (size_t j = 0; j < i; ++j)
        if (votes[j].receipt.data && fproof_same_id(&votes[i].os, &votes[j].os) &&
            fproof_same_id(&votes[i].arch, &votes[j].arch))
            return false;
    return true;
}

static enum fproof_result fproof_quorum(const struct fproof_admission *a)
{
    size_t runners = 0, auditors = 0, platforms = 0;
    const struct fproof_policy *p = a->policy;
    for (size_t i = 0; i < p->pin_count; ++i) {
        auditors += a->votes[i].audited;
        if (a->votes[i].receipt.data) {
            ++runners;
            platforms += fproof_first_platform(a->votes, i);
        }
    }
    if (platforms < p->min_platforms)
        return FPROOF_PLATFORM;
    if (runners < p->min_runners || auditors < p->min_auditors)
        return FPROOF_QUORUM;
    return FPROOF_OK;
}

enum fproof_result fproof_admit(const struct fproof_policy *p, struct fproof_wire candidate,
                        const struct fproof_wire *evidence, size_t count)
{
    if (!fproof_valid_policy(p))
        return FPROOF_POLICY;
    if (count > FPROOF_MAX_ITEMS)
        return FPROOF_LIMIT;
    if (count && !evidence)
        return FPROOF_WIRE;

    struct fproof_admission a = { .policy = p, .author = p->pin_count };
    fproof_inspect(&a, candidate, true);
    for (size_t i = 0; i < count && a.status != FPROOF_WIRE; ++i)
        fproof_inspect(&a, evidence[i], false);
    if (a.status != FPROOF_OK)
        return a.status;
    return fproof_quorum(&a);
}
