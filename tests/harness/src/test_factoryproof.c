/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exercise canonical S72 envelopes and deterministic admission. */
#include "test/test_core.h"
#include "command/native_dev_land_remote_shared.h"
#include "factoryproof/factoryproof.h"
#include "slhdsa/slhdsa.h"
#include "sha3/sha3.h"
#include "base/cleanse.h"

#include <string.h>

enum { FT_C, FT_R, FT_A, FT_R2, FT_CONFLICT, FT_RFAIL, FT_AFAIL,
       FT_SELF, FT_ROOT, FT_BASE, FT_BLOB, FT_GATE, FT_MODEL, FT_COUNT };
struct ft_signed { uint8_t bytes[FPROOF_WIRE_MAX]; size_t len; };
struct ft_fixture {
    uint8_t sk[4][FPROOF_SK];
    struct fproof_pin pins[4];
    struct fproof_policy policy;
    struct fproof_object objects[FT_COUNT];
    struct ft_signed signed_objects[FT_COUNT];
};

static struct fproof_id ft_id(const char *text)
{
    struct fproof_id id = {0};
    id.len = (uint16_t)strlen(text);
    memcpy(id.bytes, text, id.len);
    return id;
}

static bool ft_random(void *context, uint8_t *out, size_t len)
{
    uint32_t *seed = context;
    for (size_t i = 0; i < len; ++i) {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 17;
        *seed ^= *seed << 5;
        out[i] = (uint8_t)*seed;
    }
    return true;
}

static bool ft_keys_into(uint8_t sk[4][FPROOF_SK], struct fproof_pin pins[4])
{
    for (size_t i = 0; i < 4; ++i) {
        uint32_t seed = (uint32_t)(17 + i * 43);
        if (zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, ft_random, &seed,
                pins[i].pk, FPROOF_PK, sk[i], FPROOF_SK) != ZCL_SLHDSA_OK)
            return false;
        pins[i].model = ft_id(i == 0 ? "author" : "reviewer");
        pins[i].family = ft_id(i == 0 ? "family-a" : "family-b");
    }
    pins[0].roles = FPROOF_AUTHOR | FPROOF_AUDITOR;
    pins[1].roles = FPROOF_RUNNER;
    pins[2].roles = FPROOF_AUDITOR;
    pins[3].roles = FPROOF_RUNNER;
    return true;
}

static bool ft_keys(struct ft_fixture *f)
{
    return ft_keys_into(f->sk, f->pins);
}

static void ft_objects(struct ft_fixture *f)
{
    struct fproof_object *c = &f->objects[FT_C];
    struct fproof_object *r = &f->objects[FT_R];
    struct fproof_object *a = &f->objects[FT_A];
    c->kind = FPROOF_CANDIDATE;
    memset(c->candidate_root, 0x31, FPROOF_HASH);
    memset(c->candidate.base_commit, 0x42, FPROOF_HASH);
    c->candidate.author_model = f->pins[0].model;
    memcpy(c->pk, f->pins[0].pk, FPROOF_PK);
    r->kind = FPROOF_RECEIPT;
    memcpy(r->candidate_root, c->candidate_root, FPROOF_HASH);
    memcpy(r->pk, f->pins[1].pk, FPROOF_PK);
    r->receipt.host_os = ft_id("linux");
    r->receipt.host_arch = ft_id("x86_64");
    r->receipt.gate_name = ft_id("focused");
    r->receipt.verdict = 1;
    memset(r->receipt.output_digest, 0x53, FPROOF_HASH);
    a->kind = FPROOF_AUDIT;
    memcpy(a->candidate_root, c->candidate_root, FPROOF_HASH);
    memcpy(a->pk, f->pins[2].pk, FPROOF_PK);
    a->audit.auditor_model = f->pins[2].model;
    memset(a->audit.exact_blob_merkle, 0x64, FPROOF_HASH);
    a->audit.verdict = 1;
}

static void ft_variants(struct ft_fixture *f)
{
    f->objects[FT_R2] = f->objects[FT_R];
    memcpy(f->objects[FT_R2].pk, f->pins[3].pk, FPROOF_PK);
    f->objects[FT_R2].receipt.host_os = ft_id("darwin");
    f->objects[FT_CONFLICT] = f->objects[FT_R];
    f->objects[FT_CONFLICT].receipt.host_os = ft_id("darwin");
    f->objects[FT_RFAIL] = f->objects[FT_R];
    f->objects[FT_RFAIL].receipt.verdict = 0;
    f->objects[FT_AFAIL] = f->objects[FT_A];
    f->objects[FT_AFAIL].audit.verdict = 0;
    f->objects[FT_SELF] = f->objects[FT_A];
    memcpy(f->objects[FT_SELF].pk, f->pins[0].pk, FPROOF_PK);
    f->objects[FT_SELF].audit.auditor_model = f->pins[0].model;
    f->objects[FT_ROOT] = f->objects[FT_R];
    f->objects[FT_ROOT].candidate_root[0] ^= 1;
    f->objects[FT_BASE] = f->objects[FT_C];
    f->objects[FT_BASE].candidate.base_commit[0] ^= 1;
    f->objects[FT_BLOB] = f->objects[FT_A];
    f->objects[FT_BLOB].audit.exact_blob_merkle[0] ^= 1;
    f->objects[FT_GATE] = f->objects[FT_R];
    f->objects[FT_GATE].receipt.gate_name = ft_id("other");
    f->objects[FT_MODEL] = f->objects[FT_A];
    f->objects[FT_MODEL].audit.auditor_model = ft_id("other");
}

static bool ft_init(struct ft_fixture *f)
{
    memset(f, 0, sizeof *f);
    if (!ft_keys(f)) return false;
    ft_objects(f);
    ft_variants(f);
    memcpy(f->policy.candidate_root, f->objects[FT_C].candidate_root, FPROOF_HASH);
    memcpy(f->policy.base_commit, f->objects[FT_C].candidate.base_commit, FPROOF_HASH);
    memcpy(f->policy.exact_blob_merkle, f->objects[FT_A].audit.exact_blob_merkle,
           FPROOF_HASH);
    f->policy.gate_name = ft_id("focused");
    f->policy.pins = f->pins;
    f->policy.pin_count = 4;
    f->policy.min_runners = 1;
    f->policy.min_auditors = 1;
    f->policy.min_platforms = 1;
    return true;
}

static struct fproof_wire ft_wire(struct ft_fixture *f, unsigned item)
{
    struct ft_signed *s = &f->signed_objects[item];
    return (struct fproof_wire){s->bytes, s->len};
}

static bool ft_sign_all(struct ft_fixture *f)
{
    static const unsigned keys[FT_COUNT] = {0,1,2,3,1,1,2,0,1,0,2,1,2};
    for (unsigned i = 0; i < FT_COUNT; ++i) {
        struct ft_signed *s = &f->signed_objects[i];
        if (!fproof_sign(&f->objects[i], f->sk[keys[i]], s->bytes,
                     sizeof s->bytes, &s->len)) return false;
    }
    return true;
}

static bool ft_pair(struct ft_fixture *f, struct fproof_policy *p, unsigned x, unsigned y,
                    enum fproof_result expected)
{
    struct fproof_wire e[2] = {ft_wire(f, x), ft_wire(f, y)};
    if (fproof_admit(p, ft_wire(f, FT_C), e, 2) != expected) return false;
    struct fproof_wire swap = e[0]; e[0] = e[1]; e[1] = swap;
    return fproof_admit(p, ft_wire(f, FT_C), e, 2) == expected;
}

static bool ft_offer_quorum(struct ft_fixture *f)
{
    struct fproof_policy p = f->policy;
    struct fproof_pin pins[4];
    memcpy(pins, f->pins, sizeof(pins));
    p.pins = pins;
    struct fproof_wire c = ft_wire(f, FT_C);
    struct fproof_wire e[] = {ft_wire(f, FT_R), ft_wire(f, FT_A), ft_wire(f, FT_RFAIL)};
    memset(p.exact_blob_merkle, 0, FPROOF_HASH);
    if (dev_land_offer_verify_fproof_quorum(&p, c, e, 2) != FPROOF_POLICY) return false;
    memcpy(p.exact_blob_merkle, f->policy.exact_blob_merkle, FPROOF_HASH);
    if (dev_land_offer_verify_fproof_quorum(&p, c, e, 2) != FPROOF_OK ||
        dev_land_offer_verify_fproof_quorum(&p, c, e, 3) != FPROOF_FAIL ||
        dev_land_offer_verify_fproof_quorum(&p, ft_wire(f, FT_BASE), e, 2) != FPROOF_BINDING)
        return false;
    e[1] = ft_wire(f, FT_SELF);
    if (dev_land_offer_verify_fproof_quorum(&p, c, e, 2) != FPROOF_SELF_AUDIT) return false;
    e[1] = ft_wire(f, FT_BLOB);
    if (dev_land_offer_verify_fproof_quorum(&p, c, e, 2) != FPROOF_BINDING) return false;
    e[1] = ft_wire(f, FT_A);
    e[0] = ft_wire(f, FT_ROOT);
    if (dev_land_offer_verify_fproof_quorum(&p, c, e, 2) != FPROOF_BINDING) return false;
    e[0] = ft_wire(f, FT_R);
    pins[2].family = pins[0].family;
    if (dev_land_offer_verify_fproof_quorum(&p, c, e, 2) != FPROOF_FAMILY ||
        p.distinct_audit_family) return false;
    pins[2] = f->pins[2];
    pins[1].roles = FPROOF_AUTHOR;
    if (dev_land_offer_verify_fproof_quorum(&p, c, e, 2) != FPROOF_UNAUTHORIZED) return false;
    pins[1] = f->pins[1];
    struct ft_signed forged = f->signed_objects[FT_R];
    forged.bytes[forged.len - 1] ^= 1;
    e[0].data = forged.bytes;
    return dev_land_offer_verify_fproof_quorum(&p, c, e, 2) == FPROOF_SIGNATURE;
}

static bool ft_valid(struct ft_fixture *f)
{
    static const unsigned permutations[6][3] = {
        {FT_R,FT_A,FT_R2}, {FT_R,FT_R2,FT_A}, {FT_A,FT_R,FT_R2},
        {FT_A,FT_R2,FT_R}, {FT_R2,FT_R,FT_A}, {FT_R2,FT_A,FT_R}
    };
    struct fproof_object decoded;
    struct fproof_policy p = f->policy;
    p.distinct_audit_family = true;
    p.min_runners = 2;
    p.min_platforms = 2;
    for (unsigned i = 0; i < FT_COUNT; ++i)
        if (fproof_verify(ft_wire(f, i), &decoded) != FPROOF_OK) return false;
    for (unsigned i = 0; i < 6; ++i) {
        struct fproof_wire e[3];
        for (unsigned j = 0; j < 3; ++j) e[j] = ft_wire(f, permutations[i][j]);
        if (fproof_admit(&p, ft_wire(f, FT_C), e, 3) != FPROOF_OK) return false;
    }
    return ft_pair(f, &f->policy, FT_R, FT_A, FPROOF_OK);
}

static bool ft_conflict(struct ft_fixture *f)
{
    struct fproof_policy p = f->policy;
    struct fproof_wire e[] = {ft_wire(f, FT_R), ft_wire(f, FT_A),
                         ft_wire(f, FT_R2), ft_wire(f, FT_CONFLICT)};
    p.min_runners = 2;
    p.min_platforms = 2;
    /* The length prefix makes linux sort before darwin; the selected
     * first-runner platform therefore differs from runner two. */
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 4) != FPROOF_OK) return false;
    struct fproof_wire swap = e[0]; e[0] = e[3]; e[3] = swap;
    return fproof_admit(&p, ft_wire(f, FT_C), e, 4) == FPROOF_OK;
}

static bool ft_duplicates(struct ft_fixture *f)
{
    struct fproof_policy p = f->policy;
    struct fproof_wire e[] = {ft_wire(f, FT_R), ft_wire(f, FT_A), ft_wire(f, FT_R)};
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 3) != FPROOF_OK) return false;
    p.min_runners = 2;
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 3) != FPROOF_QUORUM) return false;
    e[2] = ft_wire(f, FT_R2);
    p.min_platforms = 2;
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 3) != FPROOF_OK) return false;
    e[2] = ft_wire(f, FT_CONFLICT);
    p.min_runners = 1;
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 3) != FPROOF_PLATFORM) return false;
    struct fproof_wire swap = e[0]; e[0] = e[2]; e[2] = swap;
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 3) != FPROOF_PLATFORM) return false;
    return ft_conflict(f);
}

static bool ft_verify_unchanged(struct fproof_wire wire, enum fproof_result expected)
{
    struct fproof_object out, before;
    memset(&out, 0xa5, sizeof out);
    memcpy(&before, &out, sizeof out);
    return fproof_verify(wire, &out) == expected &&
           memcmp(&out, &before, sizeof out) == 0;
}

static bool ft_bad_byte(struct ft_fixture *f, size_t offset, uint8_t value, enum fproof_result expected)
{
    struct ft_signed copy = f->signed_objects[FT_R];
    copy.bytes[offset] = value;
    return ft_verify_unchanged((struct fproof_wire){copy.bytes, copy.len}, expected);
}

static bool ft_wire_errors(struct ft_fixture *f)
{
    struct fproof_wire r = ft_wire(f, FT_R);
    if (!ft_verify_unchanged((struct fproof_wire){r.data, r.len-1}, FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 0, 'X', FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 5, 2, FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 6, 0, FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 6, 4, FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 39, 0, FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 39, 65, FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 41, 'L', FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 41, '/', FPROOF_WIRE)) return false;
    if (!ft_bad_byte(f, 41, 0x80, FPROOF_WIRE)) return false;
    return ft_bad_byte(f, r.len-FPROOF_SIG-FPROOF_PK-FPROOF_HASH-1, 2, FPROOF_WIRE);
}

static bool ft_tampering(struct ft_fixture *f)
{
    struct fproof_wire r = ft_wire(f, FT_R);
    if (!ft_bad_byte(f, 7, (uint8_t)(r.data[7]^1), FPROOF_SIGNATURE)) return false;
    if (!ft_bad_byte(f, r.len-1, (uint8_t)(r.data[r.len-1]^1), FPROOF_SIGNATURE)) return false;
    struct ft_signed copy = f->signed_objects[FT_R];
    copy.bytes[copy.len++] = 0;
    return ft_verify_unchanged((struct fproof_wire){copy.bytes,copy.len}, FPROOF_WIRE);
}

static bool ft_fail_duplicates(struct ft_fixture *f, unsigned item)
{
    struct fproof_wire e[] = {ft_wire(f, FT_R), ft_wire(f, FT_A), ft_wire(f, item)};
    if (fproof_admit(&f->policy, ft_wire(f, FT_C), e, 3) != FPROOF_FAIL) return false;
    struct fproof_wire swap = e[0]; e[0] = e[2]; e[2] = swap;
    return fproof_admit(&f->policy, ft_wire(f, FT_C), e, 3) == FPROOF_FAIL;
}

static bool ft_bindings(struct ft_fixture *f)
{
    if (!ft_pair(f, &f->policy, FT_ROOT, FT_A, FPROOF_BINDING)) return false;
    if (!ft_pair(f, &f->policy, FT_R, FT_BLOB, FPROOF_BINDING)) return false;
    if (!ft_pair(f, &f->policy, FT_GATE, FT_A, FPROOF_BINDING)) return false;
    if (!ft_pair(f, &f->policy, FT_R, FT_MODEL, FPROOF_BINDING)) return false;
    struct fproof_wire e[] = {ft_wire(f, FT_R), ft_wire(f, FT_A)};
    return fproof_admit(&f->policy, ft_wire(f, FT_BASE), e, 2) == FPROOF_BINDING;
}

static bool ft_self_family(struct ft_fixture *f)
{
    if (!ft_pair(f, &f->policy, FT_R, FT_SELF, FPROOF_SELF_AUDIT)) return false;
    struct fproof_policy p = f->policy;
    struct fproof_pin pins[4];
    memcpy(pins, f->pins, sizeof pins);
    pins[2].family = pins[0].family;
    p.pins = pins;
    p.distinct_audit_family = true;
    if (!ft_pair(f, &p, FT_R, FT_A, FPROOF_FAMILY)) return false;
    p.distinct_audit_family = false;
    return ft_pair(f, &p, FT_R, FT_A, FPROOF_OK);
}

static bool ft_policy_roles(struct ft_fixture *f)
{
    struct fproof_policy p = f->policy;
    struct fproof_pin pins[4];
    memcpy(pins, f->pins, sizeof pins);
    p.pins = pins;
    pins[1].roles = FPROOF_AUDITOR;
    if (!ft_pair(f, &p, FT_R, FT_A, FPROOF_UNAUTHORIZED)) return false;
    memcpy(pins, f->pins, sizeof pins);
    p.pin_count = 2;
    if (!ft_pair(f, &p, FT_R, FT_A, FPROOF_UNAUTHORIZED)) return false;
    p.pin_count = 4;
    p.min_runners = 0;
    if (!ft_pair(f, &p, FT_R, FT_A, FPROOF_POLICY)) return false;
    p = f->policy;
    p.pin_count = FPROOF_MAX_KEYS + 1;
    if (!ft_pair(f, &p, FT_R, FT_A, FPROOF_POLICY)) return false;
    p = f->policy;
    p.pins = pins;
    pins[1] = pins[0];
    return ft_pair(f, &p, FT_R, FT_A, FPROOF_POLICY);
}

static bool ft_priority(struct ft_fixture *f)
{
    struct fproof_policy p = f->policy;
    struct fproof_wire e[] = {ft_wire(f, FT_RFAIL), {NULL, 1}};
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 2) != FPROOF_WIRE) return false;
    struct fproof_wire swap = e[0]; e[0] = e[1]; e[1] = swap;
    if (fproof_admit(&p, ft_wire(f, FT_C), e, 2) != FPROOF_WIRE) return false;
    p.min_runners = 0;
    if (fproof_admit(&p, ft_wire(f, FT_C), e, FPROOF_MAX_ITEMS+1) != FPROOF_POLICY) return false;
    p = f->policy;
    if (fproof_admit(&p, ft_wire(f, FT_C), NULL, FPROOF_MAX_ITEMS+1) != FPROOF_LIMIT) return false;
    if (!ft_pair(f, &p, FT_ROOT, FT_AFAIL, FPROOF_BINDING)) return false;
    return ft_pair(f, &p, FT_RFAIL, FT_SELF, FPROOF_SELF_AUDIT);
}

static bool ft_priority_extra(struct ft_fixture *f)
{
    struct fproof_policy p = f->policy;
    struct fproof_pin pins[4];
    memcpy(pins, f->pins, sizeof pins);
    p.pins = pins;
    pins[2].roles = FPROOF_RUNNER;
    p.min_runners = 2;
    if (!ft_pair(f, &p, FT_RFAIL, FT_R, FPROOF_FAIL)) return false;
    if (!ft_pair(f, &p, FT_RFAIL, FT_A, FPROOF_UNAUTHORIZED)) return false;
    pins[2].roles = 0x80;
    if (!ft_pair(f, &p, FT_R, FT_A, FPROOF_POLICY)) return false;
    struct fproof_wire e[] = {ft_wire(f, FT_SELF), {NULL, 1}};
    if (fproof_admit(&f->policy, ft_wire(f, FT_C), e, 2) != FPROOF_WIRE) return false;
    struct fproof_wire swap = e[0]; e[0] = e[1]; e[1] = swap;
    return fproof_admit(&f->policy, ft_wire(f, FT_C), e, 2) == FPROOF_WIRE;
}

static bool ft_zero(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; ++i) if (bytes[i] != 0) return false;
    return true;
}

static bool ft_sign_failures(struct ft_fixture *f)
{
    uint8_t out[FPROOF_WIRE_MAX];
    size_t written = 91;
    memset(out, 0xa5, sizeof out);
    if (fproof_sign(&f->objects[FT_C], f->sk[1], out, sizeof out, &written)) return false;
    if (written != 0) return false;
    if (!ft_zero(out, f->signed_objects[FT_C].len)) return false;
    written = 91;
    if (fproof_sign(&f->objects[FT_C], f->sk[0], out, 1, &written)) return false;
    if (written != 0) return false;
    struct fproof_object bad = f->objects[FT_C];
    bad.candidate.author_model = ft_id("UPPER");
    written = 91;
    if (fproof_sign(&bad, f->sk[0], out, sizeof out, &written)) return false;
    return written == 0;
}

static bool ft_overlap(struct ft_fixture *f)
{
    union { struct fproof_object object; uint8_t bytes[FPROOF_WIRE_MAX]; } u, before;
    size_t written = 91;
    memset(&u, 0xa5, sizeof u);
    u.object = f->objects[FT_C];
    memcpy(&before, &u, sizeof u);
    if (fproof_sign(&u.object, f->sk[0], u.bytes, sizeof u.bytes, &written)) return false;
    if (written != 91 || memcmp(&u, &before, sizeof u) != 0) return false;
    struct fproof_object decoded;
    struct fproof_wire c = ft_wire(f, FT_C);
    memcpy(&decoded, &f->objects[FT_C], sizeof decoded);
    return fproof_verify(c, &decoded) == FPROOF_OK;
}

static bool ft_overlap_extra(struct ft_fixture *f)
{
    union { size_t written; uint8_t bytes[FPROOF_WIRE_MAX]; } out, before;
    memset(&out, 0xa5, sizeof out);
    memcpy(&before, &out, sizeof out);
    if (fproof_sign(&f->objects[FT_C], f->sk[0], out.bytes, sizeof out.bytes,
                &out.written)) return false;
    if (memcmp(&out, &before, sizeof out) != 0) return false;
    memcpy(out.bytes, f->sk[0], FPROOF_SK);
    memcpy(&before, &out, sizeof out);
    size_t written = 91;
    if (fproof_sign(&f->objects[FT_C], out.bytes, out.bytes + 1,
                sizeof out.bytes - 1, &written)) return false;
    if (written != 91 || memcmp(&out, &before, sizeof out) != 0) return false;
    union { struct fproof_object object; uint8_t bytes[FPROOF_WIRE_MAX]; } wire, saved;
    memset(&wire, 0xa5, sizeof wire);
    memcpy(wire.bytes + 1, f->signed_objects[FT_C].bytes, f->signed_objects[FT_C].len);
    memcpy(&saved, &wire, sizeof wire);
    struct fproof_wire input = {wire.bytes + 1, f->signed_objects[FT_C].len};
    if (fproof_verify(input, &wire.object) != FPROOF_WIRE) return false;
    return memcmp(&wire, &saved, sizeof wire) == 0;
}

static bool ft_decoded_tail(struct ft_fixture *f)
{
    struct fproof_object out;
    memset(&out, 0xa5, sizeof out);
    if (fproof_verify(ft_wire(f, FT_C), &out) != FPROOF_OK) return false;
    const struct fproof_id *id = &out.candidate.author_model;
    return ft_zero(id->bytes + id->len, FPROOF_ID_MAX - id->len);
}

static bool ft_shape(struct ft_fixture *f)
{
    struct fproof_wire e[] = {ft_wire(f, FT_R), ft_wire(f, FT_A)};
    if (fproof_admit(&f->policy, ft_wire(f, FT_R), e, 2) != FPROOF_WIRE) return false;
    if (!ft_pair(f, &f->policy, FT_C, FT_A, FPROOF_WIRE)) return false;
    if (fproof_admit(&f->policy, ft_wire(f, FT_C), NULL, 1) != FPROOF_WIRE) return false;
    if (!ft_verify_unchanged((struct fproof_wire){NULL, 0}, FPROOF_WIRE)) return false;
    return fproof_admit(&f->policy, ft_wire(f, FT_C), NULL, 0) == FPROOF_PLATFORM;
}

static bool ft_extra(struct ft_fixture *f)
{
    return ft_priority_extra(f) && ft_overlap_extra(f) && ft_decoded_tail(f) &&
           ft_sign_failures(f) && ft_overlap(f) && ft_shape(f);
}

static bool ft_candidate_priority(struct ft_fixture *f)
{
    struct ft_signed bad = f->signed_objects[FT_R];
    bad.bytes[bad.len - 1] ^= 1;
    struct fproof_wire e[] = {{bad.bytes, bad.len}, ft_wire(f, FT_A)};
    for (unsigned i = 0; i < 2; ++i) {
        if (fproof_admit(&f->policy, ft_wire(f, FT_BASE), e, 2) != FPROOF_SIGNATURE)
            return false;
        struct fproof_wire swap = e[0]; e[0] = e[1]; e[1] = swap;
    }
    bad = f->signed_objects[FT_C];
    bad.bytes[bad.len - 1] ^= 1;
    e[0] = (struct fproof_wire){NULL, 1};
    if (fproof_admit(&f->policy, (struct fproof_wire){bad.bytes, bad.len}, e, 2) != FPROOF_WIRE)
        return false;
    struct fproof_wire swap = e[0]; e[0] = e[1]; e[1] = swap;
    if (fproof_admit(&f->policy, (struct fproof_wire){bad.bytes, bad.len}, e, 2) != FPROOF_WIRE)
        return false;
    struct fproof_policy p = f->policy;
    struct fproof_pin pins[4];
    memcpy(pins, f->pins, sizeof pins);
    p.pins = pins;
    pins[0].roles = FPROOF_AUDITOR;
    if (!ft_pair(f, &p, FT_R, FT_SELF, FPROOF_UNAUTHORIZED)) return false;
    pins[2].family = pins[0].family;
    p.distinct_audit_family = true;
    return ft_pair(f, &p, FT_R, FT_A, FPROOF_UNAUTHORIZED);
}

static bool ft_independent_envelope(struct ft_fixture *f)
{
    static const uint8_t domains[2][18] = {"Z23/S72/object/v1", "Z23/S72/object/v2"};
    static const uint8_t contexts[2][16] = {"Z23/S72/sign/v1", "Z23/S72/sign/v2"};
    struct ft_signed wire = { .bytes = {'Z', '2', '3', 'F', 'P', 1, 1} };
    memset(wire.bytes + 7, 0x31, 32);
    memset(wire.bytes + 39, 0x42, 32);
    wire.bytes[71] = 6;
    wire.bytes[72] = 0;
    memcpy(wire.bytes + 73, "author", 6);
    memcpy(wire.bytes + 79, f->pins[0].pk, FPROOF_PK);
    const size_t body_len = 79 + FPROOF_PK;
    wire.len = body_len + FPROOF_SIG;
    bool ok = true;
    for (unsigned i = 0; i < 3; ++i) {
        struct sha3_256_ctx hash;
        uint8_t digest[FPROOF_HASH];
        sha3_256_init(&hash);
        sha3_256_write(&hash, domains[i == 1], sizeof domains[0] - 1);
        sha3_256_write(&hash, wire.bytes, body_len);
        sha3_256_finalize(&hash, digest);
        int result = zcl_slhdsa_sign_deterministic(ZCL_SLHDSA_SHAKE_192S,
            f->sk[0], FPROOF_SK, digest, sizeof digest,
            contexts[i == 2], sizeof contexts[0] - 1, wire.bytes + body_len, FPROOF_SIG);
        memory_cleanse(digest, sizeof digest);
        memory_cleanse(&hash, sizeof hash);
        if (result != ZCL_SLHDSA_OK) return false;
        struct fproof_object out;
        enum fproof_result expected = i == 0 ? FPROOF_OK : FPROOF_SIGNATURE;
        if (fproof_verify((struct fproof_wire){wire.bytes, wire.len}, &out) != expected)
            return false;
        if (i == 0)
            ok = out.kind == FPROOF_CANDIDATE &&
                 memcmp(out.candidate_root, f->objects[FT_C].candidate_root, FPROOF_HASH) == 0 &&
                 memcmp(out.candidate.base_commit, f->objects[FT_C].candidate.base_commit, FPROOF_HASH) == 0 &&
                 out.candidate.author_model.len == 6 &&
                 memcmp(out.candidate.author_model.bytes, "author", 6) == 0 &&
                 memcmp(out.pk, f->pins[0].pk, FPROOF_PK) == 0;
    }
    return ok;
}

/* A diamond in logical ID order; permutation maps storage slots to IDs. */
static void ft_dag(struct factory_dag *dag, const uint8_t permutation[4])
{
    static const uint8_t kinds[] = {
        FACTORY_DAG_FETCH, FACTORY_DAG_COMPILE, FACTORY_DAG_TEST, FACTORY_DAG_ATTEST
    };
    uint8_t indices[4];
    memset(dag, 0, sizeof *dag);
    dag->count = 4;
    for (unsigned i = 0; i < 4; ++i) indices[permutation[i]] = (uint8_t)i;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned logical = permutation[i];
        struct factory_dag_node *n = &dag->nodes[i];
        n->id = ft_id("a");
        n->id.bytes[0] += (uint8_t)logical;
        n->kind = kinds[logical];
        memset(n->input_root, 0x10 + (int)logical, 32);
        memset(n->recipe_hash, 0x20 + (int)logical, 32);
        memset(n->output_root, 0x30 + (int)logical, 32);
        if (logical) {
            n->dep_count = 1;
            n->deps[0] = indices[0];
        }
        if (logical == 3) {
            n->dep_count = 2;
            n->deps[0] = indices[2];
            n->deps[1] = indices[1];
        }
    }
}

static bool ft_dag_same_order(const struct factory_dag *dag, const uint8_t root[32])
{
    uint8_t other[32], order[64];
    if (!factory_dag_order(dag, order)) return false;
    for (unsigned i = 0; i < 4; ++i)
        if (dag->nodes[order[i]].id.bytes[0] != 'a' + i) return false;
    return factory_dag_root(dag, other) && !memcmp(root, other, 32);
}

static bool ft_dag_permutations(void)
{
    struct factory_dag dag;
    uint8_t root[32];
    const uint8_t identity[] = {0, 1, 2, 3};
    ft_dag(&dag, identity);
    if (!factory_dag_root(&dag, root)) return false;
    unsigned count = 0;
    /* Enumerate all 24 bijections, including a sink inserted first. */
    for (uint8_t a = 0; a < 4; ++a)
        for (uint8_t b = 0; b < 4; ++b)
            for (uint8_t c = 0; c < 4; ++c) {
                if (a == b || a == c || b == c) continue;
                uint8_t p[] = {a, b, c, (uint8_t)(6 - a - b - c)};
                ft_dag(&dag, p);
                if (!ft_dag_same_order(&dag, root)) return false;
                ++count;
            }
    return count == 24;
}

static bool ft_dag_refused(const struct factory_dag *dag)
{
    uint8_t root[32], order[64], before[64];
    memset(before, 0xa5, sizeof before);
    memcpy(root, before, sizeof root);
    memcpy(order, before, sizeof order);
    if (factory_dag_order(dag, order)) return false;
    if (factory_dag_root(dag, root)) return false;
    return !memcmp(root, before, sizeof root) && !memcmp(order, before, sizeof order);
}

static bool ft_dag_cycles(void)
{
    struct factory_dag dag;
    const uint8_t p[] = {0, 1, 2, 3};
    ft_dag(&dag, p);
    dag.nodes[0].dep_count = 1;
    dag.nodes[0].deps[0] = 0;
    if (!ft_dag_refused(&dag)) return false;
    dag.nodes[0].deps[0] = 1; /* a <-> b */
    if (!ft_dag_refused(&dag)) return false;
    dag.nodes[0].deps[0] = 3; /* a -> b -> d -> a */
    return ft_dag_refused(&dag);
}

static bool ft_dag_invalid(void)
{
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag;
    ft_dag(&dag, p);
    dag.nodes[1].id = dag.nodes[0].id;
    if (!ft_dag_refused(&dag)) return false;
    ft_dag(&dag, p);
    dag.nodes[1].deps[0] = 4;
    if (!ft_dag_refused(&dag)) return false;
    ft_dag(&dag, p);
    dag.nodes[3].deps[1] = dag.nodes[3].deps[0];
    if (!ft_dag_refused(&dag)) return false;
    ft_dag(&dag, p);
    dag.nodes[3].dep_count = 65;
    if (!ft_dag_refused(&dag)) return false;
    ft_dag(&dag, p);
    dag.nodes[0].id = ft_id("UPPER");
    if (!ft_dag_refused(&dag)) return false;
    dag.nodes[0].id.len = 65;
    if (!ft_dag_refused(&dag)) return false;
    dag.count = 65;
    return ft_dag_refused(&dag);
}

static bool ft_dag_invalid_hashes(void)
{
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag;
    ft_dag(&dag, p);
    memset(dag.nodes[1].input_root, 0, 32);
    if (!ft_dag_refused(&dag)) return false;
    ft_dag(&dag, p);
    memset(dag.nodes[2].recipe_hash, 0, 32);
    if (!ft_dag_refused(&dag)) return false;
    ft_dag(&dag, p);
    memset(dag.nodes[3].output_root, 0, 32);
    if (!ft_dag_refused(&dag)) return false;
    ft_dag(&dag, p);
    dag.nodes[0].kind = 0;
    if (!ft_dag_refused(&dag)) return false;
    dag.nodes[0].kind = FACTORY_DAG_ATTEST + 1;
    return ft_dag_refused(&dag);
}

static bool ft_dag_disconnected(void)
{
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag;
    ft_dag(&dag, p);
    dag.nodes[3].dep_count = 1;
    dag.nodes[3].deps[0] = 1;
    dag.nodes[2].dep_count = 0; /* c is isolated. */
    if (!ft_dag_refused(&dag)) return false;
    dag.count = 0;
    if (!ft_dag_refused(&dag)) return false;
    return ft_dag_refused(NULL);
}

static bool ft_dag_mutations(void)
{
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag;
    uint8_t root[32], changed[32];
    ft_dag(&dag, p);
    if (!factory_dag_root(&dag, root)) return false;
    for (unsigned i = 0; i < 6; ++i) {
        ft_dag(&dag, p);
        switch (i) {
        case 0: dag.nodes[1].input_root[31] ^= 1; break;
        case 1: dag.nodes[2].recipe_hash[31] ^= 1; break;
        case 2: dag.nodes[3].output_root[31] ^= 1; break;
        case 3: dag.nodes[3].deps[1] = 0; break;
        case 4: dag.nodes[2].kind = FACTORY_DAG_LINK; break;
        default: dag.nodes[3].id = ft_id("e"); break;
        }
        if (!factory_dag_root(&dag, changed)) return false;
        if (!memcmp(root, changed, 32)) return false;
    }
    ft_dag(&dag, p);
    dag.nodes[3].deps[0] = 1;
    dag.nodes[3].deps[1] = 2;
    if (!factory_dag_root(&dag, changed)) return false;
    return memcmp(root, changed, 32) == 0;
}

static bool ft_dag_bounds(void)
{
    struct factory_dag dag = {.count = 64};
    uint8_t order[64], root[32];
    for (unsigned i = 0; i < 64; ++i) {
        struct factory_dag_node *n = &dag.nodes[i];
        n->id = ft_id("step-00");
        n->id.bytes[5] = (uint8_t)('0' + i / 10);
        n->id.bytes[6] = (uint8_t)('0' + i % 10);
        n->kind = FACTORY_DAG_COMPILE;
        memset(n->input_root, 1, 32);
        memset(n->recipe_hash, 2, 32);
        memset(n->output_root, 3, 32);
        n->dep_count = i;
        for (unsigned j = 0; j < i; ++j) n->deps[j] = (uint8_t)j;
    }
    if (!factory_dag_order(&dag, order)) return false;
    if (!factory_dag_root(&dag, root)) return false;
    for (unsigned i = 0; i < 64; ++i) if (order[i] != i) return false;
    for (unsigned i = 1; i < 64; ++i) {
        dag.nodes[i].dep_count = 1;
        dag.nodes[i].deps[0] = (uint8_t)(i - 1);
    }
    if (!factory_dag_order(&dag, order)) return false;
    dag.nodes[0].dep_count = 1;
    dag.nodes[0].deps[0] = 63;
    if (!ft_dag_refused(&dag)) return false;
    dag.count = 1;
    dag.nodes[0].dep_count = 0;
    return factory_dag_root(&dag, root);
}

static bool ft_dag_known_root(void)
{
    /* Independently framed bytes hashed with OpenSSL SHA3-256. */
    static const uint8_t expected[32] = {
        0xf1,0xd6,0x92,0x9d,0x72,0x8e,0x58,0x2f,0xe3,0x68,0x40,0xfc,0x96,0x48,0x0d,0xb7,
        0xdb,0x74,0xd4,0x6a,0xe8,0x90,0x19,0xa0,0x70,0x3c,0x77,0xf8,0x1e,0xbd,0x18,0xc5
    };
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag;
    uint8_t root[32];
    ft_dag(&dag, p);
    return factory_dag_root(&dag, root) && !memcmp(root, expected, sizeof root);
}

static bool ft_dag_aliases(void)
{
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag, before;
    ft_dag(&dag, p);
    memcpy(&before, &dag, sizeof before);
    if (factory_dag_order(&dag, dag.nodes[0].deps)) return false;
    if (factory_dag_root(&dag, dag.nodes[0].input_root)) return false;
    if (factory_dag_order(&dag, NULL)) return false;
    if (factory_dag_root(&dag, NULL)) return false;
    return memcmp(&dag, &before, sizeof dag) == 0;
}

static bool ft_dag_lexical(void)
{
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag;
    uint8_t order[64];
    ft_dag(&dag, p);
    dag.nodes[1].id = ft_id("aa");
    dag.nodes[2].id = ft_id("a");
    dag.nodes[0].id = ft_id("z");
    if (!factory_dag_order(&dag, order)) return false;
    return order[0] == 0 && order[1] == 2 && order[2] == 1 && order[3] == 3;
}

static bool ft_dag_proof_tampering(struct ft_fixture *f, struct factory_dag *dag,
                                  const uint8_t sig[FPROOF_SIG])
{
    struct fproof_id target = ft_id("x86_64-linux-gnu");
    uint8_t final[32];
    memcpy(final, dag->nodes[3].output_root, 32);
    if (factory_dag_verify(dag, &target, 3, final, f->pins[0].pk, sig, FPROOF_SIG)) return false;
    target = ft_id("aarch64-apple-darwin");
    if (factory_dag_verify(dag, &target, 4, final, f->pins[0].pk, sig, FPROOF_SIG)) return false;
    target = ft_id("x86_64-linux-gnu");
    final[0] ^= 1;
    if (factory_dag_verify(dag, &target, 4, final, f->pins[0].pk, sig, FPROOF_SIG)) return false;
    final[0] ^= 1;
    dag->nodes[1].recipe_hash[0] ^= 1;
    if (factory_dag_verify(dag, &target, 4, final, f->pins[0].pk, sig, FPROOF_SIG)) return false;
    dag->nodes[1].recipe_hash[0] ^= 1;
    return !factory_dag_verify(dag, &target, 4, final, f->pins[1].pk, sig, FPROOF_SIG);
}

static bool ft_dag_proof_failures(struct ft_fixture *f, const struct factory_dag *dag)
{
    struct fproof_id target = ft_id("x86_64-linux-gnu");
    uint8_t sig[FPROOF_SIG];
    size_t n = 91;
    const uint8_t *final = dag->nodes[3].output_root;
    if (factory_dag_seal(dag, &target, 3, final, f->sk[0], f->pins[0].pk,
                         sig, sizeof sig, &n)) return false;
    if (n != 0) return false;
    if (factory_dag_seal(dag, &target, 4, final, f->sk[0], f->pins[0].pk,
                         sig, 1, &n)) return false;
    if (factory_dag_seal(dag, &target, 4, final, f->sk[0], f->pins[1].pk,
                         sig, sizeof sig, &n)) return false;
    if (n != 0 || !ft_zero(sig, sizeof sig)) return false;
    target.len = 0;
    return !factory_dag_seal(dag, &target, 4, final, f->sk[0], f->pins[0].pk,
                             sig, sizeof sig, &n);
}

static bool ft_dag_proof(struct ft_fixture *f)
{
    const uint8_t p[] = {0, 1, 2, 3}, reversed[] = {3, 2, 1, 0};
    struct factory_dag dag, permuted;
    struct fproof_id target = ft_id("x86_64-linux-gnu");
    uint8_t sig[FPROOF_SIG];
    size_t n = 0;
    ft_dag(&dag, p);
    ft_dag(&permuted, reversed);
    const uint8_t *final = dag.nodes[3].output_root;
    if (!factory_dag_seal(&dag, &target, 4, final, f->sk[0], f->pins[0].pk,
                          sig, sizeof sig, &n)) return false;
    if (n != sizeof sig) return false;
    if (!factory_dag_verify(&dag, &target, 4, final, f->pins[0].pk, sig, n)) return false;
    if (!factory_dag_verify(&permuted, &target, 4, final, f->pins[0].pk, sig, n)) return false;
    if (!ft_dag_proof_tampering(f, &dag, sig)) return false;
    sig[n - 1] ^= 1;
    if (factory_dag_verify(&dag, &target, 4, final, f->pins[0].pk, sig, n)) return false;
    return ft_dag_proof_failures(f, &dag);
}

static bool ft_dag_seal_aliases(struct ft_fixture *f)
{
    const uint8_t p[] = {0, 1, 2, 3};
    union { size_t written; uint8_t sig[FPROOF_SIG]; } out, saved;
    struct factory_dag dag, before;
    struct fproof_id target = ft_id("x86_64-linux-gnu");
    size_t written = 91;
    ft_dag(&dag, p);
    memcpy(&before, &dag, sizeof dag);
    const uint8_t *final = dag.nodes[3].output_root;
    if (factory_dag_seal(&dag, &target, 4, final, f->sk[0], f->pins[0].pk,
                         (uint8_t *)&dag, sizeof dag, &written)) return false;
    if (written != 91 || memcmp(&dag, &before, sizeof dag)) return false;
    memset(&out, 0xa5, sizeof out);
    memcpy(&saved, &out, sizeof out);
    if (factory_dag_seal(&dag, &target, 4, final, f->sk[0], f->pins[0].pk,
                         out.sig, sizeof out.sig, &out.written)) return false;
    if (memcmp(&out, &saved, sizeof out)) return false;
    if (factory_dag_seal(&dag, &target, 4, final, f->sk[0], f->pins[0].pk,
                         out.sig, sizeof out.sig, &dag.count)) return false;
    return !memcmp(&out, &saved, sizeof out) && !memcmp(&dag, &before, sizeof dag);
}

static bool ft_dag_multisink(struct ft_fixture *f)
{
    const uint8_t p[] = {0, 1, 2, 3};
    struct factory_dag dag;
    struct fproof_id target = ft_id("x86_64-w64-mingw32");
    uint8_t sig[FPROOF_SIG], root[32];
    size_t written = 91;
    ft_dag(&dag, p);
    dag.count = 3; /* a -> b, a -> c: connected, two sinks. */
    if (!factory_dag_root(&dag, root)) return false;
    memset(sig, 0xa5, sizeof sig);
    if (factory_dag_seal(&dag, &target, 3, dag.nodes[2].output_root,
                         f->sk[0], f->pins[0].pk, sig, sizeof sig, &written)) return false;
    if (written != 0 || sig[0] != 0xa5) return false;
    return !factory_dag_verify(&dag, &target, 3, dag.nodes[2].output_root,
                               f->pins[0].pk, sig, sizeof sig);
}

static bool ft_dag_proof_checks(struct ft_fixture *f)
{
    return ft_dag_proof(f) && ft_dag_seal_aliases(f) && ft_dag_multisink(f);
}

static bool ft_dag_checks(struct ft_fixture *f)
{
    return ft_dag_permutations() && ft_dag_cycles() && ft_dag_invalid() &&
           ft_dag_invalid_hashes() && ft_dag_disconnected() && ft_dag_mutations() &&
           ft_dag_bounds() && ft_dag_known_root() && ft_dag_aliases() &&
           ft_dag_lexical() && ft_dag_proof_checks(f);
}

enum { FTB_PKG0, FTB_PKG1, FTB_PKG2, FTB_DIFFBASE, FTB_PKG1_NEWBLOB, FTB_COUNT };

struct ft_batch_pkg {
    struct fproof_batch_entry entry;
    struct ft_signed cand, rcpt, audit;
    struct fproof_wire ev[2];
};

struct ft_batch_fixture {
    uint8_t sk[4][FPROOF_SK];
    struct fproof_pin pins[4];
    struct fproof_batch_policy policy;
    struct ft_batch_pkg pkgs[FTB_COUNT];
};

static bool ft_sign_pkg(struct ft_batch_fixture *bf, struct ft_batch_pkg *pkg,
                        uint8_t root_b, uint8_t base_b, uint8_t blob_b)
{
    struct fproof_object c = { .kind = FPROOF_CANDIDATE };
    struct fproof_object r = { .kind = FPROOF_RECEIPT };
    struct fproof_object a = { .kind = FPROOF_AUDIT };
    memset(c.candidate_root, root_b, FPROOF_HASH);
    memset(c.candidate.base_commit, base_b, FPROOF_HASH);
    c.candidate.author_model = bf->pins[0].model;
    memcpy(c.pk, bf->pins[0].pk, FPROOF_PK);
    memcpy(r.candidate_root, c.candidate_root, FPROOF_HASH);
    memcpy(r.pk, bf->pins[1].pk, FPROOF_PK);
    r.receipt.host_os = ft_id("linux");
    r.receipt.host_arch = ft_id("x86_64");
    r.receipt.gate_name = bf->policy.gate_name;
    r.receipt.verdict = 1;
    memset(r.receipt.output_digest, 0x53, FPROOF_HASH);
    memcpy(a.candidate_root, c.candidate_root, FPROOF_HASH);
    memcpy(a.pk, bf->pins[2].pk, FPROOF_PK);
    a.audit.auditor_model = bf->pins[2].model;
    memset(a.audit.exact_blob_merkle, blob_b, FPROOF_HASH);
    a.audit.verdict = 1;
    memcpy(pkg->entry.candidate_root, c.candidate_root, FPROOF_HASH);
    memcpy(pkg->entry.base_commit, c.candidate.base_commit, FPROOF_HASH);
    memcpy(pkg->entry.exact_blob_merkle, a.audit.exact_blob_merkle, FPROOF_HASH);
    if (!fproof_sign(&c, bf->sk[0], pkg->cand.bytes, sizeof pkg->cand.bytes, &pkg->cand.len))
        return false;
    if (!fproof_sign(&r, bf->sk[1], pkg->rcpt.bytes, sizeof pkg->rcpt.bytes, &pkg->rcpt.len))
        return false;
    if (!fproof_sign(&a, bf->sk[2], pkg->audit.bytes, sizeof pkg->audit.bytes, &pkg->audit.len))
        return false;
    pkg->ev[0] = (struct fproof_wire){ pkg->rcpt.bytes, pkg->rcpt.len };
    pkg->ev[1] = (struct fproof_wire){ pkg->audit.bytes, pkg->audit.len };
    return true;
}

static bool ft_batch_init(struct ft_batch_fixture *bf)
{
    memset(bf, 0, sizeof *bf);
    if (!ft_keys_into(bf->sk, bf->pins)) return false;
    bf->policy.gate_name = ft_id("focused");
    bf->policy.pins = bf->pins;
    bf->policy.pin_count = 4;
    bf->policy.min_runners = 1;
    bf->policy.min_auditors = 1;
    bf->policy.min_platforms = 1;
    bf->policy.distinct_audit_family = true;
    bf->policy.require_same_base = true;
    return ft_sign_pkg(bf, &bf->pkgs[FTB_PKG0], 0x31, 0x42, 0x64) &&
           ft_sign_pkg(bf, &bf->pkgs[FTB_PKG1], 0x32, 0x42, 0x65) &&
           ft_sign_pkg(bf, &bf->pkgs[FTB_PKG2], 0x33, 0x42, 0x66) &&
           ft_sign_pkg(bf, &bf->pkgs[FTB_DIFFBASE], 0x34, 0x43, 0x67) &&
           ft_sign_pkg(bf, &bf->pkgs[FTB_PKG1_NEWBLOB], 0x32, 0x42, 0x75);
}

static struct fproof_batch_member ft_batch_member(const struct ft_batch_pkg *pkg)
{
    struct fproof_batch_member m = {0};
    memcpy(m.candidate_root, pkg->entry.candidate_root, FPROOF_HASH);
    memcpy(m.base_commit, pkg->entry.base_commit, FPROOF_HASH);
    memcpy(m.exact_blob_merkle, pkg->entry.exact_blob_merkle, FPROOF_HASH);
    m.candidate = (struct fproof_wire){ pkg->cand.bytes, pkg->cand.len };
    m.evidence = pkg->ev;
    m.evidence_count = 2;
    return m;
}

static void ft_batch_ref_root(const struct fproof_batch_entry *sorted, size_t n,
                              uint8_t out[FPROOF_HASH])
{
    static const uint8_t dom[] = "z23.factory.batch.v1";
    struct sha3_256_ctx ctx;
    uint8_t cnt = (uint8_t)n;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, dom, sizeof dom);
    sha3_256_write(&ctx, &cnt, 1);
    for (size_t i = 0; i < n; ++i) {
        sha3_256_write(&ctx, sorted[i].candidate_root, FPROOF_HASH);
        sha3_256_write(&ctx, sorted[i].base_commit, FPROOF_HASH);
        sha3_256_write(&ctx, sorted[i].exact_blob_merkle, FPROOF_HASH);
    }
    sha3_256_finalize(&ctx, out);
}

static bool ft_batch_root_refused(const struct fproof_batch_entry *e, size_t n)
{
    uint8_t out[FPROOF_HASH], before[FPROOF_HASH];
    memset(before, 0xa5, sizeof before);
    memcpy(out, before, sizeof out);
    return !fproof_batch_root(e, n, out) && memcmp(out, before, sizeof out) == 0;
}

static bool ft_batch_root_bounds(void)
{
    struct fproof_batch_entry all[FPROOF_BATCH_MAX];
    for (size_t i = 0; i < FPROOF_BATCH_MAX; ++i) {
        memset(all[i].candidate_root, (int)(0x80 + i), FPROOF_HASH);
        memset(all[i].base_commit, 0x42, FPROOF_HASH);
        memset(all[i].exact_blob_merkle, (int)(0x10 + i), FPROOF_HASH);
    }
    uint8_t root[FPROOF_HASH];
    if (!fproof_batch_root(all, 1, root)) return false;
    if (!fproof_batch_root(all, FPROOF_BATCH_MAX, root)) return false;
    if (!ft_batch_root_refused(all, 0)) return false;
    if (!ft_batch_root_refused(all, FPROOF_BATCH_MAX + 1)) return false;
    if (!ft_batch_root_refused(NULL, 1)) return false;
    if (fproof_batch_root(all, 1, NULL)) return false;
    struct fproof_batch_entry saved = all[0];
    if (fproof_batch_root(all, 2, all[0].candidate_root)) return false;
    return memcmp(&all[0], &saved, sizeof saved) == 0;
}

static bool ft_batch_root_checks(const struct ft_batch_fixture *bf)
{
    static const unsigned perms[6][3] = {
        {0,1,2}, {0,2,1}, {1,0,2}, {1,2,0}, {2,0,1}, {2,1,0}
    };
    struct fproof_batch_entry sorted[3] = {
        bf->pkgs[0].entry, bf->pkgs[1].entry, bf->pkgs[2].entry
    };
    uint8_t expected[FPROOF_HASH], got[FPROOF_HASH];
    ft_batch_ref_root(sorted, 3, expected);
    for (unsigned i = 0; i < 6; ++i) {
        struct fproof_batch_entry e[3] = {
            sorted[perms[i][0]], sorted[perms[i][1]], sorted[perms[i][2]]
        };
        struct fproof_batch_entry snap[3];
        memcpy(snap, e, sizeof snap);
        if (!fproof_batch_root(e, 3, got)) return false;
        if (memcmp(got, expected, FPROOF_HASH) != 0) return false;
        if (memcmp(e, snap, sizeof e) != 0) return false;
    }
    struct fproof_batch_entry bad[2] = { sorted[0], sorted[0] };
    bad[1].exact_blob_merkle[0] ^= 1;
    if (!ft_batch_root_refused(bad, 2)) return false;
    bad[1] = sorted[1];
    memset(bad[1].candidate_root, 0, FPROOF_HASH);
    if (!ft_batch_root_refused(bad, 2)) return false;
    bad[1] = sorted[1];
    memset(bad[1].base_commit, 0, FPROOF_HASH);
    if (!ft_batch_root_refused(bad, 2)) return false;
    bad[1] = sorted[1];
    memset(bad[1].exact_blob_merkle, 0, FPROOF_HASH);
    if (!ft_batch_root_refused(bad, 2)) return false;
    return ft_batch_root_bounds();
}

static bool ft_batch_admit_valid(const struct ft_batch_fixture *bf,
                                 uint8_t expected_root[FPROOF_HASH])
{
    static const unsigned perms[6][3] = {
        {0,1,2}, {0,2,1}, {1,0,2}, {1,2,0}, {2,0,1}, {2,1,0}
    };
    struct fproof_batch_entry entries[3] = {
        bf->pkgs[0].entry, bf->pkgs[1].entry, bf->pkgs[2].entry
    };
    if (!fproof_batch_root(entries, 3, expected_root)) return false;
    for (unsigned i = 0; i < 6; ++i) {
        struct fproof_batch_member m[3] = {
            ft_batch_member(&bf->pkgs[perms[i][0]]),
            ft_batch_member(&bf->pkgs[perms[i][1]]),
            ft_batch_member(&bf->pkgs[perms[i][2]])
        };
        uint8_t root[FPROOF_HASH];
        if (fproof_admit_batch(&bf->policy, m, 3, root) != FPROOF_OK) return false;
        if (memcmp(root, expected_root, FPROOF_HASH) != 0) return false;
    }
    return true;
}

static bool ft_batch_admit_refused(const struct fproof_batch_policy *p,
                                   const struct fproof_batch_member *m, size_t n,
                                   enum fproof_result expected)
{
    uint8_t out[FPROOF_HASH], before[FPROOF_HASH];
    memset(before, 0xa5, sizeof before);
    memcpy(out, before, sizeof out);
    return fproof_admit_batch(p, m, n, out) == expected &&
           memcmp(out, before, sizeof out) == 0;
}

static bool ft_batch_admit_priority(const struct ft_batch_fixture *bf)
{
    struct ft_signed bad_cand = bf->pkgs[FTB_PKG1].cand;
    bad_cand.bytes[bad_cand.len - 1] ^= 1;
    struct fproof_batch_member quorum_m = ft_batch_member(&bf->pkgs[FTB_PKG0]);
    quorum_m.evidence_count = 1; /* Receipt only: platform met, auditor missing -> QUORUM. */
    struct fproof_batch_member sig_m = ft_batch_member(&bf->pkgs[FTB_PKG1]);
    sig_m.candidate = (struct fproof_wire){ bad_cand.bytes, bad_cand.len };
    struct fproof_batch_member pair[2] = { quorum_m, sig_m };
    if (!ft_batch_admit_refused(&bf->policy, pair, 2, FPROOF_SIGNATURE)) return false;
    pair[0] = sig_m;
    pair[1] = quorum_m;
    if (!ft_batch_admit_refused(&bf->policy, pair, 2, FPROOF_SIGNATURE)) return false;

    struct fproof_batch_member bind_m = ft_batch_member(&bf->pkgs[FTB_DIFFBASE]);
    struct fproof_batch_member wire_m = ft_batch_member(&bf->pkgs[FTB_PKG0]);
    wire_m.candidate = (struct fproof_wire){ NULL, 1 };
    pair[0] = bind_m;
    pair[1] = wire_m;
    if (!ft_batch_admit_refused(&bf->policy, pair, 2, FPROOF_WIRE)) return false;
    pair[0] = wire_m;
    pair[1] = bind_m;
    return ft_batch_admit_refused(&bf->policy, pair, 2, FPROOF_WIRE);
}

static bool ft_batch_admit_wire_aliases(const struct ft_batch_fixture *bf)
{
    struct fproof_batch_policy p = bf->policy;
    struct fproof_batch_member m = ft_batch_member(&bf->pkgs[FTB_PKG0]);
    struct ft_signed buf = bf->pkgs[FTB_PKG0].cand, buf_saved = buf;
    m.candidate = (struct fproof_wire){ buf.bytes, buf.len };
    if (fproof_admit_batch(&p, &m, 1, buf.bytes) != FPROOF_POLICY) return false;
    if (memcmp(&buf, &buf_saved, sizeof buf) != 0) return false;
    m = ft_batch_member(&bf->pkgs[FTB_PKG0]);
    struct fproof_wire ev[2] = { bf->pkgs[FTB_PKG0].ev[0], bf->pkgs[FTB_PKG0].ev[1] };
    struct fproof_wire ev_saved[2] = { ev[0], ev[1] };
    m.evidence = ev;
    if (fproof_admit_batch(&p, &m, 1, (uint8_t *)ev) != FPROOF_POLICY) return false;
    if (memcmp(ev, ev_saved, sizeof ev) != 0) return false;
    buf = bf->pkgs[FTB_PKG0].rcpt;
    buf_saved = buf;
    ev[0] = (struct fproof_wire){ buf.bytes, buf.len };
    if (fproof_admit_batch(&p, &m, 1, buf.bytes) != FPROOF_POLICY) return false;
    return memcmp(&buf, &buf_saved, sizeof buf) == 0;
}

static bool ft_batch_admit_aliases(const struct ft_batch_fixture *bf)
{
    struct fproof_pin pins[4], pins_saved[4];
    memcpy(pins, bf->pins, sizeof pins);
    memcpy(pins_saved, bf->pins, sizeof pins_saved);
    struct fproof_batch_policy p = bf->policy, p_saved = bf->policy;
    p.pins = pins;
    p_saved.pins = pins;
    struct fproof_batch_member m = ft_batch_member(&bf->pkgs[FTB_PKG0]);
    struct fproof_batch_member m_saved = m;
    if (fproof_admit_batch(&p, &m, 1, NULL) != FPROOF_POLICY) return false;
    if (fproof_admit_batch(&p, &m, 1, m.candidate_root) != FPROOF_POLICY) return false;
    if (memcmp(&m, &m_saved, sizeof m) != 0) return false;
    if (fproof_admit_batch(&p, &m, 1, p.gate_name.bytes) != FPROOF_POLICY) return false;
    if (memcmp(&p, &p_saved, sizeof p) != 0) return false;
    if (fproof_admit_batch(&p, &m, 1, pins[0].pk) != FPROOF_POLICY) return false;
    return memcmp(pins, pins_saved, sizeof pins) == 0;
}

static bool ft_batch_admit_failures(const struct ft_batch_fixture *bf)
{
    struct fproof_batch_member dup[2] = {
        ft_batch_member(&bf->pkgs[FTB_PKG0]),
        ft_batch_member(&bf->pkgs[FTB_PKG0])
    };
    if (!ft_batch_admit_refused(&bf->policy, dup, 2, FPROOF_BINDING)) return false;
    struct fproof_batch_member diff[2] = {
        ft_batch_member(&bf->pkgs[FTB_PKG0]),
        ft_batch_member(&bf->pkgs[FTB_DIFFBASE])
    };
    if (!ft_batch_admit_refused(&bf->policy, diff, 2, FPROOF_BINDING)) return false;
    struct fproof_batch_policy relaxed = bf->policy;
    relaxed.require_same_base = false;
    uint8_t root[FPROOF_HASH], expected[FPROOF_HASH];
    struct fproof_batch_entry e[2] = {
        bf->pkgs[FTB_PKG0].entry, bf->pkgs[FTB_DIFFBASE].entry
    };
    if (!fproof_batch_root(e, 2, expected)) return false;
    if (fproof_admit_batch(&relaxed, diff, 2, root) != FPROOF_OK) return false;
    if (memcmp(root, expected, FPROOF_HASH) != 0) return false;
    if (!ft_batch_admit_refused(&bf->policy, diff, 0, FPROOF_LIMIT)) return false;
    if (!ft_batch_admit_refused(&bf->policy, diff, FPROOF_BATCH_MAX + 1, FPROOF_LIMIT))
        return false;
    if (!ft_batch_admit_refused(&bf->policy, NULL, 1, FPROOF_WIRE)) return false;
    relaxed.min_runners = 0;
    return ft_batch_admit_refused(&relaxed, diff, 2, FPROOF_POLICY);
}

static bool ft_batch_seal_failures(const struct ft_batch_fixture *bf,
                                   const uint8_t root[FPROOF_HASH])
{
    uint8_t sig[FPROOF_SIG], sig_saved[FPROOF_SIG], zero[FPROOF_HASH] = {0};
    memset(sig, 0xa5, sizeof sig);
    memcpy(sig_saved, sig, sizeof sig);
    size_t written = 91;
    if (fproof_batch_seal(zero, 3, bf->sk[0], bf->pins[0].pk,
                          sig, sizeof sig, &written)) return false;
    if (written != 0 || memcmp(sig, sig_saved, sizeof sig) != 0) return false;
    if (fproof_batch_seal(root, 0, bf->sk[0], bf->pins[0].pk,
                          sig, sizeof sig, &written)) return false;
    if (fproof_batch_seal(root, FPROOF_BATCH_MAX + 1, bf->sk[0], bf->pins[0].pk,
                          sig, sizeof sig, &written)) return false;
    if (fproof_batch_seal(root, 3, bf->sk[0], bf->pins[0].pk,
                          sig, 1, &written)) return false;
    if (fproof_batch_seal(root, 3, bf->sk[0], bf->pins[1].pk,
                          sig, sizeof sig, &written)) return false;
    return written == 0 && ft_zero(sig, sizeof sig);
}

static bool ft_batch_seal_key_aliases(const struct ft_batch_fixture *bf,
                                      const uint8_t root[FPROOF_HASH])
{
    union { size_t written; uint8_t sk[FPROOF_SK]; } sku, sku_saved;
    union { size_t written; uint8_t pk[FPROOF_PK]; } pku, pku_saved;
    uint8_t sig[FPROOF_SIG], sig_saved[FPROOF_SIG];
    size_t written = 91;
    memcpy(sku.sk, bf->sk[0], FPROOF_SK);
    memcpy(&sku_saved, &sku, sizeof sku);
    memcpy(pku.pk, bf->pins[0].pk, FPROOF_PK);
    memcpy(&pku_saved, &pku, sizeof pku);
    memset(sig, 0xa5, sizeof sig);
    memcpy(sig_saved, sig, sizeof sig);
    bool ok = !fproof_batch_seal(root, 3, sku.sk, pku.pk, sku.sk, sizeof sku.sk, &written) &&
              written == 91 && memcmp(&sku, &sku_saved, sizeof sku) == 0 &&
              !fproof_batch_seal(root, 3, sku.sk, pku.pk, pku.pk, sizeof pku.pk, &written) &&
              written == 91 && memcmp(&pku, &pku_saved, sizeof pku) == 0 &&
              !fproof_batch_seal(root, 3, sku.sk, pku.pk, sig, sizeof sig, &sku.written) &&
              memcmp(&sku, &sku_saved, sizeof sku) == 0 &&
              !fproof_batch_seal(root, 3, sku.sk, pku.pk, sig, sizeof sig, &pku.written) &&
              memcmp(&pku, &pku_saved, sizeof pku) == 0 &&
              memcmp(sig, sig_saved, sizeof sig) == 0;
    memory_cleanse(&sku, sizeof sku);
    memory_cleanse(&sku_saved, sizeof sku_saved);
    return ok;
}

static bool ft_batch_seal_aliases(const struct ft_batch_fixture *bf,
                                  const uint8_t root[FPROOF_HASH])
{
    union { size_t written; uint8_t sig[FPROOF_SIG]; } out, saved;
    union { size_t written; uint8_t root[FPROOF_HASH]; } ru, ru_saved;
    size_t written = 91;
    memcpy(ru.root, root, FPROOF_HASH);
    memcpy(&ru_saved, &ru, sizeof ru);
    memset(&out, 0xa5, sizeof out);
    memcpy(&saved, &out, sizeof out);
    if (fproof_batch_seal(ru.root, 3, bf->sk[0], bf->pins[0].pk,
                          out.sig, sizeof out.sig, &out.written)) return false;
    if (memcmp(&out, &saved, sizeof out) != 0) return false;
    if (fproof_batch_seal(ru.root, 3, bf->sk[0], bf->pins[0].pk,
                          ru.root, sizeof ru.root, &written)) return false;
    if (written != 91 || memcmp(&ru, &ru_saved, sizeof ru) != 0) return false;
    if (fproof_batch_seal(ru.root, 3, bf->sk[0], bf->pins[0].pk,
                          out.sig, sizeof out.sig, &ru.written)) return false;
    if (memcmp(&out, &saved, sizeof out) != 0 || memcmp(&ru, &ru_saved, sizeof ru) != 0)
        return false;
    if (fproof_batch_seal(ru.root, 3, bf->sk[0], bf->pins[0].pk,
                          out.sig, sizeof out.sig, NULL)) return false;
    return memcmp(&out, &saved, sizeof out) == 0;
}

static bool ft_batch_seal_roundtrip(const struct ft_batch_fixture *bf,
                                    const uint8_t root[FPROOF_HASH])
{
    uint8_t sig[FPROOF_SIG], bad_root[FPROOF_HASH];
    size_t n = 0;
    if (!fproof_batch_seal(root, 3, bf->sk[0], bf->pins[0].pk, sig, sizeof sig, &n))
        return false;
    if (n != FPROOF_SIG) return false;
    if (!fproof_batch_verify(root, 3, bf->pins[0].pk, sig, n)) return false;
    memcpy(bad_root, root, FPROOF_HASH);
    bad_root[0] ^= 1;
    if (fproof_batch_verify(bad_root, 3, bf->pins[0].pk, sig, n)) return false;
    if (fproof_batch_verify(root, 2, bf->pins[0].pk, sig, n)) return false;
    if (fproof_batch_verify(root, 0, bf->pins[0].pk, sig, n)) return false;
    if (fproof_batch_verify(root, 3, bf->pins[1].pk, sig, n)) return false;
    if (fproof_batch_verify(root, 3, bf->pins[0].pk, sig, n - 1)) return false;
    sig[n - 1] ^= 1;
    return !fproof_batch_verify(root, 3, bf->pins[0].pk, sig, n);
}

static bool ft_batch_delta_refused(const struct fproof_batch_policy *p,
    const struct fproof_batch_entry *prior, size_t prior_n,
    const uint8_t prior_root[FPROOF_HASH],
    const struct fproof_batch_member *upd, size_t upd_n,
    enum fproof_result expected)
{
    uint8_t out[FPROOF_HASH], before[FPROOF_HASH];
    memset(before, 0xa5, sizeof before);
    memcpy(out, before, sizeof out);
    return fproof_admit_batch_delta(p, prior, prior_n, prior_root, upd, upd_n, out)
               == expected &&
           memcmp(out, before, sizeof out) == 0;
}

static bool ft_batch_delta_overflow(const struct ft_batch_fixture *bf)
{
    struct fproof_batch_entry full[FPROOF_BATCH_MAX];
    for (size_t i = 0; i < FPROOF_BATCH_MAX; ++i) {
        memset(full[i].candidate_root, (int)(0x80 + i), FPROOF_HASH);
        memset(full[i].base_commit, 0x42, FPROOF_HASH);
        memset(full[i].exact_blob_merkle, (int)(0x10 + i), FPROOF_HASH);
    }
    uint8_t full_root[FPROOF_HASH], next_root[FPROOF_HASH], exp_root[FPROOF_HASH];
    if (!fproof_batch_root(full, FPROOF_BATCH_MAX, full_root)) return false;
    struct fproof_batch_member add_m = ft_batch_member(&bf->pkgs[FTB_PKG2]);
    if (!ft_batch_delta_refused(&bf->policy, full, FPROOF_BATCH_MAX, full_root,
                                &add_m, 1, FPROOF_LIMIT))
        return false;
    /* Replacing an existing slot at exact FPROOF_BATCH_MAX stays within limit. */
    full[0] = bf->pkgs[FTB_PKG1].entry;
    if (!fproof_batch_root(full, FPROOF_BATCH_MAX, full_root)) return false;
    struct fproof_batch_member repl = ft_batch_member(&bf->pkgs[FTB_PKG1_NEWBLOB]);
    if (fproof_admit_batch_delta(&bf->policy, full, FPROOF_BATCH_MAX, full_root,
                                 &repl, 1, next_root) != FPROOF_OK)
        return false;
    full[0] = bf->pkgs[FTB_PKG1_NEWBLOB].entry;
    return fproof_batch_root(full, FPROOF_BATCH_MAX, exp_root) &&
           memcmp(next_root, exp_root, FPROOF_HASH) == 0;
}

static bool ft_batch_delta_null_and_alias(const struct ft_batch_fixture *bf,
    const struct fproof_batch_entry prior[2], const uint8_t prior_root[FPROOF_HASH])
{
    struct fproof_batch_member add2 = ft_batch_member(&bf->pkgs[FTB_PKG2]);
    struct fproof_batch_member bad_upd = add2;
    bad_upd.evidence_count = 1;
    if (!ft_batch_delta_refused(&bf->policy, NULL, 2, prior_root,
                                &add2, 1, FPROOF_WIRE))
        return false;
    if (!ft_batch_delta_refused(&bf->policy, prior, 2, NULL,
                                &add2, 1, FPROOF_WIRE))
        return false;
    if (!ft_batch_delta_refused(&bf->policy, NULL, 2, prior_root,
                                &bad_upd, 1, FPROOF_WIRE))
        return false;
    if (!ft_batch_delta_refused(&bf->policy, NULL, 0, prior_root,
                                &add2, 1, FPROOF_LIMIT))
        return false;
    struct fproof_batch_entry pcopy[2] = { prior[0], prior[1] };
    if (fproof_admit_batch_delta(&bf->policy, pcopy, 2, NULL,
                                 &add2, 1, pcopy[0].candidate_root) != FPROOF_POLICY)
        return false;
    if (memcmp(pcopy, prior, sizeof pcopy) != 0) return false;
    uint8_t rcopy[FPROOF_HASH];
    memcpy(rcopy, prior_root, FPROOF_HASH);
    if (fproof_admit_batch_delta(&bf->policy, prior, 2, rcopy,
                                 &add2, 1, rcopy) != FPROOF_POLICY)
        return false;
    return memcmp(rcopy, prior_root, FPROOF_HASH) == 0;
}

static bool ft_batch_delta_checks(const struct ft_batch_fixture *bf,
                                  const uint8_t full3_root[FPROOF_HASH])
{
    struct fproof_batch_entry prior[2] = {
        bf->pkgs[FTB_PKG0].entry, bf->pkgs[FTB_PKG1].entry
    };
    uint8_t prior_root[FPROOF_HASH], next_root[FPROOF_HASH], forged[FPROOF_HASH];
    if (!fproof_batch_root(prior, 2, prior_root)) return false;
    struct fproof_batch_member add2 = ft_batch_member(&bf->pkgs[FTB_PKG2]);
    if (fproof_admit_batch_delta(&bf->policy, prior, 2, prior_root,
                                 &add2, 1, next_root) != FPROOF_OK)
        return false;
    if (memcmp(next_root, full3_root, FPROOF_HASH) != 0) return false;

    memcpy(forged, prior_root, FPROOF_HASH);
    forged[0] ^= 1;
    if (!ft_batch_delta_refused(&bf->policy, prior, 2, forged,
                                &add2, 1, FPROOF_BINDING))
        return false;
    struct fproof_batch_member bad_upd = add2;
    bad_upd.evidence_count = 1;
    if (!ft_batch_delta_refused(&bf->policy, prior, 2, prior_root,
                                &bad_upd, 1, FPROOF_QUORUM))
        return false;
    struct fproof_batch_member diff = ft_batch_member(&bf->pkgs[FTB_DIFFBASE]);
    if (!ft_batch_delta_refused(&bf->policy, prior, 2, prior_root,
                                &diff, 1, FPROOF_BINDING))
        return false;
    if (!ft_batch_delta_null_and_alias(bf, prior, prior_root)) return false;

    /* Replacing an existing member's exact_blob_merkle matches full admission. */
    struct fproof_batch_member repl = ft_batch_member(&bf->pkgs[FTB_PKG1_NEWBLOB]);
    uint8_t repl_root[FPROOF_HASH], full_repl[FPROOF_HASH];
    if (fproof_admit_batch_delta(&bf->policy, prior, 2, prior_root,
                                 &repl, 1, repl_root) != FPROOF_OK)
        return false;
    struct fproof_batch_member full2[2] = {
        ft_batch_member(&bf->pkgs[FTB_PKG0]), repl
    };
    if (fproof_admit_batch(&bf->policy, full2, 2, full_repl) != FPROOF_OK)
        return false;
    return memcmp(repl_root, full_repl, FPROOF_HASH) == 0;
}

static bool ft_batch_seal_suite(const struct ft_batch_fixture *bf,
                                const uint8_t root[FPROOF_HASH])
{
    return ft_batch_seal_roundtrip(bf, root) &&
           ft_batch_seal_aliases(bf, root) &&
           ft_batch_seal_key_aliases(bf, root) &&
           ft_batch_seal_failures(bf, root);
}

static bool ft_batch_checks(void)
{
    struct ft_batch_fixture bf;
    uint8_t full3_root[FPROOF_HASH];
    bool ok = ft_batch_init(&bf) &&
              ft_batch_root_checks(&bf) &&
              ft_batch_admit_valid(&bf, full3_root) &&
              ft_batch_admit_priority(&bf) &&
              ft_batch_admit_failures(&bf) &&
              ft_batch_admit_aliases(&bf) &&
              ft_batch_admit_wire_aliases(&bf) &&
              ft_batch_seal_suite(&bf, full3_root) &&
              ft_batch_delta_checks(&bf, full3_root) &&
              ft_batch_delta_overflow(&bf);
    memory_cleanse(bf.sk, sizeof bf.sk);
    return ok;
}

static bool ft_core_refusal_checks(struct ft_fixture *f)
{
    return ft_self_family(f) && ft_fail_duplicates(f, FT_RFAIL) &&
           ft_fail_duplicates(f, FT_AFAIL) && ft_bindings(f) &&
           ft_policy_roles(f) && ft_priority(f) && ft_extra(f) &&
           ft_candidate_priority(f) && ft_independent_envelope(f);
}

static bool ft_core_checks(void)
{
    struct ft_fixture fixture;
    struct ft_fixture *f = &fixture;
    bool ok = ft_init(f) && ft_sign_all(f) && ft_offer_quorum(f) &&
              ft_valid(f) && ft_duplicates(f) && ft_wire_errors(f) &&
              ft_tampering(f) && ft_core_refusal_checks(f) && ft_dag_checks(f);
    memory_cleanse(f->sk, sizeof f->sk);
    return ok;
}

int test_factoryproof(void);
int test_factoryproof(void)
{
    int failures = 0;
    TEST("factoryproof: canonical envelopes and deterministic refusal matrix") {
        ASSERT(ft_core_checks());
        ASSERT(ft_batch_checks());
        PASS();
    } _test_next:;
    return failures;
}
