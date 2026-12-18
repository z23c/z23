/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: encode, authenticate, and admit S72 hash-signed factory evidence. */
#include "factoryproof/factoryproof.h"

#include "base/cleanse.h"
#include "codec/cursor.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"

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

/* S349: fixed-bound graph validation and canonical, portable commitments. */
static bool factory_nonzero(const uint8_t hash[FPROOF_HASH])
{
    uint8_t any = 0;
    for (size_t i = 0; i < FPROOF_HASH; ++i) any |= hash[i];
    return any != 0;
}

static bool factory_node_valid(const struct factory_dag_node *node)
{
    return fproof_valid_id(&node->id) && node->kind >= FACTORY_DAG_FETCH &&
        node->kind <= FACTORY_DAG_ATTEST && factory_nonzero(node->input_root) &&
        factory_nonzero(node->recipe_hash) && factory_nonzero(node->output_root) &&
        node->dep_count <= FACTORY_DAG_MAX_NODES;
}

static bool factory_edges(const struct factory_dag *dag, size_t i, uint64_t *mask)
{
    const struct factory_dag_node *node = &dag->nodes[i];
    *mask = 0;
    for (size_t j = 0; j < node->dep_count; ++j) {
        size_t d = node->deps[j];
        if (d >= dag->count || d == i) return false;
        uint64_t bit = UINT64_C(1) << d;
        if (*mask & bit) return false;
        *mask |= bit;
    }
    return true;
}

static bool factory_masks(const struct factory_dag *dag, uint64_t masks[64])
{
    if (!dag || !dag->count || dag->count > FACTORY_DAG_MAX_NODES) return false;
    for (size_t i = 0; i < dag->count; ++i) {
        if (!factory_node_valid(&dag->nodes[i]) || !factory_edges(dag, i, &masks[i]))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (fproof_same_id(&dag->nodes[i].id, &dag->nodes[j].id)) return false;
    }
    return true;
}

static bool factory_connected(const uint64_t masks[64], size_t count)
{
    uint64_t reached = 1;
    for (size_t pass = 0; pass < count; ++pass) {
        for (size_t i = 0; i < count; ++i) {
            uint64_t bit = UINT64_C(1) << i;
            if (reached & bit) reached |= masks[i];
            if (reached & masks[i]) reached |= bit;
        }
    }
    uint64_t all = UINT64_MAX >> (64 - count);
    return reached == all;
}

static bool factory_id_before(const struct fproof_id *a, const struct fproof_id *b)
{
    size_t common = a->len < b->len ? a->len : b->len;
    int cmp = memcmp(a->bytes, b->bytes, common);
    return cmp < 0 || (cmp == 0 && a->len < b->len);
}

static size_t factory_ready(const struct factory_dag *dag, const uint64_t masks[64],
                            uint64_t done)
{
    size_t best = dag->count;
    for (size_t i = 0; i < dag->count; ++i) {
        if ((done & (UINT64_C(1) << i)) || (masks[i] & ~done)) continue;
        if (best == dag->count || factory_id_before(&dag->nodes[i].id,
                                                   &dag->nodes[best].id)) best = i;
    }
    return best;
}

static bool factory_sort(const struct factory_dag *dag, uint8_t order[64])
{
    uint64_t masks[64], done = 0;
    if (!factory_masks(dag, masks) || !factory_connected(masks, dag->count)) return false;
    for (size_t i = 0; i < dag->count; ++i) {
        size_t best = factory_ready(dag, masks, done);
        if (best == dag->count) return false;
        order[i] = (uint8_t)best;
        done |= UINT64_C(1) << best;
    }
    return true;
}

bool factory_dag_order(const struct factory_dag *dag, uint8_t order[64])
{
    uint8_t sorted[64];
    if (!order || fproof_overlaps(order, 64, dag, sizeof *dag) ||
        !factory_sort(dag, sorted)) return false;
    memcpy(order, sorted, dag->count);
    return true;
}

static void factory_hash_byte(struct sha3_256_ctx *ctx, size_t value)
{
    uint8_t byte = (uint8_t)value;
    sha3_256_write(ctx, &byte, 1);
}

static void factory_hash_node(struct sha3_256_ctx *ctx,
    const struct factory_dag_node *node, const uint8_t order[64], size_t count)
{
    factory_hash_byte(ctx, node->id.len);
    sha3_256_write(ctx, node->id.bytes, node->id.len);
    factory_hash_byte(ctx, node->kind);
    sha3_256_write(ctx, node->input_root, FPROOF_HASH);
    sha3_256_write(ctx, node->recipe_hash, FPROOF_HASH);
    sha3_256_write(ctx, node->output_root, FPROOF_HASH);
    factory_hash_byte(ctx, node->dep_count);
    uint64_t edges = 0;
    for (size_t i = 0; i < node->dep_count; ++i)
        edges |= UINT64_C(1) << node->deps[i];
    for (size_t i = 0; i < count; ++i)
        if (edges & (UINT64_C(1) << order[i])) factory_hash_byte(ctx, i);
}

bool factory_dag_root(const struct factory_dag *dag, uint8_t root[FPROOF_HASH])
{
    uint8_t order[64];
    if (!root || fproof_overlaps(root, FPROOF_HASH, dag, sizeof *dag) ||
        !factory_sort(dag, order)) return false;
    static const uint8_t domain[] = "z23.factory.dag.v1";
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof domain);
    factory_hash_byte(&ctx, dag->count);
    for (size_t i = 0; i < dag->count; ++i)
        factory_hash_node(&ctx, &dag->nodes[order[i]], order, dag->count);
    sha3_256_finalize(&ctx, root);
    return true;
}

static bool factory_final(const struct factory_dag *dag, const uint8_t *root)
{
    uint64_t used = 0;
    for (size_t i = 0; i < dag->count; ++i)
        for (size_t j = 0; j < dag->nodes[i].dep_count; ++j)
            used |= UINT64_C(1) << dag->nodes[i].deps[j];
    size_t sink = dag->count;
    for (size_t i = 0; i < dag->count; ++i) {
        if (used & (UINT64_C(1) << i)) continue;
        if (sink != dag->count) return false;
        sink = i;
    }
    return sink != dag->count && memcmp(root, dag->nodes[sink].output_root, FPROOF_HASH) == 0;
}

static bool factory_payload(const struct factory_dag *dag, const struct fproof_id *target,
    size_t completed, const uint8_t *final_root, uint8_t payload[130], size_t *len)
{
    if (!target || !final_root || !fproof_valid_id(target) ||
        !factory_dag_root(dag, payload)) return false;
    if (completed != dag->count || !factory_final(dag, final_root)) return false;
    payload[32] = (uint8_t)target->len;
    memcpy(payload + 33, target->bytes, target->len);
    payload[33 + target->len] = (uint8_t)completed;
    memcpy(payload + 34 + target->len, final_root, FPROOF_HASH);
    *len = 66 + target->len;
    return true;
}

struct factory_span { const void *data; size_t len; };

static bool factory_seal_alias(const struct factory_span *inputs, size_t count,
    uint8_t *sig, size_t cap, size_t *written)
{
    if (fproof_overlaps(sig, cap, written, sizeof *written)) return true;
    for (size_t i = 0; i < count; ++i) {
        if (fproof_overlaps(sig, cap, inputs[i].data, inputs[i].len)) return true;
        if (fproof_overlaps(written, sizeof *written, inputs[i].data, inputs[i].len))
            return true;
    }
    return false;
}

bool factory_dag_seal(const struct factory_dag *dag, const struct fproof_id *target,
    size_t completed_steps, const uint8_t final_root[FPROOF_HASH],
    const uint8_t sk[FPROOF_SK], const uint8_t pk[FPROOF_PK],
    uint8_t *sig, size_t sig_cap, size_t *written)
{
    const struct factory_span inputs[5] = {
        {dag, sizeof *dag}, {target, sizeof *target}, {final_root, FPROOF_HASH},
        {sk, FPROOF_SK}, {pk, FPROOF_PK}
    };
    if (!written || factory_seal_alias(inputs, 5, sig, sig_cap, written)) return false;
    *written = 0;
    uint8_t payload[130];
    size_t len;
    if (!sig || sig_cap < FPROOF_SIG || !sk || !pk ||
        !factory_payload(dag, target, completed_steps, final_root, payload, &len)) return false;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.factory.dag.proof.v1", payload, len, sk, FPROOF_SK, sig, sig_cap, written);
    ok = ok && zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.factory.dag.proof.v1", payload, len, pk, FPROOF_PK, sig, *written);
    if (!ok) {
        memory_cleanse(sig, FPROOF_SIG);
        *written = 0;
    }
    return ok;
}

bool factory_dag_verify(const struct factory_dag *dag, const struct fproof_id *target,
    size_t completed_steps, const uint8_t final_root[FPROOF_HASH],
    const uint8_t pk[FPROOF_PK], const uint8_t *sig, size_t sig_len)
{
    uint8_t payload[130];
    size_t len;
    if (!pk || !sig || !factory_payload(dag, target, completed_steps,
                                      final_root, payload, &len)) return false;
    return zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.factory.dag.proof.v1", payload, len, pk, FPROOF_PK, sig, sig_len);
}

/* Composable multi-package proof-carrying batch closure & incremental delta. */
static bool fproof_entry_valid(const struct fproof_batch_entry *e)
{
    return factory_nonzero(e->candidate_root) &&
           factory_nonzero(e->base_commit) &&
           factory_nonzero(e->exact_blob_merkle);
}

static int fproof_entry_cmp(const struct fproof_batch_entry *a,
                            const struct fproof_batch_entry *b)
{
    int c = memcmp(a->candidate_root, b->candidate_root, FPROOF_HASH);
    if (c) return c;
    c = memcmp(a->base_commit, b->base_commit, FPROOF_HASH);
    if (c) return c;
    return memcmp(a->exact_blob_merkle, b->exact_blob_merkle, FPROOF_HASH);
}

static bool fproof_batch_sort(const struct fproof_batch_entry *entries,
                              size_t count, uint8_t order[FPROOF_BATCH_MAX])
{
    for (size_t i = 0; i < count; ++i) {
        if (!fproof_entry_valid(&entries[i]))
            return false;
        size_t pos = i;
        while (pos > 0 && fproof_entry_cmp(&entries[i], &entries[order[pos - 1]]) < 0) {
            order[pos] = order[pos - 1];
            --pos;
        }
        order[pos] = (uint8_t)i;
    }
    for (size_t i = 1; i < count; ++i)
        if (memcmp(entries[order[i - 1]].candidate_root,
                   entries[order[i]].candidate_root, FPROOF_HASH) == 0)
            return false;
    return true;
}

bool fproof_batch_root(const struct fproof_batch_entry *entries, size_t count,
                       uint8_t root_out[FPROOF_HASH])
{
    uint8_t order[FPROOF_BATCH_MAX];
    if (!entries || !root_out || !count || count > FPROOF_BATCH_MAX)
        return false;
    if (fproof_overlaps(root_out, FPROOF_HASH, entries, count * sizeof *entries) ||
        !fproof_batch_sort(entries, count, order))
        return false;
    static const uint8_t domain[] = "z23.factory.batch.v1";
    static_assert(sizeof domain == 21);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof domain);
    factory_hash_byte(&ctx, count);
    for (size_t i = 0; i < count; ++i) {
        const struct fproof_batch_entry *e = &entries[order[i]];
        sha3_256_write(&ctx, e->candidate_root, FPROOF_HASH);
        sha3_256_write(&ctx, e->base_commit, FPROOF_HASH);
        sha3_256_write(&ctx, e->exact_blob_merkle, FPROOF_HASH);
    }
    sha3_256_finalize(&ctx, root_out);
    return true;
}

static void fproof_batch_entry_from_member(const struct fproof_batch_member *m,
                                           struct fproof_batch_entry *e)
{
    memcpy(e->candidate_root, m->candidate_root, FPROOF_HASH);
    memcpy(e->base_commit, m->base_commit, FPROOF_HASH);
    memcpy(e->exact_blob_merkle, m->exact_blob_merkle, FPROOF_HASH);
}

static bool fproof_valid_batch_policy(const struct fproof_batch_policy *bp)
{
    if (!bp)
        return false;
    struct fproof_policy p = {
        .gate_name = bp->gate_name,
        .pins = bp->pins,
        .pin_count = bp->pin_count,
        .min_runners = bp->min_runners,
        .min_auditors = bp->min_auditors,
        .min_platforms = bp->min_platforms,
        .distinct_audit_family = bp->distinct_audit_family
    };
    return fproof_valid_policy(&p);
}

static bool fproof_batch_policy_alias(const struct fproof_batch_policy *bp,
                                      const uint8_t *out)
{
    return fproof_overlaps(out, FPROOF_HASH, bp, sizeof *bp) ||
           fproof_overlaps(out, FPROOF_HASH, bp->pins,
                           bp->pin_count * sizeof *bp->pins);
}

static bool fproof_batch_member_wire_alias(const struct fproof_batch_member *m,
                                           const uint8_t *out)
{
    if (fproof_overlaps(out, FPROOF_HASH, m->candidate.data, m->candidate.len))
        return true;
    if (!m->evidence || !m->evidence_count || m->evidence_count > FPROOF_MAX_ITEMS)
        return false;
    if (fproof_overlaps(out, FPROOF_HASH, m->evidence,
                        m->evidence_count * sizeof *m->evidence))
        return true;
    for (size_t i = 0; i < m->evidence_count; ++i)
        if (fproof_overlaps(out, FPROOF_HASH, m->evidence[i].data,
                            m->evidence[i].len))
            return true;
    return false;
}

static bool fproof_batch_members_alias(const struct fproof_batch_member *members,
                                       size_t count, const uint8_t *out)
{
    if (fproof_overlaps(out, FPROOF_HASH, members, count * sizeof *members))
        return true;
    for (size_t i = 0; i < count; ++i)
        if (fproof_batch_member_wire_alias(&members[i], out))
            return true;
    return false;
}

static enum fproof_result fproof_batch_check_members_arg(
    const struct fproof_batch_member *members, size_t count, const uint8_t *out)
{
    if (!count || count > FPROOF_BATCH_MAX)
        return FPROOF_LIMIT;
    if (!members)
        return FPROOF_WIRE;
    if (fproof_batch_members_alias(members, count, out))
        return FPROOF_POLICY;
    return FPROOF_OK;
}

static enum fproof_result fproof_admit_one_member(
    const struct fproof_batch_policy *bp, const struct fproof_batch_member *m)
{
    struct fproof_policy p = {
        .gate_name = bp->gate_name,
        .pins = bp->pins,
        .pin_count = bp->pin_count,
        .min_runners = bp->min_runners,
        .min_auditors = bp->min_auditors,
        .min_platforms = bp->min_platforms,
        .distinct_audit_family = bp->distinct_audit_family
    };
    memcpy(p.candidate_root, m->candidate_root, FPROOF_HASH);
    memcpy(p.base_commit, m->base_commit, FPROOF_HASH);
    memcpy(p.exact_blob_merkle, m->exact_blob_merkle, FPROOF_HASH);
    enum fproof_result status = fproof_admit(&p, m->candidate, m->evidence,
                                             m->evidence_count);
    struct fproof_batch_entry e;
    fproof_batch_entry_from_member(m, &e);
    if (!fproof_entry_valid(&e))
        fproof_record(&status, FPROOF_BINDING);
    return status;
}

static enum fproof_result fproof_admit_member_list(
    const struct fproof_batch_policy *policy,
    const struct fproof_batch_member *members, size_t count)
{
    enum fproof_result status = FPROOF_OK;
    for (size_t i = 0; i < count; ++i) {
        fproof_record(&status, fproof_admit_one_member(policy, &members[i]));
        for (size_t j = 0; j < i; ++j)
            if (memcmp(members[i].candidate_root,
                       members[j].candidate_root, FPROOF_HASH) == 0)
                fproof_record(&status, FPROOF_BINDING);
    }
    return status;
}

static bool fproof_entries_same_base(const struct fproof_batch_entry *entries,
                                     size_t count)
{
    for (size_t i = 1; i < count; ++i)
        if (memcmp(entries[i].base_commit, entries[0].base_commit, FPROOF_HASH) != 0)
            return false;
    return true;
}

enum fproof_result fproof_admit_batch(const struct fproof_batch_policy *policy,
    const struct fproof_batch_member *members, size_t member_count,
    uint8_t batch_root_out[FPROOF_HASH])
{
    if (!batch_root_out || !fproof_valid_batch_policy(policy) ||
        fproof_batch_policy_alias(policy, batch_root_out))
        return FPROOF_POLICY;
    enum fproof_result arg = fproof_batch_check_members_arg(
        members, member_count, batch_root_out);
    if (arg != FPROOF_OK)
        return arg;

    enum fproof_result status = fproof_admit_member_list(policy, members, member_count);
    struct fproof_batch_entry entries[FPROOF_BATCH_MAX];
    for (size_t i = 0; i < member_count; ++i)
        fproof_batch_entry_from_member(&members[i], &entries[i]);
    if (policy->require_same_base && !fproof_entries_same_base(entries, member_count))
        fproof_record(&status, FPROOF_BINDING);
    if (status != FPROOF_OK)
        return status;
    return fproof_batch_root(entries, member_count, batch_root_out)
               ? FPROOF_OK : FPROOF_BINDING;
}

static bool fproof_batch_payload(const uint8_t batch_root[FPROOF_HASH],
    size_t member_count, uint8_t payload[FPROOF_HASH + 1])
{
    if (!batch_root || !factory_nonzero(batch_root) ||
        !member_count || member_count > FPROOF_BATCH_MAX)
        return false;
    memcpy(payload, batch_root, FPROOF_HASH);
    payload[FPROOF_HASH] = (uint8_t)member_count;
    return true;
}

bool fproof_batch_seal(const uint8_t batch_root[FPROOF_HASH], size_t member_count,
    const uint8_t sk[FPROOF_SK], const uint8_t pk[FPROOF_PK],
    uint8_t *sig, size_t sig_cap, size_t *written)
{
    const struct factory_span inputs[3] = {
        {batch_root, FPROOF_HASH}, {sk, FPROOF_SK}, {pk, FPROOF_PK}
    };
    if (!written || factory_seal_alias(inputs, 3, sig, sig_cap, written))
        return false;
    *written = 0;
    uint8_t payload[FPROOF_HASH + 1];
    if (!sig || sig_cap < FPROOF_SIG || !sk || !pk ||
        !fproof_batch_payload(batch_root, member_count, payload))
        return false;
    static const char domain[] = "z23.factory.batch.proof.v1";
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        domain, payload, sizeof payload, sk, FPROOF_SK, sig, sig_cap, written);
    ok = ok && zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        domain, payload, sizeof payload, pk, FPROOF_PK, sig, *written);
    if (!ok) {
        memory_cleanse(sig, FPROOF_SIG);
        *written = 0;
    }
    return ok;
}

bool fproof_batch_verify(const uint8_t batch_root[FPROOF_HASH], size_t member_count,
    const uint8_t pk[FPROOF_PK], const uint8_t *sig, size_t sig_len)
{
    uint8_t payload[FPROOF_HASH + 1];
    if (!pk || !sig || !fproof_batch_payload(batch_root, member_count, payload))
        return false;
    return zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.factory.batch.proof.v1", payload, sizeof payload,
        pk, FPROOF_PK, sig, sig_len);
}

static size_t fproof_find_entry(const struct fproof_batch_entry *entries,
                                size_t count, const uint8_t root[FPROOF_HASH])
{
    for (size_t i = 0; i < count; ++i)
        if (memcmp(entries[i].candidate_root, root, FPROOF_HASH) == 0)
            return i;
    return count;
}

static enum fproof_result fproof_batch_merge(
    const struct fproof_batch_entry *prior, size_t prior_count,
    const struct fproof_batch_member *updated, size_t updated_count,
    struct fproof_batch_entry merged[FPROOF_BATCH_MAX], size_t *merged_count)
{
    memcpy(merged, prior, prior_count * sizeof *merged);
    size_t n = prior_count;
    for (size_t i = 0; i < updated_count; ++i) {
        size_t idx = fproof_find_entry(merged, n, updated[i].candidate_root);
        if (idx < n) {
            fproof_batch_entry_from_member(&updated[i], &merged[idx]);
        } else {
            if (n >= FPROOF_BATCH_MAX)
                return FPROOF_LIMIT;
            fproof_batch_entry_from_member(&updated[i], &merged[n++]);
        }
    }
    *merged_count = n;
    return FPROOF_OK;
}

static enum fproof_result fproof_batch_merge_delta(
    const struct fproof_batch_policy *policy,
    const struct fproof_batch_entry *prior_entries, size_t prior_count,
    const struct fproof_batch_member *updated_members, size_t updated_count,
    struct fproof_batch_entry merged[FPROOF_BATCH_MAX], size_t *merged_count)
{
    enum fproof_result r = fproof_batch_merge(
        prior_entries, prior_count, updated_members, updated_count,
        merged, merged_count);
    if (r != FPROOF_OK)
        return r;
    if (policy->require_same_base &&
        !fproof_entries_same_base(merged, *merged_count))
        return FPROOF_BINDING;
    return FPROOF_OK;
}

static enum fproof_result fproof_batch_check_prior_arg(
    const struct fproof_batch_entry *prior_entries, size_t prior_count,
    const uint8_t prior_batch_root[FPROOF_HASH], const uint8_t *out)
{
    if (fproof_overlaps(out, FPROOF_HASH, prior_batch_root, FPROOF_HASH))
        return FPROOF_POLICY;
    if (!prior_count || prior_count > FPROOF_BATCH_MAX)
        return FPROOF_LIMIT;
    if (prior_entries && fproof_overlaps(out, FPROOF_HASH, prior_entries,
                                         prior_count * sizeof *prior_entries))
        return FPROOF_POLICY;
    if (!prior_entries || !prior_batch_root)
        return FPROOF_WIRE;
    return FPROOF_OK;
}

static bool fproof_batch_prior_matches(
    const struct fproof_batch_entry *prior_entries, size_t prior_count,
    const uint8_t prior_batch_root[FPROOF_HASH], bool *prior_valid)
{
    uint8_t computed[FPROOF_HASH];
    *prior_valid = fproof_batch_root(prior_entries, prior_count, computed);
    return *prior_valid && memcmp(computed, prior_batch_root, FPROOF_HASH) == 0;
}

enum fproof_result fproof_admit_batch_delta(
    const struct fproof_batch_policy *policy,
    const struct fproof_batch_entry *prior_entries, size_t prior_count,
    const uint8_t prior_batch_root[FPROOF_HASH],
    const struct fproof_batch_member *updated_members, size_t updated_count,
    uint8_t next_batch_root_out[FPROOF_HASH])
{
    if (!next_batch_root_out || !fproof_valid_batch_policy(policy) ||
        fproof_batch_policy_alias(policy, next_batch_root_out))
        return FPROOF_POLICY;
    enum fproof_result arg = FPROOF_OK;
    fproof_record(&arg, fproof_batch_check_prior_arg(
        prior_entries, prior_count, prior_batch_root, next_batch_root_out));
    fproof_record(&arg, fproof_batch_check_members_arg(
        updated_members, updated_count, next_batch_root_out));
    if (arg != FPROOF_OK)
        return arg;

    bool prior_valid = false;
    enum fproof_result status = FPROOF_OK;
    if (!fproof_batch_prior_matches(prior_entries, prior_count,
                                    prior_batch_root, &prior_valid))
        fproof_record(&status, FPROOF_BINDING);
    fproof_record(&status, fproof_admit_member_list(
        policy, updated_members, updated_count));

    struct fproof_batch_entry merged[FPROOF_BATCH_MAX] = {0};
    size_t merged_count = 0;
    if (prior_valid)
        fproof_record(&status, fproof_batch_merge_delta(
            policy, prior_entries, prior_count,
            updated_members, updated_count, merged, &merged_count));
    if (!prior_valid || status != FPROOF_OK)
        return status;
    return fproof_batch_root(merged, merged_count, next_batch_root_out)
               ? FPROOF_OK : FPROOF_BINDING;
}
