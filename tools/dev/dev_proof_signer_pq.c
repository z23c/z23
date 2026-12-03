/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pure FIPS 205 SHAKE-192s development proof signatures. */
#include "dev_proof_signer_pq.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/state_root.h"
#if !defined(_WIN32)
#include <sys/stat.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"
#include <string.h>

_Static_assert(ZCL_DEV_PROOF_PQ_PK_BYTES == ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
               "PQ public size");
_Static_assert(ZCL_DEV_PROOF_PQ_SK_BYTES == ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
               "PQ secret size");
_Static_assert(ZCL_DEV_PROOF_PQ_SIG_BYTES == ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
               "PQ signature size");
_Static_assert(ZCL_DEV_PROOF_PQ_SEED_BYTES == ZCL_SLHDSA_SHAKE_192S_KEYGEN_SEED_SIZE,
               "PQ seed size");
_Static_assert(ZCL_DEV_PROOF_PQ_RAND_BYTES == ZCL_SLHDSA_SHAKE_192S_RANDOM_SIZE,
               "PQ randomness size");
_Static_assert(ZCL_DEV_PROOF_PQ_KEY_ID_BYTES == SHA3_256_OUTPUT_SIZE,
               "PQ identifier size");
static const uint8_t pq_context[] = "zcl.dev_proof.pq.v1";
struct pq_span {
    const void *ptr;
    size_t len;
};
static bool pq_span_valid(struct pq_span s)
{
    return s.len == 0 || (s.ptr && s.len <= UINTPTR_MAX - (uintptr_t)s.ptr);
}

static bool pq_overlap(struct pq_span a, struct pq_span b)
{
    if (!a.len || !b.len || !a.ptr || !b.ptr)
        return false;
    uintptr_t left = (uintptr_t)a.ptr;
    uintptr_t right = (uintptr_t)b.ptr;
    return left <= right ? right - left < a.len : left - right < b.len;
}

static bool pq_spans_valid(const struct pq_span *s, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (!pq_span_valid(s[i]))
            return false;
    }
    return true;
}

static bool pq_output_safe(struct pq_span out, const struct pq_span *s, size_t n)
{
    if (!pq_span_valid(out) || !out.ptr)
        return false;
    for (size_t i = 0; i < n; ++i) {
        if (pq_overlap(out, s[i]))
            return false;
    }
    return true;
}

static void pq_clear(struct pq_span out, const struct pq_span *s, size_t n)
{
    if (pq_output_safe(out, s, n))
        memory_cleanse((void *)out.ptr, out.len);
}

struct pq_random {
    const uint8_t *bytes;
    size_t len;
};
static bool pq_random_copy(void *ctx, uint8_t *out, size_t len)
{
    struct pq_random *random = ctx;
    if (!random || len != random->len)
        return false;
    memcpy(out, random->bytes, len);
    return true;
}

bool zcl_dev_proof_pq_keygen(const uint8_t *seed, uint8_t *pk, uint8_t *sk)
{
    struct pq_span inputs[] = {{seed, ZCL_DEV_PROOF_PQ_SEED_BYTES}};
    struct pq_span public = {pk, ZCL_DEV_PROOF_PQ_PK_BYTES};
    struct pq_span secret = {sk, ZCL_DEV_PROOF_PQ_SK_BYTES};
    struct pq_span public_conflicts[] = {inputs[0], secret};
    struct pq_span secret_conflicts[] = {inputs[0], public};
    bool valid = pq_output_safe(public, public_conflicts, 2) &&
                 pq_output_safe(secret, secret_conflicts, 2) && pq_spans_valid(inputs, 1);
    struct pq_random random = {seed, ZCL_DEV_PROOF_PQ_SEED_BYTES};
    if (valid && zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, pq_random_copy, &random,
            pk, public.len, sk, secret.len) == ZCL_SLHDSA_OK)
        return true;
    pq_clear(public, public_conflicts, 2);
    pq_clear(secret, secret_conflicts, 2);
    return false;
}

bool zcl_dev_proof_pq_key_id(uint8_t alg, const uint8_t *pk, uint8_t *out_id)
{
    struct pq_span input = {pk, ZCL_DEV_PROOF_PQ_PK_BYTES};
    struct pq_span output = {out_id, ZCL_DEV_PROOF_PQ_KEY_ID_BYTES};
    if (alg != ZCL_DEV_PROOF_PQ_ALG_SLHDSA_192S || !pq_span_valid(input) ||
        !pq_output_safe(output, &input, 1)) {
        pq_clear(output, &input, 1);
        return false;
    }
    static const uint8_t domain[] = "zcl.dev_proof_key.pq.v1";
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain));
    sha3_256_write(&hash, &alg, 1);
    sha3_256_write(&hash, pk, input.len);
    sha3_256_finalize(&hash, out_id);
    memory_cleanse(&hash, sizeof(hash));
    return true;
}

static bool pq_sign_pure(const uint8_t *msg, size_t len, const uint8_t *sk,
    const uint8_t *random_bytes, bool hedged, uint8_t *pk, uint8_t *sig)
{
    struct pq_span inputs[] = {{msg, len}, {sk, ZCL_DEV_PROOF_PQ_SK_BYTES},
        {random_bytes, hedged ? ZCL_DEV_PROOF_PQ_RAND_BYTES : 0}};
    struct pq_span public = {pk, ZCL_DEV_PROOF_PQ_PK_BYTES};
    struct pq_span signature = {sig, ZCL_DEV_PROOF_PQ_SIG_BYTES};
    struct pq_span public_conflicts[] = {inputs[0], inputs[1], inputs[2], signature};
    struct pq_span signature_conflicts[] = {inputs[0], inputs[1], inputs[2], public};
    bool valid = pq_spans_valid(inputs, 3) &&
        pq_output_safe(public, public_conflicts, 4) &&
        pq_output_safe(signature, signature_conflicts, 4);
    enum zcl_slhdsa_status status = ZCL_SLHDSA_ERR_ARGUMENT;
    if (valid) {
        struct pq_random random = {random_bytes, ZCL_DEV_PROOF_PQ_RAND_BYTES};
        if (hedged)
            status = zcl_slhdsa_sign(ZCL_SLHDSA_SHAKE_192S, sk,
            inputs[1].len, msg, len, pq_context, sizeof(pq_context) - 1,
            pq_random_copy, &random, sig, signature.len);
        else
            status = zcl_slhdsa_sign_deterministic(ZCL_SLHDSA_SHAKE_192S,
            sk, inputs[1].len, msg, len, pq_context, sizeof(pq_context) - 1,
            sig, signature.len);
    }
    if (status == ZCL_SLHDSA_OK) {
        memcpy(pk, sk + ZCL_DEV_PROOF_PQ_SK_BYTES - ZCL_DEV_PROOF_PQ_PK_BYTES,
            public.len);
        return true;
    }
    pq_clear(public, public_conflicts, 4);
    pq_clear(signature, signature_conflicts, 4);
    return false;
}

bool zcl_dev_proof_pq_sign_deterministic(const uint8_t *msg, size_t len,
    const uint8_t *sk, uint8_t *pk, uint8_t *sig)
{
    return pq_sign_pure(msg, len, sk, NULL, false, pk, sig);
}

bool zcl_dev_proof_pq_sign_hedged(const uint8_t *msg, size_t len,
    const uint8_t *sk, const uint8_t *opt_rand, uint8_t *pk, uint8_t *sig)
{
    return pq_sign_pure(msg, len, sk, opt_rand, true, pk, sig);
}

bool zcl_dev_proof_pq_verify(const uint8_t *msg, size_t len,
    const uint8_t *pk, const uint8_t *sig)
{
    struct pq_span inputs[] = {{msg, len}, {pk, ZCL_DEV_PROOF_PQ_PK_BYTES},
        {sig, ZCL_DEV_PROOF_PQ_SIG_BYTES}};
    if (!pq_spans_valid(inputs, 3))
        return false;
    return zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_192S, pk, inputs[1].len,
        msg, len, pq_context, sizeof(pq_context) - 1, sig, inputs[2].len) == ZCL_SLHDSA_OK;
}

/* Owner-local PQ identity: an exact hex secret key and explicit trust list. */

static bool pqf_fail(const char **why, const char *reason)
{
    if (why) *why = reason;
    return false;
}

static bool pqf_dir(char *dir, size_t cap, bool create)
{
    char root[4096];
    uintptr_t retained = 0;
    if (!(create ? platform_state_root(root, sizeof(root)) :
                   platform_state_root_existing(root, sizeof(root)))) return false;
    int n = snprintf(dir, cap, "%s/proof-signer", root);
    if (n <= 0 || (size_t)n >= cap) return false;
    if (create) return platform_private_directory_ensure(dir);
    if (!platform_private_directory_open_validated_traverse(dir, &retained))
        return platform_private_path_absent(dir);
    platform_private_directory_close(retained);
    return true;
}

static bool pqf_paths(char *key, size_t kc, char *allow, size_t ac,
                      bool create)
{
    char dir[4096], kp[4096], ap[4096];
    if (!pqf_dir(dir, sizeof(dir), create)) return false;
    int n = snprintf(kp, sizeof(kp), "%s/dev_proof_signer_pq.key", dir);
    if (n <= 0 || (size_t)n >= sizeof(kp)) return false;
    n = snprintf(ap, sizeof(ap), "%s/dev_proof_signers_pq.allowlist", dir);
    if (n <= 0 || (size_t)n >= sizeof(ap)) return false;
    if ((key && kc <= strlen(kp)) || (allow && ac <= strlen(ap))) return false;
    if (key) memcpy(key, kp, strlen(kp) + 1u);
    if (allow) memcpy(allow, ap, strlen(ap) + 1u);
    return true;
}

bool zcl_dev_proof_pq_paths(char *key, size_t kc, char *allow, size_t ac)
{
    struct pq_span k = {key, key ? kc : 0}, a = {allow, allow ? ac : 0};
    struct pq_span ranges[] = {k, a};
    if (pq_spans_valid(ranges, 2) && !pq_overlap(k, a) &&
        pqf_paths(key, kc, allow, ac, true))
        return true;
    if (k.len && pq_output_safe(k, &a, 1)) key[0] = '\0';
    if (a.len && pq_output_safe(a, &k, 1)) allow[0] = '\0';
    return false;
}

static bool pqf_read(const char *path, uint8_t sk[96], bool *present)
{
    struct platform_private_file f;
    char hex[194] = {0};
    uint64_t size = 0;
    *present = false;
    platform_private_file_init(&f);
    if (!platform_private_file_open_observation(path, &f))
        return platform_private_path_absent(path);
    bool ok = platform_private_file_validate_owner_private(&f) &&
              platform_private_file_size(&f, &size) && (size == 192u || size == 193u) &&
              platform_private_file_read_at(&f, hex, (size_t)size, 0) &&
              (size == 192u || hex[192] == '\n');
    platform_private_file_close(&f);
    hex[192] = 0; /* Also accept existing newline-free keys. */
    if (ok) ok = !memchr(hex, 0, 192u) && zcl_hex_decode(hex, sk, 96u);
    memory_cleanse(hex, sizeof(hex));
    *present = ok;
    return ok;
}

static bool pqf_write_key(struct platform_private_file *file, uint8_t sk[96])
{
#if !defined(_WIN32)
    if (fchmod((int)file->native, 0600) != 0) return false;
#endif
    if (!platform_private_file_validate_owner_private(file)) return false;
    uint8_t seed[72], pk[48];
    char hex[193];
    bool ok = rng_fill(seed, sizeof(seed)) && zcl_dev_proof_pq_keygen(seed, pk, sk);
    memory_cleanse(seed, sizeof(seed));
    if (!ok) return false;
    zcl_hex_encode(sk, 96u, hex);
    hex[192] = '\n';
    ok = platform_private_file_write_at(file, hex, sizeof(hex), 0) &&
         platform_private_file_authority_flush(file);
    memory_cleanse(hex, sizeof(hex));
    return ok;
}

static bool pqf_create(const char *path, uint8_t sk[96], bool *exists)
{
    char staging[4096], destination[4096], parent[4096], suffix[33];
    uint8_t nonce[16];
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_path_resolve(path, destination, sizeof(destination),
                                       parent, sizeof(parent)) ||
        !rng_fill(nonce, sizeof(nonce))) return false;
    zcl_hex_encode(nonce, sizeof(nonce), suffix);
    int n = snprintf(staging, sizeof(staging), "%s/.pq-%s", parent, suffix);
    if (n <= 0 || (size_t)n >= sizeof(staging) ||
        !platform_private_file_create(staging, &file)) return false;
    bool ok = pqf_write_key(&file, sk) &&
              platform_private_file_publish_no_clobber(&file, staging, destination, exists);
    if (!ok || *exists) {
        if (!platform_private_file_retire(&file, staging)) ok = false;
    }
    platform_private_file_close(&file);
    bool synced = platform_private_parent_flush(parent);
    if (ok && synced && !*exists)
        LOG_INFO("dev-proof-pq", "signer_key_created path=%s", path);
    return ok && synced;
}

static bool pqf_load(uint8_t sk[96], bool create, bool *present,
                     const char **why)
{
    char path[4096];
    *present = false;
    if (!pqf_paths(path, sizeof(path), NULL, 0, create) ||
        !pqf_read(path, sk, present))
        return pqf_fail(why, "signer_key_unreadable");
    if (*present || !create) return true;
    bool exists = false;
    if (!pqf_create(path, sk, &exists)) return pqf_fail(why, "signer_key_unreadable");
    if (!exists) {
        *present = true;
        return true;
    }
    if (pqf_read(path, sk, present) && *present) return true;
    return pqf_fail(why, "signer_key_unreadable");
}

static bool pqf_reason(const char **why, const struct pq_span *ranges,
                        size_t count, const char *reason)
{
    struct pq_span output = {why, why ? sizeof(*why) : 0};
    if (!why) return true;
    if (!pq_output_safe(output, ranges, count)) return false;
    *why = reason;
    return true;
}

static void pqf_clear_output(struct pq_span output,
                             const struct pq_span *ranges, size_t count,
                             const char **why)
{
    struct pq_span reason = {why, why ? sizeof(*why) : 0};
    if (pq_output_safe(output, &reason, 1)) pq_clear(output, ranges, count);
}

bool zcl_dev_proof_pq_public(uint8_t *pk, bool *present, const char **why)
{
    uint8_t sk[96] = {0};
    bool have = false;
    struct pq_span p = {pk, 48u}, h = {present, sizeof(*present)};
    struct pq_span ranges[] = {p, h};
    bool valid = pq_spans_valid(ranges, 2) && pq_output_safe(p, &h, 1) &&
                 pq_output_safe(h, &p, 1);
    bool reason_safe = pqf_reason(why, ranges, 2, NULL);
    bool ok = valid && reason_safe;
    if (ok) ok = pqf_load(sk, false, &have, why);
    if (ok) {
        memcpy(pk, sk + ZCL_DEV_PROOF_PQ_PK_BYTES, ZCL_DEV_PROOF_PQ_PK_BYTES);
        *present = have;
    } else {
        pqf_clear_output(p, &h, 1, why);
        pqf_clear_output(h, &p, 1, why);
        if (!valid) (void)pqf_reason(why, ranges, 2, "signer_arguments_invalid");
    }
    memory_cleanse(sk, sizeof(sk));
    return ok;
}

/* Only complete hex keys count after trimming horizontal whitespace. */
static bool pqf_line(const char *line, size_t size, const uint8_t *pk, bool *found)
{
    uint8_t decoded[48];
    char text[97];
    size_t begin = 0;
    if (memchr(line, 0, size)) return false;
    while (begin < size && (line[begin] == ' ' || line[begin] == '\t')) begin++;
    while (size > begin && (line[size-1] == ' ' || line[size-1] == '\t' || line[size-1] == '\r')) size--;
    if (begin == size || line[begin] == '#') return true;
    if (size - begin != 96u) return false;
    memcpy(text, line + begin, 96u);
    text[96] = 0;
    if (!zcl_hex_decode(text, decoded, sizeof(decoded))) return false;
    if (memcmp(decoded, pk, sizeof(decoded)) == 0) *found = true;
    return true;
}

static bool pqf_allowed(const uint8_t *pk)
{
    char path[4096];
    struct platform_private_file f;
    uint64_t size = 0;
    if (!pqf_paths(NULL, 0, path, sizeof(path), false)) return false;
    platform_private_file_init(&f);
    if (!platform_private_file_open_observation(path, &f)) return false;
    bool ok = platform_private_file_validate_owner_private(&f) &&
              platform_private_file_size(&f, &size) && size <= 65536u;
    char *text = ok ? zcl_malloc((size_t)size + 1u, "dev-proof-pq-allow") : NULL;
    if (text) ok = platform_private_file_read_at(&f, text, (size_t)size, 0);
    platform_private_file_close(&f);
    if (!text) return false;
    bool found = false;
    size_t start = 0;
    for (size_t i = 0; ok && i <= (size_t)size; i++) {
        if (i != (size_t)size && text[i] != '\n') continue;
        ok = pqf_line(text + start, i - start, pk, &found);
        start = i + 1u;
    }
    free(text);
    return ok && found;
}


bool zcl_dev_proof_pq_sign(const uint8_t *msg, size_t len, uint8_t *pk,
                          uint8_t *sig, const char **why)
{
    uint8_t sk[96] = {0}, random[24] = {0};
    bool have = false;
    struct pq_span input = {msg, len}, p = {pk, 48u}, s = {sig, 16224u};
    struct pq_span ranges[] = {input, p, s};
    struct pq_span pc[] = {input, s}, sc[] = {input, p};
    bool valid = pq_spans_valid(ranges, 3) && pq_output_safe(p, pc, 2) &&
                 pq_output_safe(s, sc, 2);
    bool reason_safe = pqf_reason(why, ranges, 3, NULL);
    bool ok = valid && reason_safe;
    if (ok) ok = pqf_load(sk, true, &have, why);
    if (ok) ok = have && rng_fill(random, sizeof(random));
    if (ok) ok = zcl_dev_proof_pq_sign_hedged(msg, len, sk, random, pk, sig);
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(random, sizeof(random));
    if (!ok) {
        pqf_clear_output(p, pc, 2, why);
        pqf_clear_output(s, sc, 2, why);
        const char *reason = valid ? "signer_key_unreadable" : "signer_arguments_invalid";
        (void)pqf_reason(why, ranges, 3, reason);
    }
    return ok;
}

bool zcl_dev_proof_pq_verify_trusted(const uint8_t *msg, size_t len,
                                    const uint8_t *pk, const uint8_t *sig,
                                    const char **why)
{
    uint8_t own[48];
    bool present = false;
    struct pq_span ranges[] = {{msg, len}, {pk, 48u}, {sig, 16224u}};
    bool valid = pq_spans_valid(ranges, 3);
    bool safe = pqf_reason(why, ranges, 3, valid ? NULL : "signer_arguments_invalid");
    if (!valid || !safe) return false;
    if (!zcl_dev_proof_pq_public(own, &present, why)) return false;
    if (!(present && memcmp(own, pk, sizeof(own)) == 0) && !pqf_allowed(pk))
        return pqf_fail(why, "signer_unknown");
    if (!zcl_dev_proof_pq_verify(msg, len, pk, sig))
        return pqf_fail(why, "signature_invalid");
    return true;
}
