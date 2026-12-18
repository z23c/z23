/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * vcs_seal — implementation. See vcs/vcs_seal.h. */

#include "vcs/vcs_seal.h"
#include "vcs/vcs_object.h"

#include "vcs_priv.h"

#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "slhdsa/slhdsa_envelope.h"

#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "platform/glob_match.h"

#if defined(_WIN32)
#include "platform/file_metadata.h"
#include "platform/file_stream.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const k_default_globs[] = {
    "core/",
    "domain/consensus/",
    "lib/consensus/",
    "core/modules/validation/",
    "core/modules/chain/",
    "core/modules/mining/",
    "engine/jobs/",
};
#define K_DEFAULT_GLOB_COUNT \
    (sizeof(k_default_globs) / sizeof(k_default_globs[0]))

void vcs_seal_free_globs(char **globs, size_t n)
{
    if (!globs) return;
    for (size_t i = 0; i < n; i++)
        free(globs[i]);
    free(globs);
}

static bool globs_from_default(char ***out_globs, size_t *out_n)
{
    char **g = zcl_calloc(K_DEFAULT_GLOB_COUNT, sizeof(*g), "vcs_globs");
    if (!g)
        LOG_FAIL("vcs", "Not enough memory to load the default protected paths. Close other applications and try again.");
    for (size_t i = 0; i < K_DEFAULT_GLOB_COUNT; i++) {
        g[i] = zcl_strdup(k_default_globs[i], "vcs_glob");
        if (!g[i]) {
            vcs_seal_free_globs(g, i);
            LOG_FAIL("vcs", "Not enough memory to copy a default protected path. Close other applications and try again.");
        }
    }
    *out_globs = g;
    *out_n = K_DEFAULT_GLOB_COUNT;
    return true;
}

/* True when all pointer arguments to vcs_seal_load_globs are non-NULL. */
static bool load_globs_args_present(const char *repo_root, char ***out_globs,
                                    size_t *out_n)
{
    return repo_root && out_globs && out_n;
}

/* Strip trailing newline/CR and leading whitespace from one sealed_paths
 * line; returns the glob text, or NULL when the line is blank or comment. */
static char *parse_sealed_path_line(char *line)
{
    /* strip trailing newline / CR */
    size_t l = strlen(line);
    while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r'))
        line[--l] = '\0';
    /* strip leading whitespace */
    char *s = line;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0' || *s == '#')
        return NULL;
    return s;
}

/* Make room in the glob array for one more entry; returns the array
 * (possibly moved), or NULL when the growth allocation fails. */
static char **glob_array_reserve(char **g, size_t count, size_t *cap)
{
    if (count != *cap)
        return g;
    size_t ncap = *cap ? *cap * 2 : 16;
    char **ng = zcl_realloc(g, ncap * sizeof(*ng), "vcs_globs");
    if (ng)
        *cap = ncap;
    return ng;
}

#if defined(_WIN32)
static bool open_sealed_paths(const char *path, FILE **out)
{
    *out = NULL;
    struct platform_file_metadata named, opened;
    enum platform_file_metadata_result shape = platform_file_metadata_read(path, &named);
    if (shape == PLATFORM_FILE_METADATA_MISSING)
        return true;
    if (shape != PLATFORM_FILE_METADATA_OK || named.links != 1)
        LOG_FAIL("vcs", "Unsafe sealed_paths file: %s", path);
    FILE *f = platform_file_stream_open_read(path);
    if (!f)
        LOG_FAIL("vcs", "Could not read sealed_paths: %s", path);
    if (platform_file_metadata_read_fd(platform_file_stream_fd(f), &opened) !=
            PLATFORM_FILE_METADATA_OK || named.device != opened.device ||
        named.inode != opened.inode || opened.links != 1) {
        fclose(f);
        LOG_FAIL("vcs", "sealed_paths changed while opening it: %s", path);
    }
    *out = f;
    return true;
}
#endif

bool vcs_seal_load_globs(const char *repo_root, char ***out_globs, size_t *out_n)
{
    if (!load_globs_args_present(repo_root, out_globs, out_n))
        LOG_FAIL("vcs", "null arg to load_globs");
    *out_globs = NULL;
    *out_n = 0;

    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/.zvcs/sealed_paths", repo_root);
    if (n <= 0 || (size_t)n >= sizeof(path))
        LOG_FAIL("vcs", "sealed_paths path too long");

#if defined(_WIN32)
    FILE *f;
    if (!open_sealed_paths(path, &f))
        return false;
#else
    FILE *f = fopen(path, "re");
#endif
    if (!f)
        return globs_from_default(out_globs, out_n);

    char **g = NULL;
    size_t count = 0, cap = 0;
    char line[VCS_PATH_MAX + 2];
    bool ok = true;
    while (fgets(line, sizeof(line), f)) {
        char *s = parse_sealed_path_line(line);
        if (!s)
            continue;
        char **ng = glob_array_reserve(g, count, &cap);
        if (!ng) { ok = false; break; }
        g = ng;
        g[count] = zcl_strdup(s, "vcs_glob");
        if (!g[count]) { ok = false; break; }
        count++;
    }
#if defined(_WIN32)
    if (ferror(f)) ok = false;
#endif
    fclose(f);
    if (!ok) {
        vcs_seal_free_globs(g, count);
#if defined(_WIN32)
        LOG_FAIL("vcs", "Could not load sealed_paths");
#else
        LOG_FAIL("vcs", "load_globs alloc failed");
#endif
    }
    if (count == 0) {
        /* An empty/all-comment file means "seal nothing", which is a valid
         * (if unusual) choice — honour it rather than silently defaulting. */
        free(g);
        *out_globs = NULL;
        *out_n = 0;
        return true;
    }
    *out_globs = g;
    *out_n = count;
    return true;
}

bool vcs_seal_path_matches(const char *path, char *const *globs, size_t nglobs)
{
    if (!path || !globs)
        return false;
    for (size_t i = 0; i < nglobs; i++) {
        const char *g = globs[i];
        if (!g || !g[0])
            continue;
        size_t gl = strlen(g);
        if (g[gl - 1] == '/') {
            if (strncmp(path, g, gl) == 0)
                return true;
        } else if (platform_glob_match(g, path, true)) {
            return true;
        }
    }
    return false;
}

static int hash_cmp(const void *a, const void *b)
{
    return memcmp(a, b, 32);
}

bool vcs_sealset_hash(const struct vcs_manifest *m, char *const *globs,
                      size_t nglobs, uint8_t out[32])
{
    if (!m || !out)
        LOG_FAIL("vcs", "null arg to sealset_hash");

    uint8_t (*hashes)[32] = NULL;
    size_t count = 0;
    if (m->count > 0) {
        hashes = zcl_malloc(m->count * 32, "vcs_sealset_hashes");
        if (!hashes)
            LOG_FAIL("vcs", "malloc sealset hashes");
    }
    for (size_t i = 0; i < m->count; i++) {
        if (!vcs_seal_path_matches(m->entries[i].path, globs, nglobs))
            continue;
        if (!vcs_manifest_entry_hash(&m->entries[i], hashes[count])) {
            free(hashes);
            LOG_FAIL("vcs", "entry_hash in sealset");
        }
        count++;
    }
    if (count > 1)
        qsort(hashes, count, 32, hash_cmp);

    uint8_t tag = VCS_TAG_SEALSET;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, &tag, 1);
    for (size_t i = 0; i < count; i++)
        sha3_256_write(&ctx, hashes[i], 32);
    sha3_256_finalize(&ctx, out);
    free(hashes);
    return true;
}

bool vcs_seal_grant_unseal(struct vcs_index *idx,
                           const uint8_t authorized_sealset[32])
{
    if (!idx || !authorized_sealset)
        LOG_FAIL("vcs", "null arg to grant_unseal");
    if (!vcs_index_begin(idx))
        LOG_FAIL("vcs", "grant_unseal: begin");
    if (!vcs_index_meta_set_in_tx(idx, VCS_SEAL_TOKEN_KEY, authorized_sealset,
                                  32)) {
        vcs_index_rollback(idx);
        LOG_FAIL("vcs", "grant_unseal: write");
    }
    if (!vcs_index_commit(idx))
        LOG_FAIL("vcs", "grant_unseal: commit");
    return true;
}

/* Shared read-only decision: OK when new_sealset==pin (or no pin yet), OK
 * when a token authorizing exactly new_sealset exists, REFUSED otherwise.
 * Never mutates the index. `*out_token_matched` (if non-NULL) reports
 * whether the OK verdict came from a matching token that a caller wanting
 * the consuming behavior (vcs_seal_check) still needs to spend. */
static enum vcs_seal_result seal_decide(struct vcs_index *idx,
                                        const uint8_t new_sealset[32],
                                        bool *out_token_matched)
{
    if (out_token_matched)
        *out_token_matched = false;
    if (!idx || !new_sealset)
        return VCS_SEAL_ERROR;

    uint8_t pin[32];
    bool have_pin = false;
    if (!vcs_index_seal_pin_get(idx, pin, &have_pin))
        return VCS_SEAL_ERROR;

    /* No pin yet (first snapshot) or unchanged: nothing to protect. */
    if (!have_pin || memcmp(pin, new_sealset, 32) == 0)
        return VCS_SEAL_OK;

    /* Changed — require a token authorizing exactly this new sealset. */
    uint8_t token[32];
    size_t tlen = 0;
    bool have_token = false;
    if (!vcs_index_meta_get(idx, VCS_SEAL_TOKEN_KEY, token, sizeof(token),
                            &tlen, &have_token))
        return VCS_SEAL_ERROR;
    if (!have_token || tlen != 32 || memcmp(token, new_sealset, 32) != 0)
        return VCS_SEAL_REFUSED;

    if (out_token_matched)
        *out_token_matched = true;
    return VCS_SEAL_OK;
}

enum vcs_seal_result vcs_seal_check(struct vcs_index *idx,
                                    const uint8_t new_sealset[32])
{
    bool token_matched = false;
    enum vcs_seal_result r = seal_decide(idx, new_sealset, &token_matched);
    if (r != VCS_SEAL_OK || !token_matched)
        return r;

    /* Valid one-shot token: consume it and allow. */
    if (!vcs_index_begin(idx))
        return VCS_SEAL_ERROR;
    if (!vcs_index_meta_delete_in_tx(idx, VCS_SEAL_TOKEN_KEY)) {
        vcs_index_rollback(idx);
        return VCS_SEAL_ERROR;
    }
    if (!vcs_index_commit(idx))
        return VCS_SEAL_ERROR;
    return VCS_SEAL_OK;
}

enum vcs_seal_result vcs_seal_peek(struct vcs_index *idx,
                                   const uint8_t new_sealset[32])
{
    return seal_decide(idx, new_sealset, NULL);
}

/* PQ snapshot evidence is independent of the legacy unseal token lifecycle. */
struct seal_pq_region {
    const void *ptr;
    size_t len;
};

static bool seal_pq_regions_valid(const struct seal_pq_region *r, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uintptr_t start = (uintptr_t)r[i].ptr;
        if (!r[i].ptr || r[i].len > UINTPTR_MAX - start)
            LOG_FAIL("vcs", "PQ seal invalid address range");
        for (size_t j = 0; j < i; j++) {
            uintptr_t other = (uintptr_t)r[j].ptr;
            if (start < other + r[j].len && other < start + r[i].len)
                LOG_FAIL("vcs", "PQ seal overlapping argument ranges");
        }
    }
    return true;
}

static bool seal_pq_label_byte(unsigned char c)
{
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '.' || c == '_' || c == '/' || c == '-';
}

static bool seal_pq_metadata_valid(const struct vcs_seal_pq *seal)
{
    if (seal->file_count == 0 || seal->seal_label[0] == '\0')
        LOG_FAIL("vcs", "PQ seal requires files and a label");
    bool ended = false;
    for (size_t i = 0; i < sizeof seal->seal_label; i++) {
        unsigned char c = (unsigned char)seal->seal_label[i];
        if (c == 0) ended = true;
        else if (ended || !seal_pq_label_byte(c))
            LOG_FAIL("vcs", "PQ seal label is not canonical");
    }
    if (!ended) LOG_FAIL("vcs", "PQ seal label is unterminated");
    return true;
}

static void seal_pq_encode(const struct vcs_seal_pq *seal, uint8_t *wire)
{
    memcpy(wire, seal->tree_root, 32);
    memcpy(wire + 32, seal->commit_root, 32);
    memcpy(wire + 64, seal->policy_root, 32);
    memcpy(wire + 96, seal->sealer_pk, 48);
    zcl_write_u64_le(wire + 144, seal->sealed_at_unix);
    zcl_write_u64_le(wire + 152, seal->file_count);
    zcl_write_u32_le(wire + 160, seal->seal_flags);
    memcpy(wire + 164, seal->seal_label, 64);
}

static void seal_pq_decode(const uint8_t *wire, struct vcs_seal_pq *seal)
{
    memset(seal, 0, sizeof *seal);
    memcpy(seal->tree_root, wire, 32);
    memcpy(seal->commit_root, wire + 32, 32);
    memcpy(seal->policy_root, wire + 64, 32);
    memcpy(seal->sealer_pk, wire + 96, 48);
    seal->sealed_at_unix = zcl_read_u64_le(wire + 144);
    seal->file_count = zcl_read_u64_le(wire + 152);
    seal->seal_flags = zcl_read_u32_le(wire + 160);
    memcpy(seal->seal_label, wire + 164, 64);
}

static bool seal_pq_signature_valid(const uint8_t *wire)
{
    return zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_SEAL_PQ_DOMAIN, wire, VCS_SEAL_PQ_METADATA_BYTES,
        wire + 96, VCS_SEAL_PQ_PUBLIC_KEY_BYTES,
        wire + VCS_SEAL_PQ_METADATA_BYTES, VCS_SEAL_PQ_SIGNATURE_BYTES);
}

bool vcs_seal_pq_sign(const struct vcs_seal_pq *seal, const uint8_t *sk,
                      size_t sk_len, uint8_t *out, size_t out_cap,
                      size_t *out_len)
{
    const struct seal_pq_region regions[] = {
        {seal, sizeof *seal}, {sk, sk_len}, {out, out_cap},
        {out_len, sizeof *out_len}
    };
    if (!seal_pq_regions_valid(regions, 4))
        LOG_FAIL("vcs", "PQ seal sign arguments alias or wrap");
    if (sk_len != VCS_SEAL_PQ_SECRET_KEY_BYTES ||
        out_cap < VCS_SEAL_PQ_WIRE_BYTES)
        LOG_FAIL("vcs", "PQ seal sign key size or output capacity");
    if (!seal_pq_metadata_valid(seal))
        LOG_FAIL("vcs", "PQ seal sign invalid metadata");
    uint8_t scratch[VCS_SEAL_PQ_WIRE_BYTES];
    seal_pq_encode(seal, scratch);
    size_t sig_len = 0;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_SEAL_PQ_DOMAIN, scratch, VCS_SEAL_PQ_METADATA_BYTES, sk, sk_len,
        scratch + VCS_SEAL_PQ_METADATA_BYTES, VCS_SEAL_PQ_SIGNATURE_BYTES,
        &sig_len);
    ok = ok && sig_len == VCS_SEAL_PQ_SIGNATURE_BYTES &&
         seal_pq_signature_valid(scratch);
    if (ok) {
        memcpy(out, scratch, sizeof scratch);
        *out_len = sizeof scratch;
    }
    memory_cleanse(scratch, sizeof scratch);
    if (!ok) LOG_FAIL("vcs", "PQ seal signing or self-verification failed");
    return true;
}

bool vcs_seal_pq_verify(const uint8_t *wire, size_t wire_len,
                        const uint8_t *sealer_pin, struct vcs_seal_pq *out)
{
    const struct seal_pq_region regions[] = {
        {wire, wire_len}, {out, sizeof *out},
        {sealer_pin, VCS_SEAL_PQ_PUBLIC_KEY_BYTES}
    };
    size_t nregions = sealer_pin ? 3 : 2;
    if (!seal_pq_regions_valid(regions, nregions))
        LOG_FAIL("vcs", "PQ seal verify arguments alias or wrap");
    if (wire_len != VCS_SEAL_PQ_WIRE_BYTES)
        LOG_FAIL("vcs", "PQ seal wire length mismatch");
    if (sealer_pin && memcmp(sealer_pin, wire + 96, 48) != 0)
        LOG_FAIL("vcs", "PQ seal signer pin mismatch");
    struct vcs_seal_pq decoded;
    seal_pq_decode(wire, &decoded);
    if (!seal_pq_metadata_valid(&decoded))
        LOG_FAIL("vcs", "PQ seal verify invalid metadata");
    if (!seal_pq_signature_valid(wire))
        LOG_FAIL("vcs", "PQ seal signature invalid");
    memcpy(out, &decoded, sizeof decoded);
    return true;
}

bool vcs_seal_pq_matches_seal(const struct vcs_seal_pq *a,
                              const struct vcs_seal_pq *b)
{
    const struct seal_pq_region regions[] = {
        {a, sizeof *a}, {b, sizeof *b}
    };
    if (!seal_pq_regions_valid(regions, 2))
        LOG_FAIL("vcs", "PQ seal comparison arguments alias or wrap");
    if (!seal_pq_metadata_valid(a) || !seal_pq_metadata_valid(b))
        LOG_FAIL("vcs", "PQ seal comparison invalid metadata");
    uint8_t aw[VCS_SEAL_PQ_METADATA_BYTES], bw[VCS_SEAL_PQ_METADATA_BYTES];
    seal_pq_encode(a, aw);
    seal_pq_encode(b, bw);
    bool equal = memcmp(aw, bw, sizeof aw) == 0;
    memory_cleanse(aw, sizeof aw);
    memory_cleanse(bw, sizeof bw);
    if (!equal)
        LOG_FAIL("vcs", "PQ seal metadata differs");
    return true;
}
