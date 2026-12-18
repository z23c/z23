/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Package manifest SLH-DSA-SHAKE-192s envelope; separate from the standalone package. */

#include "vcs/package_manifest_pq.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs_priv.h"

#include <string.h>

/* The PQ envelope deliberately serializes fields, never native struct padding. */
static bool package_pq_range(const void *p, size_t n)
{
    return p && n <= UINTPTR_MAX - (uintptr_t)p;
}

static bool package_pq_disjoint(const void *a, size_t an,
                                const void *b, size_t bn)
{
    return (uintptr_t)a + an <= (uintptr_t)b ||
           (uintptr_t)b + bn <= (uintptr_t)a;
}

static bool package_pq_ranges(const void *const *p, const size_t *n, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (!package_pq_range(p[i], n[i])) return false;
        for (size_t j = 0; j < i; j++)
            if (!package_pq_disjoint(p[i], n[i], p[j], n[j])) return false;
    }
    return true;
}

static bool package_pq_string_byte(unsigned char c, bool name)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-' ||
           (name ? c == '/' : (c >= 'A' && c <= 'Z'));
}

static bool package_pq_string(const char *s, size_t n, bool name)
{
    size_t end = 0;
    while (end < n && s[end]) {
        unsigned char c = (unsigned char)s[end++];
        if (!package_pq_string_byte(c, name)) return false;
    }
    if (!end || end == n) return false;
    for (; end < n; end++) if (s[end]) return false;
    return true;
}

static bool package_pq_valid(const struct vcs_package_manifest_pq *e)
{
    return package_pq_string(e->version_tag, sizeof(e->version_tag), false) &&
           package_pq_string(e->package_name, sizeof(e->package_name), true);
}

static void package_pq_encode(const struct vcs_package_manifest_pq *e,
                               uint8_t body[VCS_PACKAGE_MANIFEST_PQ_PAYLOAD_BYTES])
{
    memcpy(body, e->manifest_root, 32);
    memcpy(body + 32, e->source_root, 32);
    memcpy(body + 64, e->abi_hash, 32);
    memcpy(body + 96, e->maintainer_pk, 48);
    vcs_wr_u64le(body + 144, e->authored_at_unix);
    vcs_wr_u32le(body + 152, e->dep_count);
    vcs_wr_u32le(body + 156, e->manifest_flags);
    memcpy(body + 160, e->version_tag, 32);
    memcpy(body + 192, e->package_name, 64);
}

static void package_pq_decode(const uint8_t *wire,
                               struct vcs_package_manifest_pq *e)
{
    memcpy(e->manifest_root, wire, 32);
    memcpy(e->source_root, wire + 32, 32);
    memcpy(e->abi_hash, wire + 64, 32);
    memcpy(e->maintainer_pk, wire + 96, 48);
    e->authored_at_unix = vcs_rd_u64le(wire + 144);
    e->dep_count = vcs_rd_u32le(wire + 152);
    e->manifest_flags = vcs_rd_u32le(wire + 156);
    memcpy(e->version_tag, wire + 160, 32);
    memcpy(e->package_name, wire + 192, 64);
    memcpy(e->signature, wire + 256, sizeof(e->signature));
}

bool vcs_package_manifest_pq_sign(const struct vcs_package_manifest_pq *e,
    const uint8_t *sk, size_t sk_len, uint8_t *out, size_t out_cap,
    size_t *out_len)
{
    const void *ranges[] = {e, sk, out, out_len};
    const size_t sizes[] = {sizeof(*e), sk_len, out_cap, sizeof(*out_len)};
    if (!package_pq_ranges(ranges, sizes, 4)) return false;
    *out_len = 0;
    if (sk_len != VCS_PACKAGE_MANIFEST_PQ_SECRET_KEY_BYTES ||
        out_cap < VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES || !package_pq_valid(e))
        return false;
    uint8_t scratch[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES];
    package_pq_encode(e, scratch);
    size_t sig_len = 0;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_MANIFEST_PQ_DOMAIN, scratch, 256, sk, sk_len,
        scratch + 256, VCS_PACKAGE_MANIFEST_PQ_SIGNATURE_BYTES, &sig_len);
    ok = ok && sig_len == VCS_PACKAGE_MANIFEST_PQ_SIGNATURE_BYTES &&
        zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_PACKAGE_MANIFEST_PQ_DOMAIN, scratch, 256, e->maintainer_pk,
            sizeof(e->maintainer_pk), scratch + 256, sig_len);
    if (ok) {
        memcpy(out, scratch, sizeof(scratch));
        *out_len = sizeof(scratch);
    }
    memory_cleanse(scratch, sizeof(scratch));
    return ok;
}

bool vcs_package_manifest_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t *pin, size_t pin_len, struct vcs_package_manifest_pq *out)
{
    const void *ranges[] = {wire, out, pin};
    const size_t sizes[] = {wire_len, sizeof(*out), pin_len};
    if ((!pin && pin_len) || (pin && pin_len != 48) ||
        !package_pq_ranges(ranges, sizes, pin ? 3 : 2) ||
        wire_len != VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES) return false;
    struct vcs_package_manifest_pq candidate = {0};
    package_pq_decode(wire, &candidate);
    bool ok = package_pq_valid(&candidate) &&
        (!pin || memcmp(pin, candidate.maintainer_pk, 48) == 0);
    ok = ok && zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_MANIFEST_PQ_DOMAIN, wire, 256, candidate.maintainer_pk,
        sizeof(candidate.maintainer_pk), candidate.signature,
        sizeof(candidate.signature));
    if (ok) memcpy(out, &candidate, sizeof(candidate));
    memory_cleanse(&candidate, sizeof(candidate));
    return ok;
}

bool vcs_package_manifest_pq_matches_manifest(
    const struct vcs_package_manifest_pq *e,
    const struct vcs_package_manifest *manifest)
{
    if (!package_pq_range(e, sizeof(*e)) || !package_pq_valid(e) ||
        !manifest || manifest->count > VCS_PACKAGE_MAX_FILES ||
        manifest->cap > VCS_PACKAGE_MAX_FILES || manifest->count > manifest->cap ||
        (manifest->count && !manifest->files)) return false;
    /* Validate paths before comparing them; root() validates all remaining
     * fields and aggregate limits after strict order rules out its sort path. */
    for (size_t i = 0; i < manifest->count; i++)
        if (!vcs_package_path_valid(manifest->files[i].path)) return false;
    for (size_t i = 1; i < manifest->count; i++)
        if (strcmp(manifest->files[i - 1].path, manifest->files[i].path) >= 0)
            return false;
    uint8_t root[32];
    bool ok = vcs_package_manifest_root(manifest, root) &&
              memcmp(e->manifest_root, root, sizeof(root)) == 0;
    memory_cleanse(root, sizeof(root));
    return ok;
}
