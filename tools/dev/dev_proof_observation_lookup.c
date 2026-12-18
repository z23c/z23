/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded receiver-local projection of signed test observations. */

#include "dev_proof_observation_lookup.h"
#include "dev_proof_signer.h"

#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "vcs/vcs_object.h"

#include <stdlib.h>
#include <string.h>

#define OBS_LOG "dev.proof.observation"

static_assert(ZCL_DEV_PROOF_ROOT_BYTES == 32u, "observation root width");
static_assert(ZCL_DEV_PROOF_PUBKEY_BYTES == ZCL_DEV_PROOF_ROOT_BYTES,
              "observation pubkey width");
static_assert(ZCL_DEV_VERDICT_LEAF_KEY_BYTES == ZCL_DEV_PROOF_ROOT_BYTES,
              "observation key width");
static_assert(ZCL_DEV_OBSERVATION_MAX_DOMAINS <= 16u, "domain bitset width");
static_assert(ZCL_DEV_OBSERVATION_MAX_DOMAINS <= ZCL_DEV_PROOF_SIGNER_MAX_CHECKS,
              "all domain signers must fit in one trust scan");

/* Equality of 32-byte roots, keys, and producer pubkeys. */
static bool obs_eq32(const uint8_t *a, const uint8_t *b)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < ZCL_DEV_PROOF_ROOT_BYTES; i++)
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    return diff == 0;
}

static bool nonzero(const uint8_t root[ZCL_DEV_PROOF_ROOT_BYTES])
{
    uint8_t any = 0;
    for (size_t i = 0; i < ZCL_DEV_PROOF_ROOT_BYTES; i++) any |= root[i];
    return any != 0;
}

static bool valid_query(const struct zcl_dev_observation_query *query)
{
    return query && query->group && query->group[0] && query->now_unix != 0 &&
           nonzero(query->key) &&
           query->required_independent_domains != 0 &&
           query->required_independent_domains <= ZCL_DEV_OBSERVATION_MAX_DOMAINS;
}

static bool domain_pair_ok(const struct zcl_dev_observation_domain *domains,
                           size_t i)
{
    for (size_t j = 0; j < i; j++) {
        bool same_pub = obs_eq32(domains[i].producer_pubkey,
                                 domains[j].producer_pubkey);
        bool same_root = obs_eq32(domains[i].domain_root,
                                  domains[j].domain_root);
        if (same_pub && !same_root) return false;
    }
    return true;
}

static bool valid_domains(const struct zcl_dev_observation_domain *domains,
                          size_t domain_count)
{
    if (domain_count > ZCL_DEV_OBSERVATION_MAX_DOMAINS) return false;
    for (size_t i = 0; i < domain_count; i++) {
        if (!nonzero(domains[i].domain_root) ||
            !nonzero(domains[i].producer_pubkey)) return false;
        if (!domain_pair_ok(domains, i)) return false;
    }
    return true;
}

static bool valid_inputs(const struct zcl_dev_observation_query *query,
                         const struct zcl_dev_observation_object *objects,
                         size_t object_count,
                         const struct zcl_dev_observation_domain *domains,
                         size_t domain_count)
{
    if (object_count > ZCL_DEV_OBSERVATION_MAX_ROOTS ||
        domain_count > ZCL_DEV_OBSERVATION_MAX_DOMAINS ||
        (object_count && !objects) || (domain_count && !domains))
        return false;
    return valid_query(query) &&
           valid_domains(domains, domain_count);
}

static bool fresh(const struct zcl_dev_observation_query *query,
                  uint64_t observed_unix)
{
    if (observed_unix > query->now_unix)
        return observed_unix - query->now_unix <= query->max_future_seconds;
    return query->now_unix - observed_unix <= query->max_age_seconds;
}

static int domain_index(const struct zcl_dev_observation_domain *domains,
                        size_t count, const uint8_t pubkey[32])
{
    if (count > ZCL_DEV_OBSERVATION_MAX_DOMAINS) return -1;
    for (size_t i = 0; i < count; i++) {
        if (obs_eq32(domains[i].producer_pubkey, pubkey))
            return (int)i;
    }
    return -1;
}

static uint16_t domain_bit(size_t domain)
{
    if (domain >= ZCL_DEV_OBSERVATION_MAX_DOMAINS) return 0;
    return (uint16_t)(1u << (unsigned)domain);
}

static uint32_t unique_domains(uint16_t indices,
                               const struct zcl_dev_observation_domain *domains,
                               size_t count)
{
    uint32_t unique = 0;
    size_t n = count;
    if (n > ZCL_DEV_OBSERVATION_MAX_DOMAINS)
        n = ZCL_DEV_OBSERVATION_MAX_DOMAINS;
    for (size_t i = 0; i < n; i++) {
        if ((indices & domain_bit(i)) == 0) continue;
        bool prior = false;
        for (size_t j = 0; j < i; j++) {
            if ((indices & domain_bit(j)) != 0 &&
                obs_eq32(domains[i].domain_root, domains[j].domain_root))
                prior = true;
        }
        if (!prior) unique++;
    }
    return unique;
}

static bool decode_object(const struct zcl_dev_observation_object *object,
                          size_t index, struct zcl_dev_verdict_leaf_v1 *leaf)
{
    if (!object->wire || object->wire_len != ZCL_DEV_VERDICT_LEAF_WIRE_BYTES ||
        !nonzero(object->root)) {
        LOG_ERROR(OBS_LOG, "missing local observation object %zu", index);
        return false;
    }
    uint8_t derived[32];
    char why[96];
    if (!zcl_dev_verdict_leaf_parse(object->wire, object->wire_len,
                                    leaf, why, sizeof(why)) ||
        !zcl_dev_verdict_leaf_root(leaf, derived, why, sizeof(why)) ||
        !obs_eq32(derived, object->root)) {
        LOG_ERROR(OBS_LOG, "local observation object %zu root or wire invalid",
                  index);
        return false;
    }
    return true;
}

/* Root addresses are public. Probe a half-full table at worst and compare
 * the entire address on collisions. Decode even duplicates before probing. */
#define OBS_BUCKETS (2u * ZCL_DEV_OBSERVATION_MAX_ROOTS)
static bool seen_root(uint16_t buckets[OBS_BUCKETS],
    const struct zcl_dev_observation_object *objects, size_t index)
{
    const uint8_t *root = objects[index].root;
    size_t slot = ((size_t)root[0] * 256u + root[1]) % OBS_BUCKETS;
    while (buckets[slot]) {
        if (obs_eq32(objects[buckets[slot] - 1u].root, root)) return true;
        slot = (slot + 1u) % OBS_BUCKETS;
    }
    buckets[slot] = (uint16_t)(index + 1u);
    return false;
}

struct observation_scan {
    struct zcl_dev_proof_signer_check checks[ZCL_DEV_OBSERVATION_MAX_DOMAINS];
    struct zcl_dev_proof_allowlist_snapshot allowlist;
    uint8_t domain_roots[ZCL_DEV_OBSERVATION_MAX_DOMAINS][32];
    uint16_t pass_domains;
    uint16_t fail_domains;
};

static bool capture_trust(struct observation_scan *scan,
                          const struct zcl_dev_observation_domain *domains,
                          size_t count)
{
    for (size_t i = 0; i < count; i++) {
        memcpy(scan->checks[i].pubkey, domains[i].producer_pubkey, 32);
        memcpy(scan->domain_roots[i], domains[i].domain_root, 32);
    }
    return !count || zcl_dev_proof_signer_snapshot(scan->checks, count,
                                                   &scan->allowlist, NULL);
}

static bool trust_unchanged(const struct observation_scan *scan,
                            const struct zcl_dev_observation_domain *domains,
                            size_t count)
{
    struct observation_scan current = {0};
    if (!capture_trust(&current, domains, count) ||
        current.allowlist.present != scan->allowlist.present ||
        !obs_eq32(current.allowlist.sha3, scan->allowlist.sha3)) return false;
    for (size_t i = 0; i < count; i++)
        if (current.checks[i].trusted != scan->checks[i].trusted ||
            !obs_eq32(current.checks[i].pubkey, scan->checks[i].pubkey) ||
            !obs_eq32(current.domain_roots[i], scan->domain_roots[i]))
            return false;
    return true;
}

static bool account_object(
    const struct zcl_dev_observation_query *query,
    const struct zcl_dev_verdict_leaf_v1 *leaf,
    const struct zcl_dev_observation_domain *domains, size_t domain_count,
    size_t index, struct observation_scan *scan,
    struct zcl_dev_observation_result_detail *out)
{
    if (!obs_eq32(leaf->key, query->key) ||
        strcmp(leaf->group, query->group) != 0) return true;
    int domain = domain_index(domains, domain_count, leaf->producer_pubkey);
    if (domain < 0 || !scan->checks[domain].trusted) {
        out->invalid_count++;
        return true;
    }
    char why[96];
    if (!zcl_dev_verdict_leaf_verify(leaf, query->key, query->group,
                                     why, sizeof(why))) {
        /* The verifier also consults live trust. A refusal for a pinned
         * signer must abort even if its grant returns before settlement. */
        if (strcmp(why, ZCL_DEV_PROOF_SIGNER_WHY_SIGNATURE_INVALID) &&
            strcmp(why, ZCL_DEV_VERDICT_WHY_UNSIGNED)) return false;
        out->invalid_count++;
        return true;
    }
    if (!fresh(query, leaf->observed_unix)) {
        out->stale_count++;
        return true;
    }
    if (leaf->verdict == ZCL_DEV_VERDICT_LEAF_PASS) {
        out->pass_root_indices[out->pass_count++] = (uint16_t)index;
        scan->pass_domains |= domain_bit((size_t)domain);
    } else {
        out->fail_root_indices[out->fail_count++] = (uint16_t)index;
        scan->fail_domains |= domain_bit((size_t)domain);
    }
    return true;
}

static void finish_lookup(const struct zcl_dev_observation_query *query,
                          const struct zcl_dev_observation_domain *domains,
                          size_t domain_count, uint16_t pass_domains,
                          uint16_t fail_domains,
                          struct zcl_dev_observation_result_detail *out)
{
    if (out->pass_count && out->fail_count) {
        out->result = ZCL_DEV_OBSERVATION_CONFLICT_EVIDENCE;
        return;
    }
    if (!out->pass_count && !out->fail_count) {
        out->result = ZCL_DEV_OBSERVATION_MISS;
        return;
    }
    uint16_t selected = out->pass_count ? pass_domains : fail_domains;
    out->independent_domains = unique_domains(selected, domains, domain_count);
    if (out->independent_domains < query->required_independent_domains) {
        out->result = ZCL_DEV_OBSERVATION_INSUFFICIENT_DOMAINS;
        return;
    }
    out->result = out->pass_count ? ZCL_DEV_OBSERVATION_PASS_EVIDENCE :
                                   ZCL_DEV_OBSERVATION_FAIL_EVIDENCE;
}

/* Refusal is only the unavailable result. Drop any partial counters. */
static void obs_refuse(struct zcl_dev_observation_result_detail *out)
{
    memset(out, 0, sizeof(*out));
    out->result = ZCL_DEV_OBSERVATION_UNAVAILABLE;
}

void zcl_dev_observation_lookup(
    const struct zcl_dev_observation_query *query,
    const struct zcl_dev_observation_object *objects, size_t object_count,
    bool complete,
    const struct zcl_dev_observation_domain *domains, size_t domain_count,
    struct zcl_dev_observation_result_detail *out)
{
    zcl_dev_observation_lookup_with_hook(query, objects, object_count, complete,
                                         domains, domain_count, out, NULL, NULL);
}

void zcl_dev_observation_lookup_with_hook(
    const struct zcl_dev_observation_query *query,
    const struct zcl_dev_observation_object *objects, size_t object_count,
    bool complete,
    const struct zcl_dev_observation_domain *domains, size_t domain_count,
    struct zcl_dev_observation_result_detail *out,
    void (*before_settle)(void *), void *context)
{
    if (!out) {
        LOG_ERROR(OBS_LOG, "null observation result");
        return;
    }
    obs_refuse(out);
    if (!complete || !valid_inputs(query, objects, object_count,
                                   domains, domain_count)) {
        LOG_ERROR(OBS_LOG, "incomplete or invalid local observation index");
        return;
    }
    if (!object_count) {
        out->result = ZCL_DEV_OBSERVATION_MISS;
        return;
    }
    uint16_t seen[OBS_BUCKETS] = {0};
    struct observation_scan scan = {0};
    if (!capture_trust(&scan, domains, domain_count)) return;
    for (size_t i = 0; i < object_count; i++) {
        struct zcl_dev_verdict_leaf_v1 leaf;
        if (i >= ZCL_DEV_OBSERVATION_MAX_ROOTS) {
            obs_refuse(out);
            return;
        }
        if (!decode_object(&objects[i], i, &leaf)) {
            obs_refuse(out);
            return;
        }
        if (seen_root(seen, objects, i)) {
            if (out->duplicate_roots < UINT32_MAX) out->duplicate_roots++;
            continue;
        }
        if (!account_object(query, &leaf, domains, domain_count, i,
                            &scan, out)) {
            obs_refuse(out);
            return;
        }
    }
    if (before_settle) before_settle(context);
    if (!trust_unchanged(&scan, domains, domain_count)) {
        obs_refuse(out);
        return;
    }
    finish_lookup(query, domains, domain_count, scan.pass_domains,
                  scan.fail_domains, out);
}

void zcl_dev_observation_lookup_local(
    const char *store_root, const struct zcl_dev_observation_query *query,
    const uint8_t (*roots)[ZCL_DEV_PROOF_ROOT_BYTES], size_t root_count,
    bool complete,
    const struct zcl_dev_observation_domain *domains, size_t domain_count,
    struct zcl_dev_observation_result_detail *out)
{
    if (!out) {
        LOG_ERROR(OBS_LOG, "null local observation result");
        return;
    }
    memset(out, 0, sizeof(*out));
    out->result = ZCL_DEV_OBSERVATION_UNAVAILABLE;
    if (!complete || !store_root || !store_root[0] ||
        root_count > ZCL_DEV_OBSERVATION_MAX_ROOTS ||
        (root_count && !roots)) {
        LOG_ERROR(OBS_LOG, "local observation CAS enumeration unavailable");
        return;
    }
    struct zcl_dev_observation_object *objects = zcl_calloc(
        root_count ? root_count : 1u, sizeof(*objects),
        "dev.proof.observation_lookup");
    if (!objects) {
        LOG_ERROR(OBS_LOG, "local observation object allocation failed");
        return;
    }
    bool loaded = true;
    for (size_t i = 0; i < root_count; i++) {
        uint8_t *wire = NULL;
        size_t wire_len = 0;
        if (vcs_object_load_raw_readonly_bounded(store_root, roots[i],
                    ZCL_DEV_VERDICT_LEAF_WIRE_BYTES,
                    &wire, &wire_len) != 0) {
            LOG_ERROR(OBS_LOG, "local CAS observation root %zu unavailable", i);
            loaded = false;
            break;
        }
        memcpy(objects[i].root, roots[i], ZCL_DEV_PROOF_ROOT_BYTES);
        objects[i].wire = wire;
        objects[i].wire_len = wire_len;
    }
    if (loaded)
        zcl_dev_observation_lookup(query, objects, root_count, true,
                                   domains, domain_count, out);
    for (size_t i = 0; i < root_count; i++) free((void *)objects[i].wire);
    free(objects);
}
