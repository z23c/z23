/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Simulated reward ledger: durable facts are cap authority; commit writes last. */

#include "vcs/package_reward.h"

#include "crypto/sha3.h"
#include "base/hex.h"
#include "platform/directory_compat.h"
#include "platform/os_proc.h"
#include "platform/positioned_file.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "package_directory.h"
#include "package_file_io.h"
#include "package_reward_priv.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "vcs/package_score.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

/* Hash domains (never sign/hash undomained content). */
static const uint8_t k_domain_entry[] = "zcl.zcode_reward_entry.v1";
static const uint8_t k_domain_plan[] = "zcl.zcode_reward_plan.v1";
static const uint8_t k_domain_claim[] = "zcl.zcode_reward_claim_facts.v1";

/* Wire magics. */
#define REWARD_QUEUE_MAGIC "ZQW1"
#define REWARD_FACT_MAGIC "ZRF1"
#define REWARD_PLAN_MAGIC "ZPL1"
#define REWARD_COMMIT_MAGIC "ZRC1"

/* Wire sizes (fixed-layout, little-endian — see the encode/decode fns). */
#define REWARD_QUEUE_WIRE_BYTES 213u
#define REWARD_FACT_WIRE_BYTES 181u
#define REWARD_PLAN_ROW_BYTES 74u
#define REWARD_PLAN_HEADER_BYTES 16u
#define REWARD_COMMIT_ROW_BYTES 103u
#define REWARD_COMMIT_HEADER_BYTES 48u
/* ── little-endian wire helpers ─────────────────────────────────────── */

static void reward_put_u32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t reward_get_u32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void reward_put_i64le(uint8_t *p, int64_t v)
{
    uint64_t u = (uint64_t)v;
    for (size_t i = 0; i < 8; i++)
        p[i] = (uint8_t)(u >> (8u * i));
}

static int64_t reward_get_i64le(const uint8_t *p)
{
    uint64_t u = 0;
    for (size_t i = 0; i < 8; i++)
        u |= (uint64_t)p[i] << (8u * i);
    return (int64_t)u;
}
/* ── filesystem helpers (the package_store_io discipline) ───────────── */

static bool reward_mkdir_p(const char *path)
{
#if defined(_WIN32)
    return platform_private_directory_ensure(path);
#else
    char buf[4400];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
#endif
}

/* Durable write: temp sibling + fsync + atomic rename. A crash leaves
 * either the old file or the new one, never a torn one. */
static bool reward_atomic_write(const char *path, const uint8_t *data,
                                size_t data_len)
{
    static _Atomic uint64_t g_seq = 0;
    uint64_t seq = atomic_fetch_add(&g_seq, 1);
    char tmp[4400];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%llu.%llu", path,
                      (unsigned long long)os_proc_current_pid(),
                      (unsigned long long)seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp))
        LOG_FAIL(REWARD_LOG, "temp path too long for %s", path);
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = platform_private_file_create(tmp, &file) &&
              platform_private_file_write_at(&file, data, data_len, 0) &&
              platform_private_file_truncate(&file, data_len) &&
              platform_private_file_flush(&file) &&
              platform_private_file_replace(&file, tmp, path);
    if (!ok) {
        platform_private_file_close(&file);
        (void)platform_private_file_unlink_missing_ok(tmp);
        LOG_FAIL(REWARD_LOG, "durable replace %s -> %s failed", tmp, path);
    }
    return true;
}

/* Read a whole bounded file. NULL when missing, empty, oversize, or
 * unreadable (missing is not an error: callers treat it as absent). */
static uint8_t *reward_read_file(const char *path, size_t cap,
                                 size_t *out_len)
{
    *out_len = 0;
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path) ||
        !platform_positioned_file_snapshot(&file, &before)) {
        platform_positioned_file_close(&file);
        return NULL;
    }
    if (before.size == 0 || before.size > cap) {
        platform_positioned_file_close(&file);
        return NULL;
    }
    size_t len = (size_t)before.size;
    uint8_t *buf = zcl_malloc(len, "reward_read_file");
    if (!buf)
        LOG_NULL(REWARD_LOG, "alloc %zu for %s", len, path);
    if (platform_positioned_file_read(&file, buf, len, 0) != (int64_t)len ||
        !platform_positioned_file_snapshot(&file, &after) ||
        !platform_positioned_file_snapshot_equal(&before, &after)) {
        platform_positioned_file_close(&file);
        free(buf);
        return NULL;
    }
    platform_positioned_file_close(&file);
    *out_len = len;
    return buf;
}
/* ── ids (domain-separated SHA3-256 over canonical content) ─────────── */

static void reward_entry_id(const struct vcs_reward_entry *e,
                            uint8_t out[32])
{
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    sha3_256_write(&c, k_domain_entry, sizeof(k_domain_entry) - 1u);
    uint8_t b[4];
    b[0] = (uint8_t)e->kind;
    b[1] = (uint8_t)e->category;
    b[2] = e->has_evidence_root ? 1u : 0u;
    b[3] = 0;
    sha3_256_write(&c, b, 3);
    reward_put_u32le(b, e->points);
    sha3_256_write(&c, b, 4);
    sha3_256_write(&c, e->release_root, 32);
    sha3_256_write(&c, e->contributor, 33);
    sha3_256_write(&c, e->facts_hash, 32);
    sha3_256_write(&c, e->evidence_root, 32);
    sha3_256_finalize(&c, out);
}

/* The claim's scoring facts ARE the claim: category + points + evidence. */
static void reward_claim_facts_hash(enum vcs_reward_category category,
                                    uint32_t points,
                                    const uint8_t evidence_root[32],
                                    uint8_t out[32])
{
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    sha3_256_write(&c, k_domain_claim, sizeof(k_domain_claim) - 1u);
    uint8_t b[4];
    b[0] = (uint8_t)category;
    sha3_256_write(&c, b, 1);
    reward_put_u32le(b, points);
    sha3_256_write(&c, b, 4);
    sha3_256_write(&c, evidence_root, 32);
    sha3_256_finalize(&c, out);
}

static void reward_plan_id(int64_t day, const struct vcs_reward_plan_row *rows,
                           size_t row_count, uint8_t out[32])
{
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    sha3_256_write(&c, k_domain_plan, sizeof(k_domain_plan) - 1u);
    uint8_t b[8];
    reward_put_i64le(b, day);
    sha3_256_write(&c, b, 8);
    for (size_t i = 0; i < row_count; i++) {
        if (rows[i].disposition != VCS_REWARD_DISP_PLANNED)
            continue;
        sha3_256_write(&c, rows[i].entry_id, 32);
        reward_put_u32le(b, rows[i].points_settled);
        sha3_256_write(&c, b, 4);
    }
    sha3_256_finalize(&c, out);
}
/* ── wire encode/decode ─────────────────────────────────────────────── */

static void reward_queue_wire_encode(const struct vcs_reward_entry *e,
                                     uint8_t out[REWARD_QUEUE_WIRE_BYTES])
{
    uint8_t *p = out;
    memcpy(p, REWARD_QUEUE_MAGIC, 4);
    p += 4;
    p[0] = (uint8_t)e->kind;
    p[1] = (uint8_t)e->category;
    /* PLANNED is derived at load, never persisted: a planned entry's wire
     * still says queued. */
    p[2] = (uint8_t)(e->state == VCS_REWARD_STATE_PLANNED
                         ? VCS_REWARD_STATE_QUEUED
                         : e->state);
    p[3] = e->has_evidence_root ? 1u : 0u;
    p += 4;
    reward_put_u32le(p, e->points);
    p += 4;
    memcpy(p, e->release_root, 32);
    p += 32;
    memcpy(p, e->contributor, 33);
    p += 33;
    memcpy(p, e->facts_hash, 32);
    p += 32;
    memcpy(p, e->evidence_root, 32);
    p += 32;
    memcpy(p, e->settled_by_plan, 32);
    p += 32;
    reward_put_i64le(p, e->settled_day);
    p += 8;
    memset(p, 0, VCS_REWARD_RULE_MAX);
    if (e->state == VCS_REWARD_STATE_REJECTED)
        memcpy(p, e->rejected_rule,
               strlen(e->rejected_rule) < VCS_REWARD_RULE_MAX - 1u
                   ? strlen(e->rejected_rule)
                   : VCS_REWARD_RULE_MAX - 1u);
}

static bool reward_queue_wire_decode(const uint8_t *wire, size_t len,
                                     struct vcs_reward_entry *out)
{
    if (len != REWARD_QUEUE_WIRE_BYTES ||
        memcmp(wire, REWARD_QUEUE_MAGIC, 4) != 0)
        return false;
    memset(out, 0, sizeof(*out));
    const uint8_t *p = wire + 4;
    out->kind = (enum vcs_reward_kind)p[0];
    out->category = (enum vcs_reward_category)p[1];
    out->state = (enum vcs_reward_state)p[2];
    out->has_evidence_root = p[3] != 0;
    p += 4;
    if (out->kind != VCS_REWARD_KIND_AUTO &&
        out->kind != VCS_REWARD_KIND_CLAIM)
        return false;
    if (out->category >= VCS_REWARD_CATEGORY_COUNT)
        return false;
    if (out->state != VCS_REWARD_STATE_QUEUED &&
        out->state != VCS_REWARD_STATE_SETTLED &&
        out->state != VCS_REWARD_STATE_REJECTED)
        return false;
    out->points = reward_get_u32le(p);
    p += 4;
    memcpy(out->release_root, p, 32);
    p += 32;
    memcpy(out->contributor, p, 33);
    p += 33;
    memcpy(out->facts_hash, p, 32);
    p += 32;
    memcpy(out->evidence_root, p, 32);
    p += 32;
    memcpy(out->settled_by_plan, p, 32);
    p += 32;
    out->settled_day = reward_get_i64le(p);
    p += 8;
    memcpy(out->rejected_rule, p, VCS_REWARD_RULE_MAX);
    out->rejected_rule[VCS_REWARD_RULE_MAX - 1u] = '\0';
    if (out->state != VCS_REWARD_STATE_REJECTED)
        out->rejected_rule[0] = '\0';
    return true;
}

static void reward_fact_wire_encode(const struct vcs_reward_fact *f,
                                    uint8_t out[REWARD_FACT_WIRE_BYTES])
{
    uint8_t *p = out;
    memcpy(p, REWARD_FACT_MAGIC, 4);
    p += 4;
    reward_put_i64le(p, f->day);
    p += 8;
    p[0] = f->kind;
    p[1] = f->category;
    p[2] = 0;
    p[3] = 0;
    p += 4;
    reward_put_u32le(p, f->points);
    p += 4;
    memcpy(p, f->entry_id, 32);
    p += 32;
    memcpy(p, f->release_root, 32);
    p += 32;
    memcpy(p, f->contributor, 33);
    p += 33;
    memcpy(p, f->facts_hash, 32);
    p += 32;
    memcpy(p, f->plan_id, 32);
}

static bool reward_fact_wire_decode(const uint8_t *wire, size_t len,
                                    struct vcs_reward_fact *out)
{
    if (len != REWARD_FACT_WIRE_BYTES ||
        memcmp(wire, REWARD_FACT_MAGIC, 4) != 0)
        return false;
    memset(out, 0, sizeof(*out));
    const uint8_t *p = wire + 4;
    out->day = reward_get_i64le(p);
    p += 8;
    out->kind = p[0];
    out->category = p[1];
    p += 4;
    if (out->kind != VCS_REWARD_KIND_AUTO &&
        out->kind != VCS_REWARD_KIND_CLAIM)
        return false;
    if (out->category >= VCS_REWARD_CATEGORY_COUNT)
        return false;
    out->points = reward_get_u32le(p);
    p += 4;
    memcpy(out->entry_id, p, 32);
    p += 32;
    memcpy(out->release_root, p, 32);
    p += 32;
    memcpy(out->contributor, p, 33);
    p += 33;
    memcpy(out->facts_hash, p, 32);
    p += 32;
    memcpy(out->plan_id, p, 32);
    return true;
}

static size_t reward_plan_wire_bytes(size_t row_count)
{
    return REWARD_PLAN_HEADER_BYTES + row_count * REWARD_PLAN_ROW_BYTES;
}

static bool reward_plan_wire_encode(const struct vcs_reward_plan *plan,
                                    uint8_t *out, size_t *out_len)
{
    if (plan->row_count > VCS_REWARD_MAX_EVAL_ROWS)
        return false;
    uint8_t *p = out;
    memcpy(p, REWARD_PLAN_MAGIC, 4);
    p += 4;
    reward_put_i64le(p, plan->day);
    p += 8;
    reward_put_u32le(p, (uint32_t)plan->row_count);
    p += 4;
    for (size_t i = 0; i < plan->row_count; i++) {
        const struct vcs_reward_plan_row *r = &plan->rows[i];
        memcpy(p, r->entry_id, 32);
        p += 32;
        p[0] = (uint8_t)r->disposition;
        p++;
        memset(p, 0, VCS_REWARD_RULE_MAX);
        memcpy(p, r->rule,
               strlen(r->rule) < VCS_REWARD_RULE_MAX - 1u
                   ? strlen(r->rule)
                   : VCS_REWARD_RULE_MAX - 1u);
        p += VCS_REWARD_RULE_MAX;
        reward_put_u32le(p, r->points_requested);
        p += 4;
        reward_put_u32le(p, r->points_settled);
        p += 4;
        p[0] = r->weekly_cap_clamped ? 1u : 0u;
        p++;
    }
    *out_len = reward_plan_wire_bytes(plan->row_count);
    return true;
}

static void reward_plan_count_row(struct vcs_reward_plan *out,
                                   const struct vcs_reward_plan_row *r)
{
    switch (r->disposition) {
    case VCS_REWARD_DISP_PLANNED:
        out->planned_count++;
        out->points_total += r->points_settled;
        break;
    case VCS_REWARD_DISP_DEFERRED: out->deferred_count++; break;
    case VCS_REWARD_DISP_BLOCKED: out->blocked_count++; break;
    case VCS_REWARD_DISP_DUPLICATE: out->duplicate_count++; break;
    }
}
static bool reward_plan_wire_decode(const uint8_t *wire, size_t len,
                                    struct vcs_reward_plan *out)
{
    memset(out, 0, sizeof(*out));
    if (len < REWARD_PLAN_HEADER_BYTES ||
        memcmp(wire, REWARD_PLAN_MAGIC, 4) != 0)
        return false;
    const uint8_t *p = wire + 4;
    out->day = reward_get_i64le(p);
    p += 8;
    uint32_t row_count = reward_get_u32le(p);
    p += 4;
    if (out->day < 0 || row_count > VCS_REWARD_MAX_EVAL_ROWS ||
        len != reward_plan_wire_bytes(row_count))
        return false;
    if (row_count > 0) {
        out->rows = zcl_calloc(row_count, sizeof(*out->rows),
                               "reward_plan_rows");
        if (!out->rows) {
            LOG_FAIL(REWARD_LOG, "alloc %u plan rows", row_count);
            return false;
        }
    }
    out->row_count = row_count;
    for (size_t i = 0; i < row_count; i++) {
        struct vcs_reward_plan_row *r = &out->rows[i];
        memcpy(r->entry_id, p, 32);
        p += 32;
        r->disposition = (enum vcs_reward_disposition)p[0];
        p++;
        if (r->disposition > VCS_REWARD_DISP_DUPLICATE) {
            vcs_reward_plan_free(out);
            return false;
        }
        memcpy(r->rule, p, VCS_REWARD_RULE_MAX);
        r->rule[VCS_REWARD_RULE_MAX - 1u] = '\0';
        p += VCS_REWARD_RULE_MAX;
        r->points_requested = reward_get_u32le(p);
        p += 4;
        r->points_settled = reward_get_u32le(p);
        p += 4;
        r->weekly_cap_clamped = p[0] != 0;
        p++;
        reward_plan_count_row(out, r);
    }
    return true;
}
/* ── the ledger ─────────────────────────────────────────────────────── */

void vcs_reward_plan_free(struct vcs_reward_plan *plan)
{
    if (!plan)
        return;
    free(plan->rows);
    plan->rows = NULL;
    plan->row_count = 0;
}

void vcs_reward_receipt_free(struct vcs_reward_receipt *receipt)
{
    if (!receipt)
        return;
    free(receipt->rows);
    receipt->rows = NULL;
    receipt->row_count = 0;
}

int reward_id_cmp(const uint8_t a[32], const uint8_t b[32])
{
    return memcmp(a, b, 32);
}

/* Insertion position for `id` in the sorted entry array; *found set when
 * an exact match exists. */
static size_t reward_entry_lower_bound(const struct vcs_reward_ledger *l,
                                       const uint8_t id[32], bool *found)
{
    size_t lo = 0, hi = l->entry_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int cmp = reward_id_cmp(l->entries[mid].entry_id, id);
        if (cmp == 0) {
            *found = true;
            return mid;
        }
        if (cmp < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    *found = false;
    return lo;
}

/* Insert (or return the existing) entry with the given id. NULL on
 * allocation failure (logged). On an existing id the existing entry is
 * returned and *inserted_out is false. */
static struct vcs_reward_entry *reward_entry_slot(
    struct vcs_reward_ledger *l, const uint8_t id[32], bool *inserted_out)
{
    bool found = false;
    size_t at = reward_entry_lower_bound(l, id, &found);
    if (found) {
        *inserted_out = false;
        return &l->entries[at];
    }
    if (l->entry_count == l->entry_cap) {
        size_t cap = l->entry_cap ? l->entry_cap * 2u : 32u;
        struct vcs_reward_entry *entries = zcl_realloc(
            l->entries, cap * sizeof(*entries), "reward_entries");
        if (!entries)
            LOG_NULL(REWARD_LOG, "grow entries to %zu", cap);
        l->entries = entries;
        l->entry_cap = cap;
    }
    memmove(&l->entries[at + 1], &l->entries[at],
            (l->entry_count - at) * sizeof(*l->entries));
    memset(&l->entries[at], 0, sizeof(l->entries[at]));
    l->entry_count++;
    *inserted_out = true;
    return &l->entries[at];
}

static struct vcs_reward_fact *reward_fact_slot(struct vcs_reward_ledger *l)
{
    if (l->fact_count == l->fact_cap) {
        size_t cap = l->fact_cap ? l->fact_cap * 2u : 32u;
        struct vcs_reward_fact *facts =
            zcl_realloc(l->facts, cap * sizeof(*facts), "reward_facts");
        if (!facts)
            LOG_NULL(REWARD_LOG, "grow facts to %zu", cap);
        l->facts = facts;
        l->fact_cap = cap;
    }
    memset(&l->facts[l->fact_count], 0, sizeof(l->facts[l->fact_count]));
    return &l->facts[l->fact_count++];
}

static bool reward_commit_known(const struct vcs_reward_ledger *l,
                                const uint8_t plan_id[32])
{
    for (size_t i = 0; i < l->commit_count; i++)
        if (reward_id_cmp(l->commits[i], plan_id) == 0)
            return true;
    return false;
}

static bool reward_commit_register(struct vcs_reward_ledger *l,
                                   const uint8_t plan_id[32])
{
    if (reward_commit_known(l, plan_id))
        return true;
    if (l->commit_count == l->commit_cap) {
        size_t cap = l->commit_cap ? l->commit_cap * 2u : 16u;
        uint8_t(*commits)[32] =
            zcl_realloc(l->commits, cap * sizeof(*commits),
                        "reward_commits");
        if (!commits) {
            LOG_FAIL(REWARD_LOG, "grow commits to %zu", cap);
            return false;
        }
        l->commits = commits;
        l->commit_cap = cap;
    }
    memcpy(l->commits[l->commit_count++], plan_id, 32);
    return true;
}

/* Register a plan (sorted by id). Existing id → existing slot. */
static struct vcs_reward_loaded_plan *reward_plan_slot(
    struct vcs_reward_ledger *l, const uint8_t id[32], bool *inserted_out)
{
    size_t lo = 0, hi = l->plan_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int cmp = reward_id_cmp(l->plans[mid].id, id);
        if (cmp == 0) {
            *inserted_out = false;
            return &l->plans[mid];
        }
        if (cmp < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (l->plan_count == l->plan_cap) {
        size_t cap = l->plan_cap ? l->plan_cap * 2u : 16u;
        struct vcs_reward_loaded_plan *plans = zcl_realloc(
            l->plans, cap * sizeof(*plans), "reward_plans");
        if (!plans)
            LOG_NULL(REWARD_LOG, "grow plans to %zu", cap);
        l->plans = plans;
        l->plan_cap = cap;
    }
    memmove(&l->plans[lo + 1], &l->plans[lo],
            (l->plan_count - lo) * sizeof(*l->plans));
    memset(&l->plans[lo], 0, sizeof(l->plans[lo]));
    l->plan_count++;
    *inserted_out = true;
    return &l->plans[lo];
}
/* ── load / replay ──────────────────────────────────────────────────── */

/* Fills a slot that reward_plan_slot just inserted: the day, the id and the
 * refs of its PLANNED rows. False when the refs cannot be allocated. */
static bool reward_plan_fill_slot(struct vcs_reward_loaded_plan *lp,
                                  const struct vcs_reward_plan *plan)
{
    lp->day = plan->day;
    memcpy(lp->id, plan->plan_id, 32);
    if (plan->planned_count > 0) {
        lp->refs = zcl_calloc(plan->planned_count, sizeof(*lp->refs),
                              "reward_plan_refs");
        if (!lp->refs)
            return false;
    }
    for (size_t i = 0; i < plan->row_count; i++)
        if (plan->rows[i].disposition == VCS_REWARD_DISP_PLANNED)
            memcpy(lp->refs[lp->ref_count++], plan->rows[i].entry_id, 32);
    return true;
}

static void reward_plan_rollback(struct vcs_reward_ledger *l,
                                  struct vcs_reward_loaded_plan *lp)
{
    size_t at = (size_t)(lp - l->plans);
    free(lp->refs);
    memmove(lp, lp + 1, (--l->plan_count - at) * sizeof(*lp));
}
static struct vcs_reward_loaded_plan *reward_plan_register(
    struct vcs_reward_ledger *l, const struct vcs_reward_plan *plan, bool *inserted)
{
    struct vcs_reward_loaded_plan *lp = reward_plan_slot(l, plan->plan_id, inserted);
    if (lp && *inserted && !reward_plan_fill_slot(lp, plan)) {
        reward_plan_rollback(l, lp);
        LOG_NULL(REWARD_LOG, "alloc plan refs");
    }
    return lp;
}

static bool reward_directory_open(struct vcs_reward_ledger *l,
                                   struct vcs_package_directory *d, const char *dir)
{
    errno = 0; /* A refused non-directory need not set errno. */
    if (vcs_package_directory_open(d, dir)) return true;
    if (errno != ENOENT) l->truncated = true;
    return false;
}
/* Scan one directory of hex64-named wires; parse with `decode` (queue or
 * fact). Verified: the file name must equal the content-derived id. */
static void reward_load_queue_dir(struct vcs_reward_ledger *l,
                                  const char *dir)
{
    struct vcs_package_directory d;
    if (!reward_directory_open(l, &d, dir))
        return;
    const char *name;
    while ((name = vcs_package_directory_next(&d)) != NULL) {
        if (!vcs_package_name_is_hex64(name))
            continue;
        if (l->entry_count >= VCS_REWARD_MAX_QUEUE_ENTRIES) {
            l->truncated = true;
            break;
        }
        char path[4400];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;
        size_t wire_len = 0;
        uint8_t *wire = reward_read_file(path, VCS_REWARD_MAX_QUEUE_WIRE_BYTES,
                                         &wire_len);
        if (!wire) {
            l->corrupt++;
            continue;
        }
        struct vcs_reward_entry e;
        bool ok = reward_queue_wire_decode(wire, wire_len, &e);
        free(wire);
        if (!ok) {
            l->corrupt++;
            continue;
        }
        reward_entry_id(&e, e.entry_id);
        char id_hex[65];
        zcl_hex_encode(e.entry_id, 32, id_hex);
        if (strcmp(id_hex, name) != 0) {
            /* The name must commit the content (rehash-on-read). */
            LOG_ERROR(REWARD_LOG, "queue wire %s commits a different id",
                      name);
            l->corrupt++;
            continue;
        }
        bool inserted = false;
        struct vcs_reward_entry *slot =
            reward_entry_slot(l, e.entry_id, &inserted);
        if (!slot) {
            l->corrupt++;
            continue;
        }
        if (inserted)
            *slot = e;
    }
    vcs_package_directory_close(&d);
}

static void reward_load_fact_dir(struct vcs_reward_ledger *l, const char *dir)
{
    struct vcs_package_directory d;
    if (!reward_directory_open(l, &d, dir))
        return;
    const char *name;
    while ((name = vcs_package_directory_next(&d)) != NULL) {
        if (!vcs_package_name_is_hex64(name))
            continue;
        if (l->fact_count >= VCS_REWARD_MAX_FACTS) {
            l->truncated = true;
            break;
        }
        char path[4400];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;
        size_t wire_len = 0;
        uint8_t *wire = reward_read_file(path, VCS_REWARD_MAX_FACT_WIRE_BYTES,
                                         &wire_len);
        if (!wire) {
            l->corrupt++;
            continue;
        }
        struct vcs_reward_fact f;
        bool ok = reward_fact_wire_decode(wire, wire_len, &f);
        free(wire);
        if (!ok) {
            l->corrupt++;
            continue;
        }
        char id_hex[65];
        zcl_hex_encode(f.entry_id, 32, id_hex);
        if (strcmp(id_hex, name) != 0) {
            LOG_ERROR(REWARD_LOG, "fact wire %s names a different entry",
                      name);
            l->corrupt++;
            continue;
        }
        /* Dedup by entry id (a re-driven settle is a no-op). */
        if (reward_fact_find(l, f.entry_id))
            continue;
        if (!reward_fact_slot(l)) {
            l->corrupt++;
            continue;
        }
        l->facts[l->fact_count - 1] = f;
    }
    vcs_package_directory_close(&d);
}

static void reward_load_plan_dir(struct vcs_reward_ledger *l, const char *dir)
{
    struct vcs_package_directory d;
    if (!reward_directory_open(l, &d, dir))
        return;
    const char *name;
    while ((name = vcs_package_directory_next(&d)) != NULL) {
        if (!vcs_package_name_is_hex64(name))
            continue;
        if (l->plan_count >= VCS_REWARD_MAX_PLANS) {
            l->truncated = true;
            break;
        }
        char path[4400];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;
        size_t wire_len = 0;
        uint8_t *wire = reward_read_file(path, VCS_REWARD_MAX_PLAN_WIRE_BYTES,
                                         &wire_len);
        if (!wire) {
            l->corrupt++;
            continue;
        }
        struct vcs_reward_plan plan;
        bool ok = reward_plan_wire_decode(wire, wire_len, &plan);
        free(wire);
        if (!ok) {
            l->corrupt++;
            continue;
        }
        reward_plan_id(plan.day, plan.rows, plan.row_count, plan.plan_id);
        char id_hex[65];
        zcl_hex_encode(plan.plan_id, 32, id_hex);
        if (strcmp(id_hex, name) != 0) {
            LOG_ERROR(REWARD_LOG, "plan wire %s commits a different id",
                      name);
            l->corrupt++;
            vcs_reward_plan_free(&plan);
            continue;
        }
        bool inserted = false;
        struct vcs_reward_loaded_plan *lp =
            reward_plan_register(l, &plan, &inserted);
        if (!lp) {
            l->corrupt++;
            vcs_reward_plan_free(&plan);
            continue;
        }
        vcs_reward_plan_free(&plan);
    }
    vcs_package_directory_close(&d);
}

static bool reward_commit_wire_valid(const uint8_t *wire, size_t len,
                                      const uint8_t id[32])
{
    if (len < REWARD_COMMIT_HEADER_BYTES || memcmp(wire, REWARD_COMMIT_MAGIC, 4))
        return false;
    uint32_t rows = reward_get_u32le(wire + 44);
    return rows <= VCS_REWARD_MAX_BATCH_ENTRIES &&
           len == REWARD_COMMIT_HEADER_BYTES + (size_t)rows * REWARD_COMMIT_ROW_BYTES &&
           reward_id_cmp(wire + 12, id) == 0;
}
static void reward_load_commit_dir(struct vcs_reward_ledger *l,
                                   const char *dir)
{
    struct vcs_package_directory d;
    if (!reward_directory_open(l, &d, dir))
        return;
    const char *name;
    while ((name = vcs_package_directory_next(&d)) != NULL) {
        uint8_t id[32];
        if (!zcl_hex_decode_lower(name, id, 32))
            continue;
        if (l->commit_count >= VCS_REWARD_MAX_COMMITS) {
            l->truncated = true;
            break;
        }
        /* A commit record that does not parse is NOT treated as settled:
         * the safe direction is to allow a resumable re-commit. */
        char path[4400];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;
        size_t wire_len = 0;
        uint8_t *wire = reward_read_file(path,
                                         VCS_REWARD_MAX_COMMIT_WIRE_BYTES,
                                         &wire_len);
        if (!wire) {
            l->corrupt++;
            continue;
        }
        bool ok = reward_commit_wire_valid(wire, wire_len, id);
        free(wire);
        if (!ok) {
            LOG_ERROR(REWARD_LOG, "commit record %s does not parse",
                      name);
            l->corrupt++;
            continue;
        }
        if (!reward_commit_register(l, id))
            l->corrupt++;
    }
    vcs_package_directory_close(&d);
}

struct vcs_reward_ledger *vcs_reward_ledger_load(const char *zcode_dir)
{
    struct vcs_reward_ledger *l = zcl_calloc(1, sizeof(*l), "reward_ledger");
    if (!l) {
        LOG_ERROR(REWARD_LOG, "alloc ledger");
        return NULL;
    }
    int n = snprintf(l->root, sizeof(l->root), "%s/rewards",
                     zcode_dir ? zcode_dir : "");
    if (n <= 0 || (size_t)n >= sizeof(l->root)) {
        LOG_ERROR(REWARD_LOG, "rewards path too long for %s",
                  zcode_dir ? zcode_dir : "(null)");
        free(l);
        return NULL;
    }
    char dir[4400];
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "queue")) goto bad_path;
    reward_load_queue_dir(l, dir);
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "ledger")) goto bad_path;
    reward_load_fact_dir(l, dir);
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "commits")) goto bad_path;
    reward_load_commit_dir(l, dir);
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "plans")) goto bad_path;
    reward_load_plan_dir(l, dir);

    /* Mark committed plans and derive PLANNED entry states: an entry
     * named by an uncommitted plan reports planned (earliest plan id
     * wins; plans are sorted ascending). */
    for (size_t i = 0; i < l->plan_count; i++) {
        struct vcs_reward_loaded_plan *lp = &l->plans[i];
        lp->committed = reward_commit_known(l, lp->id);
        if (lp->committed)
            continue;
        for (size_t r = 0; r < lp->ref_count; r++) {
            bool found = false;
            size_t at = reward_entry_lower_bound(l, lp->refs[r], &found);
            if (found && l->entries[at].state == VCS_REWARD_STATE_QUEUED) {
                l->entries[at].state = VCS_REWARD_STATE_PLANNED;
                memcpy(l->entries[at].planned_by, lp->id, 32);
            }
        }
    }
    return l;
bad_path:
    vcs_reward_ledger_free(l);
    return NULL;
}

void vcs_reward_ledger_free(struct vcs_reward_ledger *l)
{
    if (!l)
        return;
    for (size_t i = 0; i < l->plan_count; i++)
        free(l->plans[i].refs);
    free(l->plans);
    free(l->commits);
    free(l->facts);
    free(l->entries);
    free(l);
}

size_t vcs_reward_ledger_entry_count(const struct vcs_reward_ledger *l)
{
    return l ? l->entry_count : 0;
}

size_t vcs_reward_ledger_fact_count(const struct vcs_reward_ledger *l)
{
    return l ? l->fact_count : 0;
}

uint32_t vcs_reward_ledger_corrupt_count(const struct vcs_reward_ledger *l)
{
    return l ? l->corrupt : 0;
}

bool vcs_reward_ledger_truncated(const struct vcs_reward_ledger *l)
{
    return l ? l->truncated : true;
}

const struct vcs_reward_entry *vcs_reward_ledger_entry_at(
    const struct vcs_reward_ledger *l, size_t index)
{
    if (!l || index >= l->entry_count)
        return NULL;
    return &l->entries[index];
}

bool vcs_reward_ledger_fact_at(const struct vcs_reward_ledger *l,
                               size_t index,
                               struct vcs_reward_fact_view *out)
{
    if (!l || !out)
        LOG_FAIL(REWARD_LOG, "fact_at: NULL %s", !l ? "ledger" : "out");
    if (index >= l->fact_count)
        LOG_FAIL(REWARD_LOG, "fact_at: index %zu of %zu", index,
                 l->fact_count);
    const struct vcs_reward_fact *f = &l->facts[index];
    memset(out, 0, sizeof(*out));
    memcpy(out->entry_id, f->entry_id, 32);
    memcpy(out->release_root, f->release_root, 32);
    memcpy(out->contributor, f->contributor, 33);
    out->kind = (enum vcs_reward_kind)f->kind;
    out->category = (enum vcs_reward_category)f->category;
    out->points = f->points;
    out->day = f->day;
    memcpy(out->facts_hash, f->facts_hash, 32);
    memcpy(out->plan_id, f->plan_id, 32);
    return true;
}

const struct vcs_reward_entry *vcs_reward_ledger_find(
    const struct vcs_reward_ledger *l, const uint8_t entry_id[32])
{
    if (!l)
        return NULL;
    bool found = false;
    size_t at = reward_entry_lower_bound(l, entry_id, &found);
    return found ? &l->entries[at] : NULL;
}

void vcs_reward_queue_tally(const struct vcs_reward_ledger *l,
                            struct vcs_reward_queue_tally *out)
{
    memset(out, 0, sizeof(*out));
    if (!l)
        return;
    for (size_t i = 0; i < l->entry_count; i++) {
        switch (l->entries[i].state) {
        case VCS_REWARD_STATE_QUEUED: out->queued++; break;
        case VCS_REWARD_STATE_PLANNED: out->planned++; break;
        case VCS_REWARD_STATE_SETTLED: out->settled++; break;
        case VCS_REWARD_STATE_REJECTED: out->rejected++; break;
        }
    }
}
/* ── enqueue ────────────────────────────────────────────────────────── */

static bool reward_is_zero(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != 0)
            return false;
    return true;
}

/* Persist one queue record and insert it into the in-memory ledger. */
static enum vcs_reward_enqueue_error reward_enqueue_finish(
    struct vcs_reward_ledger *l, struct vcs_reward_entry *e,
    uint8_t entry_id_out[32])
{
    reward_entry_id(e, e->entry_id);
    if (entry_id_out)
        memcpy(entry_id_out, e->entry_id, 32);
    bool found = false;
    (void)reward_entry_lower_bound(l, e->entry_id, &found);
    if (found)
        return VCS_REWARD_ENQUEUE_DUPLICATE;
    if (l->entry_count >= VCS_REWARD_MAX_QUEUE_ENTRIES)
        return VCS_REWARD_ENQUEUE_FULL;

    char dir[4400];
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "queue"))
        return VCS_REWARD_ENQUEUE_IO;
    if (!reward_mkdir_p(dir)) {
        LOG_ERROR(REWARD_LOG, "mkdir %s: %s", dir, strerror(errno));
        return VCS_REWARD_ENQUEUE_IO;
    }
    char id_hex[65];
    zcl_hex_encode(e->entry_id, 32, id_hex);
    char path[4400];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, id_hex);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        LOG_ERROR(REWARD_LOG, "queue path too long");
        return VCS_REWARD_ENQUEUE_IO;
    }
    uint8_t wire[REWARD_QUEUE_WIRE_BYTES];
    reward_queue_wire_encode(e, wire);
    if (!reward_atomic_write(path, wire, sizeof(wire)))
        return VCS_REWARD_ENQUEUE_IO;

    bool inserted = false;
    struct vcs_reward_entry *slot =
        reward_entry_slot(l, e->entry_id, &inserted);
    if (!slot)
        return VCS_REWARD_ENQUEUE_IO;
    if (inserted)
        *slot = *e;
    return VCS_REWARD_ENQUEUE_OK;
}

enum vcs_reward_enqueue_error vcs_reward_enqueue_auto(
    struct vcs_reward_ledger *l, const uint8_t release_root[32],
    const uint8_t contributor[33], enum vcs_reward_category category,
    uint32_t points, const uint8_t facts_hash[32],
    uint8_t entry_id_out[32])
{
    if (!l || !release_root || !contributor || !facts_hash ||
        reward_is_zero(release_root, 32) || reward_is_zero(contributor, 33))
        return VCS_REWARD_ENQUEUE_BAD_INPUT;
    if (category >= VCS_REWARD_CATEGORY_COUNT)
        return VCS_REWARD_ENQUEUE_BAD_CATEGORY;
    uint32_t band_min = 0, band_max = 0;
    bool automatic = false;
    vcs_reward_category_band(category, &band_min, &band_max, &automatic);
    if (!automatic)
        return VCS_REWARD_ENQUEUE_BAD_CATEGORY;
    if (points == 0)
        return VCS_REWARD_ENQUEUE_ZERO_POINTS;
    /* Auto points are the slice-7 score total; the band constants bound
     * the category BASE, so the honest bound here is the frozen
     * per-release total cap. */
    if (points > VCS_SCORE_MAX_TOTAL_PER_RELEASE) {
        LOG_ERROR(REWARD_LOG, "auto points %u over the release cap", points);
        return VCS_REWARD_ENQUEUE_BAND;
    }
    if (reward_is_zero(facts_hash, 32))
        return VCS_REWARD_ENQUEUE_BAD_INPUT;

    struct vcs_reward_entry e;
    memset(&e, 0, sizeof(e));
    e.kind = VCS_REWARD_KIND_AUTO;
    e.category = category;
    memcpy(e.release_root, release_root, 32);
    memcpy(e.contributor, contributor, 33);
    e.points = points;
    memcpy(e.facts_hash, facts_hash, 32);
    e.state = VCS_REWARD_STATE_QUEUED;
    return reward_enqueue_finish(l, &e, entry_id_out);
}

enum vcs_reward_enqueue_error vcs_reward_enqueue_claim(
    struct vcs_reward_ledger *l, const uint8_t release_root[32],
    const uint8_t contributor[33], enum vcs_reward_category category,
    uint32_t points, const uint8_t evidence_root[32],
    uint8_t entry_id_out[32])
{
    if (!l || !release_root || !contributor || !evidence_root ||
        reward_is_zero(release_root, 32) || reward_is_zero(contributor, 33))
        return VCS_REWARD_ENQUEUE_BAD_INPUT;
    if (category >= VCS_REWARD_CATEGORY_COUNT)
        return VCS_REWARD_ENQUEUE_BAD_CATEGORY;
    uint32_t band_min = 0, band_max = 0;
    bool automatic = false;
    vcs_reward_category_band(category, &band_min, &band_max, &automatic);
    if (automatic)
        return VCS_REWARD_ENQUEUE_BAD_CATEGORY;
    if (reward_is_zero(evidence_root, 32))
        return VCS_REWARD_ENQUEUE_EVIDENCE;
    if (points == 0)
        return VCS_REWARD_ENQUEUE_ZERO_POINTS;
    if (points < band_min || points > band_max)
        return VCS_REWARD_ENQUEUE_BAND;

    struct vcs_reward_entry e;
    memset(&e, 0, sizeof(e));
    e.kind = VCS_REWARD_KIND_CLAIM;
    e.category = category;
    memcpy(e.release_root, release_root, 32);
    memcpy(e.contributor, contributor, 33);
    e.points = points;
    e.has_evidence_root = true;
    memcpy(e.evidence_root, evidence_root, 32);
    reward_claim_facts_hash(category, points, evidence_root, e.facts_hash);
    e.state = VCS_REWARD_STATE_QUEUED;
    return reward_enqueue_finish(l, &e, entry_id_out);
}
/* ── caps history ───────────────────────────────────────────────────── */

/* Gather the contributor's settled-fact history (optionally excluding one
 * plan's facts) into period entries. Returns the count. */
size_t reward_history_for(const struct vcs_reward_ledger *l,
                          const uint8_t contributor[33],
                          const uint8_t exclude_plan[32],
                          struct vcs_score_period_entry *out,
                          size_t cap)
{
    size_t n = 0;
    for (size_t i = 0; i < l->fact_count && n < cap; i++) {
        const struct vcs_reward_fact *f = &l->facts[i];
        if (memcmp(f->contributor, contributor, 33) != 0)
            continue;
        if (exclude_plan && reward_id_cmp(f->plan_id, exclude_plan) == 0)
            continue;
        out[n].day = f->day;
        out[n].score = f->points;
        n++;
    }
    return n;
}

/* The ledger already settled (release, contributor, category)? */
bool reward_fact_duplicate(const struct vcs_reward_ledger *l,
                           const uint8_t release_root[32],
                           const uint8_t contributor[33],
                           enum vcs_reward_category category,
                           const uint8_t exclude_plan[32])
{
    for (size_t i = 0; i < l->fact_count; i++) {
        const struct vcs_reward_fact *f = &l->facts[i];
        if (exclude_plan && reward_id_cmp(f->plan_id, exclude_plan) == 0)
            continue;
        if (f->category == (uint8_t)category &&
            memcmp(f->release_root, release_root, 32) == 0 &&
            memcmp(f->contributor, contributor, 33) == 0)
            return true;
    }
    return false;
}

const struct vcs_reward_fact *reward_fact_find(
    const struct vcs_reward_ledger *l, const uint8_t entry_id[32])
{
    for (size_t i = 0; i < l->fact_count; i++)
        if (reward_id_cmp(l->facts[i].entry_id, entry_id) == 0)
            return &l->facts[i];
    return NULL;
}
/* ── plan ───────────────────────────────────────────────────────────── */

/* Evaluate one entry for a window: fills the row's disposition/rule/
 * settled points. `batch_rows`/`batch_count` are the PLANNED rows already
 * accepted into this window (they count against the caps batch-atomically).
 * `planned_so_far` enforces the batch bound. */
static void reward_plan_eval_entry(const struct vcs_reward_ledger *l,
                                   const struct vcs_reward_entry *e,
                                   int64_t day,
                                   const struct vcs_reward_plan_row *batch_rows,
                                   size_t batch_count,
                                   uint32_t planned_so_far,
                                   struct vcs_reward_plan_row *row)
{
    memcpy(row->entry_id, e->entry_id, 32);
    row->points_requested = e->points;
    row->points_settled = 0;

    if (e->kind == VCS_REWARD_KIND_CLAIM) {
        row->disposition = VCS_REWARD_DISP_BLOCKED;
        snprintf(row->rule, sizeof(row->rule), "%s",
                 VCS_REWARD_RULE_OWNER_REVIEW);
        return;
    }
    if (reward_fact_duplicate(l, e->release_root, e->contributor,
                              e->category, NULL)) {
        row->disposition = VCS_REWARD_DISP_DUPLICATE;
        snprintf(row->rule, sizeof(row->rule), "%s",
                 VCS_REWARD_RULE_DUPLICATE);
        return;
    }

    /* History = settled facts + this window's earlier planned rows for
     * the same contributor. The same walk catches a within-batch double
     * reward: an earlier planned row already claims this exact
     * (release, contributor, category). */
    struct vcs_score_period_entry history[VCS_REWARD_MAX_FACTS +
                                          VCS_REWARD_MAX_BATCH_ENTRIES];
    size_t hcount = reward_history_for(l, e->contributor, NULL, history,
                                       VCS_REWARD_MAX_FACTS);
    bool batch_dup = false;
    for (size_t i = 0; i < batch_count; i++) {
        const struct vcs_reward_entry *prior =
            vcs_reward_ledger_find(l, batch_rows[i].entry_id);
        if (!prior)
            continue;
        if (prior->category == e->category &&
            memcmp(prior->release_root, e->release_root, 32) == 0 &&
            memcmp(prior->contributor, e->contributor, 33) == 0)
            batch_dup = true;
        if (memcmp(prior->contributor, e->contributor, 33) == 0 &&
            hcount < sizeof(history) / sizeof(history[0])) {
            history[hcount].day = day;
            history[hcount].score = batch_rows[i].points_settled;
            hcount++;
        }
    }
    if (batch_dup) {
        row->disposition = VCS_REWARD_DISP_DUPLICATE;
        snprintf(row->rule, sizeof(row->rule), "%s",
                 VCS_REWARD_RULE_DUPLICATE);
        return;
    }
    struct vcs_score_period_caps caps;
    vcs_score_apply_period_caps(history, hcount, day, e->points, &caps);

    if (caps.daily_release_cap_hit) {
        row->disposition = VCS_REWARD_DISP_DEFERRED;
        snprintf(row->rule, sizeof(row->rule), "%s",
                 VCS_REWARD_RULE_DAILY_CAP);
        return;
    }
    if (caps.allowed_score == 0) {
        row->disposition = VCS_REWARD_DISP_DEFERRED;
        snprintf(row->rule, sizeof(row->rule), "%s",
                 VCS_REWARD_RULE_WEEKLY_CAP);
        return;
    }
    if (planned_so_far >= VCS_REWARD_MAX_BATCH_ENTRIES) {
        row->disposition = VCS_REWARD_DISP_DEFERRED;
        snprintf(row->rule, sizeof(row->rule), "%s",
                 VCS_REWARD_RULE_BATCH_FULL);
        return;
    }
    row->disposition = VCS_REWARD_DISP_PLANNED;
    row->points_settled = caps.allowed_score;
    row->weekly_cap_clamped = caps.allowed_score < e->points;
}

/* Folds one evaluated row into the plan totals; a PLANNED row joins the batch. */
static void reward_plan_tally_row(struct vcs_reward_plan *out,
                                  const struct vcs_reward_plan_row *row,
                                  struct vcs_reward_plan_row *batch,
                                  size_t *batch_count)
{
    reward_plan_count_row(out, row);
    if (row->disposition == VCS_REWARD_DISP_PLANNED)
        batch[(*batch_count)++] = *row;
}

static size_t reward_plan_candidates(const struct vcs_reward_ledger *l)
{
    size_t n = 0;
    for (size_t i = 0; i < l->entry_count; i++)
        if (l->entries[i].state == VCS_REWARD_STATE_QUEUED ||
            l->entries[i].state == VCS_REWARD_STATE_PLANNED) n++;
    return n;
}
static bool reward_ledger_complete(const struct vcs_reward_ledger *l)
{
    return l && !l->truncated && !l->corrupt;
}
bool vcs_reward_plan_build(const struct vcs_reward_ledger *l, int64_t day,
                           struct vcs_reward_plan *out)
{
    memset(out, 0, sizeof(*out));
    if (!reward_ledger_complete(l))
        LOG_FAIL(REWARD_LOG, "incomplete ledger in plan_build");
    if (day < 0)
        LOG_FAIL(REWARD_LOG, "negative window day %lld", (long long)day);
    out->day = day;

    size_t candidates = reward_plan_candidates(l);
    if (candidates == 0) {
        reward_plan_id(day, NULL, 0, out->plan_id);
        return true;
    }
    if (candidates > VCS_REWARD_MAX_EVAL_ROWS)
        candidates = VCS_REWARD_MAX_EVAL_ROWS;
    out->rows = zcl_calloc(candidates, sizeof(*out->rows),
                           "reward_plan_build_rows");
    if (!out->rows)
        LOG_FAIL(REWARD_LOG, "alloc %zu plan rows", candidates);

    /* Accepted PLANNED rows so far (a prefix of out->rows filtered by
     * disposition; tracked compactly for the batch-atomic caps). */
    struct vcs_reward_plan_row *batch = zcl_calloc(
        candidates, sizeof(*batch), "reward_plan_batch");
    if (!batch) {
        LOG_FAIL(REWARD_LOG, "alloc batch scratch");
        vcs_reward_plan_free(out);
        return false;
    }
    size_t batch_count = 0;
    for (size_t i = 0; i < l->entry_count &&
                        out->row_count < candidates; i++) {
        const struct vcs_reward_entry *e = &l->entries[i];
        if (e->state != VCS_REWARD_STATE_QUEUED &&
            e->state != VCS_REWARD_STATE_PLANNED)
            continue;
        struct vcs_reward_plan_row *row = &out->rows[out->row_count++];
        reward_plan_eval_entry(l, e, day, batch, batch_count,
                               out->planned_count, row);
        reward_plan_tally_row(out, row, batch, &batch_count);
    }
    free(batch);
    reward_plan_id(day, out->rows, out->row_count, out->plan_id);
    return true;
}

/* Encodes plan into wire and writes it atomically to path. */
static bool reward_plan_wire_write(const char *path,
                                   const struct vcs_reward_plan *plan,
                                   uint8_t *wire, size_t wire_len)
{
    size_t encoded = 0;
    return reward_plan_wire_encode(plan, wire, &encoded) &&
           encoded == wire_len && reward_atomic_write(path, wire, wire_len);
}

/* Moves each queued entry named by the plan's refs to PLANNED. */
static void reward_plan_mark_planned(struct vcs_reward_ledger *l,
                                     const struct vcs_reward_loaded_plan *lp)
{
    for (size_t r = 0; r < lp->ref_count; r++) {
        bool found = false;
        size_t at = reward_entry_lower_bound(l, lp->refs[r], &found);
        if (found && l->entries[at].state == VCS_REWARD_STATE_QUEUED) {
            l->entries[at].state = VCS_REWARD_STATE_PLANNED;
            memcpy(l->entries[at].planned_by, lp->id, 32);
        }
    }
}

enum vcs_reward_plan_persist_error vcs_reward_plan_persist(
    struct vcs_reward_ledger *l, const struct vcs_reward_plan *plan)
{
    if (!l || !plan)
        return VCS_REWARD_PLAN_PERSIST_IO;

    char dir[4400];
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "plans"))
        return VCS_REWARD_PLAN_PERSIST_IO;
    if (!reward_mkdir_p(dir)) {
        LOG_ERROR(REWARD_LOG, "mkdir %s: %s", dir, strerror(errno));
        return VCS_REWARD_PLAN_PERSIST_IO;
    }
    char id_hex[65];
    zcl_hex_encode(plan->plan_id, 32, id_hex);
    char path[4400];
    if (!vcs_package_child_path(path, sizeof(path), dir, id_hex))
        return VCS_REWARD_PLAN_PERSIST_IO;
    if (vcs_package_file_exists(path))
        return VCS_REWARD_PLAN_PERSIST_DUPLICATE;
    if (l->plan_count >= VCS_REWARD_MAX_PLANS)
        return VCS_REWARD_PLAN_PERSIST_FULL;

    size_t wire_len = reward_plan_wire_bytes(plan->row_count);
    uint8_t *wire = zcl_malloc(wire_len, "reward_plan_wire");
    if (!wire) {
        LOG_ERROR(REWARD_LOG, "alloc %zu plan wire", wire_len);
        return VCS_REWARD_PLAN_PERSIST_IO;
    }
    /* Register in memory and derive PLANNED states. */
    bool inserted = false;
    struct vcs_reward_loaded_plan *lp =
        reward_plan_register(l, plan, &inserted);
    if (!lp) {
        free(wire);
        return VCS_REWARD_PLAN_PERSIST_IO;
    }
    bool wrote = reward_plan_wire_write(path, plan, wire, wire_len);
    free(wire);
    if (!wrote) {
        if (inserted) reward_plan_rollback(l, lp);
        return VCS_REWARD_PLAN_PERSIST_IO;
    }
    reward_plan_mark_planned(l, lp);
    return VCS_REWARD_PLAN_PERSIST_OK;
}
/* ── commit ─────────────────────────────────────────────────────────── */

/* Load a plan wire fresh from disk (the file is the plan truth). NULL
 * when missing; NULL + *corrupt_out when present but unreadable. */
static struct vcs_reward_plan *reward_plan_read(
    const struct vcs_reward_ledger *l, const uint8_t plan_id[32],
    bool *corrupt_out)
{
    *corrupt_out = false;
    char id_hex[65];
    zcl_hex_encode(plan_id, 32, id_hex);
    char path[4400];
    int n = snprintf(path, sizeof(path), "%s/plans/%s", l->root, id_hex);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        *corrupt_out = true;
        return NULL;
    }
    size_t wire_len = 0;
    uint8_t *wire =
        reward_read_file(path, VCS_REWARD_MAX_PLAN_WIRE_BYTES, &wire_len);
    if (!wire)
        return NULL;
    struct vcs_reward_plan *plan = zcl_calloc(1, sizeof(*plan), "reward_plan");
    if (!plan) {
        free(wire);
        *corrupt_out = true;
        LOG_NULL(REWARD_LOG, "alloc plan");
    }
    if (!reward_plan_wire_decode(wire, wire_len, plan)) {
        free(wire);
        free(plan);
        *corrupt_out = true;
        return NULL;
    }
    free(wire);
    reward_plan_id(plan->day, plan->rows, plan->row_count, plan->plan_id);
    if (reward_id_cmp(plan->plan_id, plan_id) != 0) {
        LOG_ERROR(REWARD_LOG, "plan wire %s commits a different id", id_hex);
        vcs_reward_plan_free(plan);
        free(plan);
        *corrupt_out = true;
        return NULL;
    }
    return plan;
}

/* Rewrite one queue record in place (state transition). */
static bool reward_entry_rewrite(const struct vcs_reward_ledger *l,
                                 const struct vcs_reward_entry *e)
{
    char id_hex[65];
    zcl_hex_encode(e->entry_id, 32, id_hex);
    char path[4400];
    int n = snprintf(path, sizeof(path), "%s/queue/%s", l->root, id_hex);
    if (n <= 0 || (size_t)n >= sizeof(path))
        LOG_FAIL(REWARD_LOG, "queue path too long");
    uint8_t wire[REWARD_QUEUE_WIRE_BYTES];
    reward_queue_wire_encode(e, wire);
    return reward_atomic_write(path, wire, sizeof(wire));
}

static bool reward_fact_write(const struct vcs_reward_ledger *l,
                              const struct vcs_reward_fact *f)
{
    char dir[4400];
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "ledger"))
        LOG_FAIL(REWARD_LOG, "ledger path too long");
    if (!reward_mkdir_p(dir))
        LOG_FAIL(REWARD_LOG, "mkdir %s: %s", dir, strerror(errno));
    char id_hex[65];
    zcl_hex_encode(f->entry_id, 32, id_hex);
    char path[4400];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, id_hex);
    if (n <= 0 || (size_t)n >= sizeof(path))
        LOG_FAIL(REWARD_LOG, "fact path too long");
    if (vcs_package_file_exists(path))
        return true; /* dedup: the identical fact is already durable */
    uint8_t wire[REWARD_FACT_WIRE_BYTES];
    reward_fact_wire_encode(f, wire);
    return reward_atomic_write(path, wire, sizeof(wire));
}

static uint32_t reward_paid_points(const struct vcs_reward_ledger *l,
                                    const uint8_t id[32], bool rejected)
{
    const struct vcs_reward_fact *paid = reward_fact_find(l, id);
    return rejected || !paid ? 0 : paid->points;
}
static bool reward_commit_record_write(const struct vcs_reward_ledger *l,
                                       const struct vcs_reward_plan *plan,
                                       const bool *rejected)
{
    char dir[4400];
    if (!vcs_package_child_path(dir, sizeof(dir), l->root, "commits"))
        LOG_FAIL(REWARD_LOG, "commits path too long");
    if (!reward_mkdir_p(dir))
        LOG_FAIL(REWARD_LOG, "mkdir %s: %s", dir, strerror(errno));
    uint32_t rows = plan->planned_count;
    size_t wire_len =
        REWARD_COMMIT_HEADER_BYTES + (size_t)rows * REWARD_COMMIT_ROW_BYTES;
    uint8_t *wire = zcl_malloc(wire_len, "reward_commit_wire");
    if (!wire)
        LOG_FAIL(REWARD_LOG, "alloc %zu commit wire", wire_len);
    uint8_t *p = wire;
    memcpy(p, REWARD_COMMIT_MAGIC, 4);
    p += 4;
    reward_put_i64le(p, plan->day);
    p += 8;
    memcpy(p, plan->plan_id, 32);
    p += 32;
    reward_put_u32le(p, rows);
    p += 4;
    size_t written = 0;
    for (size_t i = 0; i < plan->row_count; i++) {
        const struct vcs_reward_plan_row *r = &plan->rows[i];
        if (r->disposition != VCS_REWARD_DISP_PLANNED)
            continue;
        const struct vcs_reward_entry *e =
            vcs_reward_ledger_find(l, r->entry_id);
        if (!e) {
            free(wire);
            LOG_FAIL(REWARD_LOG, "commit record entry vanished");
            return false;
        }
        memcpy(p, r->entry_id, 32);
        p += 32;
        memcpy(p, e->contributor, 33);
        p += 33;
        p[0] = (uint8_t)e->category;
        p++;
        p[0] = rejected[i] ? (uint8_t)VCS_REWARD_RECEIPT_REJECTED
                           : (uint8_t)VCS_REWARD_RECEIPT_SETTLED;
        p++;
        memset(p, 0, VCS_REWARD_RULE_MAX);
        if (rejected[i]) {
            const char *rule = VCS_REWARD_RULE_DUPLICATE;
            memcpy(p, rule, strlen(rule));
        }
        p += VCS_REWARD_RULE_MAX;
        reward_put_u32le(p, reward_paid_points(l, r->entry_id, rejected[i]));
        p += 4;
        written++;
    }
    if (written != rows) {
        free(wire);
        LOG_FAIL(REWARD_LOG, "commit record row mismatch");
    }
    char id_hex[65];
    zcl_hex_encode(plan->plan_id, 32, id_hex);
    char path[4400];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, id_hex);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        free(wire);
        LOG_FAIL(REWARD_LOG, "commit path too long");
    }
    bool ok = reward_atomic_write(path, wire, wire_len);
    free(wire);
    return ok;
}

/* Pass 2 writes one PLANNED row: a rejection, or its fact and queue state. */
static bool reward_settlement_valid(const struct vcs_reward_ledger *l,
                                     const struct vcs_reward_entry *e,
                                     const struct vcs_reward_plan_row *r)
{
    return l->fact_count < VCS_REWARD_MAX_FACTS &&
           e->kind == VCS_REWARD_KIND_AUTO && e->points > 0 &&
           r->points_settled > 0 && r->points_settled <= e->points;
}

static enum vcs_reward_commit_error reward_commit_settle_row(
    struct reward_commit_ctx *c, size_t i, const struct vcs_reward_plan_row *r)
{
    bool found = false;
    size_t at = reward_entry_lower_bound(c->l, r->entry_id, &found);
    if (!found)
        return VCS_REWARD_COMMIT_IO; /* validated above; cannot happen */
    struct vcs_reward_entry *e = &c->l->entries[at];
    if (c->rejected[i]) {
        e->state = VCS_REWARD_STATE_REJECTED;
        snprintf(e->rejected_rule, sizeof(e->rejected_rule), "%s",
                 VCS_REWARD_RULE_DUPLICATE);
        if (!reward_entry_rewrite(c->l, e))
            return VCS_REWARD_COMMIT_IO;
        c->out->rejected_count++;
        return VCS_REWARD_COMMIT_OK;
    }
    if (!c->resumed[i]) {
        if (!reward_settlement_valid(c->l, e, r))
            return VCS_REWARD_COMMIT_IO;
        struct vcs_reward_fact f;
        memset(&f, 0, sizeof(f));
        memcpy(f.entry_id, e->entry_id, 32);
        memcpy(f.release_root, e->release_root, 32);
        memcpy(f.contributor, e->contributor, 33);
        f.kind = (uint8_t)e->kind;
        f.category = (uint8_t)e->category;
        f.points = r->points_settled;
        f.day = c->plan->day;
        memcpy(f.facts_hash, e->facts_hash, 32);
        memcpy(f.plan_id, c->plan_id, 32);
        if (!reward_fact_write(c->l, &f))
            return VCS_REWARD_COMMIT_IO;
        struct vcs_reward_fact *slot = reward_fact_slot(c->l);
        if (!slot)
            return VCS_REWARD_COMMIT_IO;
        *slot = f;
    }
    if (e->state != VCS_REWARD_STATE_SETTLED) {
        e->state = VCS_REWARD_STATE_SETTLED;
        memcpy(e->settled_by_plan, c->plan_id, 32);
        e->settled_day = c->plan->day;
        if (!reward_entry_rewrite(c->l, e))
            return VCS_REWARD_COMMIT_IO;
    }
    c->out->settled_count++;
    c->out->points_settled += reward_paid_points(c->l, r->entry_id, false);
    if (c->resumed[i])
        c->out->resumed = true;
    return VCS_REWARD_COMMIT_OK;
}

static enum vcs_reward_commit_error reward_commit_settle_planned(
    struct reward_commit_ctx *c)
{
    /* PASS 2 — write facts + queue transitions, commit record LAST. */
    for (size_t i = 0; i < c->plan->row_count; i++) {
        const struct vcs_reward_plan_row *r = &c->plan->rows[i];
        if (r->disposition != VCS_REWARD_DISP_PLANNED)
            continue;
        enum vcs_reward_commit_error err = reward_commit_settle_row(c, i, r);
        if (err != VCS_REWARD_COMMIT_OK)
            return err;
    }
    return VCS_REWARD_COMMIT_OK;
}

/* Writes the commit record, registers the commit and marks the plan committed. */
static bool reward_commit_finish(struct reward_commit_ctx *c)
{
    if (!reward_commit_record_write(c->l, c->plan, c->rejected) ||
        !reward_commit_register(c->l, c->plan_id))
        return false;
    bool found = false;
    struct vcs_reward_loaded_plan *lp =
        reward_plan_slot(c->l, c->plan_id, &found);
    if (lp)
        lp->committed = true;
    return true;
}

static enum vcs_reward_commit_error reward_commit_apply_plan(
    struct reward_commit_ctx *c)
{
    enum vcs_reward_commit_error err = reward_commit_validate_planned(c);
    if (err == VCS_REWARD_COMMIT_OK)
        err = reward_commit_settle_planned(c);
    if (err == VCS_REWARD_COMMIT_OK && !reward_commit_finish(c))
        err = VCS_REWARD_COMMIT_IO;
    return err;
}

enum vcs_reward_commit_error vcs_reward_commit(
    struct vcs_reward_ledger *l, const uint8_t plan_id[32],
    struct vcs_reward_commit_result *out, char *detail, size_t detail_size)
{
    memset(out, 0, sizeof(*out));
    if (detail && detail_size > 0)
        detail[0] = '\0';
    if (!reward_ledger_complete(l) || !plan_id)
        return VCS_REWARD_COMMIT_IO;
    if (reward_commit_known(l, plan_id))
        return VCS_REWARD_COMMIT_ALREADY_SETTLED;
    bool corrupt = false;
    struct vcs_reward_plan *plan = reward_plan_read(l, plan_id, &corrupt);
    if (!plan)
        return corrupt ? VCS_REWARD_COMMIT_IO
                       : VCS_REWARD_COMMIT_UNKNOWN_PLAN;

    enum vcs_reward_commit_error err = VCS_REWARD_COMMIT_OK;
    bool *rejected = NULL;
    bool *resumed = NULL;
    if (plan->row_count > 0) {
        rejected = zcl_calloc(plan->row_count, sizeof(*rejected),
                              "reward_commit_rejected");
        resumed = zcl_calloc(plan->row_count, sizeof(*resumed),
                             "reward_commit_resumed");
        if (!rejected || !resumed) {
            LOG_FAIL(REWARD_LOG, "alloc commit scratch");
            err = VCS_REWARD_COMMIT_IO;
            goto done;
        }
    }

    struct reward_commit_ctx ctx = {
        .l = l, .plan = plan, .plan_id = plan_id, .rejected = rejected,
        .resumed = resumed, .out = out, .detail = detail,
        .detail_size = detail_size,
    };
    err = reward_commit_apply_plan(&ctx);

done:
    free(rejected);
    free(resumed);
    vcs_reward_plan_free(plan);
    free(plan);
    return err;
}
/* ── receipt ────────────────────────────────────────────────────────── */

/* Maps a receipt whose commit wire could not be read to its error. */
static enum vcs_reward_receipt_error reward_receipt_missing(
    const struct vcs_reward_ledger *l, const uint8_t plan_id[32])
{
    if (reward_commit_known(l, plan_id))
        return VCS_REWARD_RECEIPT_IO; /* registered but unreadable */
    bool corrupt = false;
    struct vcs_reward_plan *plan = reward_plan_read(l, plan_id, &corrupt);
    if (plan) {
        vcs_reward_plan_free(plan);
        free(plan);
        return VCS_REWARD_RECEIPT_NOT_SETTLED;
    }
    return corrupt ? VCS_REWARD_RECEIPT_IO
                   : VCS_REWARD_RECEIPT_UNKNOWN_PLAN;
}

/* Decodes one receipt row at *pp; on success advances *pp past it. False
 * when the category or outcome is out of range. */
static bool reward_receipt_row_decode(const uint8_t **pp,
                                      struct vcs_reward_receipt_row *r)
{
    const uint8_t *p = *pp;
    memcpy(r->entry_id, p, 32);
    p += 32;
    memcpy(r->contributor, p, 33);
    p += 33;
    r->category = (enum vcs_reward_category)p[0];
    p++;
    r->outcome = (enum vcs_reward_receipt_outcome)p[0];
    p++;
    if (r->category >= VCS_REWARD_CATEGORY_COUNT ||
        r->outcome > VCS_REWARD_RECEIPT_REJECTED)
        return false;
    memcpy(r->rule, p, VCS_REWARD_RULE_MAX);
    r->rule[VCS_REWARD_RULE_MAX - 1u] = '\0';
    p += VCS_REWARD_RULE_MAX;
    r->points = reward_get_u32le(p);
    p += 4;
    *pp = p;
    return true;
}

static enum vcs_reward_receipt_error reward_receipt_decode(
    uint8_t *wire, size_t wire_len, const uint8_t plan_id[32],
    const char *id_hex, struct vcs_reward_receipt *out)
{
    if (wire_len < REWARD_COMMIT_HEADER_BYTES ||
        memcmp(wire, REWARD_COMMIT_MAGIC, 4) != 0) {
        free(wire);
        LOG_ERROR(REWARD_LOG, "commit record %s does not parse", id_hex);
        return VCS_REWARD_RECEIPT_IO;
    }
    const uint8_t *p = wire + 4;
    out->day = reward_get_i64le(p);
    p += 8;
    memcpy(out->plan_id, p, 32);
    p += 32;
    uint32_t rows = reward_get_u32le(p);
    p += 4;
    if (reward_id_cmp(out->plan_id, plan_id) != 0 ||
        rows > VCS_REWARD_MAX_BATCH_ENTRIES ||
        wire_len != REWARD_COMMIT_HEADER_BYTES +
                        (size_t)rows * REWARD_COMMIT_ROW_BYTES) {
        free(wire);
        LOG_ERROR(REWARD_LOG, "commit record %s row table", id_hex);
        return VCS_REWARD_RECEIPT_IO;
    }
    memcpy(out->token_id, vcs_reward_placeholder_token_id(), 32);
    if (rows > 0) {
        out->rows = zcl_calloc(rows, sizeof(*out->rows),
                               "reward_receipt_rows");
        if (!out->rows) {
            free(wire);
            LOG_ERROR(REWARD_LOG, "alloc %u receipt rows", rows);
            return VCS_REWARD_RECEIPT_IO;
        }
    }
    out->row_count = rows;
    for (size_t i = 0; i < rows; i++) {
        struct vcs_reward_receipt_row *r = &out->rows[i];
        if (!reward_receipt_row_decode(&p, r)) {
            free(wire);
            vcs_reward_receipt_free(out);
            LOG_ERROR(REWARD_LOG, "commit record %s row %zu", id_hex, i);
            return VCS_REWARD_RECEIPT_IO;
        }
        if (r->outcome == VCS_REWARD_RECEIPT_SETTLED) {
            out->settled_count++;
            out->points_total += r->points;
        } else {
            out->rejected_count++;
        }
    }
    free(wire);
    return VCS_REWARD_RECEIPT_OK;
}
enum vcs_reward_receipt_error vcs_reward_receipt_load(
    const struct vcs_reward_ledger *l, const uint8_t plan_id[32],
    struct vcs_reward_receipt *out)
{
    memset(out, 0, sizeof(*out));
    if (!l || !plan_id) return VCS_REWARD_RECEIPT_IO;
    char id_hex[65], path[4400];
    zcl_hex_encode(plan_id, 32, id_hex);
    int n = snprintf(path, sizeof(path), "%s/commits/%s", l->root, id_hex);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        LOG_ERROR(REWARD_LOG, "receipt path too long");
        return VCS_REWARD_RECEIPT_IO;
    }
    size_t wire_len = 0;
    uint8_t *wire = reward_read_file(path, VCS_REWARD_MAX_COMMIT_WIRE_BYTES, &wire_len);
    return wire ? reward_receipt_decode(wire, wire_len, plan_id, id_hex, out)
                : reward_receipt_missing(l, plan_id);
}
/* ── contributor totals ─────────────────────────────────────────────── */

void vcs_reward_contributor_totals(const struct vcs_reward_ledger *l,
                                   const uint8_t contributor[33],
                                   struct vcs_reward_contributor_totals *out)
{
    memset(out, 0, sizeof(*out));
    if (!l || !contributor)
        return;
    for (size_t i = 0; i < l->fact_count; i++) {
        const struct vcs_reward_fact *f = &l->facts[i];
        if (memcmp(f->contributor, contributor, 33) != 0)
            continue;
        out->earned_score += f->points;
        out->settled_entries++;
    }
    /* v1 simulation: 1 score point = 1 simulated placeholder ZCODE. The
     * two facts stay SEPARATE fields by owner directive; neither is a
     * balance. */
    out->token_rewards_received = out->earned_score;
    for (size_t i = 0; i < l->entry_count; i++) {
        const struct vcs_reward_entry *e = &l->entries[i];
        if (memcmp(e->contributor, contributor, 33) != 0)
            continue;
        if (e->state == VCS_REWARD_STATE_QUEUED ||
            e->state == VCS_REWARD_STATE_PLANNED) {
            out->queued_entries++;
            out->queued_points += e->points;
        } else if (e->state == VCS_REWARD_STATE_REJECTED) {
            out->rejected_entries++;
        }
    }
}
