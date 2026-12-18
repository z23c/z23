/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "config/boot_shutdown_marker.h"

#include "config/boot_block_files_fingerprint.h"
#include "base/hex.h"
#include "event/event.h"
#include "platform/file_metadata.h"
#include "platform/positioned_file.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"

#include <errno.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZCL_SHUTDOWN_MARKER_NAME ".shutdown_clean"
#define ZCL_SHUTDOWN_MARKER_CONTENT_MAX 2047u

/* ── Module-level cache ───────────────────────────────────────────────
 * detect_unclean() parses the marker's v2 binding into g_cached_binding
 * before it unlinks the on-disk file. node_db_open's probe consumes it
 * (single-use). g_schema_version is the value baked into the next marker. */
static struct shutdown_clean_binding g_cached_binding;   /* valid=false at start */
static int                           g_schema_version = -1;
static _Atomic bool                  g_quick_check_skipped;
static _Atomic bool                  g_quick_check_deferred;
static _Atomic bool                  g_quick_check_probe_consumed;
static _Atomic bool                  g_cdb_probe_consumed;
static _Atomic uint64_t              g_marker_nonce;

/* Tier-2 P2: the fast-restart binding parsed from THIS boot's marker (cached
 * before detect_unclean unlinks the file). Separate from g_cached_binding so
 * the quick_check probe's single-use consume of that cache does not wipe it —
 * the P2 evaluate point runs AFTER node_db_open. */
static struct shutdown_clean_binding g_cached_fr;        /* fr_valid=false start */
/* consensus.db binding parsed from THIS boot's marker; consumed (single-use)
 * by boot_shutdown_marker_consensus_quick_check_probe, separate from the
 * node.db cache so neither probe wipes the other. */
static struct shutdown_clean_binding g_cached_cdb;       /* cdb_valid=false start */
/* Facts to bake into the NEXT clean-shutdown marker (set at shutdown). */
static struct fast_restart_shutdown_facts g_fr_facts;    /* valid=false at start */
static struct fast_restart_shutdown_facts g_fr_held;
static bool g_fr_held_active;

static bool boot_shutdown_marker_path(char *out, size_t out_n,
                                      const char *datadir,
                                      const char *name)
{
    if (!out || out_n == 0 || !datadir || !*datadir || !name || !*name)
        return false;

    int n = snprintf(out, out_n, "%s/%s", datadir, name);
    return n >= 0 && (size_t)n < out_n;
}

static bool marker_snapshot_equal(
    const struct platform_positioned_file_snapshot *a,
    const struct platform_positioned_file_snapshot *b)
{
    return a->size == b->size &&
           a->modified_seconds == b->modified_seconds &&
           a->modified_nanoseconds == b->modified_nanoseconds &&
           a->changed_seconds == b->changed_seconds &&
           a->changed_nanoseconds == b->changed_nanoseconds &&
           a->volume == b->volume && a->file_low == b->file_low &&
           a->file_high == b->file_high;
}

/* ── Pure format/parse/decide helpers ─────────────────────────────── */

/* Block-file fingerprint (optional; an older binary ignores the keys).
 * Returns the new length, or a negative or >= n value on overflow. */
static int marker_append_block_files(char *buf, size_t n, int off,
                                     const struct shutdown_clean_binding *b)
{
    if (!b->bf_valid)
        return off;
    char bf_hex[65];
    zcl_hex_encode(b->bf_sha3, 32, bf_hex);
    int add = snprintf(buf + off, n - (size_t)off,
                       "block_files=%u\nblock_files_sha3=%s\n", b->bf_count,
                       bf_hex);
    if (add < 0 || (size_t)add >= n - (size_t)off)
        return add < 0 ? add : (int)n;
    return off + add;
}

static int marker_append_fast_restart(char *buf, size_t n, int off,
                                      const struct shutdown_clean_binding *b)
{
    if (!b->fr_valid)
        return off;
    if (b->fr_tip_height < 0 || b->fr_coins_best_height < 0 ||
        b->fr_block_index_count < 0 || b->fr_mmb_leaves < 0 ||
        b->fr_sapling_ckpt_height < 0)
        return -1;
    char tip_hex[65], coins_hex[65];
    zcl_hex_encode(b->fr_tip_hash, 32, tip_hex);
    zcl_hex_encode(b->fr_coins_best_hash, 32, coins_hex);
    int add = snprintf(buf + off, n - (size_t)off,
                "fast_restart=1\n"
                "fr_tip_height=%lld\n"
                "fr_tip_hash=%s\n"
                "fr_coins_best_height=%lld\n"
                "fr_coins_best_hash=%s\n"
                "fr_block_index_count=%lld\n"
                "fr_mmb_leaves=%lld\n"
                "fr_sapling_ckpt_height=%lld\n",
                (long long)b->fr_tip_height, tip_hex,
                (long long)b->fr_coins_best_height, coins_hex,
                (long long)b->fr_block_index_count,
                (long long)b->fr_mmb_leaves,
                (long long)b->fr_sapling_ckpt_height);
    if (add < 0 || (size_t)add >= n - (size_t)off)
        return add < 0 ? add : (int)n;
    return off + add;
}

static int marker_append_optional(char *buf, size_t n, int off,
                                  const struct shutdown_clean_binding *b)
{
    int next = marker_append_fast_restart(buf, n, off, b);
    if (next < 0 || (size_t)next >= n)
        return next;
    return marker_append_block_files(buf, n, next, b);
}

int boot_shutdown_marker_format(char *buf, size_t n, int64_t unix_seconds,
                                const struct shutdown_clean_binding *b)
{
    if (!buf || n == 0 || !b)
        return -1;
    if (!b->valid) {
        /* Legacy timestamp-only marker (node.db identity unavailable). */
        return snprintf(buf, n, "%lld\n", (long long)unix_seconds);
    }
    int off = snprintf(buf, n,
                    "%lld\n"
                    "magic=ZCLSHUT\n"
                    "version=2\n"
                    "node_db_size=%lld\n"
                    "node_db_change_counter=%u\n"
                    "node_db_version_valid_for=%u\n"
                    "schema_version=%d\n"
                    "wal_checkpointed=1\n",
                    (long long)unix_seconds,
                    (long long)b->node_db_size,
                    b->change_counter,
                    b->version_valid_for,
                    b->schema_version);
    if (off < 0 || (size_t)off >= n)
        return off;

    /* consensus.db identity (optional keys; an older binary ignores them). */
    if (b->cdb_valid) {
        int offc = snprintf(buf + off, n - (size_t)off,
                    "consensus_db_size=%lld\n"
                    "consensus_db_change_counter=%u\n"
                    "consensus_db_version_valid_for=%u\n",
                    (long long)b->cdb_size, b->cdb_change_counter,
                    b->cdb_version_valid_for);
        if (offc < 0 || (size_t)offc >= n - (size_t)off)
            return offc < 0 ? offc : (int)n;
        off += offc;
    }

    return marker_append_optional(buf, n, off, b);
}

/* Return the value string for `key=` if present on any line of [text,text+len),
 * copied into `val` (NUL-terminated). Returns true if found. */
static bool marker_find_kv(const char *text, size_t len,
                           const char *key, char *val, size_t val_n)
{
    size_t key_len = strlen(key);
    size_t i = 0;
    while (i < len) {
        size_t line_start = i;
        while (i < len && text[i] != '\n')
            i++;
        size_t line_len = i - line_start;
        if (i < len)
            i++; /* skip '\n' */
        if (line_len > key_len &&
            strncmp(text + line_start, key, key_len) == 0 &&
            text[line_start + key_len] == '=') {
            const char *v = text + line_start + key_len + 1;
            size_t v_len = line_len - key_len - 1;
            if (!val)
                return true;
            if (v_len >= val_n || memchr(v, '\0', v_len))
                return false;
            memcpy(val, v, v_len);
            val[v_len] = '\0';
            return true;
        }
    }
    return false;
}

static bool marker_value_equals(const char *text, size_t len,
                                const char *key, const char *expected)
{
    char value[64];
    return marker_find_kv(text, len, key, value, sizeof(value)) &&
           strcmp(value, expected) == 0;
}

static bool marker_decimal(const char *value, bool nonnegative)
{
    if (!nonnegative && *value == '-') value++;
    if (*value < '0' || *value > '9') return false;
    while (*value >= '0' && *value <= '9') value++;
    return *value == '\0';
}

static bool marker_timestamp_valid(const char *text, size_t len)
{
    char value[32];
    char *end = NULL;
    if (len < 2 || len > sizeof(value) || text[len - 1] != '\n' ||
        memchr(text, '\n', len - 1))
        return false;
    memcpy(value, text, len - 1);
    value[len - 1] = '\0';
    if (!marker_decimal(value, false))
        return false;
    errno = 0;
    (void)strtoll(value, &end, 10);
    return errno == 0 && end && *end == '\0';
}

static bool marker_key_char_valid(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

static bool marker_key_value_valid(const char *line, size_t len)
{
    size_t key_len = 0;
    while (key_len < len && line[key_len] != '=') {
        if (!marker_key_char_valid(line[key_len]))
            return false;
        key_len++;
    }
    if (key_len == 0 || key_len >= len)
        return false;
    for (size_t i = key_len + 1; i < len; i++) {
        unsigned char c = (unsigned char)line[i];
        if (c < 0x20 || c > 0x7e || c == '=')
            return false;
    }
    return true;
}

static bool marker_key_repeated(const char *text, size_t first, size_t last,
                                size_t key_len)
{
    size_t i = first;
    while (i < last) {
        size_t end = i;
        while (end < last && text[end] != '\n')
            end++;
        if (end - i > key_len && text[i + key_len] == '=' &&
            memcmp(text + i, text + last, key_len) == 0)
            return true;
        i = end + 1;
    }
    return false;
}

static bool marker_text_syntax_valid(const char *text, size_t len)
{
    if (!text || len == 0 || len > ZCL_SHUTDOWN_MARKER_CONTENT_MAX ||
        text[len - 1] != '\n')
        return false;
    const char *newline = memchr(text, '\n', len);
    if (!newline)
        return false;
    size_t first = (size_t)(newline - text) + 1;
    if (!marker_timestamp_valid(text, first))
        return false;
    size_t i = first;
    while (i < len) {
        size_t end = i;
        while (end < len && text[end] != '\n')
            end++;
        size_t line_len = end - i;
        const char *equals = memchr(text + i, '=', line_len);
        if (!equals || !marker_key_value_valid(text + i, line_len))
            return false;
        size_t key_len = (size_t)(equals - (text + i));
        if (marker_key_repeated(text, first, i, key_len))
            return false;
        i = end + 1;
    }
    return true;
}

static bool marker_parse_i64(const char *text, size_t len, const char *key,
                             bool nonnegative, int64_t *out)
{
    char value[64];
    char *end = NULL;
    if (!marker_find_kv(text, len, key, value, sizeof(value)) ||
        !marker_decimal(value, nonnegative))
        return false;
    errno = 0;
    long long parsed = strtoll(value, &end, 10);
    if (errno != 0 || *end != '\0')
        return false;
    *out = (int64_t)parsed;
    return true;
}

static bool marker_parse_u32(const char *text, size_t len, const char *key,
                             uint32_t *out)
{
    char value[64];
    char *end = NULL;
    if (!marker_find_kv(text, len, key, value, sizeof(value)) ||
        !marker_decimal(value, true))
        return false;
    errno = 0;
    unsigned long parsed = strtoul(value, &end, 10);
    if (errno != 0 || *end != '\0' || parsed > UINT32_MAX)
        return false;
    *out = (uint32_t)parsed;
    return true;
}

static void marker_parse_schema_version(const char *text, size_t len,
                                        struct shutdown_clean_binding *out)
{
    char value[64];
    char *end = NULL;
    out->schema_version = -1;
    if (!marker_find_kv(text, len, "schema_version", value, sizeof(value)) ||
        !marker_decimal(value, false))
        return;
    errno = 0;
    long parsed = strtol(value, &end, 10);
    if (errno == 0 && *end == '\0' && parsed >= INT_MIN && parsed <= INT_MAX)
        out->schema_version = (int)parsed;
}

static bool marker_parse_hash(const char *text, size_t len, const char *key,
                              uint8_t out[32])
{
    char hex[80];
    return marker_find_kv(text, len, key, hex, sizeof(hex)) &&
           strlen(hex) == 64 && zcl_hex_decode(hex, out, 32);
}

static bool marker_parse_base_binding(const char *text, size_t len,
                                      struct shutdown_clean_binding *out)
{
    if (!marker_value_equals(text, len, "magic", "ZCLSHUT") ||
        !marker_value_equals(text, len, "version", "2") ||
        !marker_value_equals(text, len, "wal_checkpointed", "1"))
        return false;
    if (!marker_parse_i64(text, len, "node_db_size", true,
                          &out->node_db_size) ||
        !marker_parse_u32(text, len, "node_db_change_counter",
                          &out->change_counter) ||
        !marker_parse_u32(text, len, "node_db_version_valid_for",
                          &out->version_valid_for))
        return false;
    marker_parse_schema_version(text, len, out);
    out->valid = true;
    return true;
}

static bool marker_parse_fast_restart(const char *text, size_t len,
                                      struct shutdown_clean_binding *out)
{
    return marker_parse_i64(text, len, "fr_tip_height", true,
                            &out->fr_tip_height) &&
           marker_parse_hash(text, len, "fr_tip_hash", out->fr_tip_hash) &&
           marker_parse_i64(text, len, "fr_coins_best_height", true,
                            &out->fr_coins_best_height) &&
           marker_parse_hash(text, len, "fr_coins_best_hash",
                             out->fr_coins_best_hash) &&
           marker_parse_i64(text, len, "fr_block_index_count", true,
                            &out->fr_block_index_count) &&
           marker_parse_i64(text, len, "fr_mmb_leaves", true,
                            &out->fr_mmb_leaves) &&
           marker_parse_i64(text, len, "fr_sapling_ckpt_height", true,
                            &out->fr_sapling_ckpt_height);
}

bool boot_shutdown_marker_parse(const char *text, size_t len,
                                struct shutdown_clean_binding *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!marker_text_syntax_valid(text, len))
        return false;
    if (!marker_parse_base_binding(text, len, out))
        return false;

    /* Tier-2 P2 fast-restart binding (optional). Present iff `fast_restart=1`
     * and every fr_* field parses; otherwise fr_valid stays false and only the
     * v2 quick_check binding above is usable. */
    if (marker_value_equals(text, len, "fast_restart", "1"))
        out->fr_valid = marker_parse_fast_restart(text, len, out);
    /* consensus.db identity (optional): all three keys or no binding. */
    /* Block-file fingerprint (optional): both keys or no fingerprint. */
    out->bf_valid = marker_parse_u32(text, len, "block_files", &out->bf_count) &&
                    marker_parse_hash(text, len, "block_files_sha3", out->bf_sha3);
    if (!out->bf_valid) {
        out->bf_count = 0;
        memset(out->bf_sha3, 0, sizeof(out->bf_sha3));
    }
    out->cdb_valid =
        marker_parse_i64(text, len, "consensus_db_size", true,
                         &out->cdb_size) &&
        marker_parse_u32(text, len, "consensus_db_change_counter",
                         &out->cdb_change_counter) &&
        marker_parse_u32(text, len, "consensus_db_version_valid_for",
                         &out->cdb_version_valid_for);
    return true;
}

static bool marker_schema_version_valid(const char *text, size_t len)
{
    char value[64];
    char *end = NULL;
    if (!marker_find_kv(text, len, "schema_version", value, sizeof(value)) ||
        !marker_decimal(value, false))
        return false;
    errno = 0;
    long parsed = strtol(value, &end, 10);
    return errno == 0 && *end == '\0' && parsed >= INT_MIN && parsed <= INT_MAX;
}

static bool marker_has_any_key(const char *text, size_t len,
                               const char *const *keys, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (marker_find_kv(text, len, keys[i], NULL, 0))
            return true;
    }
    return false;
}

static bool marker_optional_group_valid(const char *text, size_t len,
                                        const char *const *keys, size_t count,
                                        bool binding_valid)
{
    return !marker_has_any_key(text, len, keys, count) || binding_valid;
}

static bool boot_shutdown_marker_validate(const char *text, size_t len,
                                          struct shutdown_clean_binding *out)
{
    static const char *const fr_keys[] = {
        "fast_restart", "fr_tip_height", "fr_tip_hash",
        "fr_coins_best_height", "fr_coins_best_hash", "fr_block_index_count",
        "fr_mmb_leaves", "fr_sapling_ckpt_height"
    };
    static const char *const cdb_keys[] = {
        "consensus_db_size", "consensus_db_change_counter",
        "consensus_db_version_valid_for"
    };
    static const char *const bf_keys[] = {"block_files", "block_files_sha3"};
    if (!marker_text_syntax_valid(text, len))
        return false;
    if (marker_timestamp_valid(text, len)) {
        memset(out, 0, sizeof(*out));
        return true;
    }
    if (!boot_shutdown_marker_parse(text, len, out) ||
        !marker_schema_version_valid(text, len))
        return false;
    return marker_optional_group_valid(text, len, fr_keys,
                                       sizeof(fr_keys) / sizeof(fr_keys[0]),
                                       out->fr_valid) &&
           marker_optional_group_valid(text, len, cdb_keys,
                                       sizeof(cdb_keys) / sizeof(cdb_keys[0]),
                                       out->cdb_valid) &&
           marker_optional_group_valid(text, len, bf_keys,
                                       sizeof(bf_keys) / sizeof(bf_keys[0]),
                                       out->bf_valid);
}

bool boot_shutdown_marker_can_skip(const struct shutdown_clean_binding *b,
                                   const struct node_db_file_identity *cur)
{
    if (!b || !cur || !b->valid || !cur->present)
        return false;
    if (cur->wal_present)
        return false;
    if (cur->size != b->node_db_size)
        return false;
    if (cur->change_counter != b->change_counter)
        return false;
    if (cur->version_valid_for != b->version_valid_for)
        return false;
    return true;
}

bool boot_shutdown_marker_can_skip_consensus(
    const struct shutdown_clean_binding *b,
    const struct node_db_file_identity *cur)
{
    if (!b || !cur || !b->valid || !b->cdb_valid || !cur->present)
        return false;
    return !cur->wal_present && cur->size == b->cdb_size &&
           cur->change_counter == b->cdb_change_counter &&
           cur->version_valid_for == b->cdb_version_valid_for;
}

/* ── File identity read (pristine, pre-open) ──────────────────────── */

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static bool node_db_header_identity_read(
    struct platform_positioned_file *file,
    struct node_db_file_identity *out)
{
    struct platform_positioned_file_snapshot before;
    struct platform_positioned_file_snapshot after;
    uint8_t header[100];
    if (!platform_positioned_file_snapshot(file, &before) ||
        before.size < sizeof(header) || before.size > INT64_MAX)
        return false;
    int64_t read_size = platform_positioned_file_read(
        file, header, sizeof(header), 0);
    if (read_size != (int64_t)sizeof(header) ||
        !platform_positioned_file_snapshot(file, &after) ||
        !marker_snapshot_equal(&before, &after) ||
        memcmp(header, "SQLite format 3\0", 16) != 0)
        return false;
    out->present = true;
    out->size = (int64_t)before.size;
    out->change_counter = be32(header + 24);
    out->version_valid_for = be32(header + 92);
    return true;
}

static void node_db_wal_identity_read(
    const char *node_db_path, struct node_db_file_identity *out)
{
    char wal[1200];
    out->wal_present = true;
    int n = snprintf(wal, sizeof(wal), "%s-wal", node_db_path);
    if (n <= 0 || (size_t)n >= sizeof(wal))
        return;
    struct platform_file_metadata metadata;
    enum platform_file_metadata_result result =
        platform_file_metadata_read(wal, &metadata);
    out->wal_present = result == PLATFORM_FILE_METADATA_OK
        ? metadata.size > 0
        : result != PLATFORM_FILE_METADATA_MISSING;
}

bool node_db_file_identity_read(const char *node_db_path,
                                struct node_db_file_identity *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!node_db_path || !*node_db_path)
        return false;

    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, node_db_path))
        return false;

    bool ok = node_db_header_identity_read(&file, out);
    platform_positioned_file_close(&file);

    if (ok)
        node_db_wal_identity_read(node_db_path, out);
    return ok;
}

/* ── Boot lifecycle ───────────────────────────────────────────────── */

void boot_shutdown_marker_set_schema_version(int schema_version)
{
    g_schema_version = schema_version;
}

bool boot_shutdown_marker_quick_check_was_skipped(void)
{
    return atomic_load(&g_quick_check_skipped);
}

bool boot_shutdown_marker_quick_check_was_deferred(void)
{
    return atomic_load(&g_quick_check_deferred);
}

void boot_shutdown_marker_reset_for_test(void)
{
    memset(&g_cached_binding, 0, sizeof(g_cached_binding));
    memset(&g_cached_fr, 0, sizeof(g_cached_fr));
    memset(&g_cached_cdb, 0, sizeof(g_cached_cdb));
    atomic_store(&g_cdb_probe_consumed, false);
    memset(&g_fr_facts, 0, sizeof(g_fr_facts));
    memset(&g_fr_held, 0, sizeof(g_fr_held));
    g_fr_held_active = false;
    g_schema_version = -1;
    atomic_store(&g_quick_check_skipped, false);
    atomic_store(&g_quick_check_deferred, false);
    atomic_store(&g_quick_check_probe_consumed, false);
}

void boot_shutdown_marker_set_fast_restart_facts(
    const struct fast_restart_shutdown_facts *facts)
{
    if (facts)
        g_fr_facts = *facts;
    else
        memset(&g_fr_facts, 0, sizeof(g_fr_facts));
}

void boot_shutdown_marker_withhold_fast_restart(void)
{
    g_fr_held = g_fr_facts;
    g_fr_held_active = true;
    g_fr_facts.valid = false;
}

bool boot_shutdown_marker_peek_held_fast_restart(
    struct fast_restart_shutdown_facts *out)
{
    if (!out || !g_fr_held_active || !g_fr_held.valid)
        return false;
    *out = g_fr_held;
    return true;
}

bool boot_shutdown_marker_commit_fast_restart_count(
    const char *datadir, bool saved_ok, int64_t saved_rows)
{
    if (!g_fr_held_active)
        return true;
    struct fast_restart_shutdown_facts held = g_fr_held;
    g_fr_held_active = false;
    memset(&g_fr_held, 0, sizeof(g_fr_held));
    if (!held.valid)
        return true;
    if (!datadir || !saved_ok || saved_rows < 0 ||
        saved_rows != held.block_index_count) {
        fprintf(stderr,
                "[shutdown] fast-restart binding withheld: saved block index "
                "row count (%lld, confirmed=%d) did not match captured map "
                "(%lld)\n",
                (long long)saved_rows, saved_ok ? 1 : 0,
                (long long)held.block_index_count);
        return false;
    }
    /* Rewriting without a clean node.db identity would replace the durability
     * marker with a weaker one. Leave the withheld marker in place instead. */
    char node_db_path[1088];
    struct node_db_file_identity identity;
    int n = snprintf(node_db_path, sizeof(node_db_path), "%s/node.db", datadir);
    if (n < 0 || (size_t)n >= sizeof(node_db_path) ||
        !node_db_file_identity_read(node_db_path, &identity)) {
        fprintf(stderr,
                "[shutdown] fast-restart binding withheld: could not read "
                "node.db identity after shutdown checkpoint\n");
        return false;
    }
    if (identity.wal_present) {
        fprintf(stderr,
                "[shutdown] fast-restart binding withheld: node.db-wal is "
                "still non-empty after shutdown checkpoint\n");
        return false;
    }
    g_fr_facts = held;
    return boot_shutdown_marker_write_clean(datadir);
}

bool boot_shutdown_marker_peek_fast_restart_binding(
    struct shutdown_clean_binding *out)
{
    if (!out)
        return false;
    *out = g_cached_fr;
    return g_cached_fr.fr_valid;
}

bool boot_shutdown_marker_quick_check_probe(const char *node_db_path)
{
    /* Single-use for this process: a second call cannot reuse a stale
     * binding or re-arm deferral. */
    if (atomic_exchange(&g_quick_check_probe_consumed, true))
        return false;

    struct shutdown_clean_binding b = g_cached_binding;
    memset(&g_cached_binding, 0, sizeof(g_cached_binding));

    struct node_db_file_identity cur;
    bool have = node_db_file_identity_read(node_db_path, &cur);

    if (b.valid && have && boot_shutdown_marker_can_skip(&b, &cur)) {
        atomic_store(&g_quick_check_skipped, true);
        printf("[boot] Database check not needed: the database matches the last clean shutdown\n");
        return true;
    }

    /* Existing SQLite node.db without a matching clean binding. SQLite already
     * recovered any WAL on open. PRAGMA quick_check(1) on a multi-GB
     * production file can take hours of uninterruptible I/O and holds
     * listen/READY hostage. Defer to the background recheck, which fail-closes
     * via EV_OPERATOR_NEEDED. Fresh/absent files return false so the cheap
     * blocking check and quarantine-rebuild path remain. */
    if (have && cur.present) {
        atomic_store(&g_quick_check_deferred, true);
        printf("[boot] Checking the database in the background while startup continues "
               "(a matching clean shutdown could not be confirmed)\n");
        return true;
    }
    return false;
}

bool boot_shutdown_marker_consensus_quick_check_probe(
    const char *consensus_db_path)
{
    /* Single-use for this process, consumed even on a mismatch. */
    if (atomic_exchange(&g_cdb_probe_consumed, true))
        return false;
    struct shutdown_clean_binding b = g_cached_cdb;
    memset(&g_cached_cdb, 0, sizeof(g_cached_cdb));

    struct node_db_file_identity cur;
    if (!b.cdb_valid || !node_db_file_identity_read(consensus_db_path, &cur) ||
        !boot_shutdown_marker_can_skip_consensus(&b, &cur))
        return false;
    printf("[boot] consensus.db check not needed: the database matches the last clean shutdown\n");
    return true;
}

static void boot_shutdown_marker_reset_cached_bindings(void)
{
    memset(&g_cached_binding, 0, sizeof(g_cached_binding));
    memset(&g_cached_fr, 0, sizeof(g_cached_fr));
    memset(&g_cached_cdb, 0, sizeof(g_cached_cdb));
    atomic_store(&g_cdb_probe_consumed, false);
    atomic_store(&g_quick_check_skipped, false);
    atomic_store(&g_quick_check_deferred, false);
    atomic_store(&g_quick_check_probe_consumed, false);
}

static bool boot_shutdown_marker_read_locked(
    struct platform_private_file *marker, struct shutdown_clean_binding *out)
{
    struct platform_positioned_file view = {.native = marker->native};
    struct platform_positioned_file_snapshot before;
    struct platform_positioned_file_snapshot after;
    char buf[ZCL_SHUTDOWN_MARKER_CONTENT_MAX + 1];
    if (!platform_positioned_file_snapshot(&view, &before) || before.size == 0)
        return false;
    int64_t read_size = platform_positioned_file_read(&view, buf, sizeof(buf), 0);
    return read_size > 0 &&
           read_size <= (int64_t)ZCL_SHUTDOWN_MARKER_CONTENT_MAX &&
           (uint64_t)read_size == before.size &&
           platform_positioned_file_snapshot(&view, &after) &&
           marker_snapshot_equal(&before, &after) &&
           boot_shutdown_marker_validate(buf, (size_t)read_size, out);
}

static void boot_shutdown_marker_cache_binding(
    const struct shutdown_clean_binding *parsed)
{
    if (!parsed->valid)
        return;
    g_cached_binding = *parsed;
    if (parsed->fr_valid)
        g_cached_fr = *parsed;
    if (parsed->cdb_valid)
        g_cached_cdb = *parsed;
}

/* The marker is only ever replaced whole, by rename, so a reader that takes
 * no lock still sees one complete version. Taking none matters: a booting
 * node whose detect_unclean found the marker locked would treat it as absent
 * and leave it on disk, where it would still claim a clean shutdown after
 * that run crashed. */
static bool boot_shutdown_marker_read_unlocked(
    const char *marker_path, struct shutdown_clean_binding *out)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before;
    struct platform_positioned_file_snapshot after;
    char buf[2048];
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, marker_path))
        return false;
    bool ok = platform_positioned_file_snapshot(&file, &before) &&
              before.size > 0 &&
              before.size <= ZCL_SHUTDOWN_MARKER_CONTENT_MAX &&
              platform_positioned_file_read(&file, buf, (size_t)before.size,
                                            0) == (int64_t)before.size &&
              platform_positioned_file_snapshot(&file, &after) &&
              marker_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    return ok && boot_shutdown_marker_validate(buf, (size_t)before.size, out);
}

bool boot_shutdown_marker_peek_verified_clean(const char *datadir,
                                              const char *node_db_path)
{
    char marker_path[1024];
    struct node_db_file_identity cur;
    struct shutdown_clean_binding b;
    return boot_shutdown_marker_path(marker_path, sizeof(marker_path), datadir,
                                     ZCL_SHUTDOWN_MARKER_NAME) &&
           node_db_file_identity_read(node_db_path, &cur) &&
           boot_shutdown_marker_read_unlocked(marker_path, &b) &&
           boot_shutdown_marker_can_skip(&b, &cur);
}

static void boot_shutdown_marker_report_state(
    bool unclean, bool marker_exists,
    const struct platform_file_metadata *wal_metadata)
{
    if (unclean) {
        printf("[boot] Unclean shutdown detected (WAL=%lldB, "
               "clean marker missing)\n",
               (long long)wal_metadata->size);
        event_emitf(EV_CRASH_RECOVERY_START, 0,
                    "wal_size=%lld clean_marker=missing",
                    (long long)wal_metadata->size);
    } else if (!marker_exists) {
        printf("[boot] First boot or marker absent (no WAL)\n");
    } else {
        printf("[boot] Clean shutdown marker present\n");
    }
}

bool boot_shutdown_marker_detect_unclean(const char *datadir)
{
    char marker_path[1024];
    char wal_path[1024];
    if (!boot_shutdown_marker_path(marker_path, sizeof(marker_path),
                                   datadir, ZCL_SHUTDOWN_MARKER_NAME) ||
        !boot_shutdown_marker_path(wal_path, sizeof(wal_path),
                                   datadir, "node.db-wal")) {
        fprintf(stderr,
                "[boot] Cannot inspect clean shutdown marker: invalid datadir\n");
        return false;
    }

    struct platform_file_metadata wal_metadata = {0};
    enum platform_file_metadata_result wal_result =
        platform_file_metadata_read(wal_path, &wal_metadata);
    bool wal_exists = wal_result == PLATFORM_FILE_METADATA_OK &&
                      wal_metadata.size > 0;
    bool wal_refused = wal_result != PLATFORM_FILE_METADATA_OK &&
                       wal_result != PLATFORM_FILE_METADATA_MISSING;
    struct platform_file_metadata marker_metadata;
    enum platform_file_metadata_result marker_result =
        platform_file_metadata_read(marker_path, &marker_metadata);
    bool marker_named = marker_result != PLATFORM_FILE_METADATA_MISSING;
    struct platform_private_file marker;
    struct platform_private_file_identity marker_identity;
    platform_private_file_init(&marker);
    bool marker_open = marker_result == PLATFORM_FILE_METADATA_OK &&
                       platform_private_file_open_locked(marker_path, &marker);
    bool marker_identified = marker_open &&
        platform_private_file_identity(&marker, &marker_identity);

    boot_shutdown_marker_reset_cached_bindings();
    struct shutdown_clean_binding parsed;
    bool marker_valid = marker_identified &&
        boot_shutdown_marker_read_locked(&marker, &parsed);
    if (marker_valid && !wal_exists)
        boot_shutdown_marker_cache_binding(&parsed);
    bool unclean = wal_refused ||
                   (marker_named ? !marker_valid : wal_exists);
    bool retired = true;
    if (marker_identified) {
        retired = platform_private_file_retire_if_identity(
            &marker, marker_path, &marker_identity);
        if (!retired)
            unclean = true;
    }
    platform_private_file_close(&marker);
    if (unclean)
        boot_shutdown_marker_reset_cached_bindings();
    boot_shutdown_marker_report_state(unclean, marker_valid, &wal_metadata);
    return unclean;
}

static void boot_shutdown_marker_build_cdb(
    const char *consensus_db_path, struct shutdown_clean_binding *binding)
{
    struct node_db_file_identity cid;
    if (node_db_file_identity_read(consensus_db_path, &cid) &&
        !cid.wal_present) {
        binding->cdb_valid = true;
        binding->cdb_size = cid.size;
        binding->cdb_change_counter = cid.change_counter;
        binding->cdb_version_valid_for = cid.version_valid_for;
    }
}

static void boot_shutdown_marker_build_binding(
    const char *datadir, const char *node_db_path,
    const char *consensus_db_path, struct shutdown_clean_binding *binding)
{
    struct node_db_file_identity identity;
    memset(binding, 0, sizeof(*binding));
    if (node_db_file_identity_read(node_db_path, &identity) &&
        !identity.wal_present) {
        binding->valid = true;
        binding->node_db_size = identity.size;
        binding->change_counter = identity.change_counter;
        binding->version_valid_for = identity.version_valid_for;
        binding->schema_version = g_schema_version;
        boot_shutdown_marker_build_cdb(consensus_db_path, binding);
    }
    /* Fold in Tier-2 fast-restart facts only with the v2 node.db identity:
     * a fast restart always verifies node.db cleanliness first. */
    if (binding->valid && g_fr_facts.valid) {
        binding->fr_valid = true;
        binding->fr_tip_height = g_fr_facts.tip_height;
        memcpy(binding->fr_tip_hash, g_fr_facts.tip_hash, 32);
        binding->fr_coins_best_height = g_fr_facts.coins_best_height;
        memcpy(binding->fr_coins_best_hash, g_fr_facts.coins_best_hash, 32);
        binding->fr_block_index_count = g_fr_facts.block_index_count;
        binding->fr_mmb_leaves = g_fr_facts.mmb_leaves;
        binding->fr_sapling_ckpt_height = g_fr_facts.sapling_ckpt_height;
        /* Taken last, after the block writers have stopped: a later boot
         * that finds the same files may skip its block-file scan. */
        struct boot_block_files_fingerprint fp;
        if (boot_block_files_fingerprint_read(datadir, &fp)) {
            binding->bf_valid = true;
            binding->bf_count = fp.count;
            memcpy(binding->bf_sha3, fp.sha3, sizeof(fp.sha3));
        }
    }
}

static bool boot_shutdown_marker_staging_create(
    const char *resolved, char *tmp, size_t tmp_size,
    struct platform_private_file *staging)
{
    bool created = false;
    for (unsigned attempt = 0; attempt < 64 && !created; attempt++) {
        uint64_t nonce = atomic_fetch_add_explicit(
            &g_marker_nonce, 1, memory_order_relaxed);
        int n = snprintf(tmp, tmp_size, "%s.tmp.%016llx", resolved,
                         (unsigned long long)nonce);
        if (n < 0 || (size_t)n >= tmp_size)
            return false;
        created = platform_private_file_create(tmp, staging);
    }
    return created;
}

static bool boot_shutdown_marker_destination_replaceable(const char *resolved)
{
    struct platform_file_metadata metadata;
    enum platform_file_metadata_result result =
        platform_file_metadata_read(resolved, &metadata);
    return result == PLATFORM_FILE_METADATA_MISSING ||
           result == PLATFORM_FILE_METADATA_OK;
}

static bool boot_shutdown_marker_publish(
    struct platform_private_file *staging, const char *tmp,
    const char *resolved, const char *parent,
    const char *content, size_t content_size)
{
    uint64_t staging_size = 0;
    bool ok = platform_private_file_size(staging, &staging_size) &&
              staging_size == 0 &&
              platform_private_file_write_at(staging, content, content_size, 0) &&
              platform_private_file_flush(staging);
    bool published = ok && platform_private_file_replace(staging, tmp, resolved);
    if (published)
        ok = platform_private_parent_flush(parent);
    platform_private_file_close(staging);
    if (published && !ok && !platform_private_file_unlink_missing_ok(resolved))
        fprintf(stderr, "[boot] Cannot retire shutdown marker after parent flush failure\n");
    if (!ok && !platform_private_file_unlink_missing_ok(tmp))
        fprintf(stderr, "[boot] Cannot remove failed shutdown marker staging file\n");
    return ok;
}

bool boot_shutdown_marker_write_clean(const char *datadir)
{
    char path[1024];
    char tmp[1088];
    char node_db_path[1088];
    char consensus_db_path[1088];
    if (!boot_shutdown_marker_path(path, sizeof(path),
                                   datadir, ZCL_SHUTDOWN_MARKER_NAME))
        return false;

    int dn = snprintf(node_db_path, sizeof(node_db_path), "%s/node.db", datadir);
    if (dn < 0 || (size_t)dn >= sizeof(node_db_path) ||
        !platform_private_directory_ensure(datadir))
        return false;
    int cn = snprintf(consensus_db_path, sizeof(consensus_db_path),
                      "%s/consensus.db", datadir);
    if (cn < 0 || (size_t)cn >= sizeof(consensus_db_path))
        return false;

    /* Bind the marker to node.db's final on-disk identity. The DB has already
     * been WAL-checkpointed and closed by the shutdown path, so the header we
     * read here is exactly what the next boot will see before it opens the
     * file. If node.db is missing/unreadable we still write a legacy
     * timestamp-only marker (no skip binding) — identical to prior behavior. */
    struct shutdown_clean_binding b;
    boot_shutdown_marker_build_binding(datadir, node_db_path, consensus_db_path,
                                      &b);

    char content[2048];
    int clen = boot_shutdown_marker_format(content, sizeof(content),
                                           (int64_t)platform_time_wall_time_t(),
                                           &b);
    if (clen < 0 || (size_t)clen >= sizeof(content))
        return false;

    char resolved[1024];
    char parent[1024];
    if (!platform_private_path_resolve(path, resolved, sizeof(resolved), parent,
                                       sizeof(parent)) ||
        !boot_shutdown_marker_destination_replaceable(resolved))
        return false;
    struct platform_private_file staging;
    platform_private_file_init(&staging);
    if (!boot_shutdown_marker_staging_create(
            resolved, tmp, sizeof(tmp), &staging))
        return false;
    return boot_shutdown_marker_publish(
        &staging, tmp, resolved, parent, content, (size_t)clen);
}

bool boot_shutdown_marker_remove_clean(const char *datadir)
{
    char path[1024];
    if (!boot_shutdown_marker_path(path, sizeof(path), datadir,
                                   ZCL_SHUTDOWN_MARKER_NAME))
        return false;

    struct platform_private_file marker;
    struct platform_private_file_identity identity;
    platform_private_file_init(&marker);
    if (!platform_private_file_open_locked(path, &marker))
        return platform_private_path_absent(path) &&
               platform_private_parent_flush(datadir);
    bool ok = platform_private_file_identity(&marker, &identity) &&
              platform_private_file_retire_if_identity(&marker, path,
                                                        &identity);
    platform_private_file_close(&marker);
    return ok && platform_private_parent_flush(datadir);
}
