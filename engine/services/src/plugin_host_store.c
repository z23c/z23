/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: confined per-plugin state and event host-call handlers; see
 * services/plugin_host_handlers.h for the reply layouts, the isolation,
 * durability and quota contracts. Everything touches the reserved
 * NAME/state directory of the signed plugin store through retained,
 * owner-verified directory handles; no path is re-resolved after the open. */

#include "services/plugin_host_handlers.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "platform/os_proc.h"
#include "sha3/sha3.h"

#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define PHS_STATE_DOMAIN "z23.plugin.state.v1"
#define PHS_EVENT_DOMAIN "z23.plugin.event.v1"
#define PHS_EVENT_MAGIC "z23e"
#define PHS_STATE_LEAF_BYTES 64u /* 32-byte SHA3-256 as lowercase hex */

/* One event record, all integers big-endian:
 *   magic 4, version 1, sequence u64, topic_len u16, event_len u32,
 *   topic, event, previous record digest 64, record digest 64. */
enum {
    PHS_EV_MAGIC = 4,
    PHS_EV_SEQ = 5,    /* offset of the sequence field */
    PHS_EV_TOPIC = 13, /* offset of the topic length field */
    PHS_EV_EVENT = 15, /* offset of the event length field */
    PHS_EV_HEAD = 19,
    PHS_EV_DIGEST = 64
};

static bool phs_owner_ok(const struct plugin_host_store *st)
{
    return st != nullptr && pthread_equal(st->owner, pthread_self()) != 0;
}

/* The plugin store's name grammar: one to PLUGIN_NAME_MAX bytes of lowercase
 * letters, digits and hyphens. Re-checked here so the store never derives a
 * directory from an unchecked name. */
static bool phs_name_ok(const char *name)
{
    size_t n = name != nullptr ? strnlen(name, PLUGIN_HOST_NAME_MAX) : 0;
    if (n < 1 || n > 32)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return false;
    }
    return true;
}

static size_t phs_min(size_t a, size_t b)
{
    return a < b ? a : b;
}

/* One SHA3-512 over a domain tag, the plugin name and caller bytes. */
static void phs_digest64(const char *domain, const char *plugin,
                         const uint8_t *data, size_t len, uint8_t out[64])
{
    struct sha3_512_ctx c;
    sha3_512_init(&c);
    sha3_512_write(&c, (const unsigned char *)domain, strlen(domain) + 1);
    sha3_512_write(&c, (const unsigned char *)plugin, strlen(plugin) + 1);
    sha3_512_write(&c, data, len);
    sha3_512_finalize(&c, out);
}

/* The value-file leaf of one key: hex SHA3-256 of the domain tag and the key
 * bytes. Hex names are single safe components, so no key byte sequence can
 * name anything outside the state directory. */
static void phs_state_leaf(const uint8_t *key, size_t len,
                           char leaf[PHS_STATE_LEAF_BYTES + 1])
{
    struct sha3_256_ctx c;
    uint8_t d[32];
    sha3_256_init(&c);
    sha3_256_write(&c, (const unsigned char *)PHS_STATE_DOMAIN,
                   sizeof(PHS_STATE_DOMAIN));
    sha3_256_write(&c, key, len);
    sha3_256_finalize(&c, d);
    zcl_hex_encode(d, sizeof d, leaf);
}

enum phs_dir_state { PHS_DIR_MISSING = 0, PHS_DIR_OK, PHS_DIR_REFUSED };

/* Resolve the state directory off the retained plugin directory, creating it
 * when asked. MISSING (never with create) means absent, so reads answer
 * not-found; REFUSED means a validation or I/O failure. */
static enum phs_dir_state phs_state_dir_open(struct plugin_host_store *st, bool create)
{
    if (st->state.native != UINTPTR_MAX)
        return PHS_DIR_OK;
    if (st->plugdir.native == UINTPTR_MAX)
        return PHS_DIR_REFUSED;
    enum platform_directory_result r =
        platform_directory_transaction_open_child(&st->plugdir, "state", create,
                                                   &st->state);
    if (r == PLATFORM_DIRECTORY_OK)
        return PHS_DIR_OK;
    return create || r != PLATFORM_DIRECTORY_MISSING ? PHS_DIR_REFUSED
                                                     : PHS_DIR_MISSING;
}

/* Current size of one value file, or 0 when absent. SIZE_MAX on any refusal. */
static size_t phs_state_size(struct plugin_host_store *st, const char *leaf)
{
    struct platform_directory_child file;
    platform_directory_child_init(&file);
    bool created = false;
    enum platform_directory_result r = platform_directory_child_open_result(
        &st->state, leaf, false, false, &file, &created);
    if (r != PLATFORM_DIRECTORY_MISSING && r != PLATFORM_DIRECTORY_OK)
        return SIZE_MAX;
    if (r == PLATFORM_DIRECTORY_MISSING)
        return 0;
    struct platform_directory_child_info info;
    bool ok = platform_directory_child_info(&file, &info);
    platform_directory_child_close(&file);
    return ok && info.size <= st->max_state_value ? (size_t)info.size : SIZE_MAX;
}

/* Big-endian record fields through the shared codec; u16 rides the low half
 * of a u32, the same way the host-call frame encodes its code field. */
static void phs_put_u16(uint8_t *p, uint16_t v)
{
    uint8_t wide[4];
    zcl_write_u32_be(wide, v);
    memcpy(p, wide + 2, 2);
}

static void phs_put_u32(uint8_t *p, uint32_t v)
{
    zcl_write_u32_be(p, v);
}

static void phs_put_u64(uint8_t *p, uint64_t v)
{
    zcl_write_u64_be(p, v);
}

static uint16_t phs_get_u16(const uint8_t *p)
{
    uint8_t wide[4] = { 0, 0, p[0], p[1] };
    return (uint16_t)(zcl_read_u32_be(wide) & 0xFFFFu);
}

static uint32_t phs_get_u32(const uint8_t *p)
{
    return zcl_read_u32_be(p);
}

static uint64_t phs_get_u64(const uint8_t *p)
{
    return zcl_read_u64_be(p);
}

enum phs_walk { PHS_WALK_TORN, PHS_WALK_BAD, PHS_WALK_OK };

/* One complete record at off. TORN when fewer bytes remain than the record
 * needs (a crashed append); BAD when a complete record fails to verify. */
static enum phs_walk phs_record_at(struct plugin_host_store *st, const uint8_t *buf,
                                   size_t size, size_t off)
{
    size_t remain = size - off;
    if (remain < PHS_EV_HEAD)
        return PHS_WALK_TORN;
    if (memcmp(buf + off, PHS_EVENT_MAGIC, PHS_EV_MAGIC) != 0 ||
        buf[off + PHS_EV_MAGIC] != 1 /* version */)
        return PHS_WALK_BAD;
    size_t topic = phs_get_u16(buf + off + PHS_EV_TOPIC);
    size_t event = phs_get_u32(buf + off + PHS_EV_EVENT);
    if (topic < 1 || event < 1 || event > remain ||
        topic + PHS_EV_HEAD + 2 * PHS_EV_DIGEST > remain - event)
        return PHS_WALK_TORN;
    size_t len = PHS_EV_HEAD + topic + event + 2 * PHS_EV_DIGEST;
    size_t digest_at = off + len - PHS_EV_DIGEST;
    uint8_t want[64];
    phs_digest64(PHS_EVENT_DOMAIN, st->plugin, buf + off, len - PHS_EV_DIGEST, want);
    if (memcmp(buf + digest_at, want, sizeof want) != 0 ||
        phs_get_u64(buf + off + PHS_EV_SEQ) != st->next_seq)
        return PHS_WALK_BAD;
    if (st->event_count != 0 &&
        memcmp(buf + digest_at - PHS_EV_DIGEST, st->last_digest, PHS_EV_DIGEST) != 0)
        return PHS_WALK_BAD;
    st->next_seq++;
    memcpy(st->last_digest, buf + digest_at, PHS_EV_DIGEST);
    st->event_count++;
    st->event_bytes = off + len;
    return PHS_WALK_OK;
}

/* Walk the whole log from the first record. The longest digest-valid prefix
 * wins: a torn trailing record (a crashed append) is truncated and flushed;
 * a complete record that fails verification keeps every byte on disk as
 * evidence, marks the log bad and appends refuse from then on. */
static void phs_log_walk(struct plugin_host_store *st)
{
    struct platform_directory_child_info info;
    if (!platform_directory_child_info(&st->log, &info))
        return;
    if (info.size == 0)
        return;
    if (info.size > st->max_events_total) {
        st->log_bad = true;
        return;
    }
    size_t size = (size_t)info.size;
    uint8_t *buf = zcl_malloc(size, "plugin-host-events");
    if (buf == nullptr ||
        !platform_directory_child_read_exact(&st->log, buf, size, 0)) {
        free(buf);
        st->log_bad = true;
        return;
    }
    bool torn = false;
    for (size_t off = 0; off < size;) {
        enum phs_walk w = phs_record_at(st, buf, size, off);
        if (w == PHS_WALK_OK) {
            off = st->event_bytes;
            continue;
        }
        if (w == PHS_WALK_BAD)
            st->log_bad = true;
        else
            torn = true;
        break;
    }
    free(buf);
    if (torn && st->event_bytes < size &&
        (!platform_directory_child_truncate(&st->log, st->event_bytes) ||
         !platform_directory_child_flush(&st->log))) {
        st->log_bad = true;
        st->event_bytes = size;
    }
}

void plugin_host_store_init(struct plugin_host_store *st)
{
    if (st == nullptr)
        return;
    memset(st, 0, sizeof *st);
    platform_directory_transaction_init(&st->plugdir);
    platform_directory_transaction_init(&st->state);
    platform_directory_child_init(&st->log);
}

/* Re-read the value-file counters from the state directory, so the quotas
 * survive restarts. Only 64-hex leaves count; the event log is not state. */
static void phs_state_scan(struct plugin_host_store *st)
{
    struct platform_directory_names names;
    if (!platform_directory_transaction_list_regular(&st->state, &names))
        return;
    for (size_t i = 0; i < names.count; i++) {
        uint8_t raw[32];
        if (strlen(names.items[i]) != PHS_STATE_LEAF_BYTES ||
            !zcl_hex_decode_lower(names.items[i], raw, sizeof raw))
            continue;
        size_t size = phs_state_size(st, names.items[i]);
        if (size == SIZE_MAX)
            continue;
        st->state_entries++;
        st->state_bytes += size;
    }
    platform_directory_names_free(&names);
}

struct zcl_result plugin_host_store_open(struct plugin_host_store *st,
                                         const char *root, const char *name)
{
    /* Init first, so every refusal still leaves a store safe to close. */
    plugin_host_store_init(st);
    if (st == nullptr || root == nullptr || root[0] == '\0' || !phs_name_ok(name))
        return ZCL_ERR(-1, "Cannot set up plugin state: provide an absolute plugin "
                           "store root and a valid plugin name.");
    char plugdir[PATH_MAX];
    if (strlen(root) + 1 + strlen(name) + 1 > sizeof plugdir)
        return ZCL_ERR(-1, "Cannot set up plugin state: the plugin directory path "
                           "is too long for this host.");
    snprintf(plugdir, sizeof plugdir, "%s/%s", root, name);
    if (!platform_directory_transaction_open(&st->plugdir, plugdir)) {
        plugin_host_store_close(st);
        return ZCL_ERR(-1, "Cannot set up plugin state: the plugin directory must "
                           "already exist, be real, and be closed to other users.");
    }
    st->owner = pthread_self();
    snprintf(st->plugin, sizeof st->plugin, "%s", name);
    st->next_seq = 1;
    st->max_state_entries = PLUGIN_HOST_STATE_ENTRIES_MAX;
    st->max_state_value = PLUGIN_HOST_STATE_VALUE_MAX;
    st->max_state_total = PLUGIN_HOST_STATE_TOTAL_MAX;
    st->max_events = PLUGIN_HOST_EVENTS_MAX;
    st->max_event_bytes = PLUGIN_HOST_EVENT_BYTES_MAX;
    st->max_events_total = PLUGIN_HOST_EVENTS_TOTAL_MAX;
    if (phs_state_dir_open(st, false) == PHS_DIR_OK) {
        phs_state_scan(st);
        if (platform_directory_child_open(&st->state, PLUGIN_HOST_EVENTS_LEAF, &st->log))
            phs_log_walk(st);
    }
    return ZCL_OK;
}

void plugin_host_store_close(struct plugin_host_store *st)
{
    if (st == nullptr)
        return;
    platform_directory_child_close(&st->log);
    platform_directory_transaction_close(&st->state);
    platform_directory_transaction_close(&st->plugdir);
    plugin_host_store_init(st);
}

struct zcl_result plugin_host_store_attach(struct plugin_host_store *st,
                              const struct plugin_hostcall_handlers *base)
{
    if (st == nullptr || st->plugin[0] == '\0')
        return ZCL_ERR(-1, "Cannot attach node handlers: open the plugin state "
                           "store first.");
    st->base = base;
    return ZCL_OK;
}

/* The prelude every store handler shares: the reply starts empty, the call
 * must come from the owner thread with usable buffers. */
static bool phs_call_ok(void *context, const uint8_t *payload, size_t payload_len,
                        const uint8_t *out, size_t *out_len)
{
    if (out_len != nullptr)
        *out_len = 0;
    return phs_owner_ok(context) && payload != nullptr && out != nullptr &&
           out_len != nullptr && payload_len >= 2;
}

/* state.get: klen u8, key -> value bytes; an empty reply means not found. */
static int phs_state_get(void *context, const uint8_t *payload, size_t payload_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    struct plugin_host_store *st = context;
    if (!phs_call_ok(st, payload, payload_len, out, out_len) ||
        payload_len != 1u + payload[0])
        return 1;
    enum phs_dir_state dir = phs_state_dir_open(st, false);
    if (dir == PHS_DIR_MISSING)
        return 0; /* no state directory yet: nothing is stored */
    if (dir == PHS_DIR_REFUSED)
        return 1;
    char leaf[PHS_STATE_LEAF_BYTES + 1];
    phs_state_leaf(payload + 1, payload[0], leaf);
    struct platform_directory_child file;
    platform_directory_child_init(&file);
    bool created = false;
    enum platform_directory_result r = platform_directory_child_open_result(
        &st->state, leaf, false, false, &file, &created);
    if (r == PLATFORM_DIRECTORY_MISSING)
        return 0; /* not found answers an empty success reply */
    if (r != PLATFORM_DIRECTORY_OK)
        return 1;
    struct platform_directory_child_info info;
    bool ok = platform_directory_child_info(&file, &info) && info.size >= 1 &&
              info.size <= out_cap;
    if (ok)
        ok = platform_directory_child_read_exact(&file, out, (size_t)info.size, 0);
    platform_directory_child_close(&file);
    if (!ok)
        return 1;
    *out_len = (size_t)info.size;
    return 0;
}

/* Write value over leaf through an exclusive staging file and an atomic
 * replace; both the file and the directory are flushed. */
static bool phs_state_write(struct plugin_host_store *st, const char *leaf,
                            const uint8_t *value, size_t len)
{
    char stage[32];
    snprintf(stage, sizeof stage, "s%08lx%08lx",
             (unsigned long)os_proc_current_pid(), st->stage);
    st->stage++;
    struct platform_directory_child file;
    platform_directory_child_init(&file);
    if (!platform_directory_child_create(&st->state, stage, &file))
        return false; // raw-return-ok:the caller answers a typed hostcall refusal
    bool ok = platform_directory_child_write(&file, value, len, 0) &&
              platform_directory_child_flush(&file) &&
              platform_directory_child_replace(&st->state, &file, leaf, false);
    platform_directory_child_close(&file);
    if (!ok)
        (void)platform_directory_child_unlink(&st->state, stage, true);
    return ok;
}

/* True when one value of len bytes replacing the old bytes under a key fits
 * the entry and total quotas. */
static bool phs_state_room(const struct plugin_host_store *st, size_t old, size_t len)
{
    if (old == SIZE_MAX || old > st->state_bytes)
        return false;
    return st->state_entries + (old == 0 ? 1 : 0) <= st->max_state_entries &&
           st->state_bytes - old + len <= st->max_state_total;
}

/* state.put: klen u8, key, value -> empty. An empty value is refused, so an
 * empty state.get reply stays an unambiguous not-found. */
static int phs_state_put(void *context, const uint8_t *payload, size_t payload_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    (void)out;
    (void)out_cap;
    struct plugin_host_store *st = context;
    if (!phs_call_ok(st, payload, payload_len, out, out_len) ||
        payload_len < 3 || payload_len < 1u + payload[0])
        return 1;
    size_t klen = payload[0];
    size_t vlen = payload_len - 1 - klen;
    if (vlen < 1 || vlen > phs_min(st->max_state_value, PLUGIN_HOST_STATE_VALUE_MAX))
        return 1;
    if (phs_state_dir_open(st, true) != PHS_DIR_OK)
        return 1;
    char leaf[PHS_STATE_LEAF_BYTES + 1];
    phs_state_leaf(payload + 1, klen, leaf);
    size_t old = phs_state_size(st, leaf);
    if (!phs_state_room(st, old, vlen))
        return 1;
    if (!phs_state_write(st, leaf, payload + 1 + klen, vlen))
        return 1;
    st->state_entries += old == 0 ? 1 : 0;
    st->state_bytes = st->state_bytes - old + vlen;
    return 0;
}

/* Open (or create) the event log off the retained state directory. The first
 * creation flushes the directory so the new log entry is durable. */
static bool phs_log_ensure(struct plugin_host_store *st)
{
    if (st->log.native != UINTPTR_MAX)
        return true;
    if (phs_state_dir_open(st, true) != PHS_DIR_OK)
        return false;
    bool created = false;
    enum platform_directory_result r = platform_directory_child_open_result(
        &st->state, PLUGIN_HOST_EVENTS_LEAF, true, true, &st->log, &created);
    if (r != PLATFORM_DIRECTORY_OK)
        return false;
    return !created || platform_directory_transaction_flush(&st->state);
}

/* event.append: tlen u8, topic, event -> empty. The record is chained to the
 * last verified digest, attributed to the plugin identity and fsynced. */
static int phs_event_append(void *context, const uint8_t *payload, size_t payload_len,
                            uint8_t *out, size_t out_cap, size_t *out_len)
{
    (void)out;
    (void)out_cap;
    struct plugin_host_store *st = context;
    if (!phs_call_ok(st, payload, payload_len, out, out_len) ||
        payload_len < 3 || payload_len < 1u + payload[0] || st->log_bad)
        return 1;
    size_t tlen = payload[0];
    size_t elen = payload_len - 1 - tlen;
    size_t bound = phs_min(st->max_event_bytes, PLUGIN_HOST_EVENT_BYTES_MAX);
    size_t len = PHS_EV_HEAD + tlen + elen + 2 * PHS_EV_DIGEST;
    if (tlen < 1 || elen < 1 || elen > bound || st->event_count >= st->max_events ||
        st->event_bytes + len > st->max_events_total)
        return 1;
    if (!phs_log_ensure(st))
        return 1;
    uint8_t *rec = zcl_malloc(len, "plugin-host-event");
    if (rec == nullptr)
        return 1;
    memcpy(rec, PHS_EVENT_MAGIC, PHS_EV_MAGIC);
    rec[PHS_EV_MAGIC] = 1; /* version */
    phs_put_u64(rec + PHS_EV_SEQ, st->next_seq);
    phs_put_u16(rec + PHS_EV_TOPIC, (uint16_t)tlen);
    phs_put_u32(rec + PHS_EV_EVENT, (uint32_t)elen);
    memcpy(rec + PHS_EV_HEAD, payload + 1, tlen);
    memcpy(rec + PHS_EV_HEAD + tlen, payload + 1 + tlen, elen);
    memcpy(rec + PHS_EV_HEAD + tlen + elen, st->last_digest, PHS_EV_DIGEST);
    phs_digest64(PHS_EVENT_DOMAIN, st->plugin, rec, len - PHS_EV_DIGEST,
                 rec + len - PHS_EV_DIGEST);
    bool ok = platform_directory_child_write_exact(&st->log, rec, len,
                                                   (uint64_t)st->event_bytes) &&
              platform_directory_child_flush(&st->log);
    if (ok) {
        memcpy(st->last_digest, rec + len - PHS_EV_DIGEST, PHS_EV_DIGEST);
        st->event_count++;
        st->event_bytes += len;
        st->next_seq++;
    }
    free(rec);
    return ok ? 0 : 1;
}

/* Forwarders: the attached node table's methods keep their own context and
 * owner-thread checks; only the three real node methods are forwarded. */
static int phs_forward_tip(void *context, const uint8_t *payload, size_t payload_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    struct plugin_host_store *st = context;
    return st->base->method[PLUGIN_HOSTCALL_M_CHAIN_TIP - 1](
        st->base->context, payload, payload_len, out, out_cap, out_len);
}

static int phs_forward_header(void *context, const uint8_t *payload,
                              size_t payload_len, uint8_t *out, size_t out_cap,
                              size_t *out_len)
{
    struct plugin_host_store *st = context;
    return st->base->method[PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT - 1](
        st->base->context, payload, payload_len, out, out_cap, out_len);
}

static int phs_forward_log(void *context, const uint8_t *payload, size_t payload_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    struct plugin_host_store *st = context;
    return st->base->method[PLUGIN_HOSTCALL_M_LOG_WRITE - 1](
        st->base->context, payload, payload_len, out, out_cap, out_len);
}

struct zcl_result plugin_host_store_handlers(struct plugin_hostcall_handlers *out,
                              struct plugin_host_store *st)
{
    if (out == nullptr || st == nullptr || st->plugin[0] == '\0')
        return ZCL_ERR(-1, "Cannot fill the plugin host-call table: provide the "
                           "table and an open plugin state store.");
    memset(out, 0, sizeof *out);
    out->context = st;
    out->method[PLUGIN_HOSTCALL_M_STATE_GET - 1] = phs_state_get;
    out->method[PLUGIN_HOSTCALL_M_STATE_PUT - 1] = phs_state_put;
    out->method[PLUGIN_HOSTCALL_M_EVENT_APPEND - 1] = phs_event_append;
    if (st->base != nullptr) {
        if (st->base->method[PLUGIN_HOSTCALL_M_CHAIN_TIP - 1] != nullptr)
            out->method[PLUGIN_HOSTCALL_M_CHAIN_TIP - 1] = phs_forward_tip;
        if (st->base->method[PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT - 1] != nullptr)
            out->method[PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT - 1] =
                phs_forward_header;
        if (st->base->method[PLUGIN_HOSTCALL_M_LOG_WRITE - 1] != nullptr)
            out->method[PLUGIN_HOSTCALL_M_LOG_WRITE - 1] = phs_forward_log;
    }
    return ZCL_OK;
}
