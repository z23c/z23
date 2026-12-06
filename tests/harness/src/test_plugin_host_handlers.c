/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the node-backed plugin host-call handlers. Real frames go
 * through plugin_hostcall_dispatch against a small fixture chain held in an
 * in-memory node database: chain.tip and chain.header_by_height reply with
 * exact bytes, a height past the tip answers not-found, a missing capability
 * is refused before any handler runs, unwired methods stay UNAVAILABLE, and
 * log.write strips control bytes, enforces its text bound and rate limit. */

#include "test/test_core.h"
#include "test/plugin_rv64_fixture.h"

#include "base/serialize_le.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "models/block.h"
#include "models/database.h"
#include "plugin/plugin_hostcall.h"
#include "plugin/plugin_pack.h"
#include "plugin/plugin_run.h"
#include "chain/chain.h"
#include "command/native_command.h"
#include "command/native_plugin_host.h"
#include "controllers/rpc_client.h"
#include "primitives/block.h"
#include "validation/chainstate.h"
#include "services/plugin_host_handlers.h"

#include <stdio.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PHH_CHAIN_LEN 5 /* one block beyond the served tip */
#define PHH_TIP 3
#define PHH_LINES 64

struct phh_fixture {
    char dir[256];
    struct sqlite3 *sdb;
    struct node_db ndb;
    struct active_chain chain;
    bool chain_ready;
    struct block_index bi[PHH_CHAIN_LEN];
    struct block_header fork_hdr;
    struct block_header hdr[PHH_CHAIN_LEN];
    uint8_t hash[PHH_CHAIN_LEN][32];
    struct plugin_host_node node;
    struct plugin_hostcall_handlers handlers;
    unsigned authority_calls;
    int64_t now_ms;
    char lines[PHH_LINES][PLUGIN_HOST_LOG_LINE_MAX];
    unsigned levels[PHH_LINES];
    unsigned line_count;
};

static bool phh_authority(void *c, int64_t *height, uint8_t hash[32])
{
    struct phh_fixture *f = c;
    f->authority_calls++;
    *height = PHH_TIP;
    memcpy(hash, f->hash[PHH_TIP], 32);
    return true;
}

static int64_t phh_now(void *c)
{
    return ((struct phh_fixture *)c)->now_ms;
}

static void phh_sink(void *c, unsigned level, const char *line)
{
    struct phh_fixture *f = c;
    if (f->line_count < PHH_LINES) {
        snprintf(f->lines[f->line_count], sizeof f->lines[0], "%s", line);
        f->levels[f->line_count] = level;
    }
    f->line_count++;
}

/* A node on the fixture's read-only connection, wired to the test seams. */
static bool phh_bind(struct phh_fixture *f, struct plugin_host_node *n, const char *name)
{
    if (!plugin_host_node_init(n, &f->ndb, &f->chain, name).ok)
        return false;
    n->authority = phh_authority;
    n->authority_context = f;
    n->now_ms = phh_now;
    n->now_context = f;
    n->log_sink = phh_sink;
    n->log_context = f;
    return true;
}

static const uint8_t phh_sol[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

static bool phh_save_row(struct node_db *ndb, const struct block_header *b,
                         const uint8_t id[32], int height, int status)
{
    struct db_block row;
    memset(&row, 0, sizeof row);
    memcpy(row.hash, id, 32);
    row.height = height;
    memcpy(row.prev_hash, b->hashPrevBlock.data, 32);
    row.version = b->nVersion;
    memcpy(row.merkle_root, b->hashMerkleRoot.data, 32);
    row.time = b->nTime;
    row.bits = b->nBits;
    memcpy(row.nonce, b->nNonce.data, 32);
    row.solution = (uint8_t *)phh_sol;
    row.solution_len = sizeof phh_sol;
    row.status = status;
    return db_block_save(ndb, &row);
}

enum { PHH_PLAIN = 0, PHH_FORK_LOSER = 1, PHH_FORK_STALE = 2 };

static bool phh_install_chain(struct phh_fixture *f)
{
    active_chain_init(&f->chain);
    f->chain_ready = true;
    for (int h = 0; h < PHH_CHAIN_LEN; h++) {
        struct block_index *bi = &f->bi[h];
        block_index_init(bi);
        memcpy(bi->hashBlock.data, f->hash[h], 32);
        bi->phashBlock = &bi->hashBlock;
        bi->nHeight = h;
        bi->pprev = h > 0 ? &f->bi[h - 1] : NULL;
        if (!active_chain_install_tip_slot(&f->chain, bi))
            return false;
    }
    return true;
}

/* Variant PHH_FORK_LOSER also stores a status-2 fork block at height 2.
 * Variant PHH_FORK_STALE stores ONLY a status-3 fork block at height 2, so the
 * database's connected row disagrees with the active chain. */
static bool phh_open_variant(struct phh_fixture *f, int variant)
{
    memset(f, 0, sizeof *f);
    if (!test_mkdtemp(f->dir, sizeof f->dir, "phh"))
        return false;
    char path[300];
    snprintf(path, sizeof path, "%s/node.db", f->dir);
    struct node_db rw;
    if (!node_db_open(&rw, path))
        return false;
    for (int h = 0; h < PHH_CHAIN_LEN; h++) {
        struct block_header *b = &f->hdr[h];
        block_header_init(b);
        if (h > 0)
            memcpy(b->hashPrevBlock.data, f->hash[h - 1], 32);
        memset(b->hashMerkleRoot.data, 0x40 + h, 32);
        b->nTime = 1700000000u + 150u * (uint32_t)h;
        b->nBits = 0x1f07ffff;
        memset(b->nNonce.data, 0x10 + h, 32);
        memcpy(b->nSolution, phh_sol, sizeof phh_sol);
        b->nSolutionSize = sizeof phh_sol;
        struct uint256 id;
        block_header_get_hash(b, &id);
        memcpy(f->hash[h], id.data, 32);
        if (h == 2 && variant != PHH_PLAIN) {
            struct block_header fork = *b;
            memset(fork.nNonce.data, 0xF0, 32);
            struct uint256 fid;
            block_header_get_hash(&fork, &fid);
            f->fork_hdr = fork;
            if (variant == PHH_FORK_STALE) {
                if (!phh_save_row(&rw, &fork, fid.data, h, 3))
                    return false;
                continue;
            }
            if (!phh_save_row(&rw, b, id.data, h, 3) ||
                !phh_save_row(&rw, &fork, fid.data, h, 2))
                return false;
            continue;
        }
        if (!phh_save_row(&rw, b, id.data, h, 3))
            return false;
    }
    node_db_close(&rw);
    if (zcl_native_node_db_open_readonly(f->dir, &f->sdb, &f->ndb, NULL, 0) != ZCL_NODE_DB_RO_OK)
        return false;
    if (!phh_install_chain(f))
        return false;
    f->now_ms = 1000;
    return phh_bind(f, &f->node, "explorer") && plugin_host_node_handlers(&f->handlers, &f->node).ok;
}

static bool phh_open(struct phh_fixture *f)
{
    return phh_open_variant(f, PHH_PLAIN);
}

static void phh_close(struct phh_fixture *f)
{
    zcl_native_node_db_close_readonly(&f->sdb, &f->ndb);
    if (f->chain_ready)
        active_chain_free(&f->chain);
    char path[320];
    static const char *const sfx[] = { "", "-wal", "-shm" };
    for (size_t i = 0; i < 3; i++) {
        snprintf(path, sizeof path, "%s/node.db%s", f->dir, sfx[i]);
        unlink(path);
    }
    rmdir(f->dir);
}

/* Encode a request, decode it, dispatch it, decode the reply. */
static enum plugin_hostcall_status phh_call(
    struct phh_fixture *f, uint16_t method, const uint8_t *payload, size_t n,
    uint32_t granted, uint8_t *reply, size_t cap, struct plugin_hostcall_frame *rep)
{
    uint8_t wire[PLUGIN_HOSTCALL_MAX_FRAME];
    size_t w = 0, used = 0, rl = 0, rc = 0;
    struct plugin_hostcall_frame req = { PLUGIN_HOSTCALL_KIND_REQUEST, 77u, method, payload, n };
    struct plugin_hostcall_frame dec;
    memset(rep, 0, sizeof *rep);
    if (plugin_hostcall_encode(&req, wire, sizeof wire, &w) != PLUGIN_HOSTCALL_OK ||
        plugin_hostcall_decode(wire, w, &dec, &used) != PLUGIN_HOSTCALL_OK || used != w)
        return PLUGIN_HOSTCALL_ERR_ARGUMENT;
    enum plugin_hostcall_status s = plugin_hostcall_dispatch(&dec, granted, &f->handlers, reply, cap, &rl);
    if (rl > 0 && plugin_hostcall_decode(reply, rl, rep, &rc) != PLUGIN_HOSTCALL_OK)
        return PLUGIN_HOSTCALL_ERR_ARGUMENT;
    return s;
}

static int phh_case_chain(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    const uint32_t grant = PLUGIN_HOSTCALL_CAP_CHAIN_READ;

    TEST_CASE("chain.tip replies height, hash and time exactly") {
        ASSERT(phh_open(&f));
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_TIP, NULL, 0, grant, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_OK);
        uint8_t want[PLUGIN_HOST_TIP_REPLY_BYTES];
        zcl_write_u32_be(want, PHH_TIP);
        memcpy(want + 4, f.hash[PHH_TIP], 32);
        zcl_write_u32_be(want + 36, f.hdr[PHH_TIP].nTime);
        ASSERT_EQ(rep.kind, PLUGIN_HOSTCALL_KIND_REPLY);
        ASSERT_EQ(rep.id, 77u);
        ASSERT_EQ(rep.code, PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, sizeof want);
        ASSERT(memcmp(rep.payload, want, sizeof want) == 0);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_chain_1(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    const uint32_t grant = PLUGIN_HOSTCALL_CAP_CHAIN_READ;


    TEST_CASE("chain.header_by_height replies the exact serialized header") {
        ASSERT(phh_open(&f));
        for (uint32_t h = 0; h <= PHH_TIP; h++) {
            uint8_t req[4];
            zcl_write_u32_be(req, h);
            ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT, req, 4, grant, reply,
                               sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
            struct byte_stream s;
            stream_init(&s, 256);
            ASSERT(block_header_serialize(&f.hdr[h], &s));
            bool same = rep.payload_len == s.size && memcmp(rep.payload, s.data, s.size) == 0;
            size_t want_len = s.size;
            stream_free(&s);
            ASSERT(same);
            ASSERT(want_len > BLOCK_HEADER_SIZE);
        }
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_chain_2(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    const uint32_t grant = PLUGIN_HOSTCALL_CAP_CHAIN_READ;


    TEST_CASE("chain.header_by_height past the tip is not found") {
        ASSERT(phh_open(&f));
        static const uint32_t past[] = { PHH_TIP + 1, PHH_TIP + 2, 0x7fffffffu, 0x80000000u, 0xffffffffu };
        for (size_t i = 0; i < sizeof past / sizeof past[0]; i++) {
            uint8_t req[4];
            zcl_write_u32_be(req, past[i]);
            ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT, req, 4, grant, reply,
                               sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
            ASSERT_EQ(rep.code, PLUGIN_HOSTCALL_OK);
            ASSERT_EQ(rep.payload_len, 0u);
        }
        /* A payload that is not exactly four bytes is refused by the table. */
        uint8_t five[5] = { 0 };
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT, five, 5, grant, reply,
                           sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_PAYLOAD);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_TIP, five, 1, grant, reply,
                           sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_PAYLOAD);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_chain_3(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;


    TEST_CASE("a missing capability is denied before any handler runs") {
        ASSERT(phh_open(&f));
        uint8_t req[4];
        zcl_write_u32_be(req, 1);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_TIP, NULL, 0, 0, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_DENIED);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT, req, 4,
                           PLUGIN_HOSTCALL_CAP_STATE, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_DENIED);
        ASSERT_EQ(rep.code, PLUGIN_HOSTCALL_DENIED);
        ASSERT_EQ(rep.payload_len, 0u);
        ASSERT_EQ(f.authority_calls, 0u);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_chain_4(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;


    TEST_CASE("state, event and wallet methods stay unavailable") {
        ASSERT(phh_open(&f));
        uint8_t kv[3] = { 1, 'k', 'v' };
        const uint32_t all = PLUGIN_HOSTCALL_CAP_CHAIN_READ | PLUGIN_HOSTCALL_CAP_STATE |
                             PLUGIN_HOSTCALL_CAP_EVENTS;
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_STATE_GET, kv, 2, all, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_ERR_UNAVAILABLE);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_STATE_PUT, kv, 3, all, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_ERR_UNAVAILABLE);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_EVENT_APPEND, kv, 3, all, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_ERR_UNAVAILABLE);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_chain_5(void)
{
    int failures = 0;
    struct phh_fixture f;
    struct plugin_hostcall_frame rep;
    const uint32_t grant = PLUGIN_HOSTCALL_CAP_CHAIN_READ;


    TEST_CASE("no handler writes past its reply room") {
        ASSERT(phh_open(&f));
        uint8_t guarded[PLUGIN_HOSTCALL_HEADER_BYTES + PLUGIN_HOST_TIP_REPLY_BYTES + 16];
        memset(guarded, 0xEE, sizeof guarded);
        /* Room one byte short of the tip reply: refused, nothing past the cap. */
        size_t cap = PLUGIN_HOSTCALL_HEADER_BYTES + PLUGIN_HOST_TIP_REPLY_BYTES - 1;
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_TIP, NULL, 0, grant, guarded, cap, &rep),
                  PLUGIN_HOSTCALL_ERR_HANDLER);
        for (size_t i = cap; i < sizeof guarded; i++)
            ASSERT_EQ(guarded[i], 0xEE);
        /* Room for the header but not the 140-byte header reply. */
        uint8_t req[4];
        zcl_write_u32_be(req, 2);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT, req, 4, grant, guarded,
                           sizeof guarded, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_log(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[256];
    struct plugin_hostcall_frame rep;

    TEST_CASE("log.write strips control bytes and prefixes the plugin name") {
        ASSERT(phh_open(&f));
        static const uint8_t req[] = { PLUGIN_HOST_LOG_WARN, 'h', 'i', '\n', 0x00, 0x1b, '[', '3', '1', 'm',
                                       0x7f, ' ', 'x', '\r', 0x09 };
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 0u);
        ASSERT_EQ(f.line_count, 1u);
        ASSERT_STR_EQ(f.lines[0], "[plugin explorer] hi[31m x");
        ASSERT_EQ(f.levels[0], (unsigned)PLUGIN_HOST_LOG_WARN);
        /* Text that is only control bytes, and an unknown level, are refused. */
        static const uint8_t only_ctl[] = { PLUGIN_HOST_LOG_INFO, 0x01, '\n' };
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, only_ctl, sizeof only_ctl, 0, reply,
                           sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        static const uint8_t bad_level[] = { 9, 'a' };
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, bad_level, sizeof bad_level, 0, reply,
                           sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        ASSERT_EQ(f.line_count, 1u);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_log_6(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[256];
    struct plugin_hostcall_frame rep;


    TEST_CASE("log.write enforces the text bound") {
        ASSERT(phh_open(&f));
        uint8_t req[1 + PLUGIN_HOST_LOG_TEXT_MAX + 1];
        memset(req, 'a', sizeof req);
        req[0] = PLUGIN_HOST_LOG_INFO;
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, 1 + PLUGIN_HOST_LOG_TEXT_MAX, 0, reply,
                           sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(f.line_count, 1u);
        ASSERT_EQ(strlen(f.lines[0]), strlen("[plugin explorer] ") + PLUGIN_HOST_LOG_TEXT_MAX);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_ERR_HANDLER);
        ASSERT_EQ(f.line_count, 1u);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_log_7(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[256];
    struct plugin_hostcall_frame rep;


    TEST_CASE("log.write is rate limited per window") {
        ASSERT(phh_open(&f));
        static const uint8_t req[] = { PLUGIN_HOST_LOG_INFO, 'p', 'i', 'n', 'g' };
        for (unsigned i = 0; i < PLUGIN_HOST_LOG_BURST; i++)
            ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply,
                               &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_ERR_HANDLER);
        ASSERT_EQ(f.line_count, PLUGIN_HOST_LOG_BURST);
        ASSERT_EQ(f.node.log_dropped, 1u);
        f.now_ms += PLUGIN_HOST_LOG_WINDOW_MS;
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(f.line_count, PLUGIN_HOST_LOG_BURST + 1);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_log_8(void)
{
    int failures = 0;


    TEST_CASE("node init sanitizes the name and enforces the connection contract") {
        struct phh_fixture g;
        ASSERT(phh_open(&g));
        struct plugin_host_node n;
        ASSERT(plugin_host_node_init(&n, &g.ndb, &g.chain, "a\nb\x1b" "c").ok);
        ASSERT_STR_EQ(n.plugin, "abc");
        ASSERT(!plugin_host_node_init(&n, &g.ndb, &g.chain, "\n\x01").ok);
        ASSERT(!plugin_host_node_init(&n, NULL, &g.chain, "x").ok);
        ASSERT(!plugin_host_node_init(&n, &g.ndb, NULL, "x").ok);
        ASSERT(!plugin_host_node_handlers(NULL, &n).ok);
        /* A writable connection is refused. */
        struct node_db rw;
        char path[300];
        snprintf(path, sizeof path, "%s/rw.db", g.dir);
        ASSERT(node_db_open(&rw, path));
        ASSERT(!plugin_host_node_init(&n, &rw, &g.chain, "x").ok);
        node_db_close(&rw);
        unlink(path);
        phh_close(&g);
    } TEST_END
    return failures;
}

static int phh_header_status(struct phh_fixture *f, uint32_t height, struct plugin_hostcall_frame *rep,
                             uint8_t *reply, size_t cap)
{
    uint8_t req[4];
    zcl_write_u32_be(req, height);
    return (int)phh_call(f, PLUGIN_HOSTCALL_M_CHAIN_HEADER_BY_HEIGHT, req, 4, PLUGIN_HOSTCALL_CAP_CHAIN_READ,
                         reply, cap, rep);
}

static bool phh_reply_is_header(const struct plugin_hostcall_frame *rep, const struct block_header *h)
{
    struct byte_stream s;
    stream_init(&s, 256);
    bool same = block_header_serialize(h, &s) && rep->payload_len == s.size &&
                memcmp(rep->payload, s.data, s.size) == 0;
    stream_free(&s);
    return same;
}

static int phh_case_fork_loser(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("header_by_height returns the canonical block when a fork block shares the height") {
        ASSERT(phh_open_variant(&f, PHH_FORK_LOSER));
        ASSERT_EQ(phh_header_status(&f, 2, &rep, reply, sizeof reply), (int)PLUGIN_HOSTCALL_OK);
        ASSERT(phh_reply_is_header(&rep, &f.hdr[2]));
        ASSERT(!phh_reply_is_header(&rep, &f.fork_hdr));
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_fork_stale(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("header_by_height never serves a connected fork row the active chain does not own") {
        ASSERT(phh_open_variant(&f, PHH_FORK_STALE));
        ASSERT_EQ(phh_header_status(&f, 2, &rep, reply, sizeof reply), (int)PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 0u);
        /* Neighbours on the chain are still served. */
        ASSERT_EQ(phh_header_status(&f, 3, &rep, reply, sizeof reply), (int)PLUGIN_HOSTCALL_OK);
        ASSERT(phh_reply_is_header(&rep, &f.hdr[3]));
        phh_close(&f);
    } TEST_END
    return failures;
}

/* Slot reader for the lower-fork rewind interleaving: slot[tip] still holds
 * the old tip while slot[height] already holds a block of the new fork. */
struct phh_reorg {
    struct block_index fork_at;
};

static const struct block_index *phh_reorg_slot(void *c, const struct active_chain *chain,
                                                int height)
{
    struct phh_reorg *r = c;
    if (height == PHH_TIP)
        return active_chain_at(chain, height);
    return &r->fork_at;
}

static void phh_reorg_arm(struct phh_fixture *f, struct phh_reorg *r, const uint8_t hash[32])
{
    memset(r, 0, sizeof *r);
    block_index_init(&r->fork_at);
    memcpy(r->fork_at.hashBlock.data, hash, 32);
    r->fork_at.phashBlock = &r->fork_at.hashBlock;
    r->fork_at.nHeight = 2;
    f->node.slot = phh_reorg_slot;
    f->node.slot_context = r;
}

static int phh_case_reorg_between_reads(void)
{
    int failures = 0;
    struct phh_fixture f;
    struct phh_reorg r;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("header_by_height never serves a fork block swapped into the requested slot") {
        ASSERT(phh_open_variant(&f, PHH_FORK_STALE));
        struct uint256 fid;
        block_header_get_hash(&f.fork_hdr, &fid);
        phh_reorg_arm(&f, &r, fid.data);
        ASSERT_EQ(phh_header_status(&f, 2, &rep, reply, sizeof reply), (int)PLUGIN_HOSTCALL_OK);
        ASSERT(!phh_reply_is_header(&rep, &f.fork_hdr));
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_reorg_ancestor(void)
{
    int failures = 0;
    struct phh_fixture f;
    struct phh_reorg r;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("header_by_height serves the ancestor of the tip, not the requested slot") {
        ASSERT(phh_open(&f));
        uint8_t other[32];
        memset(other, 0xF1, sizeof other);
        phh_reorg_arm(&f, &r, other);
        ASSERT_EQ(phh_header_status(&f, 2, &rep, reply, sizeof reply), (int)PLUGIN_HOSTCALL_OK);
        ASSERT(phh_reply_is_header(&rep, &f.hdr[2]));
        phh_close(&f);
    } TEST_END
    return failures;
}

struct phh_thread_job {
    struct phh_fixture *f;
    enum plugin_hostcall_status status;
};

static void *phh_thread_main(void *arg)
{
    struct phh_thread_job *j = arg;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    j->status = phh_call(j->f, PLUGIN_HOSTCALL_M_CHAIN_TIP, NULL, 0, PLUGIN_HOSTCALL_CAP_CHAIN_READ,
                         reply, sizeof reply, &rep);
    return NULL;
}

static int phh_case_thread(void)
{
    int failures = 0;
    struct phh_fixture f;
    TEST_CASE("handlers refuse a call from any thread but the one that built the node") {
        ASSERT(phh_open(&f));
        struct phh_thread_job job = { &f, PLUGIN_HOSTCALL_OK };
        pthread_t t;
        ASSERT(pthread_create(&t, NULL, phh_thread_main, &job) == 0);
        ASSERT(pthread_join(t, NULL) == 0);
        ASSERT_EQ(job.status, PLUGIN_HOSTCALL_ERR_HANDLER);
        ASSERT_EQ(f.authority_calls, 0u);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_two_plugins(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[256];
    struct plugin_hostcall_frame rep;
    TEST_CASE("each plugin has its own log budget") {
        ASSERT(phh_open(&f));
        struct plugin_host_node other;
        struct plugin_hostcall_handlers other_h;
        ASSERT(phh_bind(&f, &other, "wallet-ui"));
        ASSERT(plugin_host_node_handlers(&other_h, &other).ok);
        static const uint8_t req[] = { PLUGIN_HOST_LOG_INFO, 'x' };
        for (unsigned i = 0; i < PLUGIN_HOST_LOG_BURST; i++)
            ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                      PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_ERR_HANDLER);
        /* The first plugin is exhausted; the second still logs a full burst. */
        struct plugin_hostcall_handlers first = f.handlers;
        f.handlers = other_h;
        for (unsigned i = 0; i < PLUGIN_HOST_LOG_BURST; i++)
            ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                      PLUGIN_HOSTCALL_OK);
        ASSERT_STR_EQ(f.lines[f.line_count - 1], "[plugin wallet-ui] x");
        ASSERT_EQ(other.log_dropped, 0u);
        ASSERT_EQ(f.node.log_dropped, 1u);
        f.handlers = first;
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_c1(void)
{
    int failures = 0;
    struct phh_fixture f;
    uint8_t reply[256];
    struct plugin_hostcall_frame rep;
    TEST_CASE("log.write drops C1 controls and bad UTF-8 but keeps valid UTF-8") {
        ASSERT(phh_open(&f));
        /* a, U+0085 (C2 85), U+009B CSI (C2 9B), lone 0x9B, lone 0xC3, e-acute, euro, b */
        static const uint8_t req[] = { PLUGIN_HOST_LOG_INFO, 'a', 0xC2, 0x85, 0xC2, 0x9B, 0x9B, 0xC3,
                                       0xC3, 0xA9, 0xE2, 0x82, 0xAC, 'b' };
        ASSERT_EQ(phh_call(&f, PLUGIN_HOSTCALL_M_LOG_WRITE, req, sizeof req, 0, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(f.line_count, 1u);
        ASSERT_STR_EQ(f.lines[0], "[plugin explorer] a\xC3\xA9\xE2\x82\xAC" "b");
        phh_close(&f);
    } TEST_END
    return failures;
}

struct phh_rpc_state {
    struct phh_fixture *fixture;
    unsigned calls;
};

static struct phh_rpc_state phh_rpc_state;

static char *phh_rpc_dup(const char *text)
{
    size_t len = strlen(text);
    char *out = malloc(len + 1);
    if (out)
        memcpy(out, text, len + 1);
    return out;
}

static char *phh_rpc_hash(const uint8_t hash[32], int height, bool tip)
{
    struct uint256 id;
    char hex[65], text[256];
    memcpy(id.data, hash, 32);
    uint256_get_hex(&id, hex);
    if (tip)
        snprintf(text, sizeof text, "{\"height\":%d,\"hash\":\"%s\"}", height, hex);
    else
        snprintf(text, sizeof text, "\"%s\"", hex);
    return phh_rpc_dup(text);
}

static char *phh_rpc_hook(const char *method, const char *params)
{
    struct phh_fixture *f = phh_rpc_state.fixture;
    if (f && strcmp(method, "getchaintip") == 0) {
        phh_rpc_state.calls++;
        return phh_rpc_hash(f->hash[PHH_TIP], PHH_TIP, true);
    }
    unsigned height = 0;
    if (f && strcmp(method, "getblockhash") == 0 && params &&
        sscanf(params, "[%u]", &height) == 1 && height <= PHH_TIP) {
        phh_rpc_state.calls++;
        return phh_rpc_hash(f->hash[height], (int)height, false);
    }
    return NULL;
}

static bool phh_rv_live_open(struct phh_fixture *f, struct plg_live_host *live,
                             char *saved, size_t saved_cap, int *saved_port)
{
    snprintf(saved, saved_cap, "%s", zcl_native_command_datadir());
    *saved_port = zcl_native_command_rpc_port();
    memset(&phh_rpc_state, 0, sizeof phh_rpc_state);
    phh_rpc_state.fixture = f;
    zcl_native_bridge_bind_rpc(f->dir, 0);
    node_rpc_client_set_test_hook(phh_rpc_hook);
    return plg_live_host_open(live, f->dir, "rv64");
}

static void phh_rv_live_close(struct plg_live_host *live, const char *saved,
                              int saved_port)
{
    plg_live_host_close(live);
    node_rpc_client_set_test_hook(NULL);
    zcl_native_bridge_bind_rpc(saved, saved_port);
    memset(&phh_rpc_state, 0, sizeof phh_rpc_state);
}

static bool phh_rv_run(struct plg_live_host *live, unsigned capabilities,
                       uint64_t max_work, struct plugin_rvuser_result *result)
{
    struct phh_fixture *f = phh_rpc_state.fixture;
    char path[320], hash[PLUGIN_HEX_SHA3_512 + 1];
    int n = f ? snprintf(path, sizeof path, "%s/rv64.elf", f->dir) : -1;
    if (n <= 0 || (size_t)n >= sizeof path || !phc_write_file(path))
        return false;
    bool hashed = plugin_hash_file(path, hash) == PLUGIN_OK;
    struct plugin_rvuser_options options = {
        .name = "rv64", .capabilities = capabilities,
        .hostcall = plg_live_host_handlers(live),
        .timeout_ms = 5000, .max_work = max_work,
    };
    enum plugin_rvuser_status st = hashed
        ? plugin_rvuser_run_file(path, hash, &options, result)
        : PLUGIN_RVUSER_IO;
    (void)unlink(path);
    return st == PLUGIN_RVUSER_OK;
}

static size_t phh_rv_header_len(const struct block_header *header)
{
    struct byte_stream stream;
    stream_init(&stream, 256);
    size_t len = block_header_serialize(header, &stream) ? stream.size : 0;
    stream_free(&stream);
    return len;
}

static int phh_case_rvuser_live(void)
{
    int failures = 0;
    struct phh_fixture f;
    struct plg_live_host live;
    struct plugin_rvuser_result result;
    char saved[512];
    int saved_port = 0;
    TEST_CASE("interface 3 queries the live node only with chain.read") {
        ASSERT(phh_open(&f));
        ASSERT(phh_rv_live_open(&f, &live, saved, sizeof saved, &saved_port));
        unsigned capabilities = 0;
        ASSERT(plugin_capability_add("chain.read", strlen("chain.read"), &capabilities));
        ASSERT(plugin_capability_add("wallet.request", strlen("wallet.request"), &capabilities));
        ASSERT(phh_rv_run(&live, capabilities, 0, &result));
        char want[256];
        snprintf(want, sizeof want,
                 "tip=0\nheight=%d\nheader=0\nheader_bytes=%zu\nwallet=10\nbadptr=14\n",
                 PHH_TIP, phh_rv_header_len(&f.hdr[2]));
        ASSERT_STR_EQ(result.out, want);
        ASSERT_EQ(result.vm.stop, RVUSER_STOP_EXIT);
        ASSERT_EQ(result.vm.exit_status, 0);
        ASSERT_EQ(result.hostcalls, 3u);
        ASSERT_EQ(phh_rpc_state.calls, 5u);
        ASSERT(result.vm.work > 0 && result.vm.work <= result.limits.max_work);
        plugin_rvuser_result_free(&result);
        phh_rv_live_close(&live, saved, saved_port);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_rvuser_denied(void)
{
    int failures = 0;
    struct phh_fixture f;
    struct plg_live_host live;
    struct plugin_rvuser_result result;
    char saved[512];
    int saved_port = 0;
    TEST_CASE("interface 3 denies withheld capabilities before any node read") {
        ASSERT(phh_open(&f));
        ASSERT(phh_rv_live_open(&f, &live, saved, sizeof saved, &saved_port));
        ASSERT(phh_rv_run(&live, 0, 0, &result));
        ASSERT_STR_EQ(result.out,
                      "tip=9\nheight=0\nheader=9\nheader_bytes=0\nwallet=10\nbadptr=14\n");
        ASSERT_EQ(result.vm.stop, RVUSER_STOP_EXIT);
        ASSERT_EQ(result.hostcalls, 3u);
        ASSERT_EQ(phh_rpc_state.calls, 0u);
        plugin_rvuser_result_free(&result);
        phh_rv_live_close(&live, saved, saved_port);
        phh_close(&f);
    } TEST_END
    return failures;
}

static int phh_case_rvuser_budget(void)
{
    int failures = 0;
    struct phh_fixture f;
    struct plg_live_host live;
    struct plugin_rvuser_result result;
    char saved[512];
    int saved_port = 0;
    TEST_CASE("interface 3 exhausts its work budget before a hostcall") {
        ASSERT(phh_open(&f));
        ASSERT(phh_rv_live_open(&f, &live, saved, sizeof saved, &saved_port));
        unsigned capabilities = 0;
        ASSERT(plugin_capability_add("chain.read", strlen("chain.read"), &capabilities));
        ASSERT(phh_rv_run(&live, capabilities, 1, &result));
        ASSERT_EQ(result.vm.stop, RVUSER_STOP_WORK_BUDGET);
        ASSERT_EQ(result.hostcalls, 0u);
        ASSERT_EQ(result.out_len, 0u);
        ASSERT_EQ(phh_rpc_state.calls, 0u);
        plugin_rvuser_result_free(&result);
        phh_rv_live_close(&live, saved, saved_port);
        phh_close(&f);
    } TEST_END
    return failures;
}

int test_plugin_host_handlers(void)
{
    int failures = 0;
    printf("\n=== Plugin host-call node handler tests ===\n");
    failures += phh_case_chain();
    failures += phh_case_chain_1();
    failures += phh_case_chain_2();
    failures += phh_case_chain_3();
    failures += phh_case_chain_4();
    failures += phh_case_chain_5();
    failures += phh_case_log();
    failures += phh_case_log_6();
    failures += phh_case_log_7();
    failures += phh_case_log_8();
    failures += phh_case_fork_loser();
    failures += phh_case_fork_stale();
    failures += phh_case_reorg_between_reads();
    failures += phh_case_reorg_ancestor();
    failures += phh_case_thread();
    failures += phh_case_two_plugins();
    failures += phh_case_c1();
    failures += phh_case_rvuser_live();
    failures += phh_case_rvuser_denied();
    failures += phh_case_rvuser_budget();
    return failures;
}
