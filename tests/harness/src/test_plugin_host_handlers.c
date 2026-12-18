/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the node-backed plugin host-call handlers. Real frames go
 * through plugin_hostcall_dispatch against a small fixture chain held in an
 * in-memory node database: chain.tip and chain.header_by_height reply with
 * exact bytes, a height past the tip answers not-found, a missing capability
 * is refused before any handler runs, unwired methods stay UNAVAILABLE, and
 * log.write strips control bytes, enforces its text bound and rate limit. */

#include "test/test_core.h"
#include "test/plugin_rv64_fixture.h"

#include "base/hex.h"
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
#include "sha3/sha3.h"
#include "validation/chainstate.h"
#include "services/plugin_host_handlers.h"

#include <dirent.h>
#include <stdio.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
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
                             const char *plugin_root, char *saved, size_t saved_cap,
                             int *saved_port)
{
    snprintf(saved, saved_cap, "%s", zcl_native_command_datadir());
    *saved_port = zcl_native_command_rpc_port();
    memset(&phh_rpc_state, 0, sizeof phh_rpc_state);
    phh_rpc_state.fixture = f;
    zcl_native_bridge_bind_rpc(f->dir, 0);
    node_rpc_client_set_test_hook(phh_rpc_hook);
    return plg_live_host_open(live, f->dir, plugin_root, "rv64");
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
        ASSERT(phh_rv_live_open(&f, &live, NULL, saved, sizeof saved, &saved_port));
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
        ASSERT(phh_rv_live_open(&f, &live, NULL, saved, sizeof saved, &saved_port));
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

/* ---- Confined per-plugin state and event store (plugin_host_store.c) ---- */

/* A temp plugin store root whose plugin subdirectories the tests create. */
static bool phs_env_open(char *root, size_t cap)
{
    return test_mkdtemp(root, cap, "phs");
}

static bool phs_plugin_dir(const char *root, const char *name, int mode)
{
    char dir[320];
    snprintf(dir, sizeof dir, "%s/%s", root, name);
    return mkdir(dir, mode) == 0;
}

static void phs_rm_tree(const char *path)
{
    (void)test_rm_rf_recursive(path);
}

/* Encode and dispatch one request through a caller-chosen handler table. */
static enum plugin_hostcall_status phs_call(
    const struct plugin_hostcall_handlers *h, uint16_t method,
    const uint8_t *payload, size_t n, uint32_t granted, uint8_t *reply,
    size_t cap, struct plugin_hostcall_frame *rep)
{
    uint8_t wire[PLUGIN_HOSTCALL_MAX_FRAME];
    size_t w = 0, used = 0, rl = 0, rc = 0;
    struct plugin_hostcall_frame req = { PLUGIN_HOSTCALL_KIND_REQUEST, 77u, method, payload, n };
    struct plugin_hostcall_frame dec;
    memset(rep, 0, sizeof *rep);
    if (plugin_hostcall_encode(&req, wire, sizeof wire, &w) != PLUGIN_HOSTCALL_OK ||
        plugin_hostcall_decode(wire, w, &dec, &used) != PLUGIN_HOSTCALL_OK || used != w)
        return PLUGIN_HOSTCALL_ERR_ARGUMENT;
    enum plugin_hostcall_status s = plugin_hostcall_dispatch(&dec, granted, h, reply, cap, &rl);
    if (rl > 0 && plugin_hostcall_decode(reply, rl, rep, &rc) != PLUGIN_HOSTCALL_OK)
        return PLUGIN_HOSTCALL_ERR_ARGUMENT;
    return s;
}

static bool phs_open(struct plugin_host_store *st, const char *root, const char *name,
                     struct plugin_hostcall_handlers *h)
{
    return plugin_host_store_open(st, root, name).ok &&
           plugin_host_store_handlers(h, st).ok;
}

#define PHS_GRANT (PLUGIN_HOSTCALL_CAP_STATE | PLUGIN_HOSTCALL_CAP_EVENTS)

/* One state.put payload: klen, key, value. */
static size_t phs_put_req(uint8_t *out, const char *key, const char *value)
{
    size_t klen = strlen(key), vlen = strlen(value);
    out[0] = (uint8_t)klen;
    memcpy(out + 1, key, klen);
    memcpy(out + 1 + klen, value, vlen);
    return 1 + klen + vlen;
}

static int phs_case_put_get(void)
{
    int failures = 0;
    char root[256];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    uint8_t req[80], reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("state.put then state.get answers the value; a missing key answers empty") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        size_t n = phs_put_req(req, "hits", "42");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        n = phs_put_req(req, "hits", "43");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        req[0] = 4;
        memcpy(req + 1, "hits", 4);
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_GET, req, 5, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.code, PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 2u);
        ASSERT(memcmp(rep.payload, "43", 2) == 0);
        memcpy(req + 1, "miss", 4);
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_GET, req, 5, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 0u);
        plugin_host_store_close(&st);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

static int phs_case_gating(void)
{
    int failures = 0;
    char root[256];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    uint8_t req[80], reply[256];
    struct plugin_hostcall_frame rep;
    TEST_CASE("state and events are denied without the manifest grants; malformed payloads are refused") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        size_t n = phs_put_req(req, "k", "v");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, 0, reply,
                           sizeof reply, &rep), PLUGIN_HOSTCALL_DENIED);
        uint8_t ev[5] = { 1, 't', 'e', 'v', '1' };
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 5,
                           PLUGIN_HOSTCALL_CAP_STATE, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_DENIED);
        char state_dir[320];
        snprintf(state_dir, sizeof state_dir, "%s/alpha/state", root);
        ASSERT(access(state_dir, F_OK) != 0); /* no write ran before the grants */
        static const char manifest[] =
            "{\"schema\":\"z23.plugin.v1\",\"name\":\"alpha\",\"version\":\"1.0.0\","
            "\"interface_version\":1,\"sha3_512\":\"%s\","
            "\"capabilities\":[\"state\",\"events.append\"]}";
        char hex[PLUGIN_HEX_SHA3_512 + 1], text[512];
        memset(hex, 'a', PLUGIN_HEX_SHA3_512);
        hex[PLUGIN_HEX_SHA3_512] = '\0';
        snprintf(text, sizeof text, manifest, hex);
        struct plugin_manifest m;
        ASSERT_EQ(plugin_manifest_parse(text, strlen(text), &m), PLUGIN_OK);
        ASSERT_EQ(plugin_hostcall_grants_from_manifest(m.capabilities), PHS_GRANT);
        /* An empty value and a klen that overruns the payload are refused. */
        uint8_t empty_value[3] = { 2, 'k', 'v' };
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, empty_value, 3, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        uint8_t klen_overruns[3] = { 3, 'k', 'v' };
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, klen_overruns, 3, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        /* A payload below the method's minimum is refused by the table. */
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, empty_value, 2, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_PAYLOAD);
        plugin_host_store_close(&st);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

static int phs_case_persist(void)
{
    int failures = 0;
    char root[256];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    uint8_t req[80], reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("state persists across close and reopen, and overwrites keep one entry") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        size_t n = phs_put_req(req, "keep", "v1");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        n = phs_put_req(req, "other", "v2");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        plugin_host_store_close(&st);
        ASSERT(phs_open(&st, root, "alpha", &h));
        ASSERT_EQ(st.state_entries, 2u); /* the reopen re-read the counters */
        req[0] = 4;
        memcpy(req + 1, "keep", 4);
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_GET, req, 5, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 2u);
        ASSERT(memcmp(rep.payload, "v1", 2) == 0);
        n = phs_put_req(req, "keep", "v3");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(st.state_entries, 2u);
        plugin_host_store_close(&st);
        ASSERT(phs_open(&st, root, "alpha", &h));
        ASSERT_EQ(st.state_entries, 2u);
        ASSERT_EQ(st.state_bytes, 4u);
        plugin_host_store_close(&st);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

/* Every leaf in one plugin's state directory is hex or the event log. */
static bool phs_leaves_confined(const char *state_dir)
{
    DIR *d = opendir(state_dir);
    if (!d)
        return false;
    struct dirent *e;
    bool ok = true;
    while (ok && (e = readdir(d)) != NULL) {
        uint8_t raw[32];
        size_t n = strlen(e->d_name);
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (n == 64 && zcl_hex_decode_lower(e->d_name, raw, sizeof raw))
            continue;
        ok = strcmp(e->d_name, "events.log") == 0;
    }
    closedir(d);
    return ok;
}

static int phs_case_isolation(void)
{
    int failures = 0;
    char root[256], state_dir[320];
    struct plugin_host_store a, b;
    struct plugin_hostcall_handlers ha, hb;
    uint8_t req[64], reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("plugins cannot read or overwrite each other's state; hostile keys stay confined") {
        ASSERT(phs_env_open(root, sizeof root));
        ASSERT(phs_plugin_dir(root, "alpha", 0700) && phs_plugin_dir(root, "beta", 0700));
        ASSERT(phs_open(&a, root, "alpha", &ha) && phs_open(&b, root, "beta", &hb));
        /* A key that would traverse as a filename stays a hex leaf. */
        req[0] = 6;
        memcpy(req + 1, "a/../b", 6);
        memcpy(req + 7, "A", 1);
        ASSERT_EQ(phs_call(&ha, PLUGIN_HOSTCALL_M_STATE_PUT, req, 8, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(phs_call(&hb, PLUGIN_HOSTCALL_M_STATE_GET, req, 7, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 0u); /* beta sees nothing of alpha's key */
        ASSERT_EQ(phs_call(&hb, PLUGIN_HOSTCALL_M_STATE_PUT, req, 8, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(phs_call(&ha, PLUGIN_HOSTCALL_M_STATE_GET, req, 7, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 1u);
        ASSERT(rep.payload[0] == 'A'); /* alpha's value survived beta's write */
        snprintf(state_dir, sizeof state_dir, "%s/alpha/state", root);
        ASSERT(phs_leaves_confined(state_dir));
        snprintf(state_dir, sizeof state_dir, "%s/beta/state", root);
        ASSERT(phs_leaves_confined(state_dir));
        plugin_host_store_close(&a);
        plugin_host_store_close(&b);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

static int phs_case_quota(void)
{
    int failures = 0;
    char root[256];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    uint8_t req[80], reply[256];
    struct plugin_hostcall_frame rep;
    TEST_CASE("entry, byte and event quotas refuse the next write and keep reads working") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        st.max_state_entries = 2;
        size_t n = phs_put_req(req, "one", "1");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        n = phs_put_req(req, "two", "2");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        n = phs_put_req(req, "three", "3");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        n = phs_put_req(req, "one", "99"); /* an overwrite keeps two entries */
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        st.max_state_total = 4;
        n = phs_put_req(req, "two", "2222");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        req[0] = 3;
        memcpy(req + 1, "one", 3);
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_GET, req, 4, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 2u);
        st.max_events = 1;
        uint8_t ev[5] = { 1, 't', 'e', '1', '!' };
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 5, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ev[4] = '?';
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 5, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        plugin_host_store_close(&st);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

/* The independent event-log oracle: re-derive every record digest and chain
 * link off the raw file bytes, exactly as the header contract documents. */
static bool phs_log_oracle(const char *path, const char *plugin, size_t *count)
{
    uint8_t buf[4096];
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t size = fread(buf, 1, sizeof buf, f);
    bool more = fread(buf + size, 1, 1, f) == 1;
    fclose(f);
    if (more)
        return false;
    uint8_t prev[64] = { 0 };
    size_t off = 0;
    *count = 0;
    while (off < size) {
        if (size - off < 19 || memcmp(buf + off, "z23e", 4) != 0 || buf[off + 4] != 1)
            return false;
        size_t topic = ((uint16_t)buf[off + 13] << 8) | buf[off + 14];
        size_t event = ((uint32_t)buf[off + 15] << 24) | ((uint32_t)buf[off + 16] << 16) |
                       ((uint32_t)buf[off + 17] << 8) | buf[off + 18];
        size_t len = 19 + topic + event + 128;
        if (topic < 1 || event < 1 || size - off < len)
            return false;
        uint8_t digest[64];
        struct sha3_512_ctx c;
        sha3_512_init(&c);
        sha3_512_write(&c, (const unsigned char *)"z23.plugin.event.v1", 20);
        sha3_512_write(&c, (const unsigned char *)plugin, strlen(plugin) + 1);
        sha3_512_write(&c, buf + off, len - 64);
        sha3_512_finalize(&c, digest);
        if (memcmp(buf + off + len - 64, digest, 64) != 0 ||
            memcmp(buf + off + len - 128, prev, 64) != 0)
            return false;
        memcpy(prev, buf + off + len - 64, 64);
        (*count)++;
        off += len;
    }
    return true;
}

static int phs_case_events(void)
{
    int failures = 0;
    char root[256], log[320];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    uint8_t ev[64], reply[256];
    struct plugin_hostcall_frame rep;
    TEST_CASE("event.append persists a verified hash chain attributed to the plugin") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        for (unsigned i = 0; i < 3; i++) {
            ev[0] = 5;
            memcpy(ev + 1, "topic", 5);
            ev[6] = (uint8_t)('a' + i);
            ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 7, PHS_GRANT,
                               reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        }
        ASSERT_EQ(st.event_count, 3u);
        ASSERT_EQ(st.next_seq, 4u);
        ASSERT(st.log_bad == false);
        plugin_host_store_close(&st);
        snprintf(log, sizeof log, "%s/alpha/state/events.log", root);
        size_t count = 0;
        ASSERT(phs_log_oracle(log, "alpha", &count));
        ASSERT_EQ(count, 3u);
        ASSERT(phs_open(&st, root, "alpha", &h));
        ASSERT_EQ(st.event_count, 3u);
        ASSERT_EQ(st.next_seq, 4u);
        ev[0] = 2;
        memcpy(ev + 1, "t2", 2);
        ev[3] = 'z';
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 4, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(st.next_seq, 5u);
        plugin_host_store_close(&st);
        ASSERT(phs_log_oracle(log, "alpha", &count));
        ASSERT_EQ(count, 4u);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

static int phs_case_torn_and_corrupt(void)
{
    int failures = 0;
    char root[256], log[320];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    uint8_t ev[64], reply[256];
    struct plugin_hostcall_frame rep;
    TEST_CASE("a torn log tail is truncated on reopen; a corrupted record refuses appends") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        ev[0] = 1;
        ev[1] = 't';
        ev[2] = 'e';
        for (unsigned i = 0; i < 2; i++) {
            ev[3] = (uint8_t)('0' + i);
            ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 4, PHS_GRANT,
                               reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        }
        size_t whole = st.event_bytes;
        plugin_host_store_close(&st);
        snprintf(log, sizeof log, "%s/alpha/state/events.log", root);
        ASSERT(truncate(log, (off_t)(whole + 9)) == 0); /* a crashed append */
        ASSERT(phs_open(&st, root, "alpha", &h));
        ASSERT_EQ(st.event_count, 2u);
        ASSERT_EQ(st.event_bytes, whole);
        ev[3] = '2';
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 4, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        plugin_host_store_close(&st);
        /* Corrupt one byte inside the first record's event bytes. */
        FILE *f = fopen(log, "r+b");
        ASSERT(f != NULL);
        ASSERT(fseek(f, 24, SEEK_SET) == 0);
        ASSERT(fputc('X', f) != EOF);
        fclose(f);
        ASSERT(phs_open(&st, root, "alpha", &h));
        ASSERT(st.log_bad);
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_EVENT_APPEND, ev, 4, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_HANDLER);
        size_t n = phs_put_req(ev, "k", "v");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, ev, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        plugin_host_store_close(&st);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

struct phs_thread_job {
    struct plugin_hostcall_handlers *h;
    enum plugin_hostcall_status status;
};

static void *phs_thread_main(void *arg)
{
    struct phs_thread_job *j = arg;
    uint8_t req[2] = { 1, 'k' };
    uint8_t reply[64];
    struct plugin_hostcall_frame rep;
    j->status = phs_call(j->h, PLUGIN_HOSTCALL_M_STATE_GET, req, 2, PHS_GRANT,
                         reply, sizeof reply, &rep);
    return NULL;
}

static int phs_case_thread(void)
{
    int failures = 0;
    char root[256];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    TEST_CASE("store handlers refuse a call from any thread but the opener") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        struct phs_thread_job job = { &h, PLUGIN_HOSTCALL_OK };
        pthread_t t;
        ASSERT(pthread_create(&t, NULL, phs_thread_main, &job) == 0);
        ASSERT(pthread_join(t, NULL) == 0);
        ASSERT_EQ(job.status, PLUGIN_HOSTCALL_ERR_HANDLER);
        plugin_host_store_close(&st);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

static int phs_case_merged(void)
{
    int failures = 0;
    char root[256];
    struct phh_fixture f;
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    uint8_t req[80], reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("one store table forwards chain reads and serves state together") {
        ASSERT(phh_open(&f));
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(phs_open(&st, root, "alpha", &h));
        ASSERT(plugin_host_store_attach(&st, &f.handlers).ok);
        ASSERT(plugin_host_store_handlers(&h, &st).ok);
        uint32_t grants = PLUGIN_HOSTCALL_CAP_CHAIN_READ | PHS_GRANT;
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_CHAIN_TIP, NULL, 0, grants,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, (size_t)PLUGIN_HOST_TIP_REPLY_BYTES);
        ASSERT_EQ(rep.code, PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload[3], (uint8_t)PHH_TIP);
        size_t n = phs_put_req(req, "k", "v");
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        /* Without the attach, the node methods answer unavailable. */
        ASSERT(plugin_host_store_attach(&st, NULL).ok);
        ASSERT(plugin_host_store_handlers(&h, &st).ok);
        ASSERT_EQ(phs_call(&h, PLUGIN_HOSTCALL_M_CHAIN_TIP, NULL, 0, grants,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_ERR_UNAVAILABLE);
        plugin_host_store_close(&st);
        phh_close(&f);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

static int phs_case_open_refusals(void)
{
    int failures = 0;
    char root[256];
    struct plugin_host_store st;
    struct plugin_hostcall_handlers h;
    TEST_CASE("the store refuses bad names, missing plugins and open directories") {
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "alpha", 0700));
        ASSERT(!plugin_host_store_open(&st, root, "Alpha").ok);
        ASSERT(!plugin_host_store_open(&st, root, "a/b").ok);
        ASSERT(!plugin_host_store_open(&st, root, "").ok);
        ASSERT(!plugin_host_store_open(&st, root, NULL).ok);
        ASSERT(!plugin_host_store_open(&st, root, "missing").ok);
        ASSERT(!plugin_host_store_open(&st, NULL, "alpha").ok);
        ASSERT(!plugin_host_store_handlers(&h, &st).ok);
        ASSERT(phs_plugin_dir(root, "wide", 0700));
        char wide[320];
        snprintf(wide, sizeof wide, "%s/wide", root);
        ASSERT(chmod(wide, 0755) == 0); /* group-readable, never owner-private */
        ASSERT(!plugin_host_store_open(&st, root, "wide").ok);
        phs_rm_tree(root);
    } TEST_END
    return failures;
}

static int phs_case_live_host(void)
{
    int failures = 0;
    struct phh_fixture f;
    struct plg_live_host live, offline;
    char root[256], saved[512];
    int saved_port = 0;
    uint8_t req[80], reply[PLUGIN_HOSTCALL_MAX_FRAME];
    struct plugin_hostcall_frame rep;
    TEST_CASE("the command attach path serves chain reads and state from one table, node or not") {
        ASSERT(phh_open(&f));
        ASSERT(phs_env_open(root, sizeof root) && phs_plugin_dir(root, "rv64", 0700));
        ASSERT(phh_rv_live_open(&f, &live, root, saved, sizeof saved, &saved_port));
        const struct plugin_hostcall_handlers *h = plg_live_host_handlers(&live);
        ASSERT(h != NULL);
        uint32_t grants = PLUGIN_HOSTCALL_CAP_CHAIN_READ | PHS_GRANT;
        ASSERT_EQ(phs_call(h, PLUGIN_HOSTCALL_M_CHAIN_TIP, NULL, 0, grants,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, (size_t)PLUGIN_HOST_TIP_REPLY_BYTES);
        ASSERT_EQ(rep.payload[3], (uint8_t)PHH_TIP);
        size_t n = phs_put_req(req, "key", "val");
        ASSERT_EQ(phs_call(h, PLUGIN_HOSTCALL_M_STATE_PUT, req, n, PHS_GRANT,
                           reply, sizeof reply, &rep), PLUGIN_HOSTCALL_OK);
        phh_rv_live_close(&live, saved, saved_port);
        /* No node datadir: the store alone still serves state, never chain. */
        ASSERT(plg_live_host_open(&offline, "/nonexistent-node-datadir", root, "rv64"));
        ASSERT(plg_live_host_handlers(&offline) != NULL);
        req[0] = 3;
        memcpy(req + 1, "key", 3);
        ASSERT_EQ(phs_call(plg_live_host_handlers(&offline), PLUGIN_HOSTCALL_M_STATE_GET,
                           req, 4, PHS_GRANT, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 3u);
        ASSERT(memcmp(rep.payload, "val", 3) == 0);
        ASSERT_EQ(phs_call(plg_live_host_handlers(&offline), PLUGIN_HOSTCALL_M_CHAIN_TIP,
                           NULL, 0, grants, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_ERR_UNAVAILABLE);
        plg_live_host_close(&offline);
        /* An empty datadir (no --datadir at all) is the same store-only host. */
        ASSERT(plg_live_host_open(&offline, "", root, "rv64"));
        ASSERT_EQ(phs_call(plg_live_host_handlers(&offline), PLUGIN_HOSTCALL_M_STATE_GET,
                           req, 4, PHS_GRANT, reply, sizeof reply, &rep),
                  PLUGIN_HOSTCALL_OK);
        ASSERT_EQ(rep.payload_len, 3u);
        plg_live_host_close(&offline);
        phh_close(&f);
        phs_rm_tree(root);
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
        ASSERT(phh_rv_live_open(&f, &live, NULL, saved, sizeof saved, &saved_port));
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
    failures += phs_case_put_get();
    failures += phs_case_gating();
    failures += phs_case_persist();
    failures += phs_case_isolation();
    failures += phs_case_quota();
    failures += phs_case_events();
    failures += phs_case_torn_and_corrupt();
    failures += phs_case_thread();
    failures += phs_case_merged();
    failures += phs_case_open_refusals();
    failures += phs_case_live_host();
    return failures;
}
