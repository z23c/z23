/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Source-inclusion witnesses for the legacy import's raw blk-file scanner.
 * Growth: when the decrypt worker grows its result buffer, the old buffer
 * is zero when it is handed to free() (the bytes are read in the wrapper,
 * before the real free). Bounds: a malformed block is refused without a
 * read past it, which a sanitizer sees only when the block is a heap buffer
 * of exactly the block's size. */
#include "test/test_core.h"
#include "base/serialize_le.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static const void *growth_watched;
static size_t growth_bytes;
static unsigned growth_frees;
static bool growth_zero;
static void growth_free(void *ptr);

#define free growth_free
#define legacy_import_scan_file_thread growth_legacy_import_scan_file_thread
#define legacy_import_walk_block_file growth_legacy_import_walk_block_file
#define legacy_import_sapling_filter_thread growth_legacy_import_sapling_filter_thread
#define legacy_import_decrypt_thread growth_legacy_import_decrypt_thread
#include "../../../engine/controllers/src/legacy_import_scan.c"
#undef free
#undef legacy_import_scan_file_thread
#undef legacy_import_walk_block_file
#undef legacy_import_sapling_filter_thread
#undef legacy_import_decrypt_thread

static void growth_free(void *ptr)
{
    if (ptr != NULL && ptr == growth_watched) {
        const uint8_t *b = ptr;
        growth_frees++;
        growth_zero = true;
        for (size_t i = 0; i < growth_bytes; i++)
            growth_zero &= b[i] == 0;
    }
    free(ptr);
}

static int result_growth_case(void)
{
    struct legacy_import_decrypt_file_ctx *c = calloc(1, sizeof(*c));
    struct uint256 txid;
    memset(&txid, 0x11, sizeof(txid));
    bool filled = c != NULL;
    if (filled) {
        c->tw.sapling_notes = calloc(1, sizeof(struct sapling_received_note));
        c->results = calloc(1, sizeof(struct db_sapling_note));
        filled = c->tw.sapling_notes && c->results;
    }
    if (filled) {
        c->tw.num_sapling_notes = 1;
        c->tw.sapling_notes[0].used = true;
        c->tw.sapling_notes[0].txid = txid;
        memset(c->results, 0xa5, sizeof(struct db_sapling_note));
        c->result_cap = 1;
        c->result_count = 1;
        growth_watched = c->results;
        growth_bytes = sizeof(struct db_sapling_note);
        growth_frees = 0;
        growth_zero = false;
        store_notes_matching_txid(c, &txid, 7);
        growth_watched = NULL;
    }
    bool ok = filled && c->result_count == 2 && c->result_cap == 2 &&
              growth_frees == 1u && growth_zero;
    printf("legacy_import_growth_retirement: the old result buffer is zero "
           "when growth frees it... %s\n", ok ? "OK" : "FAIL");
    if (c) {
        free(c->results);
        free(c->tw.sapling_notes);
    }
    free(c);
    return ok ? 0 : 1;
}

/* A zeroed heap buffer of exactly n bytes. */
static uint8_t *exact_block(size_t n)
{
    uint8_t *b = malloc(n);
    if (b) memset(b, 0, n);
    return b;
}

static int bounds_report(const char *claim, int failed)
{
    printf("legacy_import_scan_bounds: %s... %s\n", claim,
           failed ? "FAIL" : "OK");
    return failed;
}

/* An overwintered version-4 transaction in the Sapling version group. Its
 * other bytes may stay zero: no vin, no vout, empty bundle, no JoinSplit.
 * The bundle's output count is at offset 27. */
static void put_sapling_tx(uint8_t *b)
{
    b[3] = 0x80;
    b[4] = 0x85;
    b[5] = 0x20;
    b[6] = 0x2f;
    b[7] = 0x89;
}

/* A block whose 142-byte prefix (header, empty solution, a count of two
 * transactions) is followed by a version-2 transaction with no input and one
 * output of script_len bytes, so that its JoinSplit count sits at offset
 * 163 + script_len and is UINT64_MAX. */
static uint8_t *joinsplit_block(size_t script_len, size_t *size)
{
    *size = 163 + script_len + 9;
    uint8_t *b = exact_block(*size);
    if (!b) return NULL;
    b[141] = 2;
    b[142] = 2;
    b[147] = 1;
    b[156] = 0xfd;
    zcl_write_u16_le(b + 157, (uint16_t)script_len);
    b[163 + script_len] = 0xff;
    memset(b + 164 + script_len, 0xff, 8);
    return b;
}

/* The coinbase scriptSig length 0xff + UINT64_MAX once passed the end
 * check through wraparound. */
static int coinbase_script_len_case(void)
{
    /* version, one vin, its 36-byte outpoint, then the length. */
    uint8_t *b = exact_block(50);
    int failed = b == NULL;
    if (b) {
        b[4] = 1;
        b[41] = 0xff;
        memset(b + 42, 0xff, 8);
        size_t pos = 0;
        uint64_t script_len = 0;
        int rc = locate_coinbase_scriptsig_raw(b, 50, &pos, &script_len);
        free(b);
        failed = rc != -1;
    }
    return bounds_report("a coinbase scriptSig length of UINT64_MAX is refused",
                         failed);
}

/* The same length inside a block: the unfixed scanner then read the height
 * from past the end of the block. */
static int coinbase_height_case(void)
{
    /* header, empty solution, one transaction, then the coinbase. */
    uint8_t *b = exact_block(192);
    int failed = b == NULL;
    if (b) {
        b[141] = 1;
        b[146] = 1;
        b[183] = 0xff;
        memset(b + 184, 0xff, 8);
        int height = extract_height_raw(b, 192);
        free(b);
        failed = height != -1;
    }
    return bounds_report("a block whose coinbase scriptSig length wraps "
                         "yields no height", failed);
}

/* A txin scriptSig length of UINT64_MAX once moved the cursor on by 12
 * bytes, and the vout count was read from that spot. */
static int txin_script_len_case(void)
{
    /* vin count, 36-byte outpoint, the length, then 13 bytes of slack. */
    uint8_t *b = exact_block(59);
    int failed = b == NULL;
    if (b) {
        b[0] = 1;
        b[37] = 0xff;
        memset(b + 38, 0xff, 8);
        size_t pos = 0;
        int rc = skip_tx_vin_vout_raw(b, 59, &pos);
        free(b);
        failed = rc != -1;
    }
    return bounds_report("a txin scriptSig length of UINT64_MAX is refused",
                         failed);
}

/* A txout scriptPubKey length of UINT64_MAX once wrapped the cursor back
 * into the output, and the transaction still counted as skipped. */
static int txout_script_len_case(void)
{
    /* no vin, one vout: value, the length, one byte of slack. */
    uint8_t *b = exact_block(20);
    int failed = b == NULL;
    if (b) {
        b[1] = 1;
        b[10] = 0xff;
        memset(b + 11, 0xff, 8);
        size_t pos = 0;
        int rc = skip_tx_vin_vout_raw(b, 20, &pos);
        free(b);
        failed = rc != -1;
    }
    return bounds_report("a txout scriptPubKey length of UINT64_MAX is refused",
                         failed);
}

/* A Sapling spend count of 2^57 multiplies to 0 modulo 2^64, so the output
 * count was read from the byte after the spend count itself. */
static int sapling_spend_count_case(void)
{
    /* value balance, the count, then the byte read as the output count. */
    uint8_t *b = exact_block(18);
    int failed = b == NULL;
    if (b) {
        size_t pos = 0;
        b[8] = 0xff;
        b[17] = 1;
        zcl_write_u64_le(b + 9, (uint64_t)1 << 57);
        int rc = scan_sapling_bundle_raw(b, 18, &pos);
        pos = 0;
        zcl_write_u64_le(b + 9, UINT64_MAX);
        int huge = scan_sapling_bundle_raw(b, 18, &pos);
        free(b);
        failed = rc != -1 || huge != -1;
    }
    return bounds_report("Sapling spend counts of 2^57 and UINT64_MAX are "
                         "refused", failed);
}

/* A JoinSplit count whose elements do not fit once returned success with
 * the cursor wrapped far outside the block. */
static int joinsplit_count_case(void)
{
    /* one Sapling JoinSplit of 1698 bytes, its public key and signature. */
    enum { N = 1 + 1698 + 96 };
    uint8_t *b = exact_block(N);
    int failed = b == NULL;
    if (b) {
        size_t pos = 0;
        b[0] = 0xff;
        memset(b + 1, 0xff, 8);
        int huge = skip_joinsplit_section_raw(b, N, &pos, true, 0x892F2085);
        int wrapped_out = pos > N;
        pos = 0;
        b[0] = 1;
        int fits = skip_joinsplit_section_raw(b, N, &pos, true, 0x892F2085);
        int fits_at_end = pos == N;
        pos = 0;
        int short_by_one = skip_joinsplit_section_raw(b, N - 1, &pos, true,
                                                      0x892F2085);
        free(b);
        failed = huge != -1 || wrapped_out || fits != 0 || !fits_at_end ||
                 short_by_one != -1;
    }
    return bounds_report("JoinSplit counts of UINT64_MAX and one that is cut "
                         "short are refused, one that fits is skipped", failed);
}

/* With the count at offset 1703, the cursor wrapped back to offset 6 and
 * the scanner read a second transaction where the block header is. */
static int joinsplit_wrap_case(void)
{
    size_t n = 0;
    uint8_t *b = joinsplit_block(1540, &n);
    int failed = b == NULL;
    if (b) {
        put_sapling_tx(b + 6);
        b[33] = 1;
        failed = block_has_shielded_raw(b, n);
        free(b);
    }
    return bounds_report("a block whose JoinSplit count wraps onto its own "
                         "header is not shielded", failed);
}

/* With the count at offset 1694, the cursor wrapped to 2^64 - 3 and the next
 * transaction's version was read from three bytes before the block. */
static int joinsplit_before_block_case(void)
{
    size_t n = 0;
    uint8_t *b = joinsplit_block(1531, &n);
    int failed = b == NULL;
    if (b) {
        failed = block_has_shielded_raw(b, n);
        free(b);
    }
    return bounds_report("a block whose JoinSplit count wraps to before its "
                         "start is not shielded", failed);
}

/* A header solution size of 0xff + UINT64_MAX once moved the cursor back
 * onto the length's own last byte, which was then read as a 9-byte
 * transaction count; the next eight bytes make it one transaction. */
static int solution_size_case(void)
{
    /* header; the length at 140..148; the transaction at 157. */
    uint8_t *b = exact_block(185);
    int failed = b == NULL;
    if (b) {
        b[140] = 0xff;
        memset(b + 141, 0xff, 8);
        b[149] = 1;
        put_sapling_tx(b + 157);
        b[184] = 1;
        failed = block_has_shielded_raw(b, 185);
        free(b);
    }
    return bounds_report("a block whose solution size wraps is not shielded",
                         failed);
}

/* An 8-byte height push whose top byte sets bit 63 once overflowed a signed
 * shift in both height readers; the sign-magnitude reading stays defined. */
static int height_push_case(void)
{
    /* header, empty solution, one transaction, then the coinbase. */
    uint8_t *b = exact_block(193);
    struct transaction tx;
    struct tx_in in;
    memset(&tx, 0, sizeof(tx));
    memset(&in, 0, sizeof(in));
    tx.vin = &in;
    tx.num_vin = 1;
    in.script_sig.size = 9;
    in.script_sig.data[0] = 8;
    in.script_sig.data[1] = 1;
    in.script_sig.data[8] = 0x80;
    int decoded = extract_bip34_height(&tx);
    int failed = b == NULL;
    if (b) {
        b[141] = 1;
        b[146] = 1;
        b[183] = 9;
        b[184] = 8;
        b[185] = 1;
        b[192] = 0x80;
        int raw = extract_height_raw(b, 193);
        free(b);
        failed = raw != -1;
    }
    return bounds_report("an 8-byte height push with its sign bit set yields "
                         "no height, raw or decoded", failed || decoded != -1);
}

/* Control: well-formed blocks still answer the same way. */
static int valid_blocks_case(void)
{
    /* header, empty solution, one transaction, then the coinbase. */
    uint8_t *h = exact_block(188);
    /* header, empty solution, one Sapling transaction with an input. */
    uint8_t *b = exact_block(224);
    int failed = h == NULL || b == NULL;
    if (!failed) {
        h[141] = 1;
        h[146] = 1;
        h[183] = 4;
        h[184] = 3;
        h[185] = 1;
        h[186] = 2;
        h[187] = 3;
        int height = extract_height_raw(h, 188);

        put_sapling_tx(b + 142);
        b[141] = 1;
        b[150] = 1;
        b[187] = 3;
        b[188] = 0x51;
        b[195] = 1;
        int transparent = !block_has_shielded_raw(b, 224);
        b[222] = 1;
        int shielded = block_has_shielded_raw(b, 224);
        failed = height != 197121 || !transparent || !shielded;
    }
    free(h);
    free(b);
    return bounds_report("a coinbase height is read, a transparent Sapling "
                         "transaction is not shielded and one with an output "
                         "is", failed);
}

/* A filter hit capacity of INT_MAX / 2 + 1 cannot double inside an int. */
static int hit_cap_case(void)
{
    struct legacy_import_filter_file_ctx *ctx = calloc(1, sizeof(*ctx));
    int failed = ctx == NULL;
    if (!failed) {
        ctx->hits = calloc(1, sizeof(*ctx->hits));
        failed = ctx->hits == NULL;
    }
    if (!failed) {
        ctx->hit_cap = 1;
        int grown = grow_filter_hits(ctx);
        if (grown == 0) ctx->hits[1].offset = 7;
        int grows = grown == 0 && ctx->hit_cap == 2;
        free(ctx->hits);
        ctx->hits = calloc(1, sizeof(*ctx->hits));
        failed = ctx->hits == NULL || !grows;
    }
    if (!failed) {
        struct legacy_import_block_pos *hits = ctx->hits;
        ctx->hit_cap = INT_MAX / 2 + 1;
        int rc = grow_filter_hits(ctx);
        failed = rc != -1 || ctx->hit_cap != INT_MAX / 2 + 1 ||
                 ctx->hits != hits;
    }
    if (ctx) free(ctx->hits);
    free(ctx);
    return bounds_report("the filter hit buffer doubles, and at INT_MAX / 2 "
                         "+ 1 stops without changing its context", failed);
}

/* A decrypt result capacity of INT_MAX / 2 + 1 cannot double inside an int. */
static int result_cap_case(void)
{
    struct legacy_import_decrypt_file_ctx *c = calloc(1, sizeof(*c));
    int failed = c == NULL;
    if (!failed) {
        c->tw.sapling_notes = calloc(1, sizeof(*c->tw.sapling_notes));
        c->results = calloc(1, sizeof(*c->results));
        failed = c->tw.sapling_notes == NULL || c->results == NULL;
    }
    if (!failed) {
        struct db_sapling_note *results = c->results;
        struct uint256 txid;
        memset(&txid, 0, sizeof(txid));
        c->tw.num_sapling_notes = 1;
        c->tw.sapling_notes[0].used = true;
        c->result_cap = INT_MAX / 2 + 1;
        c->result_count = c->result_cap;
        store_notes_matching_txid(c, &txid, 1);
        failed = c->result_cap != INT_MAX / 2 + 1 ||
                 c->result_count != INT_MAX / 2 + 1 || c->results != results;
    }
    if (c) {
        free(c->results);
        free(c->tw.sapling_notes);
    }
    free(c);
    return bounds_report("a full decrypt result buffer at INT_MAX / 2 + 1 "
                         "stops without changing its context", failed);
}

static int bounds_cases(void)
{
    return coinbase_script_len_case() + coinbase_height_case() +
           txin_script_len_case() + txout_script_len_case() +
           sapling_spend_count_case() + joinsplit_count_case() +
           joinsplit_wrap_case() + joinsplit_before_block_case() +
           solution_size_case() + height_push_case() + valid_blocks_case() +
           hit_cap_case() + result_cap_case();
}

int legacy_import_growth_retirement_cases(void);
int legacy_import_growth_retirement_cases(void)
{
    return result_growth_case() + bounds_cases();
}
