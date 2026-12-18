/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_fleet_enrol — adversarial proof that one-paste fleet enrolment
 * admits exactly what its signatures say and nothing else.
 *
 * Every case is a string somebody could paste: a token with one byte
 * changed, a token minted by another key, a receipt edited after signing, an
 * invite used twice, a taken name, a hand-appended roster line. Each is a way
 * to get a machine into the fleet or point the owner's ssh bridge at one.
 *
 * Fixtures live under test-tmp/ with XDG_STATE_HOME and HOME redirected, so
 * the operator's real fleet key, roster and ~/.ssh/authorized_keys are never
 * touched.
 */

#define _POSIX_C_SOURCE 200809L
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"

#include "command/native_command.h"
#include "config/cli_lane_defaults.h"
#include "command/native_fleet.h"
#include "chain/chainparams.h"
#include "dev/fleet_roles.h"
#include "config/boot_fleet_roster.h"
#include "config/command_catalog.h"
#include "controllers/fleet_status_controller.h"
#include "controllers/fleet_tip.h"
#include "base/hex.h"
#include "crypto/ed25519.h"
#include "controllers/rpc_client.h"
#include "fleet_enrol.h"
#include "util/fleet_roster_check.h"
#include "json/json.h"
#include "models/database.h"
#include "models/zid_identity.h"
#include "kernel/command_registry.h"
#include "models/database.h"
#include "models/mesh_pairing.h"
#include "net/acme_b64url.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define FE_NOW 1757030400
#define FE_TTL 24
/* 56 base32 characters then ".onion": a v3 locator with the right shape and
 * no owner; self-reported, never dialed. */
#define FE_ONION \
    "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"

static char g_fe_state[PATH_MAX];
static char g_fe_home[PATH_MAX];
static char g_fe_saved_xdg[PATH_MAX];
static char g_fe_saved_home[PATH_MAX];
static bool g_fe_saved;

/* Point the state-root resolver and the ssh bridge at this case's own tree;
 * called per TEST so a case can have a virgin box (no key, no roster). */
static void fe_isolate(const char *tag)
{
    char base[PATH_MAX - 64];
    const char *xdg = getenv("XDG_STATE_HOME");
    const char *home = getenv("HOME");
    test_make_tmpdir(base, sizeof(base), "fleet_enrol", tag);
    if (!g_fe_saved) {
        g_fe_saved = true;
        (void)snprintf(g_fe_saved_xdg, sizeof(g_fe_saved_xdg), "%s",
                       xdg ? xdg : "");
        (void)snprintf(g_fe_saved_home, sizeof(g_fe_saved_home), "%s",
                       home ? home : "");
    }
    (void)snprintf(g_fe_state, sizeof(g_fe_state), "%s/state", base);
    (void)snprintf(g_fe_home, sizeof(g_fe_home), "%s/home", base);
    setenv("XDG_STATE_HOME", g_fe_state, 1);
    setenv("HOME", g_fe_home, 1);
}

static void fe_restore(void)
{
    if (!g_fe_saved) return;
    if (g_fe_saved_xdg[0]) setenv("XDG_STATE_HOME", g_fe_saved_xdg, 1);
    else unsetenv("XDG_STATE_HOME");
    if (g_fe_saved_home[0]) setenv("HOME", g_fe_saved_home, 1);
    else unsetenv("HOME");
}

/* A deterministic keypair, so a case can play the other box. */
static void fe_key(uint8_t byte, uint8_t seed[32], uint8_t pubkey[32])
{
    uint8_t secret[32];
    memset(seed, byte, 32);
    ed25519_keypair(pubkey, secret, seed);
    memset(secret, 0, sizeof(secret));
}

static struct fleet_box_facts fe_facts(void)
{
    struct fleet_box_facts facts = {0};
    (void)snprintf(facts.hostname, sizeof(facts.hostname), "build-box-7");
    (void)snprintf(facts.os, sizeof(facts.os), "Linux");
    (void)snprintf(facts.os_version, sizeof(facts.os_version), "Test 1.0");
    (void)snprintf(facts.arch, sizeof(facts.arch), "x86_64");
    (void)snprintf(facts.toolchain, sizeof(facts.toolchain), "test cc 1.0");
    (void)snprintf(facts.git_head, sizeof(facts.git_head), "0123456789abcdef");
    facts.cores = 8;
    facts.ram_mb = 32768;
    facts.disk_free_mb = 900000;
    return facts;
}

static size_t fe_occurrences(const char *body, const char *needle)
{
    size_t n = 0, step = strlen(needle);
    for (const char *at = strstr(body, needle); at; at = strstr(at + step,
                                                               needle))
        ++n;
    return n;
}

/* How many wire bytes a pasted record decodes to; 0 when not decodable. */
static size_t fe_wire_len(const char *text)
{
    uint8_t wire[FLEET_ENROL_MACHINE_WIRE_MAX];
    size_t len = 0;
    if (!acme_b64url_decode(text, wire, sizeof(wire), &len)) return 0;
    return len;
}

/* Decode `text`, flip one bit at `offset`, re-encode: a hostile paste that is
 * still valid base64url. */
static bool fe_tamper(const char *text, size_t offset, char *out, size_t cap)
{
    uint8_t wire[FLEET_ENROL_MACHINE_WIRE_MAX];
    size_t len = 0;
    if (!acme_b64url_decode(text, wire, sizeof(wire), &len) || offset >= len)
        return false;
    wire[offset] ^= 0x01u;
    return acme_b64url_encode(wire, len, out, cap) != 0;
}

/* One sealed roster line for `name` under `box_seed`, admitted at `port` by
 * `op_seed`: the whole ceremony in one helper. */
static bool fe_row(const char *name, uint8_t op_byte, uint8_t box_byte,
                   uint16_t port, const char *ssh, char *out, size_t cap)
{
    uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char token[FLEET_ENROL_MACHINE_TEXT_MAX];
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_receipt parsed;
    struct fleet_box_facts facts = fe_facts();
    size_t invite_len = 0, receipt_len = 0;
    const char *why = NULL;
    fe_key(op_byte, op_seed, op_pub);
    fe_key(box_byte, box_seed, box_pub);
    return fleet_invite_mint(name, FE_TTL, "", op_seed, op_pub, FE_NOW, token,
                             sizeof(token), &invite, &why) &&
           fleet_invite_parse(token, &invite, invite_wire, sizeof(invite_wire),
                              &invite_len, &why) &&
           fleet_receipt_mint(invite_wire, invite_len, FE_ONION, &facts, ssh,
                              box_seed, box_pub, NULL, receipt,
                              sizeof(receipt),
                              &why) &&
           fleet_receipt_parse(receipt, &parsed, receipt_wire,
                               sizeof(receipt_wire), &receipt_len, &why) &&
           fleet_machine_mint(receipt_wire, receipt_len, FE_NOW, port, op_seed,
                              op_pub, out, cap, &why);
}

/* ── the invite ─────────────────────────────────────────────────────────── */

static int test_fe_invite_round_trip(void)
{
    int failures = 0;
    TEST("fleet enrol: an invite this box minted parses back to the same "
         "fields and verifies against the key inside it") {
        uint8_t seed[32], pubkey[32];
        uint8_t wire[FLEET_ENROL_INVITE_WIRE_MAX];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite minted, parsed;
        size_t wire_len = 0;
        const char *why = NULL;
        fe_key(0x11, seed, pubkey);
        ASSERT(fleet_invite_mint("studio", FE_TTL, "relay.example:2222", seed,
                                 pubkey, FE_NOW, token, sizeof(token), &minted,
                                 &why));
        /* The product is one pasteable line: no whitespace, no padding. */
        ASSERT(strchr(token, ' ') == NULL && strchr(token, '\n') == NULL &&
               strchr(token, '=') == NULL);
        ASSERT(fleet_invite_parse(token, &parsed, wire, sizeof(wire),
                                  &wire_len, &why));
        ASSERT_STR_EQ(parsed.name, "studio");
        ASSERT_STR_EQ(parsed.relay, "relay.example:2222");
        ASSERT_EQ(parsed.expires_unix, (int64_t)(FE_NOW + FE_TTL * 3600));
        ASSERT(memcmp(parsed.operator_pubkey, pubkey, 32) == 0);
        ASSERT(memcmp(parsed.nonce, minted.nonce, sizeof(parsed.nonce)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_invite_tampered(void)
{
    int failures = 0;
    TEST("fleet enrol: one changed byte anywhere in an invite is refused, "
         "including the operator key an attacker would swap in") {
        uint8_t seed[32], pubkey[32], other_seed[32], other_pub[32];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        char forged[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite invite, parsed;
        const char *why = NULL;
        size_t body = 0;
        fe_key(0x21, seed, pubkey);
        fe_key(0x22, other_seed, other_pub);
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", seed, pubkey, FE_NOW,
                                 token, sizeof(token), &invite, &why));
        /* Every byte of the signed body, one at a time. */
        ASSERT(fe_wire_len(token) > 0u);
        for (body = 0; body < fe_wire_len(token); ++body) {
            ASSERT(fe_tamper(token, body, forged, sizeof(forged)));
            why = NULL;
            ASSERT(!fleet_invite_parse(forged, &parsed, NULL, 0, NULL, &why));
            ASSERT(why != NULL);
        }
        /* A token re-signed by another key verifies internally but names a
         * stranger: `fleet admit` refuses it as invite_not_ours. */
        why = NULL;
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", other_seed, other_pub,
                                 FE_NOW, forged, sizeof(forged), &invite,
                                 &why));
        ASSERT(fleet_invite_parse(forged, &parsed, NULL, 0, NULL, &why));
        ASSERT(memcmp(parsed.operator_pubkey, pubkey, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_invite_bounds(void)
{
    int failures = 0;
    TEST("fleet enrol: the human name is required, unique in spelling, and "
         "the invite lifetime is bounded at both ends") {
        uint8_t seed[32], pubkey[32];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite invite;
        const char *why = NULL;
        fe_key(0x31, seed, pubkey);
        /* Names an owner can say out loud. */
        ASSERT(fleet_enrol_name_valid("studio"));
        ASSERT(fleet_enrol_name_valid("node-4"));
        ASSERT(fleet_enrol_name_valid("a1"));
        /* One spelling per machine: no capitals, dots, underscores or edge
         * dashes; not too short or too long. */
        ASSERT(!fleet_enrol_name_valid("Studio"));
        ASSERT(!fleet_enrol_name_valid("studio.two"));
        ASSERT(!fleet_enrol_name_valid("studio_two"));
        ASSERT(!fleet_enrol_name_valid("-studio"));
        ASSERT(!fleet_enrol_name_valid("studio-"));
        ASSERT(!fleet_enrol_name_valid("a"));
        ASSERT(!fleet_enrol_name_valid(""));
        ASSERT(!fleet_enrol_name_valid(NULL));
        ASSERT(!fleet_enrol_name_valid("this-name-is-far-too-long-to-say"));
        /* A refused name never becomes a token. */
        ASSERT(!fleet_invite_mint("Studio", FE_TTL, "", seed, pubkey, FE_NOW,
                                  token, sizeof(token), &invite, &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_NAME_INVALID);
        ASSERT(!fleet_invite_mint("studio", 0, "", seed, pubkey, FE_NOW, token,
                                  sizeof(token), &invite, &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_TTL_INVALID);
        ASSERT(!fleet_invite_mint("studio", 169, "", seed, pubkey, FE_NOW,
                                  token, sizeof(token), &invite, &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_TTL_INVALID);
        /* A relay endpoint cannot smuggle a newline into a roster line or an
         * authorized_keys entry. */
        ASSERT(!fleet_invite_mint("studio", FE_TTL, "host\nmore", seed, pubkey,
                                  FE_NOW, token, sizeof(token), &invite, &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_RELAY_INVALID);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_invite_ttl_flag(void)
{
    int failures = 0;
    TEST("fleet invite: ttl_hours takes whole hours from 1 to 168, and a "
         "refusal names that range") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "fleet.invite", NULL);
        const char *inside = "{\"name\":\"studio\",\"ttl_hours\":2}";
        const char *outside = "{\"name\":\"studio\",\"ttl_hours\":169}";
        struct json_value input;
        char why[160] = {0};
        ASSERT(spec != NULL);
        json_init(&input);
        ASSERT(json_read(&input, inside, strlen(inside)));
        ASSERT(zcl_command_registry_input_validate(spec, &input, why,
                                                   sizeof(why)));
        json_free(&input);
        json_init(&input);
        ASSERT(json_read(&input, outside, strlen(outside)));
        ASSERT(!zcl_command_registry_input_validate(spec, &input, why,
                                                    sizeof(why)));
        ASSERT(strstr(why, "1 to 168") != NULL);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the receipt ────────────────────────────────────────────────────────── */

static int test_fe_receipt(void)
{
    int failures = 0;
    TEST("fleet enrol: a receipt carries the box's own signature over its "
         "own facts, and an edited fact is refused") {
        uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
        uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
        char forged[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite invite;
        struct fleet_receipt parsed;
        struct fleet_box_facts facts = fe_facts();
        size_t invite_len = 0;
        const char *why = NULL;
        fe_key(0x41, op_seed, op_pub);
        fe_key(0x42, box_seed, box_pub);
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", op_seed, op_pub, FE_NOW,
                                 token, sizeof(token), &invite, &why));
        ASSERT(fleet_invite_parse(token, &invite, invite_wire,
                                  sizeof(invite_wire), &invite_len, &why));
        ASSERT(fleet_receipt_mint(invite_wire, invite_len, FE_ONION, &facts,
                                  "ssh-ed25519 AAAAkey owner@box", box_seed,
                                  box_pub, NULL, receipt,
                                  sizeof(receipt), &why));
        ASSERT(fleet_receipt_parse(receipt, &parsed, NULL, 0, NULL, &why));
        /* The invite travels intact so the manager re-checks its own
         * signature. */
        ASSERT_STR_EQ(parsed.invite.name, "studio");
        ASSERT(memcmp(parsed.invite.operator_pubkey, op_pub, 32) == 0);
        ASSERT(memcmp(parsed.box_pubkey, box_pub, 32) == 0);
        ASSERT_STR_EQ(parsed.facts.hostname, "build-box-7");
        ASSERT_EQ(parsed.facts.cores, 8u);
        ASSERT_STR_EQ(parsed.ssh_pubkey, "ssh-ed25519 AAAAkey owner@box");
        /* The locator rides under the same box signature; outside the signed
         * body a carrier could point the fleet at an unclaimed address. */
        ASSERT_STR_EQ(parsed.onion, FE_ONION);
        /* Every signed byte, one at a time (a fact, the embedded invite, the
         * ssh key the bridge would authorize, the box key, the signature). */
        ASSERT(fe_wire_len(receipt) > 0u);
        for (size_t at = 0; at < fe_wire_len(receipt); ++at) {
            ASSERT(fe_tamper(receipt, at, forged, sizeof(forged)));
            why = NULL;
            ASSERT(!fleet_receipt_parse(forged, &parsed, NULL, 0, NULL, &why));
            ASSERT(why != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* ── the roster ─────────────────────────────────────────────────────────── */

static int test_fe_roster_seal(void)
{
    int failures = 0;
    TEST("fleet enrol: a roster line is only this fleet's row when this "
         "operator key sealed it") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        uint8_t op_pub[32], op_seed[32], other_pub[32], other_seed[32];
        struct fleet_machine machine;
        const char *why = NULL;
        fe_key(0x51, op_seed, op_pub);
        fe_key(0x52, other_seed, other_pub);
        ASSERT(fe_row("studio", 0x51, 0x53, 22200, "", row, sizeof(row)));
        ASSERT(fleet_machine_parse(row, op_pub, &machine, &why));
        ASSERT_STR_EQ(machine.receipt.invite.name, "studio");
        ASSERT_EQ(machine.relay_port, (uint16_t)22200);
        ASSERT_EQ(machine.enrolled_at, (int64_t)FE_NOW);
        /* A line sealed by somebody else is not readable as this fleet's
         * row, so hand-editing cannot invent one. */
        why = NULL;
        ASSERT(!fleet_machine_parse(row, other_pub, &machine, &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_ROSTER_UNREADABLE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_roster_admission(void)
{
    int failures = 0;
    TEST("fleet enrol: a name belongs to one box, a box keeps its port, and "
         "a line this key did not seal is counted but never listed") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        uint8_t op_pub[32], op_seed[32], box_a[32], box_b[32], seed[32];
        struct fleet_roster_scan scan = {0};
        const char *why = NULL;
        fe_isolate("admission");
        fe_key(0x61, op_seed, op_pub);
        fe_key(0x62, seed, box_a);
        fe_key(0x63, seed, box_b);
        /* Empty roster: nothing taken, the first port free. */
        ASSERT(fleet_roster_scan(op_pub, "studio", box_a, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);
        ASSERT_EQ(scan.next_port, (uint16_t)FLEET_ENROL_PORT_FIRST);
        ASSERT(!scan.name_taken && !scan.same_box);
        ASSERT(fe_row("studio", 0x61, 0x62, FLEET_ENROL_PORT_FIRST, "", row,
                      sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        /* A DIFFERENT box asking for a name that is taken is refused. */
        ASSERT(fleet_roster_scan(op_pub, "studio", box_b, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);
        ASSERT(scan.name_taken);
        ASSERT(!scan.same_box);
        ASSERT_EQ(scan.next_port, (uint16_t)(FLEET_ENROL_PORT_FIRST + 1));
        /* The same box re-enrolling keeps its port, so re-running admit after
         * a lost reply grants nothing new. */
        ASSERT(fleet_roster_scan(op_pub, "studio", box_a, &scan, &why));
        ASSERT(scan.same_box);
        ASSERT(!scan.name_taken);
        ASSERT_EQ(scan.existing_port, (uint16_t)FLEET_ENROL_PORT_FIRST);
        /* A row appended under a different key raises the unverifiable count,
         * not the row count. */
        ASSERT(fe_row("intruder", 0x64, 0x65, FLEET_ENROL_PORT_FIRST + 1, "",
                      row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        ASSERT(fleet_roster_scan(op_pub, "intruder", box_b, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);
        ASSERT_EQ(scan.unverifiable, 1u);
        ASSERT(!scan.name_taken);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the roster verdict settles once per set of bytes ──────────────────── */

struct fe_rows_seen {
    char name[8][FLEET_ENROL_NAME_MAX + 1];
    uint16_t port[8];
    size_t n;
};

static void fe_see_row(const struct fleet_machine *m, void *user)
{
    struct fe_rows_seen *s = user;
    if (s->n < 8) {
        (void)snprintf(s->name[s->n], FLEET_ENROL_NAME_MAX + 1, "%s",
                       m->receipt.invite.name);
        s->port[s->n] = m->relay_port;
    }
    s->n++;
}

/* A visitor that walks again from inside the walk it is visiting. At the
 * first row it first replaces the roster with other bytes: a row put in
 * front of the ones the outer walk is reading, so the nested walk reads
 * bytes the outer walk is not. */
static char fe_nested_text[3 * (FLEET_ENROL_MACHINE_TEXT_MAX + 2)];
static size_t fe_nested_len;
static struct fe_rows_seen fe_nested_seen[2];
static uint8_t fe_nested_op[FLEET_ENROL_PUBKEY_BYTES];
static bool fe_nested_ok;

static void fe_rewalk_row(const struct fleet_machine *m, void *user)
{
    struct fe_rows_seen *outer = user;
    struct fleet_roster_scan inner = {0};
    const char *why = NULL;
    char path[FLEET_ENROL_PATH_MAX];
    FILE *file;
    size_t wrote;
    fe_see_row(m, outer);
    if (outer->n == 1) {
        if (!fleet_enrol_state_path("machines.roster", path, sizeof(path))) {
            fe_nested_ok = false;
            return;
        }
        file = fopen(path, "wb");
        if (!file) {
            fe_nested_ok = false;
            return;
        }
        wrote = fwrite(fe_nested_text, 1, fe_nested_len, file);
        if (wrote != fe_nested_len)
            fe_nested_ok = false;
        if (fclose(file) != 0)
            fe_nested_ok = false;
    }
    if (outer->n >= 1 && outer->n <= 2) {
        memset(&fe_nested_seen[outer->n - 1], 0, sizeof(fe_nested_seen[0]));
        if (!fleet_roster_each(fe_nested_op, fe_see_row,
                               &fe_nested_seen[outer->n - 1], &inner, &why))
            fe_nested_ok = false;
    }
}

static int test_fe_roster_memo(void)
{
    int failures = 0;
    TEST("fleet enrol: a roster's seals settle at most once per set of bytes "
         "and operator key — the same bytes answer every later read from "
         "that verdict, and other bytes (a new line, a forged line, a hand "
         "edit, another operator key) settle again") {
        static char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        static char first[FLEET_ENROL_MACHINE_TEXT_MAX + 2];
        char path[FLEET_ENROL_PATH_MAX];
        uint8_t op_seed[32], op_pub[32], other_seed[32], other_pub[32];
        uint8_t seed[32], box_a[32], box_c[32];
        struct fleet_roster_scan scan = {0};
        struct fe_rows_seen seen;
        uint64_t before = 0;
        size_t first_len = 0;
        size_t row_len = 0;
        FILE *file = NULL;
        const char *why = NULL;
        fe_isolate("roster-memo");
        fe_key(0x81, op_seed, op_pub);
        fe_key(0x82, other_seed, other_pub);
        fe_key(0x83, seed, box_a);   /* the studio row's box */
        fe_key(0x87, seed, box_c);   /* a box that never enrolled */
        ASSERT(fe_row("studio", 0x81, 0x83, FLEET_ENROL_PORT_FIRST, "", row,
                      sizeof(row)));
        first_len = (size_t)snprintf(first, sizeof(first), "%s\n", row);
        ASSERT(fleet_roster_append(row, &why));
        ASSERT(fe_row("annex", 0x81, 0x84, FLEET_ENROL_PORT_FIRST + 1, "",
                      row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        /* Cold: at most one seal check per line. */
        before = fleet_roster_line_verifies();
        memset(&seen, 0, sizeof(seen));
        ASSERT(fleet_roster_each(op_pub, fe_see_row, &seen, &scan, &why));
        ASSERT_EQ(seen.n, 2u);
        ASSERT_STR_EQ(seen.name[0], "studio");
        ASSERT_STR_EQ(seen.name[1], "annex");
        ASSERT_EQ(seen.port[1], (uint16_t)(FLEET_ENROL_PORT_FIRST + 1));
        ASSERT(fleet_roster_line_verifies() - before <= (uint64_t)2);
        /* The same bytes under either read mode and any question: nothing
         * settles again, and every answer is the one the seals gave. */
        before = fleet_roster_line_verifies();
        memset(&seen, 0, sizeof(seen));
        ASSERT(fleet_roster_each_existing(op_pub, fe_see_row, &seen, &scan,
                                          &why));
        ASSERT_EQ(seen.n, 2u);
        ASSERT_STR_EQ(seen.name[0], "studio");
        ASSERT_STR_EQ(seen.name[1], "annex");
        ASSERT_EQ(seen.port[0], (uint16_t)FLEET_ENROL_PORT_FIRST);
        ASSERT(fleet_roster_scan(op_pub, "studio", box_c, &scan, &why));
        ASSERT_EQ(scan.rows, 2u);
        ASSERT(scan.name_taken && !scan.same_box);
        ASSERT(fleet_roster_scan(op_pub, "studio", box_a, &scan, &why));
        ASSERT_EQ(scan.rows, 2u);
        ASSERT(scan.same_box && !scan.name_taken);
        ASSERT_EQ(scan.existing_port, (uint16_t)FLEET_ENROL_PORT_FIRST);
        ASSERT_EQ(scan.next_port, (uint16_t)(FLEET_ENROL_PORT_FIRST + 2));
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 2u);
        ASSERT_EQ(scan.unverifiable, 0u);
        ASSERT_EQ(fleet_roster_line_verifies(), before);
        /* Another operator key is another question over the same bytes. */
        before = fleet_roster_line_verifies();
        ASSERT(fleet_roster_scan(other_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);
        ASSERT_EQ(scan.unverifiable, 2u);
        ASSERT(fleet_roster_line_verifies() - before <= (uint64_t)2);
        ASSERT(fleet_roster_scan(other_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);
        ASSERT_EQ(scan.unverifiable, 2u);
        ASSERT_EQ(fleet_roster_line_verifies() - before, (uint64_t)2);
        /* An appended line is new bytes: the whole roster settles again. */
        ASSERT(fe_row("loft", 0x81, 0x85, FLEET_ENROL_PORT_FIRST + 2, "",
                      row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        before = fleet_roster_line_verifies();
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 3u);
        ASSERT_EQ(fleet_roster_line_verifies() - before, (uint64_t)3);
        /* A line this key did not seal stays counted on every read of the
         * bytes that carry it, and never becomes a row. */
        ASSERT(fe_row("intruder", 0x82, 0x86, FLEET_ENROL_PORT_FIRST + 3, "",
                      row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        before = fleet_roster_line_verifies();
        ASSERT(fleet_roster_scan(op_pub, "intruder", NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 3u);
        ASSERT_EQ(scan.unverifiable, 1u);
        ASSERT(!scan.name_taken);
        ASSERT(fleet_roster_line_verifies() - before <= (uint64_t)4);
        ASSERT(fleet_roster_scan(op_pub, "intruder", NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 3u);
        ASSERT_EQ(scan.unverifiable, 1u);
        ASSERT(!scan.name_taken);
        ASSERT_EQ(fleet_roster_line_verifies() - before, (uint64_t)4);
        /* A hand edit is new bytes too: the rows it deleted stay deleted. */
        ASSERT(fleet_enrol_state_path("machines.roster", path, sizeof(path)));
        file = fopen(path, "wb");
        ASSERT(file != NULL);
        ASSERT(fwrite(first, 1, first_len, file) == first_len);
        ASSERT(fclose(file) == 0);
        before = fleet_roster_line_verifies();
        ASSERT(fleet_roster_scan(op_pub, "loft", NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);
        ASSERT_EQ(scan.unverifiable, 0u);
        ASSERT(!scan.name_taken);
        ASSERT_EQ(fleet_roster_line_verifies() - before, (uint64_t)1);
        /* A visitor may walk again. Nested while a verdict is being built,
         * over a file it has just changed, it is answered from the bytes it
         * read (three rows, the new one first), each time at the cost of
         * its own seal checks; the build it interrupted stays the verdict
         * over the bytes that walk read. */
        ASSERT(fe_row("annex-2", 0x81, 0x89, FLEET_ENROL_PORT_FIRST + 1, "",
                      row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        ASSERT(fleet_enrol_state_path("machines.roster", path, sizeof(path)));
        file = fopen(path, "rb");
        ASSERT(file != NULL);
        fe_nested_len =
            fread(fe_nested_text, 1, FLEET_ENROL_MACHINE_TEXT_MAX + 2, file);
        /* The whole file: a read cut at the bound fails here, not later
         * on a row that never reached the buffer. */
        ASSERT(feof(file) != 0);
        ASSERT(fclose(file) == 0);
        ASSERT(fe_nested_len > 0);
        ASSERT(fe_row("zeta", 0x81, 0x88, FLEET_ENROL_PORT_FIRST + 3, "", row,
                      sizeof(row)));
        row_len = strlen(row);
        memmove(fe_nested_text + row_len + 1, fe_nested_text, fe_nested_len);
        memcpy(fe_nested_text, row, row_len);
        fe_nested_text[row_len] = '\n';
        fe_nested_len += row_len + 1;
        memcpy(fe_nested_op, op_pub, sizeof(fe_nested_op));
        fe_nested_ok = true;
        before = fleet_roster_line_verifies();
        memset(&seen, 0, sizeof(seen));
        ASSERT(fleet_roster_each(op_pub, fe_rewalk_row, &seen, &scan, &why));
        ASSERT(fe_nested_ok);
        ASSERT_EQ(seen.n, 2u);
        ASSERT_STR_EQ(seen.name[0], "studio");
        ASSERT_STR_EQ(seen.name[1], "annex-2");
        ASSERT_EQ(fe_nested_seen[0].n, 3u);
        ASSERT_EQ(fe_nested_seen[1].n, 3u);
        ASSERT_STR_EQ(fe_nested_seen[0].name[0], "zeta");
        ASSERT_STR_EQ(fe_nested_seen[0].name[1], "studio");
        ASSERT_STR_EQ(fe_nested_seen[0].name[2], "annex-2");
        ASSERT_STR_EQ(fe_nested_seen[1].name[0], "zeta");
        ASSERT_STR_EQ(fe_nested_seen[1].name[1], "studio");
        ASSERT_STR_EQ(fe_nested_seen[1].name[2], "annex-2");
        ASSERT_EQ(fleet_roster_line_verifies() - before, (uint64_t)8);
        /* The file now holds the nested walk's bytes. They settle, once. */
        before = fleet_roster_line_verifies();
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 3u);
        ASSERT_EQ(fleet_roster_line_verifies() - before, (uint64_t)3);
        before = fleet_roster_line_verifies();
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 3u);
        ASSERT_EQ(fleet_roster_line_verifies(), before);
        PASS();
    } _test_next:;
    return failures;
}

/* ── importing a roster line on a box that is not the manager ──────────── */

static int test_fe_roster_import(void)
{
    int failures = 0;
    TEST("fleet enrol: a roster line is imported only after the operator key "
         "this box trusts verifies it; a forged line and a wrong operator key "
         "leave the roster untouched") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char forged[FLEET_ENROL_MACHINE_TEXT_MAX];
        char foreign[FLEET_ENROL_MACHINE_TEXT_MAX];
        char twin[FLEET_ENROL_MACHINE_TEXT_MAX];
        uint8_t op_seed[32], op_pub[32], other_seed[32], other_pub[32];
        struct fleet_machine machine;
        struct fleet_roster_scan scan = {0};
        const char *why = NULL;
        bool appended = true;
        fe_isolate("import");
        fe_key(0x81, op_seed, op_pub);    /* the operator this box trusts */
        fe_key(0x91, other_seed, other_pub); /* somebody else's operator */
        ASSERT(fe_row("studio", 0x81, 0x82, FLEET_ENROL_PORT_FIRST, "", row,
                      sizeof(row)));

        /* A forged line: the genuine line with one byte changed; valid
         * base64url, no longer its seal. */
        ASSERT(fe_tamper(row, fe_wire_len(row) / 2, forged, sizeof(forged)));
        ASSERT(!fleet_roster_import(forged, op_pub, &machine, &appended,
                                    &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_ROSTER_LINE_UNSEALED);
        ASSERT(!appended);

        /* A wrong operator key both ways: a genuine line against an untrusted
         * key, and another operator's line against the key it does match. */
        ASSERT(!fleet_roster_import(row, other_pub, &machine, &appended,
                                    &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_ROSTER_LINE_UNSEALED);
        ASSERT(fe_row("studio", 0x91, 0x82, FLEET_ENROL_PORT_FIRST, "",
                      foreign, sizeof(foreign)));
        ASSERT(!fleet_roster_import(foreign, op_pub, &machine, &appended,
                                    &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_ROSTER_LINE_UNSEALED);

        /* None of the three reached the file, even as an unverifiable row. */
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);
        ASSERT_EQ(scan.unverifiable, 0u);

        /* The genuine line, against the trusted key, is imported once. */
        ASSERT(fleet_roster_import(row, op_pub, &machine, &appended, &why));
        ASSERT(appended);
        ASSERT_STR_EQ(machine.receipt.invite.name, "studio");
        ASSERT_EQ(machine.relay_port, (uint16_t)FLEET_ENROL_PORT_FIRST);
        ASSERT(fleet_roster_import(row, op_pub, &machine, &appended, &why));
        ASSERT(!appended);
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);

        /* A different box under a name the roster already gives away is
         * refused by name, even though the operator sealed it. */
        ASSERT(fe_row("studio", 0x81, 0x83, FLEET_ENROL_PORT_FIRST + 1, "",
                      twin, sizeof(twin)));
        ASSERT(!fleet_roster_import(twin, op_pub, &machine, &appended, &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_NAME_TAKEN);
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_replay(void)
{
    int failures = 0;
    TEST("fleet enrol: an invite nonce is spendable exactly once") {
        uint8_t nonce[FLEET_ENROL_NONCE_BYTES];
        uint8_t other[FLEET_ENROL_NONCE_BYTES];
        bool seen = true;
        const char *why = NULL;
        fe_isolate("replay");
        memset(nonce, 0xa5, sizeof(nonce));
        memset(other, 0x5a, sizeof(other));
        ASSERT(fleet_nonce_seen(nonce, &seen, &why));
        ASSERT(!seen);
        ASSERT(fleet_nonce_spend(nonce, &why));
        ASSERT(fleet_nonce_seen(nonce, &seen, &why));
        ASSERT(seen);
        /* Spending one invite does not burn another. */
        ASSERT(fleet_nonce_seen(other, &seen, &why));
        ASSERT(!seen);
        PASS();
    } _test_next:;
    return failures;
}

/* fleet_invite_mint() must assign out->nonce. Every case pre-fills the
 * caller's struct with a FIXED pattern, so a mint that leaves the nonce
 * unwritten yields identical nonces and fails deterministically (otherwise
 * every invite carried the all-zero nonce, the spent-invite ledger burned it on
 * the first admission, and a manager could admit exactly one computer). */
static int test_fe_invite_nonce_fresh(void)
{
    int failures = 0;
    TEST("fleet enrol: every invite carries its own random nonce, drawn by "
         "the mint and never inherited from the caller's memory") {
        enum { FE_MINTS = 8 };
        uint8_t op_seed[32], op_pub[32];
        uint8_t zero[FLEET_ENROL_NONCE_BYTES];
        uint8_t stale[FLEET_ENROL_NONCE_BYTES];
        static char token[FE_MINTS][FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite invite[FE_MINTS];
        struct fleet_invite parsed;
        const char *why = NULL;
        size_t i = 0, j = 0;
        fe_key(0xb1, op_seed, op_pub);
        memset(zero, 0, sizeof(zero));
        memset(stale, 0xee, sizeof(stale));
        for (i = 0; i < FE_MINTS; i++) {
            /* Half the mints get a zeroed struct, half a poisoned one, so
             * neither "leave it" nor "zero it" passes. */
            memset(&invite[i], (i % 2u) ? 0xee : 0x00, sizeof(invite[i]));
            ASSERT(fleet_invite_mint("studio", FE_TTL, "", op_seed, op_pub,
                                     FE_NOW, token[i], sizeof(token[i]),
                                     &invite[i], &why));
            /* The mint OVERWROTE whatever the caller handed it. */
            ASSERT(memcmp(invite[i].nonce, zero, sizeof(zero)) != 0);
            ASSERT(memcmp(invite[i].nonce, stale, sizeof(stale)) != 0);
        }
        /* Pairwise distinct: a repeat means a constant, a reset counter or no
         * draw at all. */
        for (i = 0; i < FE_MINTS; i++)
            for (j = i + 1; j < FE_MINTS; j++)
                ASSERT(memcmp(invite[i].nonce, invite[j].nonce,
                              FLEET_ENROL_NONCE_BYTES) != 0);
        /* The nonce is in the signed body, so two invites for one name and
         * key are different lines. */
        ASSERT(strcmp(token[0], token[1]) != 0);
        /* It survives the wire: the recorded nonce is what the box presents
         * back. */
        ASSERT(fleet_invite_parse(token[1], &parsed, NULL, 0, NULL, &why));
        ASSERT(memcmp(parsed.nonce, invite[1].nonce,
                      FLEET_ENROL_NONCE_BYTES) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Admit one machine, then a second: the whole ceremony twice against one
 * manager key, asking the spent-invite ledger what `fleet admit` asks it in
 * the same order, so a repeating nonce refuses the second box. */
static int test_fe_admit_two_machines(void)
{
    int failures = 0;
    TEST("fleet enrol: one manager admits a second machine — two invites, "
         "two unspent nonces, two rows on the roster") {
        static const char *const names[2] = { "studio", "annex" };
        static const uint8_t box_bytes[2] = { 0xc2, 0xc3 };
        uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
        uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
        uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
        uint8_t nonce[2][FLEET_ENROL_NONCE_BYTES];
        static char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        static char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
        static char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite invite;
        struct fleet_receipt parsed;
        struct fleet_box_facts facts = fe_facts();
        struct fleet_roster_scan scan = {0};
        size_t invite_len = 0, receipt_len = 0, i = 0;
        bool seen = true;
        const char *why = NULL;
        fe_isolate("admit-two");
        fe_key(0xc1, op_seed, op_pub);
        for (i = 0; i < 2u; i++) {
            fe_key(box_bytes[i], box_seed, box_pub);
            /* The manager mints into a zeroed struct (the live condition
             * behind the all-zero nonce), so a mint that draws no nonce fails
             * the second lap. */
            memset(&invite, 0, sizeof(invite));
            ASSERT(fleet_invite_mint(names[i], FE_TTL, "", op_seed, op_pub,
                                     FE_NOW, token, sizeof(token), &invite,
                                     &why));
            /* The box joins. */
            ASSERT(fleet_invite_parse(token, &invite, invite_wire,
                                      sizeof(invite_wire), &invite_len, &why));
            memcpy(nonce[i], invite.nonce, FLEET_ENROL_NONCE_BYTES);
            ASSERT(fleet_receipt_mint(invite_wire, invite_len, FE_ONION,
                                      &facts, "", box_seed, box_pub, NULL,
                                      receipt, sizeof(receipt), &why));
            ASSERT(fleet_receipt_parse(receipt, &parsed, receipt_wire,
                                       sizeof(receipt_wire), &receipt_len,
                                       &why));
            /* The manager admits: the replay question first, as fe_admit
             * asks it, then the seal and the row. */
            ASSERT(fleet_nonce_seen(parsed.invite.nonce, &seen, &why));
            ASSERT(!seen);
            ASSERT(fleet_machine_mint(receipt_wire, receipt_len, FE_NOW,
                                      (uint16_t)(FLEET_ENROL_PORT_FIRST + i),
                                      op_seed, op_pub, row, sizeof(row),
                                      &why));
            ASSERT(fleet_roster_append(row, &why));
            ASSERT(fleet_nonce_spend(parsed.invite.nonce, &why));
        }
        /* Two machines, two nonces, and neither invite reusable. */
        ASSERT(memcmp(nonce[0], nonce[1], FLEET_ENROL_NONCE_BYTES) != 0);
        ASSERT(fleet_nonce_seen(nonce[0], &seen, &why));
        ASSERT(seen);
        ASSERT(fleet_nonce_seen(nonce[1], &seen, &why));
        ASSERT(seen);
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 2u);
        ASSERT_EQ(scan.unverifiable, 0u);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the ssh bridge ─────────────────────────────────────────────────────── */

static int test_fe_bridge(void)
{
    int failures = 0;
    TEST("fleet enrol: the bridge line is one restricted loopback forward, "
         "byte for byte, and adding it twice adds one line") {
        char line[FLEET_ENROL_SSH_MAX + 256];
        char path[PATH_MAX];
        char body[4096];
        char dir[PATH_MAX];
        const char *key = "ssh-ed25519 AAAAC3NzaC1 owner@box";
        const char *why = NULL;
        FILE *f = NULL;
        size_t read = 0;
        bool added = false;
        fe_isolate("bridge");
        ASSERT(fleet_bridge_line(key, 22207, "studio", line, sizeof(line)));
        /* Written out in full: a test that asks the subject to build the
         * string cannot notice it changing, and every token is a denial. */
        ASSERT_STR_EQ(line,
                      "restrict,port-forwarding,permitlisten=\"127.0.0.1:22207\" "
                      "ssh-ed25519 AAAAC3NzaC1 owner@box z23-fleet-studio");
        /* No key, a name outside the grammar, or a port outside the closed
         * range never becomes a line at all. */
        ASSERT(!fleet_bridge_line("", 22207, "studio", line, sizeof(line)));
        ASSERT(!fleet_bridge_line(key, 22207, "Studio", line, sizeof(line)));
        ASSERT(!fleet_bridge_line(key, 22, "studio", line, sizeof(line)));
        ASSERT(fleet_bridge_line(key, 22207, "studio", line, sizeof(line)));
        (void)snprintf(dir, sizeof(dir), "%s/.ssh", g_fe_home);
        (void)mkdir(g_fe_home, 0700);
        ASSERT(mkdir(dir, 0700) == 0);
        ASSERT(fleet_bridge_authorize(line, "studio", &added, &why));
        ASSERT(added);
        /* Idempotent per box name: a second admit is a no-op. */
        added = true;
        ASSERT(fleet_bridge_authorize(line, "studio", &added, &why));
        ASSERT(!added);
        (void)snprintf(path, sizeof(path), "%s/authorized_keys", dir);
        f = fopen(path, "r");
        ASSERT(f != NULL);
        read = fread(body, 1, sizeof(body) - 1u, f);
        (void)fclose(f);
        body[read] = '\0';
        /* Exactly one grant and one line per box: a duplicate append would be
         * a second standing authorization. */
        ASSERT(fe_occurrences(body, "z23-fleet-studio") == 1u);
        ASSERT(fe_occurrences(body, "permitlisten") == 1u);
        ASSERT(fe_occurrences(body, "\n") == 1u);
        ASSERT_STR_EQ(body + strlen(body) - 1u, "\n");
        PASS();
    } _test_next:;
    return failures;
}

static bool fe_bridge_fixture(const char *path, const char *bytes, size_t n,
                              bool write)
{
    char body[256];
    if (n > sizeof(body)) return false;
    FILE *f = fopen(path, write ? "wb" : "rb");
    if (!f) return false;
    size_t got = write ? fwrite(bytes, 1, n, f) : fread(body, 1, sizeof(body), f);
    bool ok = !ferror(f); int closed = fclose(f);
    return ok && closed == 0 && got == n && (write || memcmp(body, bytes, n) == 0);
}

static int test_fe_bridge_nul(void)
{
    int failures = 0;
    TEST("fleet enrol: a NUL before or after a bridge grant refuses unchanged") {
        const char record[] = "\0\nrestrict,port-forwarding,permitlisten=\"127.0.0.1:22207\" "
                              "ssh-ed25519 AAAAC3NzaC1 owner@box z23-fleet-studio\n";
        const struct { const char *bytes; size_t size; bool accepted; } cases[] = {
            /* No existing grant: the NUL must also prevent a fresh append. */
            {"\0", 1u, false},
            /* Include the terminating NUL as a measured byte after the tag. */
            {record + 2, sizeof(record) - 2u, false},
            {record, sizeof(record) - 1u, false},
            {record + 2, sizeof(record) - 3u, true},
            /* A complete duplicate grant at EOF needs no final newline. */
            {record + 2, sizeof(record) - 4u, true},
        };
        char path[PATH_MAX], dir[PATH_MAX];
        const char *why = NULL; bool added;
        fe_isolate("bridge-nul");
        (void)snprintf(dir, sizeof(dir), "%s/.ssh", g_fe_home);
        (void)mkdir(g_fe_home, 0700); ASSERT(mkdir(dir, 0700) == 0);
        (void)snprintf(path, sizeof(path), "%s/authorized_keys", dir);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            ASSERT(fe_bridge_fixture(path, cases[i].bytes, cases[i].size, true));
            added = true;
            bool ok = fleet_bridge_authorize(record + 2, "studio", &added, &why);
            ASSERT_EQ(ok, cases[i].accepted);
            ASSERT(!added);
            ASSERT_STR_EQ(why ? why : "",
                          cases[i].accepted ? "" : FLEET_ENROL_WHY_BRIDGE_UNWRITABLE);
            ASSERT(fe_bridge_fixture(path, cases[i].bytes, cases[i].size, false));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_ssh_record(void)
{
    int failures = 0;
    TEST("fleet enrol: the dedicated key consumes one complete measured record") {
        const char key[] = "ssh-ed25519 AAAAC3NzaC1 owner@box";
        const char hidden[] = "ssh-ed25519 AAAAC3NzaC1 owner@box\0junk\n";
        char large[FLEET_ENROL_SSH_MAX + 4];
        char path[PATH_MAX], dir[PATH_MAX], out[FLEET_ENROL_SSH_MAX + 1];
        memset(large, 'x', sizeof(large));
        const struct { const char *body; size_t len; bool accepted; } cases[] = {
            {hidden, sizeof(hidden) - 1u, false},
            {large, FLEET_ENROL_SSH_MAX + 1u, false},
            {large, sizeof(large), false},
            {"ssh-ed25519 key\nextra", 21u, false},
            {"ssh-ed25519 key\rjunk\n", 21u, false},
            {key, sizeof(key) - 1u, true},
            {"ssh-ed25519 key\n", 16u, true},
            {"ssh-ed25519 key\r\n", 17u, true},
            {large, FLEET_ENROL_SSH_MAX, true},
        };
        fe_isolate("ssh-record");
        (void)snprintf(dir, sizeof(dir), "%s/.ssh", g_fe_home);
        (void)mkdir(g_fe_home, 0700);
        ASSERT(mkdir(dir, 0700) == 0);
        (void)snprintf(path, sizeof(path), "%s/z23_fleet.pub", dir);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            FILE *f = fopen(path, "wb");
            ASSERT(f != NULL);
            size_t written = fwrite(cases[i].body, 1, cases[i].len, f);
            int closed = fclose(f);
            ASSERT_EQ(written, cases[i].len);
            ASSERT_EQ(closed, 0);
            memset(out, '!', sizeof(out));
            fleet_enrol_ssh_pubkey(out, sizeof(out));
            ASSERT_EQ(out[0] != '\0', cases[i].accepted);
            if (cases[i].accepted) {
                size_t len = cases[i].len;
                if (cases[i].body[len - 1u] == '\n') --len;
                if (cases[i].body[len - 1u] == '\r') --len;
                ASSERT_EQ(strlen(out), len);
                ASSERT(memcmp(out, cases[i].body, len) == 0);
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

/* ── the onion locator ──────────────────────────────────────────────────── */

static int test_fe_onion_grammar(void)
{
    int failures = 0;
    TEST("fleet enrol: the onion column accepts a v3 locator and empty, and "
         "refuses everything a reader could mistake for one") {
        char shorter[80], capital[80], ported[80], bad_port[80];
        size_t n = strlen(FE_ONION);
        /* Empty (no persistent onion yet) is a missing column, not a bad
         * one. */
        ASSERT(fleet_enrol_onion_valid(""));
        ASSERT(fleet_enrol_onion_valid(FE_ONION));
        /* An explicit port is allowed; the address is a locator. */
        ASSERT(snprintf(ported, sizeof(ported), "%s:9050", FE_ONION) > 0);
        ASSERT(fleet_enrol_onion_valid(ported));
        /* A v2 address is 16 characters; a truncated v3 body must refuse. */
        ASSERT(n < sizeof(shorter));
        memcpy(shorter, FE_ONION, n + 1u);
        memmove(shorter + 16, shorter + n - 6, 7);
        ASSERT(!fleet_enrol_onion_valid(shorter));
        /* One spelling per address: an uppercase body would be a second row. */
        memcpy(capital, FE_ONION, n + 1u);
        capital[0] = 'A';
        ASSERT(!fleet_enrol_onion_valid(capital));
        /* '1', '0' and '8' are not RFC 4648 base32; a swapped hand-typed
         * address is refused. */
        memcpy(capital, FE_ONION, n + 1u);
        capital[3] = '1';
        ASSERT(!fleet_enrol_onion_valid(capital));
        /* The suffix is checked, not assumed. */
        memcpy(capital, FE_ONION, n + 1u);
        capital[n - 1] = 'x';
        ASSERT(!fleet_enrol_onion_valid(capital));
        /* A port is digits, and only as many as a port has. */
        ASSERT(snprintf(bad_port, sizeof(bad_port), "%s:90x0", FE_ONION) > 0);
        ASSERT(!fleet_enrol_onion_valid(bad_port));
        ASSERT(snprintf(bad_port, sizeof(bad_port), "%s:", FE_ONION) > 0);
        ASSERT(!fleet_enrol_onion_valid(bad_port));
        ASSERT(snprintf(bad_port, sizeof(bad_port), "%s:123456", FE_ONION) > 0);
        ASSERT(!fleet_enrol_onion_valid(bad_port));
        /* A hostname or IP literal is not an onion identity. */
        ASSERT(!fleet_enrol_onion_valid("relay.example.com"));
        ASSERT(!fleet_enrol_onion_valid("192.0.2.1:9050"));
        PASS();
    } _test_next:;
    return failures;
}

/* A box that runs its own node keeps one persistent onion under its datadir;
 * the receipt records it when the owner names none, and an absent or
 * unusable file leaves the column empty exactly as a box with no onion. */
static bool fe_write_hostname(const char *dir, const char *content)
{
    char path[PATH_MAX + 64];
    FILE *f;
    (void)snprintf(path, sizeof(path), "%s/tor_data", dir);
    if (mkdir(path, 0700) != 0 && errno != EEXIST) return false;
    (void)snprintf(path, sizeof(path), "%s/tor_data/onion_service", dir);
    if (mkdir(path, 0700) != 0 && errno != EEXIST) return false;
    (void)snprintf(path, sizeof(path), "%s/tor_data/onion_service/hostname",
                   dir);
    f = fopen(path, "w");
    if (!f) return false;
    bool ok = fputs(content, f) >= 0;
    return fclose(f) == 0 && ok;
}

static int test_fe_onion_from_datadir(void)
{
    int failures = 0;
    TEST("fleet enrol: the persisted onion hostname fills the receipt and "
         "a missing or invalid file leaves it empty") {
        char dir[PATH_MAX - 64], onion[FLEET_ENROL_ONION_MAX + 1];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX], receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
        char host_line[FLEET_ENROL_ONION_MAX + 2];
        uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
        uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
        struct fleet_invite invite;
        struct fleet_receipt parsed;
        struct fleet_box_facts facts = fe_facts();
        size_t invite_len = 0;
        const char *why = NULL;
        test_make_tmpdir(dir, sizeof(dir), "fleet_enrol", "onion-datadir");
        /* No file: empty, and a NULL or empty datadir is the same answer. */
        ASSERT(!fleet_enrol_onion_from_datadir(dir, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, "");
        ASSERT(!fleet_enrol_onion_from_datadir(NULL, onion, sizeof(onion)));
        ASSERT(!fleet_enrol_onion_from_datadir("", onion, sizeof(onion)));
        /* Tor writes the hostname with a trailing newline. */
        ASSERT(snprintf(host_line, sizeof(host_line), "%s\n", FE_ONION) > 0);
        ASSERT(fe_write_hostname(dir, host_line));
        ASSERT(fleet_enrol_onion_from_datadir(dir, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, FE_ONION);
        /* A buffer too small for the locator refuses rather than truncates. */
        ASSERT(!fleet_enrol_onion_from_datadir(dir, onion, 10));
        ASSERT_STR_EQ(onion, "");
        /* The value travels into a signed receipt. */
        ASSERT(fleet_enrol_onion_from_datadir(dir, onion, sizeof(onion)));
        fe_key(0x61, op_seed, op_pub);
        fe_key(0x62, box_seed, box_pub);
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", op_seed, op_pub, FE_NOW,
                                 token, sizeof(token), &invite, &why));
        ASSERT(fleet_invite_parse(token, &invite, invite_wire,
                                  sizeof(invite_wire), &invite_len, &why));
        ASSERT(fleet_receipt_mint(invite_wire, invite_len, onion, &facts, "",
                                  box_seed, box_pub, NULL, receipt,
                                  sizeof(receipt), &why));
        ASSERT(fleet_receipt_parse(receipt, &parsed, NULL, 0, NULL, &why));
        ASSERT_STR_EQ(parsed.onion, FE_ONION);
        /* Not a v3 locator, empty, or a v2 address: nothing is recorded. */
        ASSERT(fe_write_hostname(dir, "relay.example.com\n"));
        ASSERT(!fleet_enrol_onion_from_datadir(dir, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, "");
        ASSERT(fe_write_hostname(dir, ""));
        ASSERT(!fleet_enrol_onion_from_datadir(dir, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, "");
        ASSERT(fe_write_hostname(dir, "abcdefghijklmnop.onion\n"));
        ASSERT(!fleet_enrol_onion_from_datadir(dir, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, "");
        PASS();
    } _test_next:;
    return failures;
}

/* A receipt with an intact signature but a non-locator onion field is refused
 * on the way in: a signature proves who wrote it, not that it is dialable. */
static int test_fe_onion_refused_at_mint(void)
{
    int failures = 0;
    TEST("fleet enrol: a receipt is refused by name when its onion is not a "
         "v3 locator") {
        uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
        uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite invite;
        struct fleet_box_facts facts = fe_facts();
        size_t invite_len = 0;
        const char *why = NULL;
        fe_key(0x81, op_seed, op_pub);
        fe_key(0x82, box_seed, box_pub);
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", op_seed, op_pub, FE_NOW,
                                 token, sizeof(token), &invite, &why));
        ASSERT(fleet_invite_parse(token, &invite, invite_wire,
                                  sizeof(invite_wire), &invite_len, &why));
        why = NULL;
        ASSERT(!fleet_receipt_mint(invite_wire, invite_len, "node4.local",
                                   &facts, "", box_seed, box_pub, NULL,
                                   receipt,
                                   sizeof(receipt), &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_ONION_INVALID);
        /* And an absent locator is not an error: the box simply has none. */
        why = NULL;
        ASSERT(fleet_receipt_mint(invite_wire, invite_len, "", &facts, "",
                                  box_seed, box_pub, NULL, receipt,
                                  sizeof(receipt),
                                  &why));
        ASSERT(why == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── fleet.machines pages past the render cap ───────────────────────────── */

static const char *fe_listed_name(const struct zcl_command_reply *reply,
                                  size_t index)
{
    const struct json_value *rows = json_get(&reply->data, "machines");
    const struct json_value *row = rows ? json_at(rows, index) : NULL;
    const struct json_value *verified = row ? json_get(row, "verified") : NULL;
    return json_get_str(json_get(verified, "name"));
}

/* The shipped leaf: the catalog validator, then the registered handler.
 * `reply` is initialized before any return; on false it has been freed, on
 * true the caller owns it. A validator refusal never reaches the handler. */
static bool fe_machines_call(const char *body, struct zcl_command_reply *reply,
                             char *why, size_t why_cap)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "fleet.machines", NULL);
    struct zcl_command_request request = {0};
    struct json_value input;
    zcl_command_reply_init(reply, "zcl.fleet.machines.v1");
    json_init(&input);
    why[0] = '\0';
    if (!spec || !spec->handler ||
        !json_read(&input, body, strlen(body)) ||
        !zcl_command_registry_input_validate(spec, &input, why, why_cap)) {
        json_free(&input);
        zcl_command_reply_free(reply);
        return false;
    }
    request.spec = spec;
    request.input = &input;
    spec->handler(&request, reply);
    json_free(&input);
    return true;
}

static const struct fleet_signing_key *g_fe_signer;

static bool fe_roles_cli_args(const char *root, const char *const *args,
                              int count, struct json_value *out)
{
    FILE *capture = tmpfile();
    int saved = dup(fileno(stdout));
    bool ok = false;
    if (!capture || saved < 0 || fflush(stdout) != 0 ||
        dup2(fileno(capture), fileno(stdout)) < 0)
        goto done;
    (void)zcl_native_command_main("fleet", args, count, root, 0, CHAIN_MAIN, false);
    if (fflush(stdout) != 0 || fseek(capture, 0, SEEK_SET) != 0)
        goto done;
    char wire[8193];
    size_t len = fread(wire, 1, sizeof wire - 1, capture);
    wire[len] = '\0';
    ok = !ferror(capture) && len < sizeof wire - 1 && json_read(out, wire, len);
done:
    if (saved >= 0) {
        if (dup2(saved, fileno(stdout)) < 0) ok = false;
        close(saved);
    }
    if (capture) fclose(capture);
    return ok;
}

static bool fe_roles_cli(const char *root, const char *name,
                         struct json_value *out)
{
    char machine[96];
    int n = snprintf(machine, sizeof machine, "--machine=%s", name);
    if (n < 0 || (size_t)n >= sizeof machine)
        return false;
    const char *args[] = {"roles", "check", machine,
                          "--leaf=fleet.board.post", "--kind=note"};
    return fe_roles_cli_args(root, args, 5, out);
}

static bool fe_row_at(const char *name, uint8_t op_byte, uint8_t box_byte,
                      uint16_t port, const char *onion, int64_t now,
                      char *out, size_t cap)
{
    uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char token[FLEET_ENROL_MACHINE_TEXT_MAX];
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_receipt parsed;
    struct fleet_box_facts facts = fe_facts();
    size_t invite_len = 0, receipt_len = 0;
    const char *why = NULL;
    fe_key(op_byte, op_seed, op_pub);
    fe_key(box_byte, box_seed, box_pub);
    return fleet_invite_mint(name, FE_TTL, "", op_seed, op_pub, FE_NOW, token,
                             sizeof(token), &invite, &why) &&
           fleet_invite_parse(token, &invite, invite_wire, sizeof(invite_wire),
                              &invite_len, &why) &&
           fleet_receipt_mint(invite_wire, invite_len, onion, &facts, "",
                              box_seed, box_pub, g_fe_signer, receipt,
                              sizeof(receipt), &why) &&
           fleet_receipt_parse(receipt, &parsed, receipt_wire,
                               sizeof(receipt_wire), &receipt_len, &why) &&
           fleet_machine_mint(receipt_wire, receipt_len, now, port, op_seed,
                              op_pub, out, cap, &why);
}

static int test_fe_roles_machine(void)
{
    int failures = 0;
    TEST("fleet roles: machine check uses the verified signer and local roles") {
        char root[256], row[FLEET_ENROL_MACHINE_TEXT_MAX], fp_hex[65];
        uint8_t op_seed[32], op_pub[32], fp[32];
        struct fleet_signing_key signer;
        struct zcl_role_report report;
        struct zcl_role_store *store;
        struct json_value out;
        const char *why = NULL;
        test_make_tmpdir(root, sizeof root, "fleet_enrol", "roles-machine");
        fe_isolate("roles-machine");
        fe_key(0xa1, op_seed, op_pub);
        fe_key(0x73, signer.seed, signer.pubkey);
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        g_fe_signer = &signer;
        ASSERT(fe_row_at("studio", 0xa1, 0x61, FLEET_ENROL_PORT_FIRST,
                         FE_ONION, FE_NOW, row, sizeof row));
        ASSERT(fleet_roster_append(row, &why));
        g_fe_signer = NULL;
        zcl_role_fingerprint(signer.pubkey, fp);
        zcl_hex_encode(fp, sizeof fp, fp_hex);
        store = zcl_role_store_open(root, &report);
        ASSERT(store != NULL);
        ASSERT_EQ(zcl_role_store_grant(store, fp, ZCL_ROLE_worker, op_pub,
                                       op_seed, FE_NOW, NULL), ZCL_ROLE_OK);
        zcl_role_store_close(store);
        json_init(&out);
        ASSERT(fe_roles_cli(root, "studio", &out));
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT(json_get_bool(json_get(json_get(&out, "data"), "allowed")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "data"),
                                            "roster_source")), "local_verified");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "data"),
                                            "fingerprint")), fp_hex);
        json_free(&out);
        const char *legacy[] = {"roles", "check", fp_hex,
                                "fleet.board.post", "--kind=note"};
        json_init(&out);
        ASSERT(fe_roles_cli_args(root, legacy, 5, &out));
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT(json_get_bool(json_get(json_get(&out, "data"), "allowed")));
        json_free(&out);
        char fp_flag[70];
        ASSERT(snprintf(fp_flag, sizeof fp_flag, "--fp=%s", fp_hex) > 0);
        const char *both[] = {"roles", "check", fp_flag, "--machine=studio",
                              "--leaf=fleet.board.post", "--kind=note"};
        json_init(&out);
        ASSERT(fe_roles_cli_args(root, both, 6, &out));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "error"), "code")),
                      "AMBIGUOUS_IDENTITY");
        json_free(&out);
        store = zcl_role_store_open(root, &report);
        ASSERT(store != NULL);
        ASSERT_EQ(zcl_role_store_revoke(store, fp, ZCL_ROLE_worker, op_pub,
                                        op_seed, FE_NOW + 1, NULL), ZCL_ROLE_OK);
        zcl_role_store_close(store);
        json_init(&out);
        ASSERT(fe_roles_cli(root, "studio", &out));
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT(!json_get_bool(json_get(json_get(&out, "data"), "allowed")));
        json_free(&out);
        json_init(&out);
        ASSERT(fe_roles_cli(root, "absent", &out));
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "error"), "code")),
                      "MACHINE_SIGNER_UNRESOLVED");
        json_free(&out);
        ASSERT(fe_row_at("legacy", 0xa1, 0x62, FLEET_ENROL_PORT_FIRST + 1,
                         FE_ONION, FE_NOW, row, sizeof row));
        ASSERT(fleet_roster_append(row, &why));
        json_init(&out);
        ASSERT(fe_roles_cli(root, "legacy", &out));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "error"), "code")),
                      "MACHINE_SIGNER_UNRESOLVED");
        json_free(&out);
        g_fe_signer = &signer;
        ASSERT(fe_row_at("studio", 0xa1, 0x63, FLEET_ENROL_PORT_FIRST + 2,
                         FE_ONION, FE_NOW + 2, row, sizeof row));
        ASSERT(fleet_roster_append(row, &why));
        g_fe_signer = NULL;
        json_init(&out);
        ASSERT(fe_roles_cli(root, "studio", &out));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "error"), "code")),
                      "MACHINE_SIGNER_UNRESOLVED");
        json_free(&out);
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    g_fe_signer = NULL;
    return failures;
}

static int test_fe_roster_import_refresh(void)
{
    int failures = 0;
    TEST("fleet import: a distinct sealed re-enrolment refreshes a member; "
         "exact old and new line replays stay idempotent") {
        static const char onion_new[] =
            "2bcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        char before[FLEET_ENROL_MACHINE_TEXT_MAX];
        char after[FLEET_ENROL_MACHINE_TEXT_MAX];
        char why_text[192];
        char depot[FLEET_ENROL_MACHINE_TEXT_MAX];
        char conflict[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_machine machine;
        struct fleet_roster_scan scan = {0};
        struct zcl_command_reply reply;
        const struct json_value *listed;
        uint8_t op_seed[32], op_pub[32];
        const char *why = NULL;
        bool appended = false;
        fe_isolate("import-refresh");
        fe_key(0xa1, op_seed, op_pub);
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        ASSERT(fe_row_at("studio", 0xa1, 0x61, FLEET_ENROL_PORT_FIRST, "",
                         FE_NOW, before, sizeof(before)));
        ASSERT(fe_row_at("studio", 0xa1, 0x61, FLEET_ENROL_PORT_FIRST,
                         onion_new, FE_NOW + 60, after, sizeof(after)));

        ASSERT(fleet_roster_import(before, op_pub, &machine, &appended, &why));
        ASSERT(appended);
        ASSERT(fleet_roster_import(before, op_pub, &machine, &appended, &why));
        ASSERT(!appended);
        ASSERT(fleet_roster_import(after, op_pub, &machine, &appended, &why));
        ASSERT(appended);
        ASSERT(fleet_roster_import(after, op_pub, &machine, &appended, &why));
        ASSERT(!appended);
        ASSERT(fleet_roster_import(before, op_pub, &machine, &appended, &why));
        ASSERT(!appended);
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 2u);

        ASSERT(fe_machines_call("{}", &reply, why_text, sizeof(why_text)));
        ASSERT_STR_EQ(reply.error.code, "");
        listed = json_at(json_get(&reply.data, "machines"), 0);
        ASSERT_EQ(json_get_int(json_get(listed, "rows")), 2);
        ASSERT_EQ(json_get_int(json_get(json_get(listed, "verified"),
                                        "enrolled_at")), FE_NOW + 60);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(listed, "self_reported"),
                                            "onion")), onion_new);
        zcl_command_reply_free(&reply);

        ASSERT(fe_row_at("depot", 0xa1, 0x62, FLEET_ENROL_PORT_FIRST + 1,
                         FE_ONION, FE_NOW, depot, sizeof(depot)));
        ASSERT(fe_row_at("depot", 0xa1, 0x61, FLEET_ENROL_PORT_FIRST,
                         onion_new, FE_NOW + 120, conflict, sizeof(conflict)));
        ASSERT(fleet_roster_import(depot, op_pub, &machine, &appended, &why));
        ASSERT(appended);
        why = NULL;
        ASSERT(!fleet_roster_import(conflict, op_pub, &machine, &appended,
                                    &why));
        ASSERT_STR_EQ(why, FLEET_ENROL_WHY_NAME_TAKEN);
        ASSERT(!appended);
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 3u);
        PASS();
    } _test_next:;
    return failures;
}

/* Rows that share a box public key are one machine in `fleet machines`: the
 * latest enrolment is listed, with the number of rows it stands for. Rows
 * with different keys stay apart even when their names match. */

static int test_fe_machines_collapse(void)
{
    int failures = 0;
    TEST("fleet machines: one entry per box key, the latest enrolment wins "
         "and rows counts the lines it stands for") {
        static const char onion_new[] =
            "2bcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char why_text[192];
        const char *why = NULL;
        uint8_t op_pub[32], op_seed[32];
        struct zcl_command_reply reply;
        const struct json_value *machines = NULL;
        const struct json_value *studio = NULL;
        static struct fleet_signing_key signer;
        fe_isolate("machines-collapse");
        fe_key(0xa1, op_seed, op_pub);
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        fe_key(0x73, signer.seed, signer.pubkey);
        g_fe_signer = &signer;

        /* Re-admission appends a second row for the same box key. */
        ASSERT(fe_row_at("studio", 0xa1, 0x61, FLEET_ENROL_PORT_FIRST,
                         FE_ONION, FE_NOW, row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        ASSERT(fe_row_at("studio", 0xa1, 0x61, FLEET_ENROL_PORT_FIRST,
                         onion_new, FE_NOW + 60, row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        struct fleet_machine check;
        ASSERT(fleet_machine_parse(row, op_pub, &check, &why));
        ASSERT(memcmp(check.receipt.signer_pubkey, signer.pubkey, 32) == 0);
        struct json_value rendered;
        json_init(&rendered);
        fleet_machine_render(&check, &rendered);
        ASSERT(json_get_bool(json_get(json_get(&rendered, "verified"), "signing_key_present")));
        json_free(&rendered);
        g_fe_signer = NULL;
        /* Two boxes that share a name are two machines. */
        ASSERT(fe_row_at("twin", 0xa1, 0x62, FLEET_ENROL_PORT_FIRST + 1,
                         FE_ONION, FE_NOW, row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        ASSERT(fe_row_at("twin", 0xa1, 0x63, FLEET_ENROL_PORT_FIRST + 2, "",
                         FE_NOW, row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));

        ASSERT(fe_machines_call("{}", &reply, why_text, sizeof(why_text)));
        ASSERT_STR_EQ(reply.error.code, "");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "total")), 3);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")), 3);
        machines = json_get(&reply.data, "machines");
        ASSERT(machines != NULL && machines->num_children == 3u);
        studio = json_at(machines, 0);
        ASSERT_EQ(json_get_int(json_get(studio, "rows")), 2);
        ASSERT(json_get_bool(json_get(json_get(studio, "verified"), "signing_key_present")));
        ASSERT(!json_get_bool(json_get(json_get(json_at(machines, 1), "verified"),
                                      "signing_key_present")));
        ASSERT_EQ(json_get_int(json_get(json_get(studio, "verified"),
                                        "enrolled_at")),
                  FE_NOW + 60);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(studio, "self_reported"),
                                            "onion")),
                      onion_new);
        ASSERT_STR_EQ(fe_listed_name(&reply, 0), "studio");
        ASSERT_EQ(json_get_int(json_get(json_at(machines, 1), "rows")), 1);
        ASSERT_EQ(json_get_int(json_get(json_at(machines, 2), "rows")), 1);
        ASSERT_STR_EQ(fe_listed_name(&reply, 1), "twin");
        ASSERT_STR_EQ(fe_listed_name(&reply, 2), "twin");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    g_fe_signer = NULL;
    return failures;
}

static int test_fe_machines_page(void)
{
    int failures = 0;
    TEST("fleet machines: offset and limit page verified rows past the "
         "render cap, and an unverifiable line does not take a slot") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char name[8];
        char past[8];
        char before[8];
        char query[64];
        char why_text[192];
        const char *why = NULL;
        uint8_t op_pub[32], op_seed[32];
        struct zcl_command_reply reply;
        const struct zcl_command_spec *spec = NULL;
        const struct json_value *flag = NULL;
        uint32_t i = 0;
        uint32_t cap = (uint32_t)FLEET_ENROL_ROSTER_MAX;
        fe_isolate("machines-page");
        fe_key(0xa1, op_seed, op_pub);
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        spec = zcl_command_registry_find(zcl_command_catalog(),
                                        "fleet.machines", NULL);
        ASSERT(spec != NULL);
        ASSERT(strstr(spec->input_keys, "offset") != NULL);
        ASSERT(strstr(spec->input_keys, "limit") != NULL);

        /* Empty input is still the first page. An empty roster says so. */
        ASSERT(fe_machines_call("{}", &reply, why_text, sizeof(why_text)));
        ASSERT_STR_EQ(reply.error.code, "");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "total")), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")), -1);
        flag = json_get(&reply.data, "truncated");
        ASSERT(flag && flag->type == JSON_BOOL && !json_get_bool(flag));
        zcl_command_reply_free(&reply);

        /* A line sealed by somebody else sits in the file and must not
         * shift the verified page. */
        ASSERT(fe_row("intruder", 0xb2, 0xb3, FLEET_ENROL_PORT_FIRST, "", row,
                      sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));
        for (i = 0; i < cap + 1u; i++) {
            ASSERT(snprintf(name, sizeof(name), "m%02u", i) > 0);
            ASSERT(fe_row(name, 0xa1, (uint8_t)(0x10u + (i % 200u)),
                          (uint16_t)(FLEET_ENROL_PORT_FIRST + (i % cap)),
                          "", row, sizeof(row)));
            ASSERT(fleet_roster_append(row, &why));
        }
        ASSERT(snprintf(before, sizeof(before), "m%02u", cap - 1u) > 0);
        ASSERT(snprintf(past, sizeof(past), "m%02u", cap) > 0);

        /* The default page stops at the render cap and names the next one. */
        ASSERT(fe_machines_call("{}", &reply, why_text, sizeof(why_text)));
        ASSERT_STR_EQ(reply.error.code, "");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "total")),
                  (int64_t)cap + 1);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")),
                  (int64_t)cap);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "offset")), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")),
                  (int64_t)cap);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "unverifiable")), 1);
        flag = json_get(&reply.data, "truncated");
        ASSERT(flag && flag->type == JSON_BOOL && json_get_bool(flag));
        ASSERT_STR_EQ(fe_listed_name(&reply, 0), "m00");
        ASSERT_STR_EQ(fe_listed_name(&reply, (size_t)cap - 1u), before);
        zcl_command_reply_free(&reply);

        /* The row past the render cap is the first row of the next page. */
        ASSERT(snprintf(query, sizeof(query),
                        "{\"offset\":%u,\"limit\":8}", cap) > 0);
        ASSERT(fe_machines_call(query, &reply, why_text, sizeof(why_text)));
        ASSERT_STR_EQ(reply.error.code, "");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")), 1);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "offset")), (int64_t)cap);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "limit")), 8);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")), -1);
        flag = json_get(&reply.data, "truncated");
        ASSERT(flag && flag->type == JSON_BOOL && !json_get_bool(flag));
        ASSERT_STR_EQ(fe_listed_name(&reply, 0), past);
        zcl_command_reply_free(&reply);

        /* A page that straddles the cap returns both sides, in order. */
        ASSERT(snprintf(query, sizeof(query),
                        "{\"offset\":%u,\"limit\":2}", cap - 1u) > 0);
        ASSERT(fe_machines_call(query, &reply, why_text, sizeof(why_text)));
        ASSERT_STR_EQ(reply.error.code, "");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")), 2);
        ASSERT_STR_EQ(fe_listed_name(&reply, 0), before);
        ASSERT_STR_EQ(fe_listed_name(&reply, 1), past);
        zcl_command_reply_free(&reply);

        /* A limit above the render cap is one page, not a bigger reply. */
        ASSERT(fe_machines_call("{\"limit\":1000000}", &reply, why_text,
                                sizeof(why_text)));
        ASSERT_STR_EQ(reply.error.code, "");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "limit")), (int64_t)cap);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")),
                  (int64_t)cap);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")),
                  (int64_t)cap);
        zcl_command_reply_free(&reply);

        /* The validator is the gate the shell uses. These never dispatch. */
        ASSERT(!fe_machines_call("{\"offset\":\"1\"}", &reply, why_text,
                                 sizeof(why_text)));
        ASSERT(strstr(why_text, "offset") != NULL);
        ASSERT(!fe_machines_call("{\"offset\":-1}", &reply, why_text,
                                 sizeof(why_text)));
        ASSERT(strstr(why_text, "offset") != NULL);
        ASSERT(!fe_machines_call("{\"limit\":0}", &reply, why_text,
                                 sizeof(why_text)));
        ASSERT(strstr(why_text, "limit") != NULL);
        ASSERT(!fe_machines_call("{\"page\":1}", &reply, why_text,
                                 sizeof(why_text)));
        ASSERT(strstr(why_text, "unknown input key") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── rendering ──────────────────────────────────────────────────────────── */

static int test_fe_render(void)
{
    int failures = 0;
    TEST("fleet enrol: what the operator attested and what the box claimed "
         "are rendered as two objects that never merge") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char text[4096];
        uint8_t op_pub[32], op_seed[32];
        struct fleet_machine machine;
        struct json_value out;
        const struct json_value *verified = NULL, *self = NULL;
        const char *why = NULL;
        fe_key(0x71, op_seed, op_pub);
        ASSERT(fe_row("studio", 0x71, 0x72, 22203, "", row, sizeof(row)));
        ASSERT(fleet_machine_parse(row, op_pub, &machine, &why));
        json_init(&out);
        fleet_machine_render(&machine, &out);
        verified = json_get(&out, "verified");
        self = json_get(&out, "self_reported");
        ASSERT(verified != NULL && self != NULL);
        /* The name leads the verified object as the machine's handle. */
        ASSERT_STR_EQ(json_get_str(json_get(verified, "name")), "studio");
        ASSERT_EQ(json_get_int(json_get(verified, "relay_port")), 22203);
        /* A hardware claim is never in the verified object, and the name is
         * never in the self-reported one. */
        ASSERT(json_get(verified, "hostname") == NULL);
        ASSERT(json_get(verified, "cores") == NULL);
        ASSERT(json_get(self, "name") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(self, "onion")), FE_ONION);
        /* The locator is a column, never the handle. */
        ASSERT(json_get(verified, "onion") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(self, "hostname")), "build-box-7");
        ASSERT_EQ(json_get_int(json_get(self, "cores")), 8);
        /* Nothing private reaches the render: no seed, no key material beyond
         * the public one. */
        ASSERT(json_write(&out, text, sizeof(text)) > 0);
        ASSERT(strstr(text, "seed") == NULL);
        ASSERT(strstr(text, "private") == NULL);
        json_free(&out);
        PASS();
    } _test_next:;
    return failures;
}

/* ── fleet.doctor ───────────────────────────────────────────────────────── */

#define FD_FP "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
#define FD_DECOY "deadc0dedeadc0dedeadc0dedeadc0dedeadc0dedeadc0dedeadc0dedeadc0de"

static bool g_fd_node_up;
static const char *g_fd_carriage;
static const char *g_fd_gate; /* the fleetstatus answer; NULL: an older node */

/* A stand-in node: a stub error when "down", else the reads the doctor
 * makes. Five peers, two of them on the hybrid transport; the identity
 * capsule carries a decoy private field the doctor must drop. */
static char *fd_rpc_hook(const char *method, const char *params)
{
    (void)params;
    if (!g_fd_node_up)
        return strdup("{\"code\":-32603,\"message\":\"connect failed\"}");
    if (strcmp(method, "fleet_board") == 0 && g_fd_carriage && strstr(params, "\"status\""))
        return strdup(g_fd_carriage);
    if (strcmp(method, "fleetstatus") == 0 && g_fd_gate)
        return strdup(g_fd_gate);
    if (strcmp(method, "getpeerinfo") == 0)
        return strdup("[{\"transport\":\"noise_xxhfs\"},"
                      "{\"transport\":\"plaintext\"},"
                      "{\"transport\":\"noise_xxhfs\"},"
                      "{\"transport\":\"handshaking\"},"
                      "{\"transport\":\"plaintext\"}]");
    if (strcmp(method, "dumpstate") == 0)
        return strdup("{\"state\":{\"transport\":{\"observed\":true,"
                      "\"noise_enabled\":true,\"identity_loaded\":true,"
                      "\"local_noise_fingerprint_sha3\":\"" FD_FP "\","
                      "\"noise_private_key\":\"" FD_DECOY "\"},"
                      "\"authenticated_dht\":{\"observed\":true,"
                      "\"enabled\":true,\"disabled_reason\":\"\"}}}");
    if (strcmp(method, "fleet_board") == 0)
        return strdup("{\"ok\":true,\"posts\":[],\"returned\":3}");
    return strdup("{\"code\":-32601,\"message\":\"no such method\"}");
}

/* A datadir holding `count` recorded pairings, the first expiring at
 * `first_expiry`; the rest a year out. */
enum fd_pair_case { FD_DISTINCT, FD_DISTINCT_EXPIRED, FD_SHARED,
                    FD_SHARED_EXPIRED, FD_SHARED_REVOKED };

static void fd_pair_dates(struct db_mesh_pairing *row, enum fd_pair_case kind,
                          int64_t now, int64_t first_expiry, bool first)
{
    row->paired_at = now - 1000;
    row->expires_at = first && kind == FD_DISTINCT ? first_expiry : now + 365 * 86400;
    if (first && (kind == FD_DISTINCT_EXPIRED || kind == FD_SHARED_EXPIRED)) {
        row->paired_at = 1000;
        row->expires_at = 1500;
    }
}

static bool fd_pair_fixture(const char *tag, int count, int64_t first_expiry,
                            char *dir, size_t cap, enum fd_pair_case kind)
{
    char path[PATH_MAX + 16];
    struct node_db db;
    int64_t now = (int64_t)time(NULL);
    test_make_tmpdir(dir, cap, "fleet_enrol", tag);
    if (count == 0)
        return true;
    if (snprintf(path, sizeof(path), "%s/node.db", dir) <= 0 ||
        !node_db_open(&db, path))
        return false;
    for (int i = 0; i < count; i++) {
        struct db_mesh_pairing row;
        memset(&row, 0, sizeof(row));
        memset(row.network_genesis, 0x11, 32);
        memset(row.peer_master_pubkey, 0x40 + (i % 50), 32);
        row.peer_master_pubkey[0] = (uint8_t)i;
        memset(row.peer_noise_pubkey, 0x20, 32);
        row.peer_noise_pubkey[1] = kind == FD_DISTINCT || kind == FD_DISTINCT_EXPIRED
                                       ? (uint8_t)i : 0;
        row.capability_mask = MESH_PAIRING_CAP_STATUS_READ;
        row.delegation_sequence = 1;
        fd_pair_dates(&row, kind, now, first_expiry, i == 0);
        if (!mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                    row.peer_noise_pubkey, row.pairing_id) ||
            !db_mesh_pairing_insert(&db, &row) ||
            (i == 0 && kind == FD_SHARED_REVOKED &&
             !db_mesh_pairing_revoke(&db, row.pairing_id, now))) {
            node_db_close(&db);
            return false;
        }
    }
    node_db_close(&db);
    return true;
}

static bool fd_make_datadir(const char *tag, int count, int64_t first_expiry,
                            char *dir, size_t cap)
{
    return fd_pair_fixture(tag, count, first_expiry, dir, cap, FD_DISTINCT);
}

static bool fd_run(const char *datadir, struct zcl_command_reply *reply)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "fleet.doctor", NULL);
    struct zcl_command_request request = {0};
    struct json_value input;
    char why[160];
    bool ok;
    zcl_command_reply_init(reply, "zcl.fleet_doctor.v1");
    json_init(&input);
    json_set_object(&input);
    if (datadir)
        (void)json_push_kv_str(&input, "datadir", datadir);
    ok = spec && spec->handler &&
         zcl_command_registry_input_validate(spec, &input, why, sizeof(why));
    request.spec = spec;
    request.input = &input;
    if (ok)
        spec->handler(&request, reply);
    json_free(&input);
    return ok;
}

static const struct json_value *fd_check_row(const struct zcl_command_reply *r,
                                             const char *name)
{
    const struct json_value *checks = json_get(&r->data, "checks");
    for (size_t i = 0; checks && i < checks->num_children; i++)
        if (strcmp(json_get_str(json_get(&checks->children[i], "name")),
                   name) == 0)
            return &checks->children[i];
    return NULL;
}

static const char *fd_cstr(const struct json_value *o, const char *k)
{
    return json_get_str(json_get(o, k));
}

/* "z23 fleet invite --name=<box>" names the catalog path fleet.invite. */
static bool fd_next_resolves(const char *next)
{
    char path[96];
    size_t n = 0;
    if (strncmp(next, "z23 ", 4) != 0)
        return false;
    for (const char *p = next + 4; *p && *p != '-' && *p != '<' && n < 90; p++)
        path[n++] = *p == ' ' ? '.' : *p;
    while (n > 0 && path[n - 1] == '.')
        n--;
    path[n] = '\0';
    return zcl_command_registry_find(zcl_command_catalog(), path, NULL) != NULL;
}

static bool fd_ascii_line(const char *s)
{
    size_t i;
    if (!s || s[0] == '\0')
        return false;
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e)
            return false;
    }
    return true;
}

static bool fd_same_json(const struct json_value *a, const struct json_value *b)
{
    if (!a || !b || a->type != b->type)
        return false;
    if (a->type == JSON_NULL)
        return true;
    if (a->type == JSON_BOOL)
        return json_get_bool(a) == json_get_bool(b);
    if (a->type == JSON_INT)
        return json_get_int(a) == json_get_int(b);
    if (a->type == JSON_STR)
        return strcmp(json_get_str(a), json_get_str(b)) == 0;
    return false;
}

/* The ASCII line fleet.doctor must print for a successful vitals read.
 * Written here, not taken from the doctor, so a fixed failure sentence
 * cannot satisfy a live GPU reading. */
static void fd_pcn_expect_detail(const struct json_value *v, char *out,
                                 size_t cap)
{
    bool on = json_get_bool(json_get(v, "gpu_available"));
    int64_t n = json_get_int(json_get(v, "gpu_count"));
    const struct json_value *vram = json_get(v, "gpu_vram_mb");
    const char *vendor = json_get_str(json_get(v, "gpu_vendor"));
    if (!on || n == 0) {
        (void)snprintf(out, cap, "gpu=none; route_policy_default=onion_only");
        return;
    }
    if (!vram || vram->type != JSON_INT || json_get_int(vram) <= 0)
        (void)snprintf(out, cap,
                       "gpu=%s (%lldx, vram unknown); "
                       "route_policy_default=onion_only",
                       vendor, (long long)n);
    else
        (void)snprintf(out, cap,
                       "gpu=%s (%lldx, %lld MiB); route_policy_default=onion_only",
                       vendor, (long long)n, (long long)json_get_int(vram));
}

static bool fd_vitals_read(struct zcl_command_reply *reply)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "fleet.vitals.read", NULL);
    struct zcl_command_request request = {0};
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    request.spec = spec;
    request.input = &input;
    if (spec && spec->handler)
        spec->handler(&request, reply);
    json_free(&input);
    return spec && spec->handler &&
           reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static bool fd_pcn_row_live(const struct json_value *row, const char *detail)
{
    const struct json_value *info;
    if (!row || !detail)
        return false;
    info = json_get(row, "informational");
    if (!info || info->type != JSON_BOOL || !json_get_bool(info))
        return false;
    if (strcmp(fd_cstr(row, "state"), "ok") != 0)
        return false;
    if (strcmp(fd_cstr(row, "next"), "z23 fleet vitals read") != 0)
        return false;
    return strcmp(fd_cstr(row, "detail"), detail) == 0 && fd_ascii_line(detail);
}

static bool fd_pcn_arch_matches(const struct json_value *vitals,
                                const struct json_value *obj)
{
    const struct json_value *arch = json_get(vitals, "arch");
    const char *arch_str = arch && arch->type == JSON_STR ? json_get_str(arch) : "";
    size_t arch_len = strlen(arch_str);
    bool arch_valid = arch_len > 0 && arch_len < 32 &&
                      strspn(arch_str, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                       "abcdefghijklmnopqrstuvwxyz0123456789._-") == arch_len;
    return arch_valid ? fd_same_json(arch, json_get(obj, "arch"))
                      : json_get(obj, "arch") == NULL;
}

static bool fd_pcn_fields_match(const struct json_value *vitals,
                                const struct json_value *obj)
{
    const struct json_value *policy;
    if (!vitals || !obj || obj->type != JSON_OBJ)
        return false;
    if (!fd_same_json(json_get(vitals, "gpu_available"),
                      json_get(obj, "gpu_available")))
        return false;
    if (!fd_same_json(json_get(vitals, "gpu_count"), json_get(obj, "gpu_count")))
        return false;
    if (!fd_same_json(json_get(vitals, "gpu_vendor"), json_get(obj, "gpu_vendor")))
        return false;
    if (!fd_same_json(json_get(vitals, "gpu_vram_mb"), json_get(obj, "gpu_vram_mb")))
        return false;
    if (!fd_pcn_arch_matches(vitals, obj))
        return false;
    policy = json_get(obj, "route_policy_default");
    return policy && policy->type == JSON_STR &&
           strcmp(json_get_str(policy), "onion_only") == 0;
}

static bool fd_pcn_compute_holds(const struct zcl_command_reply *reply)
{
    struct zcl_command_reply vitals;
    char expect[192];
    bool ok = false;
    if (!reply)
        return false;
    zcl_command_reply_init(&vitals, "zcl.fleet_vitals_read.v1");
    if (fd_vitals_read(&vitals)) {
        fd_pcn_expect_detail(&vitals.data, expect, sizeof(expect));
        ok = fd_pcn_row_live(fd_check_row(reply, "pcn_compute"), expect) &&
             fd_pcn_fields_match(&vitals.data,
                                 json_get(&reply->data, "pcn_compute"));
    }
    zcl_command_reply_free(&vitals);
    return ok;
}

static bool fd_vitals_table_local(struct zcl_command_reply *reply)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "fleet.vitals.table", NULL);
    struct zcl_command_request request = {0};
    struct json_value input;
    const char *body = "{\"machines\":[{\"label\":\"local\",\"local\":true}]}";
    bool ok = spec && spec->handler &&
              json_read(&input, body, strlen(body));
    request.spec = spec;
    request.input = &input;
    if (ok)
        spec->handler(&request, reply);
    if (ok)
        json_free(&input);
    return ok && reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static void fd_compute_expect_detail(const struct json_value *row, char *out,
                                     size_t cap)
{
    const char *arch = json_get_str(json_get(row, "arch"));
    const char *vendor = json_get_str(json_get(row, "gpu_vendor"));
    bool available = json_get_bool(json_get(row, "gpu_available"));
    int64_t count = json_get_int(json_get(row, "gpu_count"));
    const struct json_value *vram = json_get(row, "gpu_vram_mb");
    if (!available || count == 0)
        (void)snprintf(out, cap, "arch=%s gpu=none", arch);
    else if (!vram || vram->type != JSON_INT || json_get_int(vram) < 0)
        (void)snprintf(out, cap, "arch=%s gpu=%lldx %s (VRAM unknown)", arch,
                       (long long)count, vendor);
    else
        (void)snprintf(out, cap, "arch=%s gpu=%lldx %s (%lld MB)", arch,
                       (long long)count, vendor, (long long)json_get_int(vram));
}

static bool fd_compute_fields_hold(const struct json_value *local,
                                   const struct zcl_command_reply *reply,
                                   const struct json_value *check)
{
    const struct json_value *info = json_get(check, "informational");
    const struct json_value *available = json_get(&reply->data,
                                                  "local_gpu_available");
    const struct json_value *count = json_get(&reply->data, "local_gpu_count");
    const struct json_value *next = json_get(check, "next");
    return info && info->type == JSON_BOOL && json_get_bool(info) &&
           available && available->type == JSON_BOOL &&
           json_get_bool(available) ==
               json_get_bool(json_get(local, "gpu_available")) &&
           count && count->type == JSON_INT && json_get_int(count) >= 0 &&
           fd_same_json(json_get(local, "gpu_count"), count) &&
           fd_same_json(json_get(local, "arch"),
                        json_get(&reply->data, "local_arch")) &&
           next && next->type == JSON_STR && json_get_str(next)[0] == '\0';
}

static bool fd_compute_vram_holds(const struct json_value *local,
                                  const struct zcl_command_reply *reply)
{
    const struct json_value *vram = json_get(local, "gpu_vram_mb");
    const struct json_value *out = json_get(&reply->data, "local_gpu_vram_mb");
    bool known = vram && vram->type == JSON_INT &&
                 json_get_bool(json_get(local, "gpu_available")) &&
                 json_get_int(json_get(local, "gpu_count")) > 0;
    if (!out)
        return false;
    if (known)
        return fd_same_json(vram, out) && json_get_int(out) >= 0;
    return out->type == JSON_NULL;
}

static bool fd_compute_holds(const struct zcl_command_reply *reply)
{
    struct zcl_command_reply vitals;
    const struct json_value *rows;
    const struct json_value *local;
    const struct json_value *check;
    char expect[192];
    bool ok = false;
    zcl_command_reply_init(&vitals, "zcl.fleet_vitals_table.v1");
    if (!fd_vitals_table_local(&vitals))
        goto done;
    rows = json_get(&vitals.data, "rows");
    if (!rows || rows->type != JSON_ARR || rows->num_children != 1)
        goto done;
    local = &rows->children[0];
    check = fd_check_row(reply, "compute");
    if (!check || !fd_compute_fields_hold(local, reply, check))
        goto done;
    fd_compute_expect_detail(local, expect, sizeof(expect));
    ok = strcmp(fd_cstr(check, "state"), "ok") == 0 &&
         strcmp(fd_cstr(check, "detail"), expect) == 0 &&
         fd_ascii_line(expect) && fd_compute_vram_holds(local, reply);
done:
    zcl_command_reply_free(&vitals);
    return ok;
}

static void fd_pcn_null_key(struct json_value *obj, const char *key)
{
    struct json_value null;
    json_init(&null);
    json_set_null(&null);
    (void)json_push_kv(obj, key, &null);
    json_free(&null);
}

static void fd_pcn_synth(struct json_value *obj, bool available, int64_t count,
                         const char *vendor, bool vram_null, int64_t vram)
{
    json_init(obj);
    json_set_object(obj);
    (void)json_push_kv_bool(obj, "gpu_available", available);
    (void)json_push_kv_int(obj, "gpu_count", count);
    (void)json_push_kv_str(obj, "gpu_vendor", vendor);
    if (vram_null)
        fd_pcn_null_key(obj, "gpu_vram_mb");
    else
        (void)json_push_kv_int(obj, "gpu_vram_mb", vram);
}

static bool fd_bool_is(const struct json_value *obj, const char *key, bool want)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_BOOL && json_get_bool(v) == want;
}

static bool fd_int_is(const struct json_value *obj, const char *key, int64_t want)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_INT && json_get_int(v) == want;
}

static bool fd_pcn_obj_is(const struct json_value *obj, bool available,
                          int64_t count, const char *vendor, bool vram_null,
                          int64_t vram)
{
    const struct json_value *got;
    if (!obj || obj->type != JSON_OBJ)
        return false;
    if (!fd_bool_is(obj, "gpu_available", available))
        return false;
    if (!fd_int_is(obj, "gpu_count", count))
        return false;
    if (strcmp(json_get_str(json_get(obj, "gpu_vendor")), vendor) != 0)
        return false;
    if (strcmp(json_get_str(json_get(obj, "route_policy_default")),
               "onion_only") != 0)
        return false;
    got = json_get(obj, "gpu_vram_mb");
    if (!got)
        return false;
    if (vram_null)
        return got->type == JSON_NULL;
    return got->type == JSON_INT && json_get_int(got) == vram;
}

struct fd_pcn_fix {
    bool passed;
    bool available;
    int64_t count;
    const char *vendor;
    bool vram_null;
    int64_t vram;
    bool out_available;
    int64_t out_count;
    const char *out_vendor;
    bool out_null;
    int64_t out_vram;
    const char *detail;
};

static bool fd_pcn_project(const struct fd_pcn_fix *fix, char *detail,
                           size_t cap, bool *shape)
{
    struct json_value data;
    struct json_value obj;
    bool read_ok;
    fd_pcn_synth(&data, fix->available, fix->count, fix->vendor, fix->vram_null,
                 fix->vram);
    read_ok = zcl_fleet_doctor_test_pcn(fix->passed, &data, detail, cap, &obj);
    *shape = fd_pcn_obj_is(&obj, fix->out_available, fix->out_count,
                           fix->out_vendor, fix->out_null, fix->out_vram);
    json_free(&data);
    json_free(&obj);
    return read_ok;
}

static int test_fd_pcn_format(void)
{
    int failures = 0;
    TEST("fleet doctor: pcn_compute names a failed read, no GPU, and unknown "
         "VRAM without inventing a number") {
        char got[160];
        bool shape = false;
        bool read_ok;
        static const struct fd_pcn_fix failed = {
            false, true, 4, "nvidia", false, 8192,
            false, 0, "none", true, 0,
            "gpu=unknown; route_policy_default=onion_only" };
        static const struct fd_pcn_fix none = {
            true, false, 0, "none", true, 0,
            false, 0, "none", true, 0,
            "gpu=none; route_policy_default=onion_only" };
        static const struct fd_pcn_fix count0 = {
            true, true, 0, "nvidia", false, 8192,
            true, 0, "nvidia", false, 8192,
            "gpu=none; route_policy_default=onion_only" };
        static const struct fd_pcn_fix null_vram = {
            true, true, 1, "nvidia", true, 0,
            true, 1, "nvidia", true, 0,
            "gpu=nvidia (1x, vram unknown); route_policy_default=onion_only" };
        static const struct fd_pcn_fix zero_vram = {
            true, true, 2, "amd", false, 0,
            true, 2, "amd", false, 0,
            "gpu=amd (2x, vram unknown); route_policy_default=onion_only" };
        static const struct fd_pcn_fix neg_vram = {
            true, true, 1, "intel", false, -1,
            true, 1, "intel", false, -1,
            "gpu=intel (1x, vram unknown); route_policy_default=onion_only" };
        static const struct fd_pcn_fix mib = {
            true, true, 2, "amd", false, 16384,
            true, 2, "amd", false, 16384,
            "gpu=amd (2x, 16384 MiB); route_policy_default=onion_only" };
        static const struct fd_pcn_fix *const cases[] = {
            &failed, &none, &count0, &null_vram, &zero_vram, &neg_vram, &mib };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            read_ok = fd_pcn_project(cases[i], got, sizeof(got), &shape);
            ASSERT(read_ok == cases[i]->passed);
            ASSERT(shape);
            ASSERT_STR_EQ(got, cases[i]->detail);
            ASSERT(fd_ascii_line(got));
        }
        PASS();
    }

    TEST("fleet doctor: pcn_compute emits only a valid canonical arch") {
        static const char *const arches[] = {
            "x86_64", "aarch64", NULL, "", "x86 64", "x86/64",
            "01234567890123456789012345678901"
        };
        char detail[160];
        for (size_t i = 0; i < sizeof(arches) / sizeof(arches[0]); i++) {
            struct json_value data;
            struct json_value obj;
            const struct json_value *arch;
            fd_pcn_synth(&data, false, 0, "none", true, 0);
            if (arches[i])
                ASSERT(json_push_kv_str(&data, "arch", arches[i]));
            ASSERT(zcl_fleet_doctor_test_pcn(true, &data, detail, sizeof(detail), &obj));
            arch = json_get(&obj, "arch");
            if (i < 2) {
                ASSERT(arch && arch->type == JSON_STR);
                ASSERT_STR_EQ(json_get_str(arch), arches[i]);
                ASSERT_EQ(obj.num_children, 6);
            } else {
                ASSERT(!arch);
                ASSERT_EQ(obj.num_children, 5);
            }
            json_free(&data);
            json_free(&obj);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_fd_empty_datadir(void)
{
    int failures = 0;
    static const char *const order[] = { "node", "identity", "membership",
        "roster_gate", "delegation", "transport", "pairing", "mail", "wiki",
        "pcn_compute", "compute" };
    TEST("fleet doctor: an empty datadir and no node is blocked at the node "
         "and names an existing command for every gap") {
        char dir[PATH_MAX];
        struct zcl_command_reply reply;
        const struct json_value *checks = NULL;
        fe_isolate("doctor-empty");
        ASSERT(fd_make_datadir("doctor-empty-dd", 0, 0, dir, sizeof(dir)));
        g_fd_node_up = false;
        node_rpc_client_set_test_hook(fd_rpc_hook);
        ASSERT(fd_run(dir, &reply));
        ASSERT_STR_EQ(fd_cstr(&reply.data, "schema"), "zcl.fleet_doctor.v1");
        ASSERT_STR_EQ(fd_cstr(&reply.data, "state"), "blocked");
        ASSERT_STR_EQ(fd_cstr(&reply.data, "next"), "z23 core status");
        checks = json_get(&reply.data, "checks");
        ASSERT(checks && checks->num_children == 11);
        for (size_t i = 0; i < 11; i++)
            ASSERT_STR_EQ(fd_cstr(&checks->children[i], "name"), order[i]);
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "node"), "state"),
                      "blocked");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "identity"), "state"),
                      "blocked");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "membership"), "state"),
                      "missing");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "membership"), "next"),
                      "z23 fleet invite --name=<box>");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "delegation"), "state"),
                      "blocked");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "transport"), "state"),
                      "blocked");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "pairing"), "state"),
                      "missing");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "mail"), "state"),
                      "unknown");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "mail"), "next"),
                      "z23-dev dev agent mail");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "wiki"), "state"),
                      "blocked");
        ASSERT(fd_pcn_compute_holds(&reply));
        bool compute_ok = fd_compute_holds(&reply);
        /* Every named command is a real catalog path (mail is z23-dev). */
        for (size_t i = 0; i < 11; i++) {
            const char *next = fd_cstr(&checks->children[i], "next");
            ASSERT(next[0] == '\0' || i == 7 || fd_next_resolves(next));
        }
        zcl_command_reply_free(&reply);
        ASSERT(compute_ok);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static char *fd_expired_delegation_rpc(const char *method, const char *params)
{
    if (!strcmp(method, "dumpstate"))
        return strdup("{\"state\":{\"transport\":{\"observed\":true},\"authenticated_dht\":{\"observed\":true,"
                      "\"enabled\":false,\"disabled_reason\":\"DELEGATION_expired\"}}}");
    return fd_rpc_hook(method, params);
}

static int test_fd_expired_delegation(void)
{
    int failures = 0;
    TEST("fleet doctor: an expired delegation calls for renewal") {
        char dir[PATH_MAX];
        struct zcl_command_reply reply;
        fe_isolate("doctor-expired-delegation");
        ASSERT(fd_make_datadir("doctor-expired-delegation", 0, 0, dir, sizeof(dir)));
        g_fd_node_up = true;
        node_rpc_client_set_test_hook(fd_expired_delegation_rpc);
        ASSERT(fd_run(dir, &reply));
        const struct json_value *row = fd_check_row(&reply, "delegation");
        ASSERT_STR_EQ(fd_cstr(row, "state"), "missing");
        ASSERT(strstr(fd_cstr(row, "detail"), "expired") != NULL);
        ASSERT_STR_EQ(fd_cstr(row, "next"), "z23 zcode network delegate");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_fd_shared_noise(void)
{
    int failures = 0;
    TEST("fleet doctor warns when an expired pairing holds the same Noise "
         "peer as an active pairing across master identities") {
        fe_isolate("doctor-shared-noise");
        g_fd_node_up = true;
        node_rpc_client_set_test_hook(fd_rpc_hook);
        const enum fd_pair_case cases[] = {FD_DISTINCT_EXPIRED, FD_SHARED,
                                           FD_SHARED_EXPIRED, FD_SHARED_REVOKED};
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
            char dir[PATH_MAX];
            struct zcl_command_reply reply;
            ASSERT(fd_pair_fixture("doctor-pair-store", 2, 0, dir, sizeof dir, cases[i]));
            ASSERT(fd_run(dir, &reply));
            const struct json_value *row = fd_check_row(&reply, "pairing");
            ASSERT_STR_EQ(fd_cstr(row, "state"), "ok");
            if (cases[i] == FD_SHARED_EXPIRED || cases[i] == FD_SHARED_REVOKED)
                ASSERT(strstr(fd_cstr(row, "warning"), "roster") != NULL);
            else
                ASSERT(json_get(row, "warning") == NULL);
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_fd_transport_and_warning(void)
{
    int failures = 0;
    TEST("fleet doctor: hybrid peers are counted from the peer list, and a "
         "pairing under 24h warns while a distant one does not") {
        char soon[PATH_MAX], far[PATH_MAX];
        struct zcl_command_reply reply;
        const struct json_value *row = NULL;
        uint8_t op_seed[32], op_pub[32];
        const char *why = NULL;
        int64_t now = (int64_t)time(NULL);
        fe_isolate("doctor-up");
        fe_key(0xc1, op_seed, op_pub);
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        ASSERT(fd_make_datadir("doctor-soon", 1, now + 3600, soon,
                               sizeof(soon)));
        ASSERT(fd_make_datadir("doctor-far", 1, now + 10 * 86400, far,
                               sizeof(far)));
        g_fd_node_up = true;
        node_rpc_client_set_test_hook(fd_rpc_hook);
        ASSERT(fd_run(soon, &reply));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "connected_peers")), 5);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "hybrid_peers")), 2);
        ASSERT(json_get(&reply.data, "board_push") == NULL);
        ASSERT_STR_EQ(fd_cstr(&reply.data, "noise_fingerprint_sha3"), FD_FP);
        row = fd_check_row(&reply, "transport");
        ASSERT_STR_EQ(fd_cstr(row, "state"), "ok");
        ASSERT(strstr(fd_cstr(row, "detail"), "2 of 5") != NULL);
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "node"), "state"), "ok");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "identity"), "state"),
                      "ok");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "membership"), "state"),
                      "ok");
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "pairing"), "state"), "ok");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "wiki_pages")), 3);
        row = fd_check_row(&reply, "delegation");
        ASSERT_STR_EQ(fd_cstr(row, "state"), "ok");
        ASSERT(json_get(row, "warning") != NULL);
        ASSERT(strstr(fd_cstr(row, "warning"), "expires in") != NULL);
        /* Every product check is ok and mail is unknown but informational:
         * the node is ok overall and has nothing left to run. */
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "mail"), "state"), "unknown");
        ASSERT_STR_EQ(fd_cstr(&reply.data, "state"), "ok");
        ASSERT_STR_EQ(fd_cstr(&reply.data, "next"), "");
        ASSERT(json_get_bool(json_get(fd_check_row(&reply, "mail"),
                                      "informational")));
        ASSERT(fd_pcn_compute_holds(&reply));
        bool compute_ok = fd_compute_holds(&reply);
        zcl_command_reply_free(&reply);
        ASSERT(compute_ok);

        g_fd_carriage = "{\"ok\":true,\"carriage\":{\"totals\":{},\"wake\":{\"no_target\":3},"
                        "\"push_out\":{\"queued\":9,\"opened\":2,\"receipt\":{\"committed\":0}}}}";
        ASSERT(fd_run(far, &reply));
        g_fd_carriage = NULL;
        const struct json_value *push = json_get(&reply.data, "board_push");
        ASSERT(push && push->type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(push, "queued")), 9);
        ASSERT_EQ(json_get_int(json_get(push, "opened")), 2);
        ASSERT(json_get(push, "committed_receipts") && json_get(push, "committed_receipts")->type == JSON_INT);
        ASSERT_EQ(json_get_int(json_get(push, "committed_receipts")), 0);
        ASSERT(strstr(fd_cstr(fd_check_row(&reply, "board_carriage"), "warning"),
                      "3 board wake rounds found no eligible roster session") != NULL);
        ASSERT_STR_EQ(fd_cstr(&reply.data, "state"), "ok");
        ASSERT(json_get(fd_check_row(&reply, "delegation"), "warning") == NULL);
        zcl_command_reply_free(&reply);
        g_fd_carriage = "{\"ok\":true,\"carriage\":{\"push_out\":{\"opened\":-1,\"queued\":\"9\"}}}";
        ASSERT(fd_run(far, &reply));
        g_fd_carriage = NULL;
        push = json_get(&reply.data, "board_push");
        ASSERT(push && push->type == JSON_OBJ);
        ASSERT(json_get(push, "queued") && json_get(push, "queued")->type == JSON_NULL);
        ASSERT(json_get(push, "opened") && json_get(push, "opened")->type == JSON_NULL);
        ASSERT(json_get(push, "committed_receipts") && json_get(push, "committed_receipts")->type == JSON_NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_fd_bounded(void)
{
    int failures = 0;
    TEST("fleet doctor: more than 64 machines or pairings never grow the "
         "answer past 64 rows") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char name[8];
        char full[PATH_MAX], over[PATH_MAX];
        struct zcl_command_reply reply;
        uint8_t op_seed[32], op_pub[32];
        const char *why = NULL;
        int64_t now = (int64_t)time(NULL);
        fe_isolate("doctor-bound");
        fe_key(0xd1, op_seed, op_pub);
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        for (unsigned i = 0; i < 70u; i++) {
            ASSERT(snprintf(name, sizeof(name), "m%02u", i) > 0);
            ASSERT(fe_row(name, 0xd1, (uint8_t)(0x10u + i),
                          (uint16_t)(FLEET_ENROL_PORT_FIRST + i), "", row,
                          sizeof(row)));
            ASSERT(fleet_roster_append(row, &why));
        }
        ASSERT(fd_make_datadir("doctor-64", 64, now + 10 * 86400, full,
                               sizeof(full)));
        ASSERT(fd_make_datadir("doctor-65", 65, now + 10 * 86400, over,
                               sizeof(over)));
        g_fd_node_up = false;
        node_rpc_client_set_test_hook(fd_rpc_hook);
        ASSERT(fd_run(full, &reply));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "machines_total")), 70);
        ASSERT(json_get_bool(json_get(&reply.data, "machines_truncated")));
        ASSERT_EQ(json_get(&reply.data, "machines")->num_children, 64u);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "pairings_total")), 64);
        ASSERT_EQ(json_get(&reply.data, "pairings")->num_children, 64u);
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "pairing"), "state"), "ok");
        zcl_command_reply_free(&reply);

        ASSERT(fd_run(over, &reply));
        ASSERT_STR_EQ(fd_cstr(fd_check_row(&reply, "pairing"), "state"),
                      "unknown");
        ASSERT_EQ(json_get(&reply.data, "pairings")->num_children, 0u);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_fd_no_secret_material(void)
{
    int failures = 0;
    TEST("fleet doctor: neither the box's fleet seed nor a private field in "
         "the node's capsule reaches the answer") {
        static char text[131072];
        char dir[PATH_MAX];
        char seed_hex[65];
        uint8_t seed[FLEET_ENROL_SEED_BYTES], pub[FLEET_ENROL_PUBKEY_BYTES];
        struct zcl_command_reply reply;
        const char *why = NULL;
        bool present = false;
        fe_isolate("doctor-secret");
        ASSERT(fleet_enrol_key_load(seed, pub, true, &present, &why));
        zcl_hex_encode(seed, sizeof(seed), seed_hex);
        ASSERT(fd_make_datadir("doctor-secret-dd", 1, (int64_t)time(NULL) + 864000, dir,
                               sizeof(dir)));
        g_fd_node_up = true;
        node_rpc_client_set_test_hook(fd_rpc_hook);
        ASSERT(fd_run(dir, &reply));
        ASSERT(json_write(&reply.data, text, sizeof(text)) > 0);
        ASSERT(strstr(text, FD_FP) != NULL);
        ASSERT(strstr(text, seed_hex) == NULL);
        ASSERT(strstr(text, FD_DECOY) == NULL);
        ASSERT(strstr(text, "private") == NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}


static char fd_observed_dir[512];
static int fd_observed_port;

static char *fd_target_hook(const char *method, const char *params)
{
    if (strcmp(method, "getpeerinfo") == 0) {
        (void)snprintf(fd_observed_dir, sizeof fd_observed_dir, "%s",
                       node_rpc_client_datadir());
        fd_observed_port = node_rpc_client_port();
    }
    return fd_rpc_hook(method, params);
}

static int test_fd_default_target(void)
{
    int failures = 0;
    char saved[512], release[512], lane[512];
    int port = zcl_native_command_rpc_port();
    (void)snprintf(saved, sizeof saved, "%s", zcl_native_command_datadir());
    TEST("fleet doctor probes the release node by default and restores the caller") {
        struct zcl_command_reply reply;
        fe_isolate("doctor-target");
        ASSERT(zcl_cli_release_default_datadir(release, sizeof release, g_fe_home));
        ASSERT(zcl_cli_lane_default_datadir(lane, sizeof lane, g_fe_home));
        char fixture[PATH_MAX];
        ASSERT(fd_make_datadir("doctor-release", 1, (int64_t)time(NULL) + 3600,
                               fixture, sizeof fixture));
        ASSERT(mkdir(g_fe_home, 0700) == 0);
        ASSERT(rename(fixture, release) == 0);
        g_fd_node_up = true;
        node_rpc_client_set_test_hook(fd_target_hook);
        const char *dirs[] = {"", lane, lane};
        const int ports[] = {0, ZCL_CLI_DEFAULT_RPC_PORT, 23456};
        for (size_t i = 0; i < 3; ++i) {
            zcl_native_bridge_bind_rpc(dirs[i], ports[i]);
            fd_observed_dir[0] = 0;
            fd_observed_port = 0;
            ASSERT(fd_run(NULL, &reply));
            ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
            if (i < 2)
                ASSERT(fd_int_is(&reply.data, "pairings_total", 1));
            zcl_command_reply_free(&reply);
            ASSERT_STR_EQ(fd_observed_dir, i == 2 ? lane : release);
            ASSERT_EQ(fd_observed_port, i == 2 ? 23456 : ZCL_CLI_RELEASE_RPC_PORT);
            ASSERT_STR_EQ(zcl_native_command_datadir(), dirs[i]);
            ASSERT_EQ(zcl_native_command_rpc_port(), ports[i]);
        }
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    zcl_native_bridge_bind_rpc(saved, port);
    return failures;
}

static int test_fd_unreadable_store(void)
{
    int failures = 0;
    TEST("fleet doctor: a pairing store that is not a database is refused "
         "by name, not reported as missing") {
        char dir[PATH_MAX], path[PATH_MAX + 16];
        struct zcl_command_reply reply;
        FILE *fp = NULL;
        fe_isolate("doctor-junk");
        ASSERT(fd_make_datadir("doctor-junk-dd", 0, 0, dir, sizeof(dir)));
        ASSERT(snprintf(path, sizeof(path), "%s/node.db", dir) > 0);
        fp = fopen(path, "w");
        ASSERT(fp != NULL);
        ASSERT(fputs("this is not a sqlite database at all, just text", fp) >= 0);
        ASSERT(fclose(fp) == 0);
        g_fd_node_up = false;
        node_rpc_client_set_test_hook(fd_rpc_hook);
        ASSERT(fd_run(dir, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_DOCTOR_PAIRING_UNREADABLE");
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* ── the fleet root as a ZID anchor (ZRC 0012 step 1) ───────────────────── */

/* A refusal that never came back is a NULL token: print it as text so the
 * assertion fails cleanly instead of crashing in strcmp. */
static const char *fe_s(const char *token)
{
    return token ? token : "(none)";
}

static const char *fe_refusal(enum fleet_anchor_state state, bool require)
{
    struct fleet_anchor_fact fact = { .state = state };
    return fe_s(fleet_root_anchor_refusal(&fact, require));
}

static struct fleet_anchor_fact fe_fact(enum fleet_anchor_state state)
{
    struct fleet_anchor_fact fact = {0};
    fact.state = state;
    return fact;
}

static int test_fe_anchor_verdicts(void)
{
    int failures = 0;
    TEST("fleet enrol: a required fleet root passes only as an ACTIVE ZID "
         "anchor; an optional one never refuses; a forged seal is refused "
         "whatever the chain says") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char forged[FLEET_ENROL_MACHINE_TEXT_MAX];
        char foreign[FLEET_ENROL_MACHINE_TEXT_MAX];
        uint8_t op_seed[32], op_pub[32];
        struct fleet_machine machine;
        struct fleet_anchor_fact active = fe_fact(FLEET_ANCHOR_ACTIVE);
        const char *why = NULL;
        fe_isolate("anchor-verdicts");
        fe_key(0xa1, op_seed, op_pub);
        ASSERT(fe_row("studio", 0xa1, 0xa2, FLEET_ENROL_PORT_FIRST, "", row,
                      sizeof(row)));

        /* The closed verdict table, required. */
        ASSERT(fleet_root_anchor_refusal(&active, true) == NULL);
        ASSERT_STR_EQ(fe_refusal(FLEET_ANCHOR_NOT_ANCHORED, true),
                      FLEET_ENROL_WHY_ROOT_NOT_ANCHORED);
        ASSERT_STR_EQ(fe_refusal(FLEET_ANCHOR_ROTATED, true),
                      FLEET_ENROL_WHY_ROOT_ROTATED);
        ASSERT_STR_EQ(fe_refusal(FLEET_ANCHOR_REVOKED, true),
                      FLEET_ENROL_WHY_ROOT_REVOKED);
        /* Nobody looked, or could not look: fail closed, never "fine". */
        ASSERT_STR_EQ(fe_refusal(FLEET_ANCHOR_UNCHECKED, true),
                      FLEET_ENROL_WHY_ROOT_UNVERIFIABLE);
        ASSERT_STR_EQ(fe_refusal(FLEET_ANCHOR_UNREADABLE, true),
                      FLEET_ENROL_WHY_ROOT_UNVERIFIABLE);
        ASSERT_STR_EQ(fe_s(fleet_root_anchor_refusal(NULL, true)),
                      FLEET_ENROL_WHY_ROOT_UNVERIFIABLE);
        /* Optional: every state is acceptable and only REPORTED. */
        for (int s = FLEET_ANCHOR_UNCHECKED; s <= FLEET_ANCHOR_REVOKED; s++) {
            struct fleet_anchor_fact fact = fe_fact((enum fleet_anchor_state)s);
            ASSERT(fleet_root_anchor_refusal(&fact, false) == NULL);
        }
        ASSERT_STR_EQ(fleet_anchor_state_name(FLEET_ANCHOR_NOT_ANCHORED),
                      "not_anchored");

        /* The genuine line under an active anchor verifies. */
        ASSERT(fleet_root_line_verify(row, op_pub, &active, true, &machine,
                                      &why));
        ASSERT_STR_EQ(machine.receipt.invite.name, "studio");

        /* Forged member: one byte changed, and a line another operator
         * sealed. The chain says ACTIVE for the root and it does not help. */
        ASSERT(fe_tamper(row, fe_wire_len(row) / 2, forged, sizeof(forged)));
        ASSERT(!fleet_root_line_verify(forged, op_pub, &active, true,
                                       &machine, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_SIGNATURE);
        ASSERT(fe_row("studio", 0xb1, 0xa2, FLEET_ENROL_PORT_FIRST, "",
                      foreign, sizeof(foreign)));
        ASSERT(!fleet_root_line_verify(foreign, op_pub, &active, true,
                                       &machine, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_SIGNATURE);
        ASSERT(!fleet_root_line_verify(forged, op_pub, &active, false,
                                       &machine, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_SIGNATURE);

        /* Genuine seal, anchor not active: refused by the anchor's name when
         * required, accepted (and reportable) when not. */
        struct fleet_anchor_fact none = fe_fact(FLEET_ANCHOR_NOT_ANCHORED);
        struct fleet_anchor_fact revoked = fe_fact(FLEET_ANCHOR_REVOKED);
        ASSERT(!fleet_root_line_verify(row, op_pub, &none, true, &machine,
                                       &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_NOT_ANCHORED);
        ASSERT_STR_EQ(machine.receipt.invite.name, "studio"); /* named */
        ASSERT(!fleet_root_line_verify(row, op_pub, &revoked, true, &machine,
                                       &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_REVOKED);
        ASSERT(fleet_root_line_verify(row, op_pub, &none, false, &machine,
                                      &why));
        ASSERT(why == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* A fixture datadir holding a real node.db; `tag` names it. */
static bool fe_datadir(char *dir, size_t cap, const char *tag)
{
    char path[PATH_MAX + 16];
    struct node_db ndb;
    test_make_tmpdir(dir, cap, "fleet_enrol", tag);
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    if (!node_db_open(&ndb, path))
        return false;
    node_db_close(&ndb);
    return true;
}

/* One zid_identities row for `key`, through the model's own save. */
static bool fe_anchor_row(const char *dir, const uint8_t key[32],
                          const char *status, const uint8_t *successor)
{
    char path[PATH_MAX + 16];
    struct node_db ndb;
    struct zid_identity row = {0};
    bool ok = false;
    memcpy(row.master_pubkey, key, 32);
    memset(row.anchor_txid, 0x5a, sizeof(row.anchor_txid));
    row.anchor_height = 1000;
    row.updated_height = 1000;
    (void)snprintf(row.status, sizeof(row.status), "%s", status);
    (void)snprintf(row.source, sizeof(row.source), "%s",
                   ZID_IDENTITY_SOURCE_ZID_OVERLAY);
    if (successor) {
        memcpy(row.successor_pubkey, successor, 32);
        row.has_successor = true;
    }
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    if (!node_db_open(&ndb, path))
        return false;
    ok = db_zid_identity_save(&ndb, &row);
    node_db_close(&ndb);
    return ok;
}

/* The shipped leaf, by path: the catalog validator, then the handler. */
static bool fe_leaf_call(const char *path, const char *schema,
                         const char *body, struct zcl_command_reply *reply)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), path, NULL);
    struct zcl_command_request request = {0};
    struct json_value input;
    char why[128];
    zcl_command_reply_init(reply, schema);
    json_init(&input);
    why[0] = '\0';
    if (!spec || !spec->handler ||
        !json_read(&input, body, strlen(body)) ||
        !zcl_command_registry_input_validate(spec, &input, why,
                                             sizeof(why))) {
        json_free(&input);
        zcl_command_reply_free(reply);
        return false;
    }
    request.spec = spec;
    request.input = &input;
    spec->handler(&request, reply);
    json_free(&input);
    return true;
}

static const char *fe_test_qr(const struct json_value *data, const char *prefix,
                             const char *key)
{
    const char *payload = json_get_str(json_get(data, "qr_payload"));
    const char *record = json_get_str(json_get(data, key));
    const char *ascii = json_get_str(json_get(data, "qr_ascii"));
    const struct json_value *modules = json_get(data, "qr_modules");
    size_t prefix_len = strlen(prefix);
    if (!payload || !record || !ascii || !strchr(ascii, '\n') ||
        !modules || modules->type != JSON_INT ||
        json_get_int(modules) < 21 || json_get_int(modules) > 177 ||
        strncmp(payload, prefix, prefix_len) ||
        strcmp(payload + prefix_len, record))
        return NULL;
    return payload;
}

static bool fe_test_qr_admit(const char *uri, struct zcl_command_reply *reply)
{
    char body[FLEET_ENROL_MACHINE_TEXT_MAX + 128];
    (void)snprintf(body, sizeof(body),
                   "{\"receipt\":\"%s\",\"bridge\":\"no\"}", uri);
    return fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body, reply);
}

static bool fe_test_qr_wire(const char *path, struct zcl_command_reply *reply)
{
    char wire[ZCL_COMMAND_LARGE_LIST_BUDGET + 1u];
    const struct zcl_command_registry *registry = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(registry, path, NULL);
    const struct zcl_command_budget_fixture fixture = {0};
    return spec && zcl_command_registry_test_reply_wire_fixture(
        registry, spec, reply, &fixture, wire, sizeof(wire)) > 0;
}

static int test_fe_qr_pairing(void)
{
    int failures = 0;
    TEST("fleet enrol: scanned invite and receipt require explicit manager admission") {
        struct zcl_command_reply invite, join, admit;
        char body[FLEET_ENROL_MACHINE_TEXT_MAX + 128];
        char manager_state[PATH_MAX], manager_home[PATH_MAX];
        fe_isolate("qr-manager");
        memcpy(manager_state, g_fe_state, sizeof(manager_state));
        memcpy(manager_home, g_fe_home, sizeof(manager_home));
        ASSERT(fe_leaf_call("fleet.invite", "zcl.fleet.invite.v1",
                           "{\"name\":\"studio\",\"qr\":true}", &invite));
        ASSERT(invite.status == ZCL_COMMAND_STATUS_PASSED);
        const char *uri = fe_test_qr(&invite.data, "z23://fleet/join?token=", "token");
        ASSERT(uri);
        ASSERT(invite.data.num_children == 11u);
        ASSERT(json_get(&invite.data, "operator_anchor"));
        ASSERT(json_get(&invite.data, "expires_at"));
        ASSERT(json_get(&invite.data, "operator_pubkey"));
        ASSERT(json_get(&invite.data, "paste_to"));
        (void)snprintf(body, sizeof(body), "z23 fleet join %s",
                       json_get_str(json_get(&invite.data, "token")));
        ASSERT_STR_EQ(json_get_str(json_get(&invite.data, "join_command")), body);
        ASSERT(fe_test_qr_wire("fleet.invite", &invite));
        fe_isolate("qr-device");
        (void)snprintf(body, sizeof(body), "{\"token\":\"%s\",\"qr\":true}", uri);
        ASSERT(fe_leaf_call("fleet.join", "zcl.fleet.join.v1", body, &join));
        ASSERT(join.status == ZCL_COMMAND_STATUS_PASSED);
        const char *receipt = fe_test_qr(&join.data, "z23://fleet/admit?receipt=", "receipt");
        ASSERT(receipt);
        ASSERT(fe_test_qr_wire("fleet.join", &join));
        ASSERT(fe_test_qr_admit(receipt, &admit));
        ASSERT(admit.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(admit.error.code, "FLEET_INVITE_NOT_OURS");
        zcl_command_reply_free(&admit);
        ASSERT(setenv("XDG_STATE_HOME", manager_state, 1) == 0);
        ASSERT(setenv("HOME", manager_home, 1) == 0);
        ASSERT(fe_test_qr_admit(receipt, &admit));
        ASSERT(admit.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&admit.data, "name")), "studio");
        ASSERT(json_get(&admit.data, "machine_line"));
        zcl_command_reply_free(&admit);
        zcl_command_reply_free(&join);
        zcl_command_reply_free(&invite);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_qr_bad_invite(void)
{
    int failures = 0;
    TEST("fleet enrol: malformed scanned invites are refused") {
        const char *const formats[] = {
            "z23://fleet/join?token=%s&extra=1",
            "z23://fleet/join?token=%s#fragment",
            "z23://fleet/join?token=%.0s",
            "z23://fleet/admit?receipt=%s",
        };
        struct zcl_command_reply invite;
        fe_isolate("qr-invalid-manager");
        ASSERT(fe_leaf_call("fleet.invite", "zcl.fleet.invite.v1",
                           "{\"name\":\"studio\"}", &invite));
        ASSERT(invite.status == ZCL_COMMAND_STATUS_PASSED);
        const char *token = json_get_str(json_get(&invite.data, "token"));
        ASSERT(token);
        fe_isolate("qr-invalid-device");
        for (size_t i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
            struct zcl_command_reply join;
            char body[512], uri[384];
            (void)snprintf(uri, sizeof(uri), formats[i], token);
            (void)snprintf(body, sizeof(body), "{\"token\":\"%s\"}", uri);
            ASSERT(fe_leaf_call("fleet.join", "zcl.fleet.join.v1", body, &join));
            ASSERT(join.status == ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(join.error.code, "FLEET_INVITE_INVALID");
            zcl_command_reply_free(&join);
        }
        zcl_command_reply_free(&invite);
        PASS();
    } _test_next:;
    return failures;
}

static bool fe_test_no_qr(const struct json_value *data, size_t fields)
{
    return data->num_children == fields && !json_get(data, "qr_payload") &&
           !json_get(data, "qr_modules") && !json_get(data, "qr_ascii");
}

static int test_fe_qr_default(void)
{
    int failures = 0;
    TEST("fleet enrol: default and false QR preserve raw invite and receipt") {
        const char *const inputs[] = {
            "{\"name\":\"studio\"}", "{\"name\":\"studio\",\"qr\":false}",
        };
        struct zcl_command_reply invite, join;
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[FLEET_ENROL_MACHINE_TEXT_MAX + 128];
        fe_isolate("qr-default-manager");
        for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
            ASSERT(fe_leaf_call("fleet.invite", "zcl.fleet.invite.v1", inputs[i], &invite));
            ASSERT(invite.status == ZCL_COMMAND_STATUS_PASSED && fe_test_no_qr(&invite.data, 8u));
            const char *raw = json_get_str(json_get(&invite.data, "token"));
            ASSERT(raw);
            (void)snprintf(token, sizeof(token), "%s", raw);
            zcl_command_reply_free(&invite);
        }
        fe_isolate("qr-default-device");
        for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
            (void)snprintf(body, sizeof(body), "{\"token\":\"%s\"%s}", token,
                           i ? ",\"qr\":false" : "");
            ASSERT(fe_leaf_call("fleet.join", "zcl.fleet.join.v1", body, &join));
            ASSERT(join.status == ZCL_COMMAND_STATUS_PASSED && fe_test_no_qr(&join.data, 12u));
            ASSERT(json_get(&join.data, "receipt"));
            zcl_command_reply_free(&join);
        }
        PASS();
    } _test_next:;
    return failures;
}

static const char *fe_anchor_state(const struct zcl_command_reply *reply)
{
    return json_get_str(json_get(json_get(&reply->data, "operator_anchor"),
                                 "state"));
}

/* This box's own fleet key, created under the isolated state root. It is the
 * operator on a manager, and the very pubkey `fleet invite` would print. */
static bool fe_manager_key(uint8_t seed[32], uint8_t pub[32])
{
    bool present = false;
    const char *why = NULL;
    return fleet_enrol_key_load(seed, pub, true, &present, &why) && present;
}

/* A receipt `box_byte`'s box signs against an invite the key (seed, pub)
 * minted at `now`: the join half of the ceremony. */
/* When set, the next receipts name this board signing key. */

static bool fe_receipt_for(const char *name, uint8_t box_byte,
                           const uint8_t seed[32], const uint8_t pub[32],
                           int64_t now, char *receipt, size_t cap)
{
    uint8_t box_seed[32], box_pub[32];
    uint8_t iw[FLEET_ENROL_INVITE_WIRE_MAX];
    char token[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_box_facts facts = fe_facts();
    size_t il = 0;
    const char *why = NULL;
    fe_key(box_byte, box_seed, box_pub);
    return fleet_invite_mint(name, FE_TTL, "", seed, pub, now, token,
                             sizeof(token), &invite, &why) &&
           fleet_invite_parse(token, &invite, iw, sizeof(iw), &il, &why) &&
           fleet_receipt_mint(iw, il, FE_ONION, &facts, "", box_seed, box_pub,
                              g_fe_signer, receipt, cap, &why);
}

/* One sealed roster line for the manager (seed, pub). */
static bool fe_manager_row(const char *name, uint8_t box_byte,
                           const uint8_t seed[32], const uint8_t pub[32],
                           uint16_t port, char *row, size_t cap)
{
    uint8_t rw[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_receipt parsed;
    size_t rl = 0;
    const char *why = NULL;
    return fe_receipt_for(name, box_byte, seed, pub, FE_NOW, receipt,
                          sizeof(receipt)) &&
           fleet_receipt_parse(receipt, &parsed, rw, sizeof(rw), &rl, &why) &&
           fleet_machine_mint(rw, rl, FE_NOW, port, seed, pub, row, cap,
                              &why);
}

/* Import `name` (a fresh box) through the shipped leaf, with no requirement,
 * against the datadir `dd`; the reply is left for the caller. */
static bool fe_import_plain(const char *name, uint8_t box_byte,
                            const uint8_t seed[32], const uint8_t pub[32],
                            const char *dd, struct zcl_command_reply *reply)
{
    char row[FLEET_ENROL_MACHINE_TEXT_MAX];
    char body[PATH_MAX + FLEET_ENROL_MACHINE_TEXT_MAX + 64];
    if (!fe_manager_row(name, box_byte, seed, pub,
                        (uint16_t)(FLEET_ENROL_PORT_FIRST + (box_byte & 0x0f)), row,
                        sizeof(row)))
        return false;
    (void)snprintf(body, sizeof(body), "{\"line\":\"%s\",\"datadir\":\"%s\"}",
                   row, dd);
    return fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body, reply);
}

static int test_fe_anchor_reported_not_enforced(void)
{
    int failures = 0;
    TEST("fleet enrol: an enrolment made before the operator anchored its key "
         "still lists and imports, and its anchor state is reported, not "
         "rejected") {
        char dd_none[PATH_MAX], dd_wrong[PATH_MAX], dd_dead[PATH_MAX];
        char empty[PATH_MAX], row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[PATH_MAX + 64];
        uint8_t seed[32], pub[32], s1[32], stranger[32];
        struct zcl_command_reply reply;
        struct fleet_roster_scan scan = {0};
        const struct json_value *rows = NULL;
        const char *why = NULL;
        fe_isolate("anchor-reported");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x56, s1, stranger);
        ASSERT(fe_manager_row("studio", 0x57, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row, sizeof(row)));
        ASSERT(fleet_roster_append(row, &why));

        /* The read leaf with nobody looking: the unanchored fleet lists and
         * the state is "unchecked", not a refusal. */
        ASSERT(fe_leaf_call("fleet.machines", "zcl.fleet.machines.v1", "{}",
                            &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "unchecked");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "total")), 1);
        rows = json_get(&reply.data, "machines");
        ASSERT(rows != NULL && json_at(rows, 0) != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(json_at(rows, 0),
                                                     "verified"), "name")),
                      "studio");
        zcl_command_reply_free(&reply);

        /* A datadir whose chain has no row for the operator: the line is
         * still imported and the state is NOT_ANCHORED. */
        ASSERT(fe_datadir(dd_none, sizeof(dd_none), "anchor-none"));
        ASSERT(fe_import_plain("annex", 0x58, seed, pub, dd_none, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "not_anchored");
        zcl_command_reply_free(&reply);

        /* The WRONG anchor: a row exists, but for some other key. */
        ASSERT(fe_datadir(dd_wrong, sizeof(dd_wrong), "anchor-wrong"));
        ASSERT(fe_anchor_row(dd_wrong, stranger, "active", NULL));
        ASSERT(fe_import_plain("depot", 0x59, seed, pub, dd_wrong, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "not_anchored");
        zcl_command_reply_free(&reply);

        /* Revoked: still imported, and the reply says it is revoked. */
        ASSERT(fe_datadir(dd_dead, sizeof(dd_dead), "anchor-dead"));
        ASSERT(fe_anchor_row(dd_dead, pub, "revoked", NULL));
        ASSERT(fe_import_plain("yard", 0x5a, seed, pub, dd_dead, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "revoked");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&reply.data,
                                                     "operator_anchor"),
                                            "would_refuse_as")),
                      FLEET_ENROL_WHY_ROOT_REVOKED);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 4u);

        /* A datadir with no node.db reads UNCHECKED and the read-only open
         * does not create one. */
        test_make_tmpdir(empty, sizeof(empty), "fleet_enrol", "anchor-empty");
        ASSERT(fe_import_plain("quay", 0x5b, seed, pub, empty, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "unchecked");
        zcl_command_reply_free(&reply);
        (void)snprintf(body, sizeof(body), "%s/node.db", empty);
        ASSERT(access(body, F_OK) != 0);
        PASS();
    } _test_next:;
    return failures;
}

/* One admit call: a fresh receipt for `name`, against datadir `dd`, with
 * `require` as the raw string (NULL leaves the key off). */
static bool fe_admit_with(const char *name, uint8_t box_byte,
                          const uint8_t seed[32], const uint8_t pub[32],
                          const char *dd, const char *require,
                          struct zcl_command_reply *reply)
{
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    char body[PATH_MAX + FLEET_ENROL_MACHINE_TEXT_MAX + 160];
    int n;
    if (!fe_receipt_for(name, box_byte, seed, pub, (int64_t)time(NULL),
                        receipt, sizeof(receipt)))
        return false;
    n = snprintf(body, sizeof(body),
                 "{\"receipt\":\"%s\",\"bridge\":\"no\",\"datadir\":\"%s\"",
                 receipt, dd);
    if (require)
        n += snprintf(body + n, sizeof(body) - (size_t)n,
                      ",\"require_anchor\":\"%s\"", require);
    (void)snprintf(body + n, sizeof(body) - (size_t)n, "}");
    return fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body, reply);
}

struct fe_line_match { const char *line; bool found; };
static void fe_match_line(const char *line, void *user)
{
    struct fe_line_match *match = user;
    if (!strcmp(line, match->line)) match->found = true;
}

static int test_fe_admitted_machine_line(void)
{
    int failures = 0;
    TEST("fleet admit returns the exact signed machine row") {
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32];
        char dd[PATH_MAX];
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        const char *why = NULL;
        fe_isolate("admitted-machine-line");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_datadir(dd, sizeof(dd), "admitted-machine-line-dd"));
        ASSERT(fe_admit_with("studio", 0x72, seed, pub, dd, "yes", &reply));
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get(&reply.data, "machine_line") == NULL);
        zcl_command_reply_free(&reply);
        ASSERT(fe_admit_with("studio", 0x72, seed, pub, dd, NULL, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const char *line = json_get_str(json_get(&reply.data, "machine_line"));
        ASSERT(line && line[0]);
        ASSERT(fleet_machine_parse(line, pub, &machine, &why));
        fe_key(0x72, box_seed, box_pub);
        ASSERT_STR_EQ(machine.receipt.invite.name, "studio");
        ASSERT_STR_EQ(machine.receipt.onion, FE_ONION);
        ASSERT(memcmp(machine.receipt.box_pubkey, box_pub, sizeof(box_pub)) == 0);
        ASSERT_EQ(machine.relay_port, json_get_int(json_get(&reply.data, "relay_port")));
        struct fe_line_match match = {.line = line};
        ASSERT(fleet_roster_each_line(fe_match_line, &match, &why));
        ASSERT(match.found);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_admit_append_refusal(void)
{
    int failures = 0;
    TEST("fleet admit append refusal returns no machine code and leaves invite usable") {
        uint8_t seed[32], pub[32];
        int64_t issued_at = (int64_t)time(NULL);
        char path[FLEET_ENROL_PATH_MAX], receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[FLEET_ENROL_MACHINE_TEXT_MAX + 64];
        struct fleet_receipt parsed;
        struct zcl_command_reply reply;
        const char *why = NULL;
        bool spent = false;
        fe_isolate("admit-append-refusal");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_receipt_for("studio", 0x72, seed, pub, issued_at,
                              receipt, sizeof(receipt)));
        ASSERT(fleet_receipt_parse(receipt, &parsed, NULL, 0, NULL, &why));
        ASSERT(fleet_enrol_state_path("machines.roster", path, sizeof(path)));
        FILE *file = fopen(path, "w");
        ASSERT(file != NULL && fclose(file) == 0 && chmod(path, 0400) == 0);
        (void)snprintf(body, sizeof(body), "{\"receipt\":\"%s\",\"bridge\":\"no\"}", receipt);
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body, &reply));
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(reply.error.code, "FLEET_ROSTER_UNWRITABLE");
        ASSERT(json_get(&reply.data, "machine_line") == NULL);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_nonce_seen(parsed.invite.nonce, &spent, &why) && !spent);
        ASSERT(chmod(path, 0600) == 0);
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_str(json_get(&reply.data, "machine_line")) != NULL);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_nonce_seen(parsed.invite.nonce, &spent, &why) && spent);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_anchor_require_spelling(void)
{
    int failures = 0;
    TEST("fleet admit/import: any require_anchor value but no/false/0 "
         "requires the anchor, so a typo fails closed; no/false/0 do not") {
        static const char *const on[3] = { "yse", "true", "1" };
        static const char *const off[3] = { "no", "false", "0" };
        char dd[PATH_MAX], row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[PATH_MAX + FLEET_ENROL_MACHINE_TEXT_MAX + 160];
        char name[16];
        uint8_t seed[32], pub[32];
        struct zcl_command_reply reply;
        struct fleet_roster_scan scan = {0};
        const char *why = NULL;
        fe_isolate("require-spelling");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_datadir(dd, sizeof(dd), "require-spelling-dd")); /* none */
        for (int i = 0; i < 3; i++) {
            (void)snprintf(name, sizeof(name), "on%d", i);
            ASSERT(fe_admit_with(name, (uint8_t)(0x80 + i), seed, pub, dd,
                                 on[i], &reply));
            ASSERT_STR_EQ(reply.error.evidence,
                          FLEET_ENROL_WHY_ROOT_NOT_ANCHORED);
            zcl_command_reply_free(&reply);
            ASSERT(fe_manager_row(name, (uint8_t)(0x90 + i), seed, pub,
                                  (uint16_t)(FLEET_ENROL_PORT_FIRST + 20 + i),
                                  row, sizeof(row)));
            (void)snprintf(body, sizeof(body),
                           "{\"line\":\"%s\",\"datadir\":\"%s\","
                           "\"require_anchor\":\"%s\"}", row, dd, on[i]);
            ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                                &reply));
            ASSERT_STR_EQ(reply.error.evidence,
                          FLEET_ENROL_WHY_ROOT_NOT_ANCHORED);
            zcl_command_reply_free(&reply);
        }
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);
        for (int i = 0; i < 3; i++) {
            (void)snprintf(name, sizeof(name), "off%d", i);
            ASSERT(fe_admit_with(name, (uint8_t)(0xa0 + i), seed, pub, dd,
                                 off[i], &reply));
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "not_anchored");
            zcl_command_reply_free(&reply);
            (void)snprintf(name, sizeof(name), "imp%d", i);
            ASSERT(fe_manager_row(name, (uint8_t)(0xb0 + i), seed, pub,
                                  (uint16_t)(FLEET_ENROL_PORT_FIRST + 30 + i),
                                  row, sizeof(row)));
            (void)snprintf(body, sizeof(body),
                           "{\"line\":\"%s\",\"datadir\":\"%s\","
                           "\"require_anchor\":\"%s\"}", row, dd, off[i]);
            ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                                &reply));
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            zcl_command_reply_free(&reply);
        }
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 6u);
        PASS();
    } _test_next:;
    return failures;
}

/* Overwrite the status of every zid_identities row with `status` using raw
 * SQL: the model refuses an unknown literal, so only the file can hold one. */
static bool fe_poison_status(const char *dd, const char *status)
{
    char path[PATH_MAX + 16], sql[96];
    sqlite3 *db = NULL;
    bool ok;
    (void)snprintf(path, sizeof(path), "%s/node.db", dd);
    (void)snprintf(sql, sizeof(sql), "UPDATE zid_identities SET status='%s'",
                   status);
    if (sqlite3_open(path, &db) != SQLITE_OK)
        return false;
    ok = sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
}

static int test_fe_anchor_unreadable_fails_closed(void)
{
    int failures = 0;
    TEST("fleet admit --require_anchor: a corrupt node.db and an unknown "
         "status both read UNREADABLE and refuse as unverifiable") {
        char bad[PATH_MAX], odd[PATH_MAX], path[PATH_MAX + 16];
        uint8_t seed[32], pub[32];
        struct zcl_command_reply reply;
        struct fleet_roster_scan scan = {0};
        const char *why = NULL;
        FILE *fp = NULL;
        fe_isolate("anchor-unreadable");
        ASSERT(fe_manager_key(seed, pub));

        /* Garbage bytes where node.db should be. */
        test_make_tmpdir(bad, sizeof(bad), "fleet_enrol", "anchor-garbage");
        (void)snprintf(path, sizeof(path), "%s/node.db", bad);
        fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        for (int i = 0; i < 512; i++)
            (void)fputc(0xA5 ^ i, fp);
        (void)fclose(fp);
        ASSERT(fe_admit_with("studio", 0xc1, seed, pub, bad, "yes", &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_UNVERIFIABLE);
        zcl_command_reply_free(&reply);
        /* Without the flag it is reported, and the admission goes ahead. */
        ASSERT(fe_admit_with("annex", 0xc2, seed, pub, bad, NULL, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "unreadable");
        zcl_command_reply_free(&reply);

        /* A row whose status this build does not know. */
        ASSERT(fe_datadir(odd, sizeof(odd), "anchor-odd-status"));
        ASSERT(fe_anchor_row(odd, pub, "active", NULL));
        ASSERT(fe_poison_status(odd, "frozen"));
        ASSERT(fe_admit_with("depot", 0xc3, seed, pub, odd, "yes", &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_UNVERIFIABLE);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 1u); /* only the unrequired admission */
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_anchor_rotation_and_invite(void)
{
    int failures = 0;
    TEST("fleet import reports a rotation's successor and height exactly; "
         "fleet invite reports an active anchor") {
        char dd[PATH_MAX], hex[65], body[PATH_MAX + 96];
        uint8_t seed[32], pub[32], s1[32], successor[32];
        struct zcl_command_reply reply;
        const struct json_value *anchor = NULL;
        fe_isolate("anchor-rotation");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x5c, s1, successor);
        for (int i = 0; i < 32; i++)
            (void)snprintf(hex + 2 * i, 3, "%02x", successor[i]);
        ASSERT(fe_datadir(dd, sizeof(dd), "anchor-rotation-dd"));
        ASSERT(fe_anchor_row(dd, pub, "rotated", successor));
        ASSERT(fe_import_plain("annex", 0x5d, seed, pub, dd, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        anchor = json_get(&reply.data, "operator_anchor");
        ASSERT(anchor != NULL);
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(anchor, "state"))),
                      "rotated");
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(anchor, "successor"))), hex);
        ASSERT_EQ(json_get_int(json_get(anchor, "anchor_height")), 1000);
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(anchor, "would_refuse_as"))),
                      FLEET_ENROL_WHY_ROOT_ROTATED);
        zcl_command_reply_free(&reply);

        /* invite is report-only; flip the same key to active. */
        ASSERT(fe_anchor_row(dd, pub, "active", NULL));
        (void)snprintf(body, sizeof(body),
                       "{\"name\":\"studio\",\"datadir\":\"%s\"}", dd);
        ASSERT(fe_leaf_call("fleet.invite", "zcl.fleet.invite.v1", body,
                            &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "active");
        ASSERT_EQ(json_get_int(json_get(json_get(&reply.data,
                                                 "operator_anchor"),
                                        "anchor_height")), 1000);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_admit_requires_anchor(void)
{
    int failures = 0;
    TEST("fleet admit --require_anchor: a missing, wrong, rotated or revoked "
         "anchor refuses before anything is spent; an active one admits; "
         "without the flag an unanchored manager still admits") {
        char dd[PATH_MAX], receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[PATH_MAX + FLEET_ENROL_MACHINE_TEXT_MAX + 128];
        uint8_t seed[32], pub[32], s1[32], stranger[32], nonce_probe[16];
        struct zcl_command_reply reply;
        struct fleet_receipt parsed;
        struct fleet_roster_scan scan = {0};
        uint8_t rw[FLEET_ENROL_RECEIPT_WIRE_MAX];
        size_t rl = 0;
        bool seen = true;
        const char *why = NULL;
        fe_isolate("admit-anchor");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x61, s1, stranger);
        ASSERT(fe_datadir(dd, sizeof(dd), "admit-anchor-dd"));
        ASSERT(fe_receipt_for("studio", 0x62, seed, pub,
                              (int64_t)time(NULL), receipt, sizeof(receipt)));
        ASSERT(fleet_receipt_parse(receipt, &parsed, rw, sizeof(rw), &rl,
                                   &why));
        memcpy(nonce_probe, parsed.invite.nonce, sizeof(nonce_probe));
        (void)snprintf(body, sizeof(body),
                       "{\"receipt\":\"%s\",\"bridge\":\"no\","
                       "\"datadir\":\"%s\",\"require_anchor\":\"yes\"}",
                       receipt, dd);

        /* Missing anchor (empty projection). */
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body,
                            &reply));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "FLEET_ROOT_NOT_ANCHORED");
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_NOT_ANCHORED);
        zcl_command_reply_free(&reply);

        /* Wrong anchor: another key is anchored, the operator's is not. */
        ASSERT(fe_anchor_row(dd, stranger, "active", NULL));
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body,
                            &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_NOT_ANCHORED);
        zcl_command_reply_free(&reply);

        /* Revoked, then rotated. */
        ASSERT(fe_anchor_row(dd, pub, "revoked", NULL));
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body,
                            &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_REVOKED);
        zcl_command_reply_free(&reply);
        ASSERT(fe_anchor_row(dd, pub, "rotated", stranger));
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body,
                            &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_ROTATED);
        zcl_command_reply_free(&reply);

        /* Four refusals later nothing was enrolled and the invite is
         * unspent. */
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);
        ASSERT(fleet_nonce_seen(nonce_probe, &seen, &why));
        ASSERT(!seen);

        /* Compatibility: the same receipt without the flag admits under a
         * rotated anchor and REPORTS its state. */
        (void)snprintf(body, sizeof(body),
                       "{\"receipt\":\"%s\",\"bridge\":\"no\","
                       "\"datadir\":\"%s\"}", receipt, dd);
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body,
                            &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "rotated");
        zcl_command_reply_free(&reply);
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);

        /* Active anchor + the flag: a second box is admitted. */
        ASSERT(fe_anchor_row(dd, pub, "active", NULL));
        ASSERT(fe_receipt_for("annex", 0x63, seed, pub, (int64_t)time(NULL),
                              receipt, sizeof(receipt)));
        (void)snprintf(body, sizeof(body),
                       "{\"receipt\":\"%s\",\"bridge\":\"no\","
                       "\"datadir\":\"%s\",\"require_anchor\":\"yes\"}",
                       receipt, dd);
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body,
                            &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "active");
        ASSERT(json_get_bool(json_get(json_get(&reply.data,
                                               "operator_anchor"),
                                      "required")));
        zcl_command_reply_free(&reply);
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 2u);

        /* A required anchor with nobody looking fails closed. */
        ASSERT(fe_receipt_for("depot", 0x64, seed, pub, (int64_t)time(NULL),
                              receipt, sizeof(receipt)));
        (void)snprintf(body, sizeof(body),
                       "{\"receipt\":\"%s\",\"bridge\":\"no\","
                       "\"require_anchor\":\"yes\"}", receipt);
        ASSERT(fe_leaf_call("fleet.admit", "zcl.fleet.admit.v1", body,
                            &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_UNVERIFIABLE);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_import_requires_anchor(void)
{
    int failures = 0;
    TEST("fleet import --require_anchor: a line the operator sealed is "
         "refused unless the operator is an active anchor; a forged line is "
         "refused as unsealed whatever the chain says") {
        char dd[PATH_MAX], row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char forged[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[PATH_MAX + FLEET_ENROL_MACHINE_TEXT_MAX + 128];
        uint8_t seed[32], pub[32];
        struct zcl_command_reply reply;
        struct fleet_roster_scan scan = {0};
        const char *why = NULL;
        fe_isolate("import-anchor");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_datadir(dd, sizeof(dd), "import-anchor-dd"));
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row, sizeof(row)));
        ASSERT(fe_tamper(row, fe_wire_len(row) / 2, forged, sizeof(forged)));

        /* Genuine seal, operator not anchored: refused by the anchor's name
         * and the roster is untouched. */
        (void)snprintf(body, sizeof(body),
                       "{\"line\":\"%s\",\"datadir\":\"%s\","
                       "\"require_anchor\":\"yes\"}", row, dd);
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                            &reply));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROOT_NOT_ANCHORED);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);

        /* Forged member under an ACTIVE anchor: still refused as unsealed. */
        ASSERT(fe_anchor_row(dd, pub, "active", NULL));
        (void)snprintf(body, sizeof(body),
                       "{\"line\":\"%s\",\"datadir\":\"%s\","
                       "\"require_anchor\":\"yes\"}", forged, dd);
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                            &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROSTER_LINE_UNSEALED);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 0u);

        /* Genuine seal + active anchor: imported, state reported. */
        (void)snprintf(body, sizeof(body),
                       "{\"line\":\"%s\",\"datadir\":\"%s\","
                       "\"require_anchor\":\"yes\"}", row, dd);
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                            &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(fe_anchor_state(&reply)), "active");
        zcl_command_reply_free(&reply);
        ASSERT(fleet_roster_scan(pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the roster seam's production provider (ZRC 0012 step 2) ────────────── */

/* A sealed line whose receipt names a board signing key. */
static bool fe_signer_row(uint8_t op_byte, uint8_t signer_byte,
                          const char *name, char *out, size_t cap)
{
    uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char token[FLEET_ENROL_MACHINE_TEXT_MAX];
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_receipt parsed;
    struct fleet_box_facts facts = fe_facts();
    struct fleet_signing_key signer;
    size_t invite_len = 0, receipt_len = 0;
    const char *why = NULL;
    fe_key(op_byte, op_seed, op_pub);
    fe_key(0x62, box_seed, box_pub);
    fe_key(signer_byte, signer.seed, signer.pubkey);
    return fleet_invite_mint(name, FE_TTL, "", op_seed, op_pub, FE_NOW, token,
                             sizeof(token), &invite, &why) &&
           fleet_invite_parse(token, &invite, invite_wire, sizeof(invite_wire),
                              &invite_len, &why) &&
           fleet_receipt_mint(invite_wire, invite_len, FE_ONION, &facts, "",
                              box_seed, box_pub, &signer, receipt,
                              sizeof(receipt), &why) &&
           fleet_receipt_parse(receipt, &parsed, receipt_wire,
                               sizeof(receipt_wire), &receipt_len, &why) &&
           fleet_machine_mint(receipt_wire, receipt_len, FE_NOW,
                              FLEET_ENROL_PORT_FIRST, op_seed, op_pub, out,
                              cap, &why);
}

struct fe_lines {
    size_t n;
    char first[FLEET_ENROL_MACHINE_TEXT_MAX];
};

static void fe_lines_visit(const char *line, void *user)
{
    struct fe_lines *l = user;
    if (l->n++ == 0)
        (void)snprintf(l->first, sizeof(l->first), "%s", line);
}

static int test_fe_roster_gate_provider(void)
{
    int failures = 0;
    TEST("fleet roster gate: the provider names the root this box trusts, "
         "verifies a line only if the root sealed it, and obeys the root's "
         "chain state") {
        const struct zcl_fleet_roster_provider *p =
            zcl_fleet_roster_gate_provider();
        uint8_t op_seed[32], op_pub[32], got[32], signer_pub[32], sign_seed[32];
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char foreign[FLEET_ENROL_MACHINE_TEXT_MAX];
        char forged[FLEET_ENROL_MACHINE_TEXT_MAX];
        uint8_t signer[32], box[32], box_seed[32], box_pub[32];
        bool present = true, manager = true, sealed = false;
        const char *why = NULL;
        struct fe_lines lines = {0};
        fe_isolate("roster-gate");
        fe_key(0xa1, op_seed, op_pub);
        fe_key(0xc3, sign_seed, signer_pub);
        ASSERT(p && p->root && p->verify && p->each_line);

        /* A virgin box trusts no root: a state, not an error. */
        ASSERT(p->root(got, &present, &manager, p->ctx));
        ASSERT(!present && !manager);

        /* A box that joined a fleet trusts the key it was handed, and is
         * not the manager. */
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        ASSERT(p->root(got, &present, &manager, p->ctx));
        ASSERT(present && !manager);
        ASSERT(memcmp(got, op_pub, 32) == 0);

        ASSERT(fe_signer_row(0xa1, 0xc3, "studio", row, sizeof(row)));
        ASSERT(fe_signer_row(0xb1, 0xc3, "studio", foreign, sizeof(foreign)));
        ASSERT(fe_tamper(row, fe_wire_len(row) / 2, forged, sizeof(forged)));

        /* Sealed by the root, root active: verifies, and names the board
         * signing key the receipt carries. */
        ASSERT(p->verify(row, op_pub, ZCL_FLEET_ROOT_ACTIVE, true, signer, box,
                         &sealed, &why, p->ctx));
        ASSERT(sealed && memcmp(signer, signer_pub, 32) == 0);
        /* ...and the box key the operator admitted, which a roster head
         * revokes. */
        fe_key(0x62, box_seed, box_pub);
        ASSERT(memcmp(box, box_pub, 32) == 0);
        /* Sealed by any other key, or edited by one byte: not a roster row,
         * whatever the chain says about the root. */
        ASSERT(!p->verify(foreign, op_pub, ZCL_FLEET_ROOT_ACTIVE, true, signer, box,
                          &sealed, &why, p->ctx));
        ASSERT(!sealed);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_SIGNATURE);
        ASSERT(!p->verify(forged, op_pub, ZCL_FLEET_ROOT_ACTIVE, true, signer, box,
                          &sealed, &why, p->ctx));
        ASSERT(!sealed);
        /* Genuine seal, root rotated or revoked, anchor required: refused by
         * the chain's name, and still known to be genuinely sealed. */
        ASSERT(!p->verify(row, op_pub, ZCL_FLEET_ROOT_REVOKED, true, signer, box,
                          &sealed, &why, p->ctx));
        ASSERT(sealed);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_REVOKED);
        ASSERT(!p->verify(row, op_pub, ZCL_FLEET_ROOT_ROTATED, true, signer, box,
                          &sealed, &why, p->ctx));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_ROTATED);
        ASSERT(!p->verify(row, op_pub, ZCL_FLEET_ROOT_UNREADABLE, true, signer, box,
                          &sealed, &why, p->ctx));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_UNVERIFIABLE);
        /* Not required: a never-anchored root still verifies. */
        ASSERT(p->verify(row, op_pub, ZCL_FLEET_ROOT_NOT_ANCHORED, false,
                         signer, box, &sealed, &why, p->ctx));

        /* The provider reads this box's own roster file, line by line. */
        ASSERT(fleet_roster_append(row, &why));
        ASSERT(p->each_line(fe_lines_visit, &lines, p->ctx));
        ASSERT_EQ(lines.n, (size_t)1);
        ASSERT_STR_EQ(lines.first, row);

        /* The manager is the box whose own key IS the root. */
        fe_isolate("roster-gate-manager");
        ASSERT(fleet_enrol_key_load(op_seed, op_pub, true, &present, &why));
        ASSERT(p->root(got, &present, &manager, p->ctx));
        ASSERT(present && manager);
        ASSERT(memcmp(got, op_pub, 32) == 0);
        /* A manager that also joined its own fleet is still the manager; a
         * box that joined someone else's, with a key of its own, is not. */
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        ASSERT(p->root(got, &present, &manager, p->ctx));
        ASSERT(present && manager);
        fe_key(0xb7, op_seed, signer_pub);
        ASSERT(fleet_enrol_operator_write(signer_pub, &why));
        ASSERT(p->root(got, &present, &manager, p->ctx));
        ASSERT(present && !manager);
        ASSERT(memcmp(got, signer_pub, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the roster head: revocation, sequence, operator pin ───────────────── */

/* One sealed head under `op_byte`, revoking the boxes keyed by `box_bytes`. */
static bool fe_head_line(uint8_t op_byte, uint64_t seq, const uint8_t *box_bytes,
                         size_t n, char *out, size_t cap)
{
    uint8_t op_seed[32], op_pub[32], seed[32];
    uint8_t keys[FLEET_ENROL_HEAD_REVOKED_MAX][32];
    const char *why = NULL;
    fe_key(op_byte, op_seed, op_pub);
    for (size_t i = 0; i < n; ++i)
        fe_key(box_bytes[i], seed, keys[i]);
    return fleet_head_mint(seq, FE_NOW, &keys[0][0], n, op_seed, op_pub, out,
                           cap, &why);
}

/* Write raw bytes over one state leaf, the way a disk fault or a hand edit
 * would. */
static bool fe_put_leaf(const char *leaf, const char *text)
{
    char path[PATH_MAX];
    FILE *f;
    if (!fleet_enrol_state_path(leaf, path, sizeof(path)))
        return false;
    f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(text, 1, strlen(text), f) == strlen(text);
    return fclose(f) == 0 && ok;
}

/* One sealed head under the manager (seed, pub) at `seq`, revoking the boxes
 * keyed by `box_bytes` (`n` of them). */
static bool fe_head_mint_as(uint64_t seq, const uint8_t seed[32],
                            const uint8_t pub[32], const uint8_t *box_bytes,
                            size_t n, char *out, size_t cap)
{
    uint8_t keys[FLEET_ENROL_HEAD_REVOKED_MAX][32], kseed[32];
    const char *why = NULL;
    for (size_t i = 0; i < n; ++i)
        fe_key(box_bytes[i], kseed, keys[i]);
    return fleet_head_mint(seq, FE_NOW, n ? &keys[0][0] : NULL, n, seed, pub,
                           out, cap, &why);
}

/* The exact bytes of one state leaf: false when it is missing, unreadable,
 * or too large for `out`. */
static bool fe_leaf_bytes(const char *leaf, char *out, size_t cap, size_t *len)
{
    char path[PATH_MAX];
    FILE *f;
    size_t n;
    bool whole;
    if (!fleet_enrol_state_path(leaf, path, sizeof(path)))
        return false;
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(out, 1, cap - 1u, f);
    whole = !ferror(f) && feof(f);
    if (fclose(f) != 0)
        whole = false;
    *len = whole ? n : 0;
    out[*len] = '\0';
    return whole;
}

/* How many staged copies (".stage" entries) sit in the fleet state directory:
 * what a leaf replacement leaves behind only when it failed to clean up. */
static bool fe_stage_count(size_t *count)
{
    char path[PATH_MAX];
    char *slash;
    DIR *dir;
    struct dirent *entry;
    *count = 0;
    if (!fleet_enrol_state_path("roster.head", path, sizeof(path)))
        return false;
    slash = strrchr(path, '/');
    if (!slash)
        return false;
    *slash = '\0';
    dir = opendir(path);
    if (!dir)
        return false;
    while ((entry = readdir(dir)) != NULL) {
        const char *dot = strrchr(entry->d_name, '.');
        if (dot && strcmp(dot, ".stage") == 0)
            (*count)++;
    }
    (void)closedir(dir);
    return true;
}

/* Park a directory where a leaf is staged: the staged write of that one leaf
 * then fails, as on a full or read-only disk, while every other leaf still
 * writes. */
static bool fe_stage_block(const char *leaf)
{
    char path[PATH_MAX], stage[PATH_MAX + 8];
    int n;
    if (!fleet_enrol_state_path(leaf, path, sizeof(path)))
        return false;
    n = snprintf(stage, sizeof(stage), "%s.stage", path);
    (void)rmdir(stage);
    return n > 0 && mkdir(stage, 0700) == 0;
}

static bool fe_stage_unblock(const char *leaf)
{
    char path[PATH_MAX], stage[PATH_MAX + 8];
    if (!fleet_enrol_state_path(leaf, path, sizeof(path)))
        return false;
    (void)snprintf(stage, sizeof(stage), "%s.stage", path);
    return rmdir(stage) == 0;
}

/* The head and the record fleet_head_load trusts, exactly as read before:
 * `seq` is held, both leaves' bytes are unchanged, and no staged copy is
 * left beside them. */
static bool fe_pair_kept(const uint8_t pub[32], uint64_t seq,
                         const char *record, size_t record_len,
                         const char *head, size_t head_len)
{
    static struct fleet_head held;
    static char now[FLEET_ENROL_HEAD_TEXT_MAX + 4];
    static char now_record[256];
    size_t len = 0, staged = 1;
    if (fleet_head_load(pub, &held, NULL) != FLEET_HEAD_OK ||
        held.seq != seq) {
        printf("  the box does not hold the head at sequence %llu\n",
               (unsigned long long)seq);
        return false;
    }
    if (!fe_leaf_bytes("roster.head.seq", now_record, sizeof(now_record),
                       &len) ||
        len != record_len || memcmp(now_record, record, len) != 0) {
        printf("  the sequence record is not the one read before\n");
        return false;
    }
    if (!fe_leaf_bytes("roster.head", now, sizeof(now), &len) ||
        len != head_len || memcmp(now, head, len) != 0) {
        printf("  the head is not the one read before\n");
        return false;
    }
    if (!fe_stage_count(&staged) || staged != 0) {
        printf("  %zu staged file(s) left beside the head\n", staged);
        return false;
    }
    return true;
}

static int test_fe_head_codec(void)
{
    int failures = 0;
    TEST("fleet head: the sealed set is canonical (sorted, unique), a "
         "256-key head round-trips, and a forged, truncated or non-head "
         "line is refused") {
        static char text[FLEET_ENROL_HEAD_TEXT_MAX];
        static char forged[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head head;
        uint8_t op_seed[32], op_pub[32], seed[32], k1[32], k2[32], k3[32];
        uint8_t keys[FLEET_ENROL_HEAD_REVOKED_MAX + 1][32];
        const char *why = NULL;
        fe_key(0x81, op_seed, op_pub);
        fe_key(0x31, seed, k1);
        fe_key(0x32, seed, k2);
        fe_key(0x33, seed, k3);
        uint8_t shuffled[4][32];
        memcpy(shuffled[0], k3, 32);
        memcpy(shuffled[1], k1, 32);
        memcpy(shuffled[2], k3, 32); /* a duplicate */
        memcpy(shuffled[3], k2, 32);
        ASSERT(fleet_head_mint(7, FE_NOW, &shuffled[0][0], 4, op_seed, op_pub,
                               text, sizeof(text), &why));
        ASSERT(fleet_head_is_line(text));
        ASSERT(fleet_head_parse(text, &head, &why));
        ASSERT_EQ(head.seq, (uint64_t)7);
        ASSERT_EQ(head.n_revoked, 3u);
        ASSERT(memcmp(head.revoked[0], head.revoked[1], 32) < 0);
        ASSERT(memcmp(head.revoked[1], head.revoked[2], 32) < 0);
        ASSERT(fleet_head_revokes(&head, k1) && fleet_head_revokes(&head, k2) &&
               fleet_head_revokes(&head, k3));
        ASSERT(!fleet_head_revokes(&head, op_pub));

        /* The size the format promises: 256 keys, and not 257. */
        for (int i = 0; i < FLEET_ENROL_HEAD_REVOKED_MAX + 1; ++i) {
            memset(keys[i], 0, 32);
            keys[i][0] = (uint8_t)(i >> 8);
            keys[i][1] = (uint8_t)i;
            keys[i][31] = 1;
        }
        ASSERT(fleet_head_mint(1, FE_NOW, &keys[0][0],
                               FLEET_ENROL_HEAD_REVOKED_MAX, op_seed, op_pub,
                               text, sizeof(text), &why));
        ASSERT(fleet_head_parse(text, &head, &why));
        ASSERT_EQ(head.n_revoked, (uint32_t)FLEET_ENROL_HEAD_REVOKED_MAX);
        ASSERT(!fleet_head_mint(1, FE_NOW, &keys[0][0],
                                FLEET_ENROL_HEAD_REVOKED_MAX + 1, op_seed,
                                op_pub, text, sizeof(text), &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_INVALID);
        ASSERT(!fleet_head_mint(0, FE_NOW, NULL, 0, op_seed, op_pub, text,
                                sizeof(text), &why));

        /* A flipped bit is no longer sealed; a machine row is no head. */
        ASSERT(fleet_head_mint(2, FE_NOW, &keys[0][0], 3, op_seed, op_pub,
                               text, sizeof(text), &why));
        (void)snprintf(forged, sizeof(forged), "%s", text);
        forged[sizeof(FLEET_HEAD_PREFIX) + 10] ^= 1;
        ASSERT(!fleet_head_parse(forged, &head, &why));
        ASSERT(!fleet_head_parse("not a head", &head, &why));
        ASSERT(!fleet_head_is_line("AAAA"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_sequence(void)
{
    int failures = 0;
    TEST("fleet head import: a lower sequence is stale, the same bytes are "
         "idempotent, the same sequence with other bytes conflicts, a higher "
         "sequence replaces") {
        static char h5[FLEET_ENROL_HEAD_TEXT_MAX], h4[FLEET_ENROL_HEAD_TEXT_MAX];
        static char h5b[FLEET_ENROL_HEAD_TEXT_MAX], h6[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out, held;
        uint8_t op_seed[32], op_pub[32];
        const uint8_t one[1] = { 0x82 }, two[2] = { 0x82, 0x83 };
        const char *why = NULL;
        bool replaced = false;
        fe_isolate("head-seq");
        fe_key(0x81, op_seed, op_pub);
        ASSERT(fe_head_line(0x81, 5, one, 1, h5, sizeof(h5)));
        ASSERT(fe_head_line(0x81, 4, two, 2, h4, sizeof(h4)));
        ASSERT(fe_head_line(0x81, 5, two, 2, h5b, sizeof(h5b)));
        ASSERT(fe_head_line(0x81, 6, two, 2, h6, sizeof(h6)));

        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_ABSENT);
        ASSERT(fleet_head_import(h5, op_pub, false, &out, &replaced, &why));
        ASSERT(replaced);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)5);

        ASSERT(!fleet_head_import(h4, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_STALE);
        ASSERT(!replaced);
        ASSERT(fleet_head_import(h5, op_pub, false, &out, &replaced, &why));
        ASSERT(!replaced);
        ASSERT(!fleet_head_import(h5b, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_CONFLICT);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.n_revoked, 1u);

        ASSERT(fleet_head_import(h6, op_pub, false, &out, &replaced, &why));
        ASSERT(replaced);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)6);
        ASSERT_EQ(held.n_revoked, 2u);
        PASS();
    } _test_next:;
    return failures;
}

/* The interleaving the lock closes: a second import lands while the first is
 * between its sequence check and its write. */
static char g_fe_race_line[FLEET_ENROL_HEAD_TEXT_MAX];
static uint8_t g_fe_race_op[32];
static bool g_fe_race_ok;
static const char *g_fe_race_why;

static void fe_race_hook(void)
{
    static struct fleet_head inner;
    bool replaced = false;
    fleet_enrol_test_after_check = NULL; /* the inner import must not recurse */
    g_fe_race_why = NULL;
    g_fe_race_ok = fleet_head_import(g_fe_race_line, g_fe_race_op, false,
                                     &inner, &replaced, &g_fe_race_why);
}

static int test_fe_head_lock_race(void)
{
    int failures = 0;
    TEST("fleet head import: two imports cannot interleave between the "
         "sequence check and the write, so a lower head never overwrites a "
         "higher one") {
        static char h5[FLEET_ENROL_HEAD_TEXT_MAX], h6[FLEET_ENROL_HEAD_TEXT_MAX];
        static char h7[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out, held;
        uint8_t op_seed[32], op_pub[32];
        const uint8_t one[1] = { 0x82 }, two[2] = { 0x82, 0x83 };
        const char *why = NULL;
        bool replaced = false;
        fe_isolate("head-race");
        fe_key(0x81, op_seed, op_pub);
        memcpy(g_fe_race_op, op_pub, 32);
        ASSERT(fe_head_line(0x81, 5, one, 1, h5, sizeof(h5)));
        ASSERT(fe_head_line(0x81, 6, two, 2, h6, sizeof(h6)));
        ASSERT(fe_head_line(0x81, 7, two, 2, h7, sizeof(h7)));
        ASSERT(fleet_head_import(h5, op_pub, false, &out, &replaced, &why));

        /* While h6 is between its check and its write, h7 is offered. */
        (void)snprintf(g_fe_race_line, sizeof(g_fe_race_line), "%s", h7);
        fleet_enrol_test_lock_wait_ms = 60;
        fleet_enrol_test_after_check = fe_race_hook;
        ASSERT(fleet_head_import(h6, op_pub, false, &out, &replaced, &why));
        fleet_enrol_test_after_check = NULL;
        fleet_enrol_test_lock_wait_ms = 5000;
        /* The inner import must have been refused by name, not run. */
        ASSERT(!g_fe_race_ok);
        ASSERT_STR_EQ(fe_s(g_fe_race_why), FLEET_ENROL_WHY_STATE_LOCK);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)6);

        /* Retried after the lock is free, the higher head lands and the
         * lower one is stale: the stored sequence is the maximum. */
        ASSERT(fleet_head_import(h7, op_pub, false, &out, &replaced, &why));
        ASSERT(!fleet_head_import(h6, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_STALE);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)7);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_corrupt_no_rollback(void)
{
    int failures = 0;
    TEST("fleet head import: a corrupted held head cannot be replaced by an "
         "older valid head; a higher one repairs it; a missing or damaged "
         "sequence record fails closed") {
        static char h4[FLEET_ENROL_HEAD_TEXT_MAX], h6[FLEET_ENROL_HEAD_TEXT_MAX];
        static char h9[FLEET_ENROL_HEAD_TEXT_MAX], h6b[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out, held;
        char path[PATH_MAX];
        uint8_t op_seed[32], op_pub[32];
        const uint8_t two[2] = { 0x82, 0x83 };
        const char *why = NULL;
        bool replaced = false;
        fe_isolate("head-corrupt");
        fe_key(0x81, op_seed, op_pub);
        ASSERT(fe_head_line(0x81, 4, two, 1, h4, sizeof(h4)));
        ASSERT(fe_head_line(0x81, 6, two, 2, h6, sizeof(h6)));
        ASSERT(fe_head_line(0x81, 9, two, 2, h9, sizeof(h9)));
        ASSERT(fleet_head_import(h6, op_pub, false, &out, &replaced, &why));
        /* A DIFFERENT validly sealed head at the same sequence is not the
         * one the record vouches for. */
        ASSERT(fe_head_line(0x81, 6, two, 1, h6b, sizeof(h6b)));
        ASSERT(fe_put_leaf("roster.head", h6b));
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_TORN);

        /* Corrupt the held head: older is refused, a higher one repairs. */
        ASSERT(fe_put_leaf("roster.head", "garbage\n"));
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_TORN);
        ASSERT(!fleet_head_import(h4, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_STALE);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT(fleet_head_import(h9, op_pub, false, &out, &replaced, &why));
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)9);

        /* The record unreadable, or gone beside a head: refuse, never 0. */
        ASSERT(fe_put_leaf("roster.head.seq", "not a record\n"));
        ASSERT(!fleet_head_import(h9, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_HWM);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_HWM);
        ASSERT(fleet_enrol_state_path("roster.head.seq", path, sizeof(path)));
        ASSERT_EQ(remove(path), 0);
        ASSERT(!fleet_head_import(h9, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_HWM);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_torn_crash(void)
{
    int failures = 0;
    TEST("fleet head import: a crash between the sequence record and the "
         "head leaves a torn state that admits nobody; the same head or a "
         "higher one repairs it and an older one is refused") {
        static char h4[FLEET_ENROL_HEAD_TEXT_MAX], h5[FLEET_ENROL_HEAD_TEXT_MAX];
        static char h6[FLEET_ENROL_HEAD_TEXT_MAX], h8[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out, held;
        uint8_t op_seed[32], op_pub[32];
        const uint8_t two[2] = { 0x82, 0x83 };
        const char *why = NULL;
        bool replaced = false;
        fe_isolate("head-torn");
        fe_key(0x81, op_seed, op_pub);
        ASSERT(fe_head_line(0x81, 4, two, 1, h4, sizeof(h4)));
        ASSERT(fe_head_line(0x81, 5, two, 1, h5, sizeof(h5)));
        ASSERT(fe_head_line(0x81, 6, two, 2, h6, sizeof(h6)));
        ASSERT(fe_head_line(0x81, 8, two, 2, h8, sizeof(h8)));
        ASSERT(fleet_head_import(h5, op_pub, false, &out, &replaced, &why));

        fleet_enrol_test_crash_before_head = true;
        ASSERT(!fleet_head_import(h6, op_pub, false, &out, &replaced, &why));
        fleet_enrol_test_crash_before_head = false;
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_IMPORT_PARTIAL);
        ASSERT(!replaced);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_TORN);

        /* Older (and the previous head) refused; the same head repairs. */
        ASSERT(!fleet_head_import(h4, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_STALE);
        ASSERT(!fleet_head_import(h5, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_STALE);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT(fleet_head_import(h6, op_pub, false, &out, &replaced, &why));
        ASSERT(replaced);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)6);

        /* Torn again: a higher head repairs it too. */
        fleet_enrol_test_crash_before_head = true;
        ASSERT(!fleet_head_import(h8, op_pub, false, &out, &replaced, &why));
        fleet_enrol_test_crash_before_head = false;
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT(!fleet_head_import(h6, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_STALE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_import_partial_is_honest(void)
{
    int failures = 0;
    TEST("fleet import: when the pin or sequence record moved and the rest "
         "did not finish, the reply says mutated with the partial state "
         "named; a failure before any change says mutated false") {
        static char h1[FLEET_ENROL_HEAD_TEXT_MAX];
        char dd[PATH_MAX], body[PATH_MAX + FLEET_ENROL_HEAD_TEXT_MAX + 64];
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32];
        const char *why = NULL;
        bool appended = false;
        fe_isolate("import-partial");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_datadir(dd, sizeof(dd), "import-partial-dd"));
        ASSERT(fleet_head_mint(1, FE_NOW, NULL, 0, seed, pub, h1, sizeof(h1),
                               &why));
        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\",\"datadir\":\"%s\"}",
                       h1, dd);

        /* Pin first: the pin write fails, nothing has changed. */
        fleet_enrol_test_fail_pin_write = true;
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body, &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_ROSTER_UNWRITABLE);
        ASSERT(!reply.error.mutated);
        zcl_command_reply_free(&reply);
        fleet_enrol_test_fail_pin_write = false;

        /* Pin and sequence record written, head not: partial, mutated. */
        fleet_enrol_test_crash_before_head = true;
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body, &reply));
        fleet_enrol_test_crash_before_head = false;
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_IMPORT_PARTIAL);
        ASSERT(reply.error.mutated);
        zcl_command_reply_free(&reply);

        /* The rename succeeded and the directory flush then failed: the
         * leaf HAS changed, so the reply says mutated, by name. */
        fe_isolate("import-flush");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fleet_head_mint(1, FE_NOW, NULL, 0, seed, pub, h1, sizeof(h1),
                               &why));
        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\",\"datadir\":\"%s\"}",
                       h1, dd);
        fleet_enrol_test_fail_dir_flush = true;
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body, &reply));
        fleet_enrol_test_fail_dir_flush = false;
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_IMPORT_PARTIAL);
        ASSERT(reply.error.mutated);
        zcl_command_reply_free(&reply);

        /* A row appended and then the pin fails: partial too. */
        fe_isolate("import-partial-row");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_manager_row("studio", 0x84, seed, pub, FLEET_ENROL_PORT_FIRST,
                              row, sizeof(row)));
        fleet_enrol_test_fail_pin_write = true;
        ASSERT(!fleet_roster_import_pinned(row, pub, false, &machine,
                                           &appended, &why));
        fleet_enrol_test_fail_pin_write = false;
        ASSERT(appended);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_IMPORT_PARTIAL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the head and its record move together or not at all ────────────────── */

static int test_fe_head_pair_failed_write(void)
{
    int failures = 0;
    TEST("fleet head import: a staged write that fails is a refusal, never a "
         "log line answered as success — blocked at the sequence record, "
         "nothing moves; blocked at the head after the record moved, the "
         "record is put back — so the box keeps the head and the record it "
         "held, byte for byte, with no staged file left, and the same import "
         "goes through once the disk writes again") {
        static char h5[FLEET_ENROL_HEAD_TEXT_MAX];
        static char h6[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out, held;
        static char before_head[FLEET_ENROL_HEAD_TEXT_MAX + 4];
        static char before_record[256];
        char body[FLEET_ENROL_HEAD_TEXT_MAX + 32];
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32];
        const uint8_t dev[1] = { 0x72 }, both[2] = { 0x72, 0x76 };
        const char *why = NULL;
        size_t head_len = 0, record_len = 0;
        bool replaced = false;
        fe_isolate("head-pair-write");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_head_mint_as(5, seed, pub, dev, 1, h5, sizeof(h5)));
        ASSERT(fe_head_mint_as(6, seed, pub, both, 2, h6, sizeof(h6)));
        ASSERT(fleet_head_import(h5, pub, false, &out, &replaced, &why));
        ASSERT(fe_leaf_bytes("roster.head.seq", before_record,
                             sizeof(before_record), &record_len));
        ASSERT(fe_leaf_bytes("roster.head", before_head, sizeof(before_head),
                             &head_len));

        /* The record cannot be staged: it does not move, so nothing does. */
        ASSERT(fe_stage_block("roster.head.seq"));
        replaced = true;
        why = NULL;
        ASSERT(!fleet_head_import(h6, pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_UNWRITABLE);
        ASSERT(!replaced);
        ASSERT(fe_stage_unblock("roster.head.seq"));
        ASSERT(fe_pair_kept(pub, 5, before_record, record_len, before_head,
                            head_len));

        /* The record moves for sequence 6; the head then cannot be staged. */
        ASSERT(fe_stage_block("roster.head"));
        replaced = true;
        why = NULL;
        ASSERT(!fleet_head_import(h6, pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_UNWRITABLE);
        ASSERT(!replaced);
        /* Through the shipped leaf: a refusal that says nothing was mutated,
         * and is right. */
        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\"}", h6);
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                            &reply));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(fe_s(reply.error.evidence),
                      FLEET_ENROL_WHY_ROSTER_UNWRITABLE);
        ASSERT(!reply.error.mutated);
        zcl_command_reply_free(&reply);
        ASSERT(fe_stage_unblock("roster.head"));
        ASSERT(fe_pair_kept(pub, 5, before_record, record_len, before_head,
                            head_len));

        /* The refused import goes through once the disk writes again. */
        ASSERT(fleet_head_import(h6, pub, false, &out, &replaced, &why));
        ASSERT(replaced);
        ASSERT_EQ(fleet_head_load(pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)6);
        PASS();
    } _test_next:;
    (void)fe_stage_unblock("roster.head.seq");
    (void)fe_stage_unblock("roster.head");
    return failures;
}

static int test_fe_head_pair_failed_flush(void)
{
    int failures = 0;
    TEST("fleet head import: when the directory flush fails just after the "
         "sequence record is renamed into place, the import is refused and "
         "the record is put back, so the box keeps the head it held rather "
         "than a record vouching for a head that never landed") {
        static char h5[FLEET_ENROL_HEAD_TEXT_MAX];
        static char h6[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out, held;
        static char before_head[FLEET_ENROL_HEAD_TEXT_MAX + 4];
        static char before_record[256];
        uint8_t seed[32], pub[32];
        const uint8_t dev[1] = { 0x72 }, both[2] = { 0x72, 0x76 };
        const char *why = NULL;
        size_t head_len = 0, record_len = 0;
        bool replaced = false;
        fe_isolate("head-pair-flush");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_head_mint_as(5, seed, pub, dev, 1, h5, sizeof(h5)));
        ASSERT(fe_head_mint_as(6, seed, pub, both, 2, h6, sizeof(h6)));
        ASSERT(fleet_head_import(h5, pub, false, &out, &replaced, &why));
        ASSERT(fe_leaf_bytes("roster.head.seq", before_record,
                             sizeof(before_record), &record_len));
        ASSERT(fe_leaf_bytes("roster.head", before_head, sizeof(before_head),
                             &head_len));

        fleet_enrol_test_fail_dir_flush = true;
        replaced = true;
        why = NULL;
        ASSERT(!fleet_head_import(h6, pub, false, &out, &replaced, &why));
        fleet_enrol_test_fail_dir_flush = false;
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_UNWRITABLE);
        ASSERT(!replaced);
        ASSERT(fe_pair_kept(pub, 5, before_record, record_len, before_head,
                            head_len));

        /* What was refused is the flush, not the head: it lands cleanly. */
        ASSERT(fleet_head_import(h6, pub, false, &out, &replaced, &why));
        ASSERT(replaced);
        ASSERT_EQ(fleet_head_load(pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)6);
        PASS();
    } _test_next:;
    fleet_enrol_test_fail_dir_flush = false;
    return failures;
}

static int test_fe_head_pair_failed_first_write(void)
{
    int failures = 0;
    TEST("fleet head import: on a box that holds no head, a first head whose "
         "staged write fails leaves no sequence record behind it — the box "
         "is as it was, with no head and no staged file — and that head is "
         "imported once the disk writes again") {
        static char h1[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out;
        char row[FLEET_ENROL_MACHINE_TEXT_MAX], path[PATH_MAX];
        struct fleet_machine machine;
        uint8_t seed[32], pub[32];
        const uint8_t dev[1] = { 0x72 };
        const char *why = NULL;
        size_t staged = 1;
        bool replaced = false, appended = false;
        fe_isolate("head-pair-first");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_manager_row("studio", 0x73, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row, sizeof(row)));
        ASSERT(fleet_roster_import(row, pub, &machine, &appended, &why));
        ASSERT(appended);
        ASSERT_EQ(fleet_head_load(pub, &out, &why), FLEET_HEAD_ABSENT);
        ASSERT(fe_head_mint_as(1, seed, pub, dev, 1, h1, sizeof(h1)));

        ASSERT(fe_stage_block("roster.head"));
        replaced = true;
        ASSERT(!fleet_head_import(h1, pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROSTER_UNWRITABLE);
        ASSERT(!replaced);
        ASSERT(fe_stage_unblock("roster.head"));
        ASSERT(fleet_enrol_state_path("roster.head.seq", path, sizeof(path)));
        ASSERT(access(path, F_OK) != 0);
        ASSERT_EQ(fleet_head_load(pub, &out, &why), FLEET_HEAD_ABSENT);
        ASSERT(fe_stage_count(&staged));
        ASSERT_EQ(staged, (size_t)0);
        ASSERT(fleet_head_import(h1, pub, false, &out, &replaced, &why));
        ASSERT(replaced);
        ASSERT_EQ(fleet_head_load(pub, &out, &why), FLEET_HEAD_OK);
        ASSERT_EQ(out.seq, (uint64_t)1);
        PASS();
    } _test_next:;
    (void)fe_stage_unblock("roster.head");
    return failures;
}

static int test_fe_head_revokes_signer(void)
{
    int failures = 0;
    TEST("fleet roster head: minting a revocation also names the box's "
         "signer key from the operator's own row, refuses a box it holds no "
         "row for, and the import refuses a row whose signer is revoked") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char row2[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[FLEET_ENROL_HEAD_TEXT_MAX + 256];
        char box_hex[FLEET_ENROL_PUBKEY_HEX];
        char head_text[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head head;
        struct fleet_signing_key signer, signer2;
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32], ghost_pub[32];
        uint8_t ghost_seed[32];
        const char *why = NULL;
        const char *line;
        bool appended = false;
        fe_isolate("head-signer");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x72, box_seed, box_pub);
        fe_key(0x74, ghost_seed, ghost_pub);
        fe_key(0x73, signer.seed, signer.pubkey);
        fe_key(0x75, signer2.seed, signer2.pubkey);
        g_fe_signer = &signer;
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row, sizeof(row)));
        g_fe_signer = &signer2;
        ASSERT(fe_manager_row("depot", 0x76, seed, pub,
                              FLEET_ENROL_PORT_FIRST + 1, row2, sizeof(row2)));
        g_fe_signer = NULL;
        ASSERT(fleet_roster_import(row, pub, &machine, &appended, &why));

        /* Revoke the box only: the minted head carries box AND signer. */
        zcl_hex_encode(box_pub, 32, box_hex);
        (void)snprintf(body, sizeof(body), "{\"seq\":1,\"revoke\":\"%s\"}",
                       box_hex);
        ASSERT(fe_leaf_call("fleet.roster.head", "zcl.fleet.roster.head.v1",
                            body, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        line = json_get_str(json_get(&reply.data, "head"));
        ASSERT(line && fleet_head_parse(line, &head, NULL));
        ASSERT(fleet_head_revokes(&head, box_pub));
        ASSERT(fleet_head_revokes(&head, signer.pubkey));
        ASSERT_EQ(head.n_revoked, 2u);
        zcl_command_reply_free(&reply);

        /* A box with no local row cannot be revoked. */
        zcl_hex_encode(ghost_pub, 32, box_hex);
        (void)snprintf(body, sizeof(body), "{\"seq\":2,\"revoke\":\"%s\"}",
                       box_hex);
        ASSERT(fe_leaf_call("fleet.roster.head", "zcl.fleet.roster.head.v1",
                            body, &reply));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_REVOKE_UNKNOWN);
        zcl_command_reply_free(&reply);

        /* A head revoking only the SIGNER refuses that machine's row. */
        ASSERT(fleet_head_mint(3, FE_NOW, signer2.pubkey, 1, seed, pub,
                               head_text, sizeof(head_text), &why));
        ASSERT(fleet_head_import(head_text, pub, false, &head,
                                 &(bool){false}, &why));
        ASSERT(!fleet_roster_import(row2, pub, &machine, &appended, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_BOX_REVOKED);
        PASS();
    } _test_next:;
    return failures;
}

/* Rewrite the sequence record: flip a hex digit of its operator, or set its
 * sequence, keeping the rest. */
static char g_fe_record_orig[300];

static bool fe_restore_record(void)
{
    return fe_put_leaf("roster.head.seq", g_fe_record_orig);
}

static bool fe_tamper_record(bool flip_op, const char *seq_text)
{
    char path[PATH_MAX], text[256], out[300];
    size_t len;
    FILE *f;
    if (!fleet_enrol_state_path("roster.head.seq", path, sizeof(path)))
        return false;
    f = fopen(path, "rb");
    if (!f)
        return false;
    len = fread(text, 1, sizeof(text) - 1, f);
    fclose(f);
    while (len > 0 && text[len - 1] == '\n')
        --len;
    text[len] = '\0';
    if (len < 64 + 3 + 64)
        return false;
    if (flip_op)
        (void)snprintf(g_fe_record_orig, sizeof(g_fe_record_orig), "%s\n", text);
    if (flip_op)
        text[0] = text[0] == '0' ? '1' : '0';
    if (seq_text)
        (void)snprintf(out, sizeof(out), "%.64s %s %s\n", text, seq_text,
                       text + len - 64);
    else
        (void)snprintf(out, sizeof(out), "%s\n", text);
    return fe_put_leaf("roster.head.seq", out);
}

static int test_fe_head_sequence_decimal(void)
{
    int failures = 0;
    TEST("fleet head: sequence watermark requires an exact unsigned decimal") {
        char text[FLEET_ENROL_HEAD_TEXT_MAX];
        struct fleet_head head;
        uint8_t seed[32], pub[32];
        const uint8_t signer[1] = {0x83};
        const char *why = NULL;
        bool changed = false;
        fe_isolate("head-decimal");
        fe_key(0x81, seed, pub);
        ASSERT(fe_head_line(0x81, 9, signer, 1, text, sizeof(text)));
        ASSERT(fleet_head_import(text, pub, false, &head, &changed, &why));
        ASSERT(fe_tamper_record(true, NULL));
        ASSERT(fe_restore_record());
        const char *const invalid[] = {"+9", "-9", " 9", "9 ", "9x",
            "18446744073709551616"};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            ASSERT(fe_tamper_record(false, invalid[i]));
            ASSERT_EQ(fleet_head_load(pub, &head, &why), FLEET_HEAD_BAD);
            ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_HWM);
        }
        ASSERT(fe_tamper_record(false, "18446744073709551615"));
        ASSERT_EQ(fleet_head_load(pub, &head, &why), FLEET_HEAD_BAD);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_TORN);
        ASSERT(fe_restore_record());
        ASSERT_EQ(fleet_head_load(pub, &head, &why), FLEET_HEAD_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_floor_integrity(void)
{
    int failures = 0;
    TEST("fleet head import: a sequence record naming another operator "
         "refuses every import, and a lowered record cannot admit an older "
         "head while an intact newer signed head is on disk") {
        static char h5[FLEET_ENROL_HEAD_TEXT_MAX], h9[FLEET_ENROL_HEAD_TEXT_MAX];
        static char h10[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out, held;
        uint8_t op_seed[32], op_pub[32];
        const uint8_t two[2] = { 0x82, 0x83 };
        const char *why = NULL;
        bool replaced = false;
        fe_isolate("head-floor");
        fe_key(0x81, op_seed, op_pub);
        ASSERT(fe_head_line(0x81, 5, two, 1, h5, sizeof(h5)));
        ASSERT(fe_head_line(0x81, 9, two, 2, h9, sizeof(h9)));
        ASSERT(fe_head_line(0x81, 10, two, 2, h10, sizeof(h10)));
        ASSERT(fleet_head_import(h9, op_pub, false, &out, &replaced, &why));

        /* A record that names another operator refuses every import. */
        ASSERT(fe_tamper_record(true, NULL));
        ASSERT(!fleet_head_import(h10, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_HWM);
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_HWM);

        /* Repair the operator, then lower the record's sequence below the
         * intact seq-9 head: the older head is still refused. */
        ASSERT(fe_restore_record());
        ASSERT(fe_tamper_record(false, "3"));
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_BAD);
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_TORN);
        ASSERT(!fleet_head_import(h5, op_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_STALE);
        /* The stored head's floor cannot be assessed: refuse, never read it
         * as no stored head (which would let seq 5 in over the record's 3). */
        fleet_enrol_test_fail_floor = true;
        ASSERT(!fleet_head_import(h5, op_pub, false, &out, &replaced, &why));
        fleet_enrol_test_fail_floor = false;
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_UNREADABLE);
        ASSERT(fleet_head_import(h10, op_pub, false, &out, &replaced, &why));
        ASSERT_EQ(fleet_head_load(op_pub, &held, &why), FLEET_HEAD_OK);
        ASSERT_EQ(held.seq, (uint64_t)10);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_revokes_every_signer(void)
{
    int failures = 0;
    TEST("fleet roster head: a revoked box that rotated signers has every "
         "signer its rows bound revoked with it; a re-enrolment of that box "
         "under a new signer is refused; a box-only head still refuses the "
         "box") {
        char row1[FLEET_ENROL_MACHINE_TEXT_MAX];
        char row2[FLEET_ENROL_MACHINE_TEXT_MAX];
        char row3[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[FLEET_ENROL_HEAD_TEXT_MAX + 256];
        char box_hex[FLEET_ENROL_PUBKEY_HEX];
        char head_text[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head head;
        struct fleet_signing_key s1, s2, s3;
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32];
        const char *why = NULL;
        const char *line;
        bool appended = false, replaced = false;
        fe_isolate("head-signers");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x72, box_seed, box_pub);
        fe_key(0x73, s1.seed, s1.pubkey);
        fe_key(0x75, s2.seed, s2.pubkey);
        fe_key(0x77, s3.seed, s3.pubkey);
        g_fe_signer = &s1;
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row1, sizeof(row1)));
        g_fe_signer = &s2;   /* the same box, rotated to a second signer */
        ASSERT(fe_manager_row("studio-2", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST + 1, row2, sizeof(row2)));
        g_fe_signer = &s3;   /* ...and re-enrolling later under a third */
        ASSERT(fe_manager_row("studio-3", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST + 2, row3, sizeof(row3)));
        g_fe_signer = NULL;
        ASSERT(fleet_roster_append(row1, &why));
        ASSERT(fleet_roster_append(row2, &why));

        zcl_hex_encode(box_pub, 32, box_hex);
        (void)snprintf(body, sizeof(body), "{\"seq\":1,\"revoke\":\"%s\"}",
                       box_hex);
        ASSERT(fe_leaf_call("fleet.roster.head", "zcl.fleet.roster.head.v1",
                            body, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        line = json_get_str(json_get(&reply.data, "head"));
        ASSERT(line && fleet_head_parse(line, &head, NULL));
        ASSERT(fleet_head_revokes(&head, box_pub));
        ASSERT(fleet_head_revokes(&head, s1.pubkey));
        ASSERT(fleet_head_revokes(&head, s2.pubkey));
        ASSERT_EQ(head.n_revoked, 3u);
        (void)snprintf(head_text, sizeof(head_text), "%s", line);
        zcl_command_reply_free(&reply);

        /* Imported, the revoked box's re-enrolment under a new signer is
         * refused (the box is revoked whatever signer it brings). */
        ASSERT(fleet_head_import(head_text, pub, false, &head, &replaced,
                                 &why));
        ASSERT(!fleet_roster_import(row3, pub, &machine, &appended, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_BOX_REVOKED);

        /* A head naming only the box (no signer counterpart) still refuses
         * that box's row everywhere. */
        ASSERT(fleet_head_mint(2, FE_NOW, box_pub, 1, seed, pub, head_text,
                               sizeof(head_text), &why));
        ASSERT(fleet_head_import(head_text, pub, false, &head, &replaced,
                                 &why));
        ASSERT(!fleet_roster_import(row3, pub, &machine, &appended, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_BOX_REVOKED);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_revokes_import(void)
{
    int failures = 0;
    TEST("fleet import: a machine row for a revoked box is refused, another "
         "box still imports, and with no head file nothing is revoked") {
        char revoked_row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char other_row[FLEET_ENROL_MACHINE_TEXT_MAX];
        static char head[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out;
        struct fleet_machine machine;
        struct fleet_roster_scan scan = {0};
        uint8_t op_seed[32], op_pub[32];
        const uint8_t gone[1] = { 0x82 };
        const char *why = NULL;
        bool appended = false, replaced = false;
        fe_isolate("head-revoked");
        fe_key(0x81, op_seed, op_pub);
        ASSERT(fe_row("studio", 0x81, 0x82, FLEET_ENROL_PORT_FIRST, "",
                      revoked_row, sizeof(revoked_row)));
        ASSERT(fe_row("depot", 0x81, 0x84, FLEET_ENROL_PORT_FIRST + 1, "",
                      other_row, sizeof(other_row)));

        /* No head file: the old behaviour, a row for any box imports. */
        ASSERT(fleet_roster_import(other_row, op_pub, &machine, &appended,
                                   &why));
        ASSERT(appended);

        ASSERT(fe_head_line(0x81, 1, gone, 1, head, sizeof(head)));
        ASSERT(fleet_head_import(head, op_pub, false, &out, &replaced, &why));
        ASSERT(!fleet_roster_import(revoked_row, op_pub, &machine, &appended,
                                    &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_BOX_REVOKED);
        ASSERT(!appended);
        ASSERT(fleet_roster_scan(op_pub, NULL, NULL, &scan, &why));
        ASSERT_EQ(scan.rows, 1u);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_fails_closed(void)
{
    int failures = 0;
    TEST("fleet head: an empty, corrupt or foreign-sealed head file is "
         "never read as nothing-revoked; import and the gate provider both "
         "fail closed by name") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        static char foreign[FLEET_ENROL_HEAD_TEXT_MAX], good[FLEET_ENROL_HEAD_TEXT_MAX];
        bool replaced = false;
        static struct fleet_head out;
        struct fleet_machine machine;
        const struct zcl_fleet_roster_provider *p =
            zcl_fleet_roster_gate_provider();
        static struct zcl_fleet_head seam;
        uint8_t op_seed[32], op_pub[32];
        const uint8_t one[1] = { 0x82 };
        const char *why = NULL;
        bool appended = false;
        fe_isolate("head-closed");
        fe_key(0x81, op_seed, op_pub);
        ASSERT(fe_row("studio", 0x81, 0x84, FLEET_ENROL_PORT_FIRST, "", row,
                      sizeof(row)));
        ASSERT(fe_head_line(0x91, 1, one, 1, foreign, sizeof(foreign)));
        ASSERT(p && p->head);

        /* Absent: nothing revoked, the seam says so. */
        p->head(op_pub, &seam, p->ctx);
        ASSERT_EQ(seam.state, ZCL_FLEET_HEAD_NONE);

        /* A trusted head and its record first, then damage the head. */
        ASSERT(fe_head_line(0x81, 1, one, 1, good, sizeof(good)));
        ASSERT(fleet_head_import(good, op_pub, false, &out, &replaced, &why));
        const char *bad[] = { "\n", "garbage not a head\n", foreign };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            ASSERT(fe_put_leaf("roster.head", bad[i]));
            why = NULL;
            ASSERT_EQ(fleet_head_load(op_pub, &out, &why), FLEET_HEAD_BAD);
            ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_TORN);
            ASSERT(!fleet_roster_import(row, op_pub, &machine, &appended,
                                        &why));
            ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_HEAD_TORN);
            p->head(op_pub, &seam, p->ctx);
            ASSERT_EQ(seam.state, ZCL_FLEET_HEAD_FAILED);
            ASSERT_EQ(seam.count, 0u);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_operator_pin(void)
{
    int failures = 0;
    TEST("fleet import: the first import pins the operator; a different "
         "operator is fleet_root_changed until confirm_operator_change "
         "re-pins; a head from an operator this box does not trust never "
         "lands") {
        char row_a[FLEET_ENROL_MACHINE_TEXT_MAX];
        char row_b[FLEET_ENROL_MACHINE_TEXT_MAX];
        static char head_b[FLEET_ENROL_HEAD_TEXT_MAX];
        static struct fleet_head out;
        struct fleet_machine machine;
        uint8_t a_seed[32], a_pub[32], b_seed[32], b_pub[32];
        const uint8_t none[1] = { 0x82 };
        char pinned[128];
        char path[PATH_MAX];
        FILE *f;
        const char *why = NULL;
        bool appended = false, replaced = false;
        fe_isolate("pin");
        fe_key(0x81, a_seed, a_pub);
        fe_key(0x91, b_seed, b_pub);
        ASSERT(fe_row("studio", 0x81, 0x84, FLEET_ENROL_PORT_FIRST, "", row_a,
                      sizeof(row_a)));
        ASSERT(fe_row("depot", 0x91, 0x85, FLEET_ENROL_PORT_FIRST + 1, "",
                      row_b, sizeof(row_b)));
        ASSERT(fe_head_line(0x91, 1, none, 1, head_b, sizeof(head_b)));

        /* First import pins A. */
        ASSERT(fleet_roster_import(row_a, a_pub, &machine, &appended, &why));
        ASSERT(fleet_enrol_state_path("operator.pin", path, sizeof(path)));
        f = fopen(path, "rb");
        ASSERT(f != NULL);
        memset(pinned, 0, sizeof(pinned));
        ASSERT(fread(pinned, 1, sizeof(pinned) - 1, f) == 64);
        (void)fclose(f);
        {
            char hex[FLEET_ENROL_PUBKEY_HEX];
            zcl_hex_encode(a_pub, 32, hex);
            ASSERT_STR_EQ(pinned, hex);
        }

        /* A head sealed by B reaches a box that trusts A: refused, even when
         * the owner confirms, because this box was never told to trust B. */
        ASSERT(!fleet_head_import(head_b, a_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_CHANGED);
        ASSERT(!fleet_head_import(head_b, a_pub, true, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_CHANGED);
        ASSERT_EQ(fleet_head_load(a_pub, &out, &why), FLEET_HEAD_ABSENT);

        /* The box re-joins under B. Pinned A, trusting B: refused until the
         * owner says yes, then B is the pin. */
        ASSERT(fleet_enrol_operator_write(b_pub, &why));
        ASSERT(!fleet_roster_import(row_b, b_pub, &machine, &appended, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_CHANGED);
        ASSERT(!fleet_head_import(head_b, b_pub, false, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_ROOT_CHANGED);
        ASSERT(fleet_roster_import_pinned(row_b, b_pub, true, &machine,
                                          &appended, &why));
        ASSERT(appended);
        ASSERT(fleet_head_import(head_b, b_pub, false, &out, &replaced, &why));
        ASSERT(replaced);

        /* An unreadable pin is a refusal, never a silent re-pin. */
        ASSERT(fe_put_leaf("operator.pin", "not hex"));
        ASSERT(!fleet_head_import(head_b, b_pub, true, &out, &replaced, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_PIN_UNREADABLE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_leaves(void)
{
    int failures = 0;
    TEST("fleet roster head / fleet import through the shipped leaves: mint "
         "a head, import it, then the revoked box's row is refused by "
         "code") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[FLEET_ENROL_HEAD_TEXT_MAX + 256];
        char revoke_hex[FLEET_ENROL_PUBKEY_HEX];
        char head[FLEET_ENROL_HEAD_TEXT_MAX];
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32];
        struct zcl_command_reply reply;
        const char *line;
        fe_isolate("head-leaves");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x72, box_seed, box_pub);
        zcl_hex_encode(box_pub, 32, revoke_hex);
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row, sizeof(row)));
        {   /* the operator must hold the row to revoke the box */
            struct fleet_machine held_row;
            bool held_appended = false;
            const char *held_why = NULL;
            ASSERT(fleet_roster_import(row, pub, &held_row, &held_appended,
                                       &held_why));
        }

        /* A bad revoke entry refuses the whole list. */
        (void)snprintf(body, sizeof(body),
                       "{\"seq\":1,\"revoke\":\"%s,nothex\"}", revoke_hex);
        ASSERT(fe_leaf_call("fleet.roster.head", "zcl.fleet.roster.head.v1",
                            body, &reply));
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_HEAD_INVALID);
        zcl_command_reply_free(&reply);

        (void)snprintf(body, sizeof(body), "{\"seq\":3,\"revoke\":\"%s\"}",
                       revoke_hex);
        ASSERT(fe_leaf_call("fleet.roster.head", "zcl.fleet.roster.head.v1",
                            body, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        line = json_get_str(json_get(&reply.data, "head"));
        ASSERT(line && fleet_head_is_line(line));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "revoked_count")), 1);
        (void)snprintf(head, sizeof(head), "%s", line);
        zcl_command_reply_free(&reply);

        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\"}", head);
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                            &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "replaced")));
        zcl_command_reply_free(&reply);

        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\"}", row);
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                            &reply));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "FLEET_BOX_REVOKED");
        zcl_command_reply_free(&reply);

        /* The same head again is a no-op, and confirm_operator_change is an
         * accepted input that only the word yes honours. */
        (void)snprintf(body, sizeof(body),
                       "{\"line\":\"%s\",\"confirm_operator_change\":\"true\"}",
                       head);
        ASSERT(fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body,
                            &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(!json_get_bool(json_get(&reply.data, "replaced")));
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

/* ── fleet join records the onion of the bound datadir ──────────────────── */

/* A second valid v3 locator, distinct from FE_ONION. */
#define FE_ONION_OTHER \
    "zyxwvutsrqponmlkjihgfedcba234567zyxwvutsrqponmlkjihgfedc.onion"

/* The shipped `fleet.join` leaf. A NULL `onion` omits the field, so the
 * handler falls back to the datadir the command is bound to. */
static bool fe_join_call(const char *token, const char *onion,
                         struct zcl_command_reply *reply)
{
    char body[FLEET_ENROL_MACHINE_TEXT_MAX + 256];
    int n = onion
                ? snprintf(body, sizeof(body),
                           "{\"token\":\"%s\",\"onion\":\"%s\"}", token, onion)
                : snprintf(body, sizeof(body), "{\"token\":\"%s\"}", token);
    return n > 0 && (size_t)n < sizeof(body) &&
           fe_leaf_call("fleet.join", "zcl.fleet.join.v1", body, reply);
}

/* Join against `datadir` and read the onion back out of the signed receipt
 * the reply carries, decoded by the receipt parser. */
static bool fe_join_onion_at(const char *token, const char *datadir,
                             const char *onion, char *out, size_t cap)
{
    struct zcl_command_reply reply;
    const char *receipt = NULL;
    struct fleet_receipt parsed;
    uint8_t wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    size_t wire_len = 0;
    const char *why = NULL;
    bool ok = false;
    zcl_native_bridge_bind_rpc(datadir, 0);
    if (!fe_join_call(token, onion, &reply))
        return false;
    receipt = json_get_str(json_get(&reply.data, "receipt"));
    if (reply.exit_code == ZCL_COMMAND_EXIT_OK && receipt &&
        fleet_receipt_parse(receipt, &parsed, wire, sizeof(wire), &wire_len,
                            &why)) {
        (void)snprintf(out, cap, "%s", parsed.onion);
        ok = true;
    }
    zcl_command_reply_free(&reply);
    return ok;
}

static int test_fe_join_onion_from_datadir(void)
{
    int failures = 0;
    TEST("fleet join: the receipt records the onion of the bound datadir; an "
         "explicit --onion wins; a missing or invalid hostname leaves the "
         "column empty") {
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        char a[PATH_MAX - 64], b[PATH_MAX - 64], c[PATH_MAX - 64];
        char onion[FLEET_ENROL_ONION_MAX + 1];
        uint8_t op_seed[32], op_pub[32];
        struct fleet_invite invite;
        const char *why = NULL;
        fe_isolate("join-onion");
        ASSERT(fe_manager_key(op_seed, op_pub));
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", op_seed, op_pub,
                                 (int64_t)time(NULL), token, sizeof(token),
                                 &invite, &why));
        test_make_tmpdir(a, sizeof(a), "fleet_enrol", "join-onion-a");
        test_make_tmpdir(b, sizeof(b), "fleet_enrol", "join-onion-b");
        test_make_tmpdir(c, sizeof(c), "fleet_enrol", "join-onion-c");
        /* The persisted onion is read, with its trailing newline dropped. */
        ASSERT(fe_write_hostname(a, FE_ONION "\n"));
        ASSERT(fe_join_onion_at(token, a, NULL, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, FE_ONION);
        /* An explicit --onion wins over the file and may carry a :port. */
        ASSERT(fe_join_onion_at(token, a, FE_ONION_OTHER ":9050", onion,
                                sizeof(onion)));
        ASSERT_STR_EQ(onion, FE_ONION_OTHER ":9050");
        /* The binding decides which datadir is read, not an earlier one. */
        ASSERT(fe_write_hostname(b, FE_ONION_OTHER "\n"));
        ASSERT(fe_join_onion_at(token, b, NULL, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, FE_ONION_OTHER);
        /* No file at all: the column is empty, and the join still succeeds. */
        ASSERT(fe_join_onion_at(token, c, NULL, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, "");
        /* A file that is not a v3 locator: the column is empty. */
        ASSERT(fe_write_hostname(c, "abcdefghijklmnop.onion\n"));
        ASSERT(fe_join_onion_at(token, c, NULL, onion, sizeof(onion)));
        ASSERT_STR_EQ(onion, "");
        zcl_native_bridge_bind_rpc("", 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── a phone: the app's files directory is the only state root ──────────── */

/* The layout the Android app gives its node, with no HOME: <files>/node is
 * the datadir and <files>/state is XDG_STATE_HOME. `linked_state` names the
 * same directory through <base>/user/0, a link to <base>/data, the way
 * Android names an app's files through /data/user/0. */
struct fe_phone {
    char files[PATH_MAX / 2];
    char state[PATH_MAX / 2 + 16];
    char linked_state[PATH_MAX / 2 + 32];
    char datadir[PATH_MAX / 2 + 16];
    char db[PATH_MAX / 2 + 32];
};

#define FE_PHONE_TIP 3306844
#define FE_PHONE_HASH \
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define FE_PHONE_MONO 10000

static struct fleet_status g_fe_phone_status;

static bool fe_phone_dir(char *out, size_t cap, const char *parent,
                         const char *leaf)
{
    int n = snprintf(out, cap, "%s/%s", parent, leaf);
    return n > 0 && (size_t)n < cap && mkdir(out, 0700) == 0;
}

static bool fe_phone_layout(struct fe_phone *p)
{
    char tmp[PATH_MAX - 64], base[PATH_MAX], data[PATH_MAX / 4];
    char user[PATH_MAX / 4], link[PATH_MAX / 4];
    test_make_tmpdir(tmp, sizeof(tmp), "fleet_enrol", "phone");
    if (!realpath(tmp, base) || strlen(base) >= PATH_MAX / 8 ||
        !fe_phone_dir(data, sizeof(data), base, "data") ||
        !fe_phone_dir(user, sizeof(user), base, "user") ||
        !fe_phone_dir(p->files, sizeof(p->files), data, "files") ||
        !fe_phone_dir(p->state, sizeof(p->state), p->files, "state") ||
        !fe_phone_dir(p->datadir, sizeof(p->datadir), p->files, "node"))
        return false;
    int n = snprintf(link, sizeof(link), "%s/0", user);
    int m = snprintf(p->linked_state, sizeof(p->linked_state),
                     "%s/files/state", link);
    int k = snprintf(p->db, sizeof(p->db), "%s/node.db", p->datadir);
    return n > 0 && (size_t)n < sizeof(link) && m > 0 &&
           (size_t)m < sizeof(p->linked_state) && k > 0 &&
           (size_t)k < sizeof(p->db) && symlink(data, link) == 0;
}

static bool fe_phone_hash_at(int64_t height, char hex[65], void *ctx)
{
    (void)ctx;
    if (height != FE_PHONE_TIP)
        return false;
    (void)snprintf(hex, 65, "%s", FE_PHONE_HASH);
    return true;
}

static const struct fleet_status_local g_fe_phone_local = {
    .tip = FE_PHONE_TIP, .hash_at = fe_phone_hash_at, .ctx = NULL };

/* The wallet's fleet status over `db`, with `peers` connected. */
static const struct fleet_status *fe_phone_status(
    struct node_db *db, const struct fleet_status_peer *peers, size_t n)
{
    fleet_status_collect(db, FE_NOW, &g_fe_phone_status);
    fleet_status_apply(&g_fe_phone_status, peers, n, &g_fe_phone_local,
                       FE_PHONE_MONO);
    return &g_fe_phone_status;
}

/* Join through the shipped leaf, bound to the phone's datadir as the app's
 * command is, then import one machine the operator sealed. */
static bool fe_phone_join(const struct fe_phone *p, const uint8_t op_seed[32],
                          const uint8_t op_pub[32])
{
    char token[FLEET_ENROL_MACHINE_TEXT_MAX], row[FLEET_ENROL_MACHINE_TEXT_MAX];
    char body[FLEET_ENROL_MACHINE_TEXT_MAX + 32], recorded[PATH_MAX];
    struct fleet_invite invite;
    struct zcl_command_reply reply;
    struct stat st;
    const char *why = NULL;
    bool joined = false, imported = false;
    if (!fleet_invite_mint("phone", FE_TTL, "", op_seed, op_pub,
                           (int64_t)time(NULL), token, sizeof(token), &invite,
                           &why))
        return false;
    zcl_native_bridge_bind_rpc(p->datadir, 0);
    if (fe_join_call(token, NULL, &reply)) {
        joined = reply.exit_code == ZCL_COMMAND_EXIT_OK;
        zcl_command_reply_free(&reply);
    }
    zcl_native_bridge_bind_rpc("", 0);
    if (joined && fe_signer_row(0xa1, 0xc3, "studio", row, sizeof(row)) &&
        snprintf(body, sizeof(body), "{\"line\":\"%s\"}", row) > 0 &&
        fe_leaf_call("fleet.import", "zcl.fleet.import.v1", body, &reply)) {
        imported = reply.exit_code == ZCL_COMMAND_EXIT_OK;
        zcl_command_reply_free(&reply);
    }
    return imported &&
           snprintf(recorded, sizeof(recorded),
                    "%s/z23/dev/fleet/operator.pub", p->state) > 0 &&
           stat(recorded, &st) == 0 && S_ISREG(st.st_mode);
}

static int test_fe_phone_state_root(void)
{
    int failures = 0;
    static struct fe_phone phone;
    struct node_db db;
    struct boot_fleet_roster_counts before, after;
    struct fleet_status_peer peer = { .host = FE_ONION ":8033",
                                      .inbound = false };
    struct fleet_tip tip = { .height = FE_PHONE_TIP,
                             .fetched_at = FE_PHONE_MONO };
    const struct fleet_status *s;
    uint8_t op_seed[32], op_pub[32], root[32], key[32];
    bool present = true, manager = true, opened = false;
    TEST("fleet on a phone: with the app's files directory as the only state "
         "root and no HOME, a box that never joined is unarmed and counts "
         "nothing unverifiable; through a link the root is unverifiable; "
         "after `fleet join` the root is read and the status lists the "
         "fleet's machines and their agreement") {
        fe_isolate("phone-env");
        ASSERT(fe_phone_layout(&phone));
        ASSERT(setenv("XDG_STATE_HOME", phone.state, 1) == 0);
        ASSERT(unsetenv("HOME") == 0);
        zcl_fleet_roster_gate_start();
        boot_fleet_roster_test_reset();
        ASSERT(node_db_open(&db, phone.db));
        opened = true;
        fe_key(0xd4, op_seed, key);

        /* Never joined: no root, a state, and no refusal is counted. */
        boot_fleet_roster_counts(&before);
        ASSERT(zcl_fleet_roster_root(root, &present, &manager));
        ASSERT(!present && !manager);
        ASSERT(boot_fleet_roster_check(&db, key, FE_NOW) ==
               BOOT_FLEET_ROSTER_UNARMED);
        ASSERT(boot_fleet_roster_admits_peer(&db, key, FE_NOW));
        boot_fleet_roster_counts(&after);
        ASSERT_EQ(after.unverifiable, before.unverifiable);
        s = fe_phone_status(&db, NULL, 0);
        ASSERT(!s->member && !s->unverifiable && !s->refuses_send);
        ASSERT_EQ(s->verdict, FLEET_STATUS_NOT_MEMBER);

        /* Through the link the node refuses the state root: the reply the
         * phone gave, a member that checked nothing and refuses to send. */
        ASSERT(setenv("XDG_STATE_HOME", phone.linked_state, 1) == 0);
        boot_fleet_roster_invalidate();
        ASSERT(!zcl_fleet_roster_root(root, &present, &manager));
        ASSERT(boot_fleet_roster_check(&db, key, FE_NOW) ==
               BOOT_FLEET_ROSTER_UNVERIFIABLE);
        s = fe_phone_status(&db, NULL, 0);
        ASSERT(s->member && s->unverifiable && s->refuses_send);
        ASSERT_EQ(s->verdict, FLEET_STATUS_UNCHECKED);
        ASSERT(setenv("XDG_STATE_HOME", phone.state, 1) == 0);
        boot_fleet_roster_invalidate();

        /* Joined: the root is the operator key, read from <files>/state. */
        fe_key(0xa1, op_seed, op_pub);
        ASSERT(fe_phone_join(&phone, op_seed, op_pub));
        ASSERT(zcl_fleet_roster_root(root, &present, &manager));
        ASSERT(present && !manager && memcmp(root, op_pub, 32) == 0);
        s = fe_phone_status(&db, NULL, 0);
        ASSERT(s->member && !s->unverifiable && !s->refuses_send);
        ASSERT_EQ(s->machine_count, (size_t)1);
        ASSERT_STR_EQ(s->machines[0].name, "studio");
        ASSERT_EQ(s->verdict, FLEET_STATUS_NONE_CONNECTED);

        /* Connected over its onion, with a fresh check naming this node's
         * tip block: one machine connected, and it agrees. */
        fleet_tip_cache_reset();
        (void)snprintf(tip.hash, sizeof(tip.hash), "%s", FE_PHONE_HASH);
        fleet_tip_cache_put(FE_ONION, &tip);
        s = fe_phone_status(&db, &peer, 1);
        ASSERT_EQ(s->connected_count, (size_t)1);
        ASSERT(s->machines[0].connected);
        ASSERT_EQ(s->machines[0].agreement, FLEET_STATUS_AGREES);
        ASSERT_EQ(s->verdict, FLEET_STATUS_AGREE);
        ASSERT(!s->refuses_send);
        PASS();
    } _test_next:;
    fleet_tip_cache_reset();
    zcl_fleet_roster_provider_install(NULL);
    boot_fleet_roster_test_reset();
    if (opened)
        node_db_close(&db);
    return failures;
}

static bool fe_preview_call(const char *token, struct zcl_command_reply *reply)
{
    char body[FLEET_ENROL_MACHINE_TEXT_MAX + 32];
    int n = snprintf(body, sizeof(body), "{\"token\":\"%s\"}", token);
    return n > 0 && (size_t)n < sizeof(body) &&
        fe_leaf_call("fleet.preview", "zcl.fleet.invite_preview.v1", body, reply);
}

static int test_fe_preview(void)
{
    int failures = 0;
    TEST("fleet preview verifies invitations without creating fleet state") {
        uint8_t seed[32], pub[32];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX], hex[65];
        struct fleet_invite invite;
        struct zcl_command_reply reply;
        const char *why = NULL;
        int64_t now = (int64_t)time(NULL);
        fe_isolate("preview");
        fe_key(0x35, seed, pub);
        for (int i = 0; i < 32; ++i) (void)snprintf(hex + 2 * i, 3, "%02x", pub[i]);
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", seed, pub, now,
                                 token, sizeof(token), &invite, &why));
        ASSERT(fe_preview_call(token, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(&reply.data, "name"))), "studio");
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(&reply.data, "operator_pubkey"))), hex);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "expires_unix")), invite.expires_unix);
        zcl_command_reply_free(&reply);
        token[20] = token[20] == 'A' ? 'B' : 'A';
        ASSERT(fe_preview_call(token, &reply));
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);
        ASSERT(fe_preview_call("invalid", &reply));
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_invite_mint("studio", 1, "", seed, pub, FE_NOW,
                                 token, sizeof(token), &invite, &why));
        ASSERT(fe_preview_call(token, &reply));
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(reply.error.code, "FLEET_INVITE_EXPIRED");
        zcl_command_reply_free(&reply);
        ASSERT(access(g_fe_state, F_OK) != 0);
        ASSERT(access(g_fe_home, F_OK) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_preview_existing(void)
{
    int failures = 0;
    TEST("fleet preview preserves existing operator and box keys") {
        uint8_t seed[32], pub[32], old_seed[32], old_pub[32], pin[32], after[32];
        char token[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_invite invite;
        struct zcl_command_reply reply;
        const char *why = NULL;
        bool present = false;
        fe_isolate("preview-existing");
        ASSERT(fe_manager_key(old_seed, old_pub));
        fe_key(0x36, seed, pub);
        ASSERT(fleet_enrol_operator_write(pub, &why));
        ASSERT(fleet_invite_mint("studio", FE_TTL, "", old_seed, old_pub,
                                 (int64_t)time(NULL), token, sizeof(token), &invite, &why));
        ASSERT(fe_preview_call(token, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);
        ASSERT(fleet_enrol_operator_read(pin, &present, &why) && present);
        ASSERT(memcmp(pin, pub, sizeof(pin)) == 0);
        ASSERT(fleet_enrol_key_load(seed, after, false, &present, &why) && present);
        ASSERT(memcmp(after, old_pub, sizeof(after)) == 0);
        ASSERT(memcmp(seed, old_seed, sizeof(seed)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_preview_inputs(void)
{
    int failures = 0;
    TEST("fleet preview rejects ambiguous input and does not create state") {
        struct zcl_command_reply reply;
        fe_isolate("preview-row-empty");
        ASSERT(fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1", "{}", &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_PREVIEW_INPUT_INVALID");
        zcl_command_reply_free(&reply);
        ASSERT(fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1",
                            "{\"token\":\"x\",\"line\":\"x\"}", &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_PREVIEW_INPUT_INVALID");
        zcl_command_reply_free(&reply);
        ASSERT(!fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1",
                             "{\"line\":42}", &reply));
        ASSERT(fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1",
                            "{\"line\":\"x\"}", &reply));
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);
        ASSERT(access(g_fe_state, F_OK) != 0);
        ASSERT(access(g_fe_home, F_OK) != 0);
        ASSERT(fe_leaf_call("fleet.machines", "zcl.fleet.machines.v1", "{}", &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "total")), 0);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_preview_row(void)
{
    int failures = 0;
    TEST("fleet machine preview is advisory and observes later revocation") {
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32];
        uint8_t before[32], after[32];
        char path[FLEET_ENROL_PATH_MAX];
        FILE *file;
        char row[FLEET_ENROL_MACHINE_TEXT_MAX], body[FLEET_ENROL_MACHINE_TEXT_MAX + 64];
        char head_text[FLEET_ENROL_HEAD_TEXT_MAX];
        struct fleet_machine machine;
        static struct fleet_head head;
        struct zcl_command_reply reply;
        const char *why = NULL;
        bool replaced = false, appended = false;
        fe_isolate("preview-row");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_manager_row("studio", 0x72, seed, pub, FLEET_ENROL_PORT_FIRST,
                              row, sizeof(row)));
        ASSERT(fleet_enrol_state_path_existing("box.ed25519", path, sizeof(path)));
        file = fopen(path, "rb");
        ASSERT(file != NULL);
        ASSERT_EQ(fread(before, 1, sizeof(before), file), sizeof(before));
        ASSERT(fclose(file) == 0);
        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\"}", row);
        ASSERT(fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1", body, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(&reply.data, "kind"))), "machine");
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(&reply.data, "name"))), "studio");
        ASSERT_STR_EQ(fe_s(json_get_str(json_get(&reply.data, "onion"))), FE_ONION);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "relay_port")), FLEET_ENROL_PORT_FIRST);
        zcl_command_reply_free(&reply);
        file = fopen(path, "rb");
        ASSERT(file != NULL);
        ASSERT_EQ(fread(after, 1, sizeof(after), file), sizeof(after));
        ASSERT(fclose(file) == 0);
        ASSERT(memcmp(before, after, sizeof(before)) == 0);
        ASSERT(fleet_enrol_state_path_existing("operator.pin", path, sizeof(path)));
        ASSERT(access(path, F_OK) != 0);
        ASSERT(fleet_enrol_state_path_existing("machines.roster", path, sizeof(path)));
        ASSERT(access(path, F_OK) != 0);
        ASSERT(fleet_enrol_state_path_existing("fleet.lock", path, sizeof(path)));
        ASSERT(access(path, F_OK) != 0);
        ASSERT(fleet_machine_parse(row, pub, &machine, NULL));
        fe_key(0x72, box_seed, box_pub);
        ASSERT(fleet_head_mint(1, FE_NOW, box_pub, 1, seed, pub, head_text,
                               sizeof(head_text), &why));
        ASSERT(fleet_head_import(head_text, pub, false, &head, &replaced, &why));
        ASSERT(fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1", body, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_BOX_REVOKED");
        zcl_command_reply_free(&reply);
        ASSERT(!fleet_roster_import(row, pub, &machine, &appended, &why));
        ASSERT_STR_EQ(fe_s(why), FLEET_ENROL_WHY_BOX_REVOKED);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_preview_conflicts(void)
{
    int failures = 0;
    TEST("fleet preview refuses name conflicts and a different pinned root") {
        uint8_t seed[32], pub[32], other_seed[32], other_pub[32];
        char row[FLEET_ENROL_MACHINE_TEXT_MAX], other[FLEET_ENROL_MACHINE_TEXT_MAX];
        char body[FLEET_ENROL_MACHINE_TEXT_MAX + 64];
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        const char *why = NULL;
        bool appended = false;
        fe_isolate("preview-conflicts");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_manager_row("studio", 0x61, seed, pub, FLEET_ENROL_PORT_FIRST,
                              row, sizeof(row)));
        ASSERT(fleet_roster_import(row, pub, &machine, &appended, &why));
        ASSERT(fe_manager_row("studio", 0x62, seed, pub, FLEET_ENROL_PORT_FIRST,
                              other, sizeof(other)));
        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\"}", other);
        ASSERT(fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1", body, &reply));
        ASSERT_STR_EQ(fe_s(reply.error.evidence), FLEET_ENROL_WHY_NAME_TAKEN);
        zcl_command_reply_free(&reply);
        fe_key(0x63, other_seed, other_pub);
        ASSERT(fleet_enrol_operator_write(other_pub, &why));
        ASSERT(fe_manager_row("other", 0x64, other_seed, other_pub,
                              FLEET_ENROL_PORT_FIRST, other, sizeof(other)));
        (void)snprintf(body, sizeof(body), "{\"line\":\"%s\"}", other);
        ASSERT(fe_leaf_call("fleet.preview", "zcl.fleet.preview.v1", body, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_ROOT_CHANGED");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

/* ── fleet.roster.revoke ────────────────────────────────────────────────── */

#define FE_REVOKE_YES ",\"confirm_revoke\":\"yes\""

static bool fe_revoke_call(const uint8_t box[32], const char *tail,
                           struct zcl_command_reply *reply)
{
    char hex[FLEET_ENROL_PUBKEY_HEX], body[256];
    zcl_hex_encode(box, 32, hex);
    (void)snprintf(body, sizeof(body), "{\"box_pubkey\":\"%s\"%s}", hex, tail);
    return fe_leaf_call("fleet.roster.revoke", "zcl.fleet.roster.revoke.v1",
                        body, reply);
}

/* The gate's answer to one new fleet-scope note from `host`. */
static enum fleet_board_result fe_screen_note(struct node_db *db,
                                              const uint8_t host[32],
                                              int64_t now)
{
    static struct fleet_board_post post;
    memset(&post, 0, sizeof(post));
    post.kind = FLEET_BOARD_KIND_NOTE;
    post.scope = FLEET_BOARD_SCOPE_FLEET;
    (void)snprintf(post.agent, sizeof(post.agent), "worker");
    memcpy(post.host_pubkey, host, 32);
    return boot_fleet_roster_screen_post(db, &post, now);
}

static enum fleet_head_state fe_head_state(const uint8_t op[32])
{
    static struct fleet_head held;
    return fleet_head_load(op, &held, NULL);
}

static bool fe_revoke_db_open(struct node_db *db, const char *dd)
{
    char path[PATH_MAX + 16];
    memset(db, 0, sizeof(*db));
    return snprintf(path, sizeof(path), "%s/node.db", dd) > 0 &&
           node_db_open(db, path);
}

static int test_fe_revoke_refusals(void)
{
    int failures = 0;
    TEST("fleet roster revoke: an unknown key, a bad key, no confirm word, a "
         "box without the operator key and an untrusted head each refuse by "
         "name and change nothing") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32];
        uint8_t ghost_seed[32], ghost_pub[32];
        const char *why = NULL;
        bool appended = false;

        fe_isolate("revoke-not-operator");
        fe_key(0x72, box_seed, box_pub);
        ASSERT(fe_revoke_call(box_pub, FE_REVOKE_YES, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_REVOKE_NOT_OPERATOR");
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_OPERATOR_UNKNOWN);
        zcl_command_reply_free(&reply);
        /* A member holds a key of its own, which is not the operator's. */
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0xb7, ghost_seed, ghost_pub);
        ASSERT(fleet_enrol_operator_write(ghost_pub, &why));
        ASSERT(fe_revoke_call(box_pub, FE_REVOKE_YES, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_REVOKE_NOT_OPERATOR");
        ASSERT(!reply.error.mutated);
        zcl_command_reply_free(&reply);
        ASSERT_EQ(fe_head_state(ghost_pub), FLEET_HEAD_ABSENT);

        fe_isolate("revoke-refusals");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row, sizeof(row)));
        ASSERT(fleet_roster_import(row, pub, &machine, &appended, &why));

        ASSERT(fe_leaf_call("fleet.roster.revoke", "zcl.fleet.roster.revoke.v1",
                            "{\"box_pubkey\":\"not-hex\"}", &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_HEAD_INVALID");
        zcl_command_reply_free(&reply);

        ASSERT(fe_revoke_call(ghost_pub, FE_REVOKE_YES, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_REVOKE_BOX_UNKNOWN");
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_REVOKE_UNKNOWN);
        ASSERT(strstr(reply.error.message, "fleet machines") != NULL);
        ASSERT(!reply.error.mutated);
        zcl_command_reply_free(&reply);

        /* No word, and any word but the exact one: says what it would do. */
        ASSERT(fe_revoke_call(box_pub, "", &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_REVOKE_UNCONFIRMED");
        ASSERT(strstr(reply.error.message, "studio") != NULL);
        ASSERT(strstr(reply.error.message, "sequence 1") != NULL);
        ASSERT(!reply.error.mutated);
        zcl_command_reply_free(&reply);
        ASSERT(fe_revoke_call(box_pub, ",\"confirm_revoke\":\"Yes\"", &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_REVOKE_UNCONFIRMED");
        zcl_command_reply_free(&reply);
        ASSERT_EQ(fe_head_state(pub), FLEET_HEAD_ABSENT);

        /* A head that cannot be trusted is never "nothing revoked yet". */
        ASSERT(fe_put_leaf("roster.head", "not a head\n"));
        ASSERT(fe_revoke_call(box_pub, FE_REVOKE_YES, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_HEAD_UNREADABLE");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static bool fe_head_mint_call(uint64_t seq, const uint8_t *revoke,
                              const uint8_t *drop, struct zcl_command_reply *r)
{
    char body[FLEET_ENROL_HEAD_TEXT_MAX + 256], hex[FLEET_ENROL_PUBKEY_HEX];
    int n = snprintf(body, sizeof(body), "{\"seq\":%llu",
                     (unsigned long long)seq);
    if (revoke) {
        zcl_hex_encode(revoke, 32, hex);
        n += snprintf(body + n, sizeof(body) - (size_t)n, ",\"revoke\":\"%s\"",
                      hex);
    }
    if (drop) {
        zcl_hex_encode(drop, 32, hex);
        n += snprintf(body + n, sizeof(body) - (size_t)n,
                      ",\"drop_revoked\":\"%s\"", hex);
    }
    (void)snprintf(body + n, sizeof(body) - (size_t)n, "}");
    return fe_leaf_call("fleet.roster.head", "zcl.fleet.roster.head.v1", body,
                        r);
}

static int test_fe_head_keeps_held_revocations(void)
{
    int failures = 0;
    TEST("fleet roster head: a higher head naming only B keeps A revoked; "
         "only the named drop_revoked switch lets A back, and the reply "
         "names the key it dropped") {
        char row_a[FLEET_ENROL_MACHINE_TEXT_MAX], row_b[FLEET_ENROL_MACHINE_TEXT_MAX];
        char a_hex[FLEET_ENROL_PUBKEY_HEX];
        static struct fleet_head head;
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32], a_seed[32], a_pub[32], b_seed[32], b_pub[32];
        const char *why = NULL, *line;
        bool appended = false;
        fe_isolate("head-keeps");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x72, a_seed, a_pub);
        fe_key(0x76, b_seed, b_pub);
        zcl_hex_encode(a_pub, 32, a_hex);
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row_a, sizeof(row_a)));
        ASSERT(fe_manager_row("depot", 0x76, seed, pub,
                              FLEET_ENROL_PORT_FIRST + 1, row_b, sizeof(row_b)));
        ASSERT(fleet_roster_import(row_a, pub, &machine, &appended, &why));
        ASSERT(fleet_roster_import(row_b, pub, &machine, &appended, &why));

        /* Revoke A the shipped way: the held head is seq 1 and names A. */
        ASSERT(fe_revoke_call(a_pub, FE_REVOKE_YES, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);

        /* A higher head that names only B must not let A back. */
        ASSERT(fe_head_mint_call(2, b_pub, NULL, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        line = json_get_str(json_get(&reply.data, "head"));
        ASSERT(line && fleet_head_parse(line, &head, NULL));
        ASSERT(fleet_head_revokes(&head, a_pub));
        ASSERT(fleet_head_revokes(&head, b_pub));
        ASSERT_STR_EQ(fe_s(fd_cstr(&reply.data, "dropped")), "");
        zcl_command_reply_free(&reply);

        /* The explicit switch drops A (and its signer), and says so. */
        ASSERT(fe_head_mint_call(2, b_pub, a_pub, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        line = json_get_str(json_get(&reply.data, "head"));
        ASSERT(line && fleet_head_parse(line, &head, NULL));
        ASSERT(!fleet_head_revokes(&head, a_pub));
        ASSERT(fleet_head_revokes(&head, b_pub));
        ASSERT(strstr(fe_s(fd_cstr(&reply.data, "dropped")), a_hex) != NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_head_drop_keeps_shared_signer(void)
{
    int failures = 0;
    TEST("fleet roster head: boxes A and C name the same signer key S; "
         "dropping A leaves S revoked because C still is, and dropping both "
         "lets S go") {
        char row_a[FLEET_ENROL_MACHINE_TEXT_MAX], row_c[FLEET_ENROL_MACHINE_TEXT_MAX];
        static struct fleet_head head;
        static struct fleet_signing_key signer;
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32], a_seed[32], a_pub[32], c_seed[32], c_pub[32];
        uint8_t both[64];
        char both_hex[2 * FLEET_ENROL_PUBKEY_HEX];
        const char *why = NULL, *line;
        bool appended = false;
        fe_isolate("head-shared-signer");
        ASSERT(fe_manager_key(seed, pub));
        fe_key(0x72, a_seed, a_pub);
        fe_key(0x76, c_seed, c_pub);
        fe_key(0x73, signer.seed, signer.pubkey);
        g_fe_signer = &signer;
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row_a, sizeof(row_a)));
        ASSERT(fe_manager_row("depot", 0x76, seed, pub,
                              FLEET_ENROL_PORT_FIRST + 1, row_c, sizeof(row_c)));
        g_fe_signer = NULL;
        ASSERT(fleet_roster_import(row_a, pub, &machine, &appended, &why));
        ASSERT(fleet_roster_import(row_c, pub, &machine, &appended, &why));

        /* Revoke A, then C: the held head names A, C and S. */
        ASSERT(fe_revoke_call(a_pub, FE_REVOKE_YES, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);
        ASSERT(fe_revoke_call(c_pub, FE_REVOKE_YES, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);

        /* Drop A alone: S is still C's signer, so it stays revoked. */
        ASSERT(fe_head_mint_call(3, NULL, a_pub, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        line = json_get_str(json_get(&reply.data, "head"));
        ASSERT(line && fleet_head_parse(line, &head, NULL));
        ASSERT(!fleet_head_revokes(&head, a_pub));
        ASSERT(fleet_head_revokes(&head, c_pub));
        ASSERT(fleet_head_revokes(&head, signer.pubkey));
        zcl_command_reply_free(&reply);

        /* Drop both: nothing names S any more, so it goes too. */
        memcpy(both, a_pub, 32);
        memcpy(both + 32, c_pub, 32);
        zcl_hex_encode(both, 32, both_hex);
        both_hex[FLEET_ENROL_PUBKEY_HEX - 1] = ',';
        zcl_hex_encode(both + 32, 32, both_hex + FLEET_ENROL_PUBKEY_HEX);
        {
            char body[512];
            (void)snprintf(body, sizeof(body),
                           "{\"seq\":3,\"drop_revoked\":\"%s\"}", both_hex);
            ASSERT(fe_leaf_call("fleet.roster.head", "zcl.fleet.roster.head.v1",
                                body, &reply));
        }
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        line = json_get_str(json_get(&reply.data, "head"));
        ASSERT(line && fleet_head_parse(line, &head, NULL));
        ASSERT(!fleet_head_revokes(&head, a_pub));
        ASSERT(!fleet_head_revokes(&head, c_pub));
        ASSERT(!fleet_head_revokes(&head, signer.pubkey));
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    g_fe_signer = NULL;
    return failures;
}

/* Damage the recorded operator key (operator.pub) in one named way; false
 * when the damage could not be made (a privileged runner reads through mode
 * 000). The link case points at a file holding a VALID 64-hex pin, so the
 * only thing wrong is the symlink itself. */
static bool fe_break_pin(bool as_link, const uint8_t pub[32])
{
    char path[PATH_MAX], target[PATH_MAX], hex[FLEET_ENROL_PUBKEY_HEX];
    FILE *f;
    if (!fleet_enrol_state_path("operator.pub", path, sizeof(path)))
        return false;
    (void)unlink(path);
    if (as_link) {
        zcl_hex_encode(pub, 32, hex);
        (void)snprintf(target, sizeof(target), "%s.real", path);
        f = fopen(target, "wb");
        if (!f || fputs(hex, f) < 0 || fclose(f) != 0)
            return false;
        return symlink(target, path) == 0;
    }
    f = fopen(path, "wb");
    if (!f || fclose(f) != 0 || chmod(path, 0) != 0)
        return false;
    return fopen(path, "rb") == NULL;
}

/* One way of damaging the pin, run on its own so each way has its own red. */
static int fe_operator_closed_case(bool as_link)
{
    int failures = 0;
    char dd[PATH_MAX], path[PATH_MAX];
    struct node_db db;
    uint8_t seed[32], pub[32], pin[32], root[32];
    const char *why = NULL;
    bool present = true, manager = true, opened = false;
    const int64_t now = (int64_t)time(NULL);
    TEST(as_link ? "fleet gate: an operator pin that is a symlink to a valid "
                   "pin closes the gate and the peer is refused"
                 : "fleet gate: an operator pin with no read permission closes "
                   "the gate and the peer is refused") {
        fe_isolate(as_link ? "operator-link" : "operator-mode");
        ASSERT(fe_datadir(dd, sizeof(dd), "operator-closed-dd"));
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_revoke_db_open(&db, dd));
        opened = true;
        zcl_fleet_roster_provider_install(zcl_fleet_roster_gate_provider());
        boot_fleet_roster_test_reset();
        /* Never joined, no head: the gate is unarmed and admits. */
        ASSERT(fleet_enrol_operator_read(pin, &present, &why) && !present);
        ASSERT(boot_fleet_roster_admits_peer(&db, pub, now));
        ASSERT(fe_break_pin(as_link, pub));
        ASSERT(!fleet_enrol_operator_read(pin, &present, &why));
        ASSERT(!present);
        ASSERT(!zcl_fleet_roster_root(root, &present, &manager));
        boot_fleet_roster_test_reset();
        ASSERT(!boot_fleet_roster_admits_peer(&db, pub, now));
        PASS();
    } _test_next:;
    if (fleet_enrol_state_path("operator.pub", path, sizeof(path))) {
        (void)chmod(path, 0600);
        (void)unlink(path);
    }
    zcl_fleet_roster_provider_install(NULL);
    boot_fleet_roster_test_reset();
    if (opened)
        node_db_close(&db);
    return failures;
}

static int test_fe_operator_unreadable_closes(void)
{
    return fe_operator_closed_case(false) + fe_operator_closed_case(true);
}

static int test_fe_revoke_gate(void)
{
    int failures = 0;
    TEST("fleet roster revoke: the gate refuses the machine's new posts and "
         "peer, its row stays readable, a restart keeps it, running it twice "
         "is one revocation, and a higher head without it lets it back") {
        char row[FLEET_ENROL_MACHINE_TEXT_MAX];
        char row2[FLEET_ENROL_MACHINE_TEXT_MAX];
        char head_text[FLEET_ENROL_HEAD_TEXT_MAX];
        char dd[PATH_MAX];
        static struct fleet_head head;
        struct fleet_signing_key signer, signer2;
        struct fleet_machine machine;
        struct zcl_command_reply reply;
        struct node_db db;
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32];
        uint8_t box2_seed[32], box2_pub[32];
        const char *why = NULL;
        const char *line;
        bool appended = false, replaced = false;
        /* Past the cached roster: the leaf runs in another process. */
        const int64_t now = (int64_t)time(NULL);
        const int64_t later = now + BOOT_FLEET_ROSTER_TTL_S + 1;

        fe_isolate("revoke-gate");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_datadir(dd, sizeof(dd), "revoke-gate-dd"));
        fe_key(0x72, box_seed, box_pub);
        fe_key(0x76, box2_seed, box2_pub);
        fe_key(0x73, signer.seed, signer.pubkey);
        fe_key(0x75, signer2.seed, signer2.pubkey);
        g_fe_signer = &signer;
        ASSERT(fe_manager_row("studio", 0x72, seed, pub,
                              FLEET_ENROL_PORT_FIRST, row, sizeof(row)));
        g_fe_signer = &signer2;
        ASSERT(fe_manager_row("depot", 0x76, seed, pub,
                              FLEET_ENROL_PORT_FIRST + 1, row2, sizeof(row2)));
        g_fe_signer = NULL;
        ASSERT(fleet_roster_import(row, pub, &machine, &appended, &why));
        ASSERT(fleet_roster_import(row2, pub, &machine, &appended, &why));

        ASSERT(fe_revoke_db_open(&db, dd));
        zcl_fleet_roster_provider_install(zcl_fleet_roster_gate_provider());
        boot_fleet_roster_test_reset();
        ASSERT_EQ(boot_fleet_roster_check(&db, signer.pubkey, now),
                  BOOT_FLEET_ROSTER_UNARMED);
        ASSERT_EQ(fe_screen_note(&db, signer.pubkey, now), FLEET_BOARD_OK);

        /* The leaf: the head it stores names the box AND its signer. */
        ASSERT(fe_revoke_call(box_pub, FE_REVOKE_YES, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(fd_cstr(&reply.data, "name"), "studio");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "seq")), 1);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "revoked_count")), 2);
        ASSERT(!json_get_bool(json_get(&reply.data, "already_revoked")));
        line = fd_cstr(&reply.data, "head");
        ASSERT(line && fleet_head_parse(line, &head, NULL));
        ASSERT(fleet_head_revokes(&head, box_pub));
        ASSERT(fleet_head_revokes(&head, signer.pubkey));
        /* It says what it did not take away. */
        ASSERT(strstr(fd_cstr(&reply.data, "left_standing"), "ssh") != NULL);
        /* And that one row carries this head to the other machines. */
        ASSERT(json_get_bool(json_get(&reply.data, "board_carries")));
        zcl_command_reply_free(&reply);

        /* The gate on this node: posts and the peer refused, the other kept. */
        ASSERT_EQ(boot_fleet_roster_check(&db, signer.pubkey, later),
                  BOOT_FLEET_ROSTER_NOT_MEMBER);
        ASSERT_EQ(fe_screen_note(&db, signer.pubkey, later),
                  FLEET_BOARD_ERR_ROLE);
        ASSERT(!boot_fleet_roster_admits_peer(&db, signer.pubkey, later));
        ASSERT_EQ(fe_screen_note(&db, signer2.pubkey, later), FLEET_BOARD_OK);

        /* The escape hatch is what it says: the gate off enforces no head. */
        boot_fleet_roster_set_gate(BOOT_FLEET_ROSTER_GATE_OFF);
        ASSERT_EQ(boot_fleet_roster_check(&db, signer.pubkey, later),
                  BOOT_FLEET_ROSTER_UNARMED);
        boot_fleet_roster_set_gate(BOOT_FLEET_ROSTER_GATE_DEFAULT);

        /* A restart: nothing in memory, a store opened again. */
        node_db_close(&db);
        boot_fleet_roster_test_reset();
        ASSERT(fe_revoke_db_open(&db, dd));
        ASSERT_EQ(boot_fleet_roster_check(&db, signer.pubkey, later),
                  BOOT_FLEET_ROSTER_NOT_MEMBER);
        ASSERT_EQ(fe_screen_note(&db, signer.pubkey, later),
                  FLEET_BOARD_ERR_ROLE);

        /* History is not rewritten. */
        ASSERT(fe_leaf_call("fleet.machines", "zcl.fleet.machines.v1", "{}",
                            &reply));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "total")), 2);
        zcl_command_reply_free(&reply);

        /* Twice is once: no word needed, no new sequence. */
        ASSERT(fe_revoke_call(box_pub, "", &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "already_revoked")));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "seq")), 1);
        ASSERT(json_get(&reply.data, "head") == NULL);
        zcl_command_reply_free(&reply);

        /* A second machine adds to the head and keeps the first. */
        ASSERT(fe_revoke_call(box2_pub, FE_REVOKE_YES, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "seq")), 2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "revoked_count")), 4);
        zcl_command_reply_free(&reply);
        ASSERT_EQ(fleet_head_load(pub, &head, &why), FLEET_HEAD_OK);
        ASSERT(fleet_head_revokes(&head, signer.pubkey));
        ASSERT(fleet_head_revokes(&head, signer2.pubkey));

        /* The way back is the sequence rule the head already has. */
        ASSERT(fleet_head_mint(3, now, box_pub, 0, seed, pub, head_text,
                               sizeof(head_text), &why));
        ASSERT(fleet_head_import(head_text, pub, false, &head, &replaced, &why));
        boot_fleet_roster_invalidate();
        ASSERT_EQ(fe_screen_note(&db, signer.pubkey, later), FLEET_BOARD_OK);

        node_db_close(&db);
        zcl_fleet_roster_provider_install(NULL);
        boot_fleet_roster_test_reset();
        PASS();
    } _test_next:;
    return failures;
}

static int test_fe_revoke_admit(void)
{
    int failures = 0;
    TEST("fleet admit: a machine this box revoked, or a new box under its "
         "signer key, is refused by name and adds no row; an untrusted head "
         "refuses every admit") {
        char dd[PATH_MAX];
        static struct fleet_signing_key signer;
        struct fe_lines lines = {0};
        struct zcl_command_reply reply;
        uint8_t seed[32], pub[32], box_seed[32], box_pub[32];
        const char *why = NULL;

        fe_isolate("revoke-admit");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_datadir(dd, sizeof(dd), "revoke-admit-dd"));
        fe_key(0x72, box_seed, box_pub);
        fe_key(0x73, signer.seed, signer.pubkey);
        g_fe_signer = &signer;
        ASSERT(fe_admit_with("studio", 0x72, seed, pub, dd, NULL, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);
        ASSERT(fe_revoke_call(box_pub, FE_REVOKE_YES, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);

        ASSERT(fe_admit_with("studio", 0x72, seed, pub, dd, NULL, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_BOX_REVOKED");
        ASSERT_STR_EQ(reply.error.evidence, FLEET_ENROL_WHY_BOX_REVOKED);
        ASSERT(strstr(reply.error.message, "fleet roster head") != NULL);
        ASSERT(json_get(&reply.data, "machine_line") == NULL);
        zcl_command_reply_free(&reply);
        ASSERT(fe_admit_with("depot", 0x76, seed, pub, dd, NULL, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_BOX_REVOKED");
        zcl_command_reply_free(&reply);
        g_fe_signer = NULL;
        ASSERT(fleet_roster_each_line(fe_lines_visit, &lines, &why));
        ASSERT_EQ(lines.n, (size_t)1);

        /* A clean box is still admitted past a head that names others. */
        ASSERT(fe_admit_with("depot", 0x76, seed, pub, dd, NULL, &reply));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);

        ASSERT(fe_put_leaf("roster.head", "not a head\n"));
        ASSERT(fe_admit_with("annex", 0x78, seed, pub, dd, NULL, &reply));
        ASSERT_STR_EQ(reply.error.code, "FLEET_HEAD_UNREADABLE");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    g_fe_signer = NULL;
    return failures;
}

/* The doctor's answer for one fleetstatus reply, next to its roster_gate row. */
static bool fe_gate_doctor(const char *dir, const char *status,
                           struct zcl_command_reply *reply)
{
    g_fd_gate = status;
    return fd_run(dir, reply);
}

static int test_fd_roster_gate_row(void)
{
    int failures = 0;
    TEST("fleet doctor: fleet scope with the roster gate off warns, an "
         "enforcing gate or no fleet scope does not, and the row never moves "
         "the top-level state or next") {
        char dir[PATH_MAX], state[32], next[256];
        struct zcl_command_reply reply;
        const struct json_value *row = NULL;
        uint8_t op_seed[32], op_pub[32];
        const char *why = NULL;
        int64_t now = (int64_t)time(NULL);
        fe_isolate("doctor-gate");
        fe_key(0xc1, op_seed, op_pub);
        ASSERT(fleet_enrol_operator_write(op_pub, &why));
        ASSERT(fd_make_datadir("doctor-gate-dd", 1, now + 10 * 86400, dir,
                               sizeof(dir)));
        g_fd_node_up = true;
        node_rpc_client_set_test_hook(fd_rpc_hook);

        ASSERT(fe_gate_doctor(dir, "{\"member\":true,\"roster_gate\":\"on\","
                                   "\"roster_enforcing\":true}", &reply));
        row = fd_check_row(&reply, "roster_gate");
        ASSERT_STR_EQ(fd_cstr(row, "state"), "ok");
        ASSERT(json_get(row, "warning") == NULL);
        ASSERT(strstr(fd_cstr(row, "detail"), "enforcing") != NULL);
        ASSERT(json_get_bool(json_get(row, "informational")));
        (void)snprintf(state, sizeof(state), "%s", fd_cstr(&reply.data, "state"));
        (void)snprintf(next, sizeof(next), "%s", fd_cstr(&reply.data, "next"));
        zcl_command_reply_free(&reply);

        /* Off by the flag: a warning that names it, and nothing else moves. */
        ASSERT(fe_gate_doctor(dir, "{\"member\":true,\"roster_gate\":\"off\","
                                   "\"roster_enforcing\":false}", &reply));
        row = fd_check_row(&reply, "roster_gate");
        ASSERT_STR_EQ(fd_cstr(row, "state"), "ok");
        ASSERT(strstr(fd_cstr(row, "warning"), "-fleetrostergate=0") != NULL);
        ASSERT(strstr(fd_cstr(row, "warning"), "revocations") != NULL);
        ASSERT_STR_EQ(fd_cstr(&reply.data, "state"), state);
        ASSERT_STR_EQ(fd_cstr(&reply.data, "next"), next);
        zcl_command_reply_free(&reply);

        /* Not armed: the flag was never given, and the gate decides nothing. */
        ASSERT(fe_gate_doctor(dir, "{\"member\":true,\"roster_gate\":\"default\","
                                   "\"roster_enforcing\":false}", &reply));
        row = fd_check_row(&reply, "roster_gate");
        ASSERT(strstr(fd_cstr(row, "warning"), "run the manager with "
                                               "-fleetrostergate to publish") != NULL);
        ASSERT_STR_EQ(fd_cstr(&reply.data, "state"), state);
        zcl_command_reply_free(&reply);

        /* Flag given but no sealed row held: the advice is not to pass it. */
        ASSERT(fe_gate_doctor(dir, "{\"member\":true,\"roster_gate\":\"on\","
                                   "\"roster_enforcing\":false}", &reply));
        row = fd_check_row(&reply, "roster_gate");
        ASSERT(strstr(fd_cstr(row, "warning"), "until a sealed roster row") != NULL);
        ASSERT(strstr(fd_cstr(row, "warning"), "run the manager with") == NULL);
        ASSERT_STR_EQ(fd_cstr(&reply.data, "state"), state);
        zcl_command_reply_free(&reply);

        /* No fleet scope: nothing to warn about, whatever the flag says. */
        ASSERT(fe_gate_doctor(dir, "{\"member\":false,\"roster_gate\":\"off\","
                                   "\"roster_enforcing\":false}", &reply));
        row = fd_check_row(&reply, "roster_gate");
        ASSERT_STR_EQ(fd_cstr(row, "state"), "ok");
        ASSERT(json_get(row, "warning") == NULL);
        zcl_command_reply_free(&reply);

        /* A node that does not report it: unknown, never guessed. */
        ASSERT(fe_gate_doctor(dir, NULL, &reply));
        row = fd_check_row(&reply, "roster_gate");
        ASSERT_STR_EQ(fd_cstr(row, "state"), "unknown");
        ASSERT_STR_EQ(fd_cstr(&reply.data, "state"), state);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    g_fd_gate = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* The node half of that row, through the real provider and an empty store. */
static int test_fst_roster_gate_fields(void)
{
    int failures = 0;
    TEST("fleet status: a fleet root with no sealed row reports the gate not "
         "enforcing, and -fleetrostergate=0 reports off") {
        static struct fleet_status status;
        char dd[PATH_MAX];
        struct json_value out;
        struct node_db db;
        uint8_t seed[32], pub[32];
        const int64_t now = (int64_t)time(NULL);
        fe_isolate("status-gate");
        ASSERT(fe_manager_key(seed, pub));
        ASSERT(fe_datadir(dd, sizeof(dd), "status-gate-dd"));
        ASSERT(fe_revoke_db_open(&db, dd));
        zcl_fleet_roster_provider_install(zcl_fleet_roster_gate_provider());
        boot_fleet_roster_test_reset();
        fleet_status_collect(&db, now, &status);
        ASSERT(status.member);
        ASSERT(!status.roster_enforcing);
        ASSERT_EQ(status.roster_gate, BOOT_FLEET_ROSTER_GATE_DEFAULT);
        boot_fleet_roster_set_gate(BOOT_FLEET_ROSTER_GATE_OFF);
        fleet_status_collect(&db, now, &status);
        json_init(&out);
        fleet_status_render(&status, &out);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "roster_gate")), "off");
        ASSERT(!json_get_bool(json_get(&out, "roster_enforcing")));
        json_free(&out);
        node_db_close(&db);
        zcl_fleet_roster_provider_install(NULL);
        boot_fleet_roster_test_reset();
        PASS();
    } _test_next:;
    return failures;
}

int test_fleet_enrol(void)
{
    int failures = 0;
    failures += test_fe_invite_round_trip();
    failures += test_fe_preview();
    failures += test_fe_preview_existing();
    failures += test_fe_preview_row();
    failures += test_fe_preview_inputs();
    failures += test_fe_preview_conflicts();
    failures += test_fe_invite_tampered();
    failures += test_fe_invite_bounds();
    failures += test_fe_invite_ttl_flag();
    failures += test_fe_qr_pairing();
    failures += test_fe_qr_bad_invite();
    failures += test_fe_qr_default();
    failures += test_fe_receipt();
    failures += test_fe_roster_seal();
    failures += test_fe_roster_admission();
    failures += test_fe_roster_memo();
    failures += test_fe_roster_import();
    failures += test_fe_replay();
    failures += test_fe_invite_nonce_fresh();
    failures += test_fe_admit_two_machines();
    failures += test_fe_bridge();
    failures += test_fe_bridge_nul();
    failures += test_fe_ssh_record();
    failures += test_fe_onion_grammar();
    failures += test_fe_onion_from_datadir();
    failures += test_fe_onion_refused_at_mint();
    failures += test_fe_join_onion_from_datadir();
    failures += test_fe_phone_state_root();
    failures += test_fe_machines_collapse();
    failures += test_fe_roster_import_refresh();
    failures += test_fe_roles_machine();
    failures += test_fe_machines_page();
    failures += test_fe_render();
    failures += test_fd_pcn_format();
    failures += test_fd_empty_datadir();
    failures += test_fd_transport_and_warning();
    failures += test_fd_shared_noise();
    failures += test_fd_expired_delegation();
    failures += test_fd_bounded();
    failures += test_fd_no_secret_material();
    failures += test_fd_default_target();
    failures += test_fd_unreadable_store();
    failures += test_fe_anchor_verdicts();
    failures += test_fe_anchor_reported_not_enforced();
    failures += test_fe_admit_requires_anchor();
    failures += test_fe_import_requires_anchor();
    failures += test_fe_anchor_require_spelling();
    failures += test_fe_admitted_machine_line();
    failures += test_fe_admit_append_refusal();
    failures += test_fe_anchor_unreadable_fails_closed();
    failures += test_fe_anchor_rotation_and_invite();
    failures += test_fe_roster_gate_provider();
    failures += test_fe_head_codec();
    failures += test_fe_head_sequence();
    failures += test_fe_head_lock_race();
    failures += test_fe_head_corrupt_no_rollback();
    failures += test_fe_head_torn_crash();
    failures += test_fe_import_partial_is_honest();
    failures += test_fe_head_pair_failed_write();
    failures += test_fe_head_pair_failed_flush();
    failures += test_fe_head_pair_failed_first_write();
    failures += test_fe_head_revokes_signer();
    failures += test_fe_head_floor_integrity();
    failures += test_fe_head_sequence_decimal();
    failures += test_fe_head_revokes_every_signer();
    failures += test_fe_head_revokes_import();
    failures += test_fe_head_fails_closed();
    failures += test_fe_operator_pin();
    failures += test_fe_head_leaves();
    failures += test_fe_revoke_refusals();
    failures += test_fe_operator_unreadable_closes();
    failures += test_fe_head_keeps_held_revocations();
    failures += test_fe_head_drop_keeps_shared_signer();
    failures += test_fe_revoke_gate();
    failures += test_fe_revoke_admit();
    failures += test_fd_roster_gate_row();
    failures += test_fst_roster_gate_fields();
    fe_restore();
    return failures;
}
