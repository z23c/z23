/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: board-carried agent mail — the resident receiver's two carriage
 *          steps between enrolled boxes over the signed FLEET-scope board,
 *          and the admission of a row that arrived that way. No new
 *          transport: the node's own `fleet_board` RPC signs, stores and
 *          (through the paired fleet pull) carries every post.
 *
 * ── CONTRACT (this file is the whole implementation) ──────────────────────
 *
 * WHY. dev.agent.mail is host-local by contract: a post appends to THIS
 * box's outbox, and a pull reads one inbox file per peer, "written by
 * whatever transport delivers them". Until now that transport was an
 * out-of-tree shell loop copying row bytes over pinned SSH, which proved no
 * peer identity at all. Here the carrier is the board every node already
 * runs: a row travels as the verbatim text of a FLEET-scope note signed by
 * the sending box's node key, and the receiving box admits it only after
 * its own node confirms that exact post, text and signer, and after its
 * owner granted that sender's label to that enrolled box when the row is a
 * directive. Broadcast presence needs the same signed roster evidence but
 * no work grant, and remains passive note mail rather than directive intake.
 *
 * NAMES. A box's receiver name IS its fleet roster name (`fleet machines`).
 * A row's `to` naming another roster box is what makes the row remote.
 *
 * EXPORT (after the receiver's answers are written). Complete outbox lines
 * past a byte cursor. Bound local scanning separately from board RPCs so
 * expired heartbeats cannot spend the posting budget. One current native
 * receiver heartbeat waits for clean EOF. Later work, a held row or an
 * unfinished scan supersedes that sample, never the durable mail. A row is exported
 * when its `to` is another enrolled box (recorded as "out <ref> <box>"), or
 * when its ref names a directive this box imported from a peer (so the
 * receiver's accept, its refusals and the worker's result, addressed to the
 * sender's label or to "*", travel back). Every other row is local mail and
 * never leaves the box, except a broadcast note under presence-<role> whose
 * body starts presence.v1;. That passive liveness note has one unhinted
 * fleet post, not one post per peer. Ordinary broadcast and alias mail stays
 * local rather than publishing every local conversation to every paired box.
 * The post is kind note, scope fleet, text = the row line exactly,
 * receipt "z23.mail.v1", ttl BM_TTL_S, and created_at = the row's own ts,
 * so a re-export after a crash signs the same bytes and is the same post id
 * (the store keeps one). A row whose ts is already older than the ttl is
 * never posted: it would be delivered late. The post call also names the
 * box the row is carried for, by the board key its roster line says that
 * box signs with, as the optional `push_to` delivery hint: the node then
 * pushes the stored post to that one box at once when a pull from it would
 * be served the post, and the pull still carries it otherwise. The hint is
 * not signed and changes neither the post id nor who may read the post; an
 * answer to an imported directive carries the hint of the box the directive
 * came from, so its accept, refusals and result return by push too. A row
 * too large for a board
 * note (BM_TEXT_MAX) is skipped with a log line; fleet.steer.send refuses
 * those before they are written. The cursor advances past a row only when
 * its post was stored or refused for a reason that cannot clear, so a node
 * that is down, busy or over quota delays the rest, never loses them.
 *
 * IMPORT (before intake). The node's `fleet_page` op: fleet posts in its
 * store's own arrival order after a cursor, under a per-process epoch (a new
 * epoch restarts at 0). A post is kept only when it is a z23.mail.v1 note,
 * its complete signed post verifies BEFORE its text is parsed, its host is
 * the signer of an enrolled box P other than this one, its text is a
 * well-formed row, and either the row's `to` is this receiver (then its ref
 * is recorded), it is a broadcast presence.v1 note, or its ref is one this
 * box exported to P.
 * Addressed mail records "in <ref> P". Kept rows are appended to
 * <state>/mail/inbox.P.jsonl as the original row plus "board_post":"<id>",
 * "board_signer":"<host hex>", unless a complete valid line already carries
 * that original row and carrier fields (the same post
 * re-gossiped, or a twin post of the same row). The match is on the whole
 * row, never on the post id alone: a line that merely NAMES a post id must
 * not stop the genuine row from arriving. Dedupe and append hold the inbox
 * lock, and the row and parent are flushed before the cursor is saved. The
 * cursor is saved only after a whole page was handled, so a crash or failed
 * append replays the page and the dedupe keeps one line. Correctness never
 * depends on the cursor.
 *
 * ADMISSION (zcl_devagent_boardmail_admit). A row carrying a board field is
 * admitted only when ALL hold, in this order:
 *   1. both fields are 64 lowercase hex (else RECEIVE_PEER_UNSIGNED);
 *   2. this box's node answers show(board_post) (else
 *      RECEIVE_PEER_POST_MISSING, a DEFER: no marker, retried next beat);
 *      the post exists and is unexpired (else RECEIVE_PEER_POST_GONE:
 *      expired, reclaimed or never stored — never delivered late);
 *   3. the post is a fleet z23.mail.v1 note, its host is board_signer, and
 *      its text parses to exactly this row's fields (else
 *      RECEIVE_PEER_POST_MISMATCH: a forged or edited inbox line);
 *   4. a verified roster line names a box other than this one whose signer
 *      is board_signer (else RECEIVE_PEER_UNENROLLED);
 *   5. a live peer grant carries the row's `from` with the send scope for
 *      that box (zcl_fleet_steer_grant_peer_live, else
 *      RECEIVE_PEER_UNGRANTED).
 * Presence notes never enter this directive admission path: their import
 * requires the enrolled-box signature described above, but no work grant.
 *
 * sender_binding is not consulted on this path: only the sending box can
 * recompute it. A peer grant never admits an unsigned row, and a local
 * grant never admits a board row (see native_fleet.h).
 *
 * STATE. <state>/receive/boardmail.state (export_offset, import_epoch,
 * import_after; installed by rename) and <state>/receive/boardmail.refs
 * ("out|in <ref> <box>" lines, newest BM_REFS_MAX retained and compacted
 * atomically when the file outgrows BM_REFS_MAX). Both
 * are the receiver's own owner-private files, never the mail dir, so a
 * writer of an inbox file cannot steer what this box exports.
 *
 * WHAT THIS DOES NOT PROVE. A verified post proves that an enrolled box's
 * node key signed these bytes. It does not prove the sender behind the
 * label on that box is who the label says: that is the sending box's own
 * grant check, which its steer send already made. Every paired fleet box
 * can read every FLEET post; there is no per-recipient confidentiality.
 *
 * PROCESS RULE. No spawn, no shell, no sleep. Local files plus loopback
 * calls to this box's own node RPC; nothing here dials a peer.
 */

#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_fleet.h"
#include "command/native_fleet_presence.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "controllers/rpc_client.h"
#include "fleet_enrol.h"
#include "json/json.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define BM_LOG "dev.agent.boardmail"
#define BM_RECEIPT "z23.mail.v1"
#define BM_STATE_FILE "boardmail.state"
#define BM_REFS_FILE "boardmail.refs"
/* Owner decision: a carried row lives a week on the board. Presence
 * heartbeats are only live for a minute, so they carry a 15-minute TTL to stay
 * far below the per-key resident quota and skip stale heartbeats cleanly. */
#define BM_TTL_S (7LL * 24 * 60 * 60)
#define BM_PRESENCE_TTL_S (15LL * 60)
/* The board's own signed text ceiling for a note (FLEET_BOARD_TEXT_MAX). */
#define BM_TEXT_MAX ZCL_BOARDMAIL_TEXT_MAX
#define BM_AGENT_MAX 64u
#define BM_EXPORT_POSTS 64u
#define BM_EXPORT_SCAN_ROWS 1024u
#define BM_EXPORT_SCAN_BYTES (BM_EXPORT_POSTS * BM_LINE_CAP)
#define BM_IMPORT_PAGES 4u
#define BM_PAGE_LIMIT 16
#define BM_REFS_MAX 4096u
#define BM_REFS_OBSERVE_MAX (4u * BM_REFS_MAX)
#define BM_LINE_CAP 16384u
#define BM_PATH_CAP 4096u
#define BM_HEX 64u

/* ── small helpers ─────────────────────────────────────────────────────── */

static bool bm_hex64(const char *s)
{
    size_t i;
    if (!s || strlen(s) != BM_HEX)
        return false;
    for (i = 0; i < BM_HEX; i++) {
        if (!isxdigit((unsigned char)s[i]) || isupper((unsigned char)s[i]))
            return false;
    }
    return true;
}

static const char *bm_str(const struct json_value *o, const char *key)
{
    const struct json_value *v = json_get(o, key);
    return (v && v->type == JSON_STR && json_get_str(v)) ? json_get_str(v)
                                                         : "";
}

static long long bm_int(const struct json_value *o, const char *key,
                        long long dflt)
{
    const struct json_value *v = json_get(o, key);
    return (v && v->type == JSON_INT) ? (long long)json_get_int(v) : dflt;
}

/* Days since 1970-01-01 for a proleptic Gregorian date. */
static long long bm_days_from_civil(long long y, long long m, long long d)
{
    long long era, yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static bool bm_digits(const char *s, size_t n, long long *out)
{
    long long v = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        if (!isdigit((unsigned char)s[i]))
            return false;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return true;
}

/* The mail leaf's ts, exactly "YYYY-MM-DDTHH:MM:SSZ", as Unix seconds; -1
 * when it is not that shape. Each field is an offset, a width and a range. */
static long long bm_ts_unix(const char *ts)
{
    static const struct {
        unsigned char at, width;
        short lo, hi;
    } f[6] = {{0, 4, 0, 9999}, {5, 2, 1, 12}, {8, 2, 1, 31},
              {11, 2, 0, 23}, {14, 2, 0, 59}, {17, 2, 0, 59}};
    static const char sep[] = "--T::Z";
    static const unsigned char sep_at[] = {4, 7, 10, 13, 16, 19};
    long long v[6];
    if (!ts || strlen(ts) != 20)
        return -1;
    for (size_t i = 0; i < 6; i++) {
        if (ts[sep_at[i]] != sep[i] ||
            !bm_digits(ts + f[i].at, f[i].width, &v[i]) || v[i] < f[i].lo ||
            v[i] > f[i].hi)
            return -1;
    }
    return bm_days_from_civil(v[0], v[1], v[2]) * 86400 + v[3] * 3600 +
           v[4] * 60 + v[5];
}

/* ── one mail row, read from JSON (a board post's text or a pulled row) ── */

struct bm_row {
    long long seq;
    const char *ts, *from, *to, *kind, *body, *ref, *sender_binding;
};

static bool bm_row_from(const struct json_value *o, struct bm_row *r)
{
    const struct json_value *seq = json_get(o, "seq");
    memset(r, 0, sizeof(*r));
    if (!o || o->type != JSON_OBJ || !seq || seq->type != JSON_INT)
        return false;
    r->seq = (long long)json_get_int(seq);
    r->ts = bm_str(o, "ts");
    r->from = bm_str(o, "from");
    r->to = bm_str(o, "to");
    r->kind = bm_str(o, "kind");
    r->body = bm_str(o, "body");
    r->ref = bm_str(o, "ref");
    r->sender_binding = bm_str(o, "sender_binding");
    return r->ts[0] && r->to[0] && r->kind[0];
}

static bool bm_presence_row(const struct bm_row *r)
{
    return strcmp(r->to, "*") == 0 && strcmp(r->kind, "note") == 0 &&
           strncmp(r->ref, "presence-", 9) == 0 && r->ref[9] &&
           strncmp(r->body, "presence.v1;", 12) == 0;
}

/* ── the roster: which enrolled box signs with which node key ──────────── */

struct bm_peer {
    char name[FLEET_ENROL_NAME_MAX + 1];
    uint8_t signer[FLEET_ENROL_PUBKEY_BYTES];
    uint8_t box[FLEET_ENROL_PUBKEY_BYTES];
};

struct bm_roster {
    struct bm_peer p[FLEET_ENROL_ROSTER_MAX];
    size_t n;
    char signerless[FLEET_ENROL_ROSTER_MAX][FLEET_ENROL_NAME_MAX + 1];
    size_t signerless_n;
    bool overflow;
};

static void bm_roster_visit(const struct fleet_machine *m, void *user)
{
    static const uint8_t zero[FLEET_ENROL_PUBKEY_BYTES];
    struct bm_roster *r = user;
    struct bm_peer *p;
    /* A box that named no signing key cannot have signed a post. */
    if (memcmp(m->receipt.signer_pubkey, zero, sizeof(zero)) == 0) {
        if (r->signerless_n >= FLEET_ENROL_ROSTER_MAX) {
            r->overflow = true;
            return;
        }
        (void)snprintf(r->signerless[r->signerless_n++],
                       FLEET_ENROL_NAME_MAX + 1, "%s", m->receipt.invite.name);
        return;
    }
    if (r->n >= FLEET_ENROL_ROSTER_MAX) { r->overflow = true; return; }
    p = &r->p[r->n++];
    (void)snprintf(p->name, sizeof(p->name), "%s", m->receipt.invite.name);
    memcpy(p->signer, m->receipt.signer_pubkey, sizeof(p->signer));
    memcpy(p->box, m->receipt.box_pubkey, sizeof(p->box));
}

/* The operator key this box trusts: the one `fleet join` recorded, or, on
 * the manager, its own box key. Neither means no roster at all. */
static bool bm_operator(uint8_t out[FLEET_ENROL_PUBKEY_BYTES], bool readonly)
{
    uint8_t seed[FLEET_ENROL_SEED_BYTES];
    const char *why = NULL;
    bool joined = false, own = false;
    if (!(readonly ? fleet_enrol_operator_read_existing(out, &joined, &why) :
                     fleet_enrol_operator_read(out, &joined, &why))) {
        LOG_WARN(BM_LOG, "fleet operator key unreadable: %s",
                 why ? why : "unknown");
        return false;
    }
    if (joined)
        return true;
    if (!(readonly ? fleet_enrol_key_read_existing(seed, out, &own, &why) :
                     fleet_enrol_key_load(seed, out, false, &own, &why)))
        return false;
    memset(seed, 0, sizeof(seed));
    return own;
}

/* Every verified roster box with a signing key. Empty (never an error) on
 * a box that trusts no operator: such a box has no peers. */
static bool bm_roster_load_checked(struct bm_roster *r, bool readonly)
{
    uint8_t op[FLEET_ENROL_PUBKEY_BYTES];
    struct fleet_roster_scan scan;
    const char *why = NULL;
    memset(r, 0, sizeof(*r));
    if (!bm_operator(op, readonly)) return false;
    if (!(readonly ? fleet_roster_each_existing(op, bm_roster_visit, r, &scan, &why) :
                     fleet_roster_each(op, bm_roster_visit, r, &scan, &why))) {
        LOG_WARN(BM_LOG, "fleet roster unreadable: %s", why ? why : "unknown");
        r->n = 0; return false;
    }
    return scan.unverifiable == 0 && !r->overflow;
}
static void bm_roster_load(struct bm_roster *r)
{
    (void)bm_roster_load_checked(r, false);
}

static const struct bm_peer *bm_by_name(const struct bm_roster *r,
                                        const char *name)
{
    size_t i;
    for (i = 0; name && i < r->n; i++) {
        if (strcmp(r->p[i].name, name) == 0)
            return &r->p[i];
    }
    return NULL;
}

static bool bm_is_signerless(const struct bm_roster *r, const char *name)
{
    for (size_t i = 0; name && i < r->signerless_n; i++)
        if (strcmp(r->signerless[i], name) == 0) return true;
    return false;
}

static const struct bm_peer *bm_by_signer_hex(const struct bm_roster *r,
                                              const char *hex)
{
    uint8_t key[FLEET_ENROL_PUBKEY_BYTES];
    size_t i;
    if (!bm_hex64(hex) || !zcl_hex_decode(hex, key, sizeof(key)))
        return NULL;
    for (i = 0; i < r->n; i++) {
        if (memcmp(r->p[i].signer, key, sizeof(key)) == 0)
            return &r->p[i];
    }
    return NULL;
}

bool zcl_devagent_boardmail_peer_name(const char *signer, char *out, size_t cap)
{
    struct bm_roster ro;
    uint8_t key[FLEET_ENROL_PUBKEY_BYTES];
    const char *name = NULL;
    if (!out || cap == 0 || !bm_hex64(signer) ||
        !zcl_hex_decode(signer, key, sizeof(key)))
        return false;
    out[0] = '\0';
    if (!bm_roster_load_checked(&ro, true))
        return false;
    for (size_t i = 0; i < ro.n; i++) {
        if (memcmp(ro.p[i].signer, key, sizeof(key)) != 0)
            continue;
        if (name && strcmp(name, ro.p[i].name) != 0)
            return false;
        name = ro.p[i].name;
    }
    if (!name || strlen(name) >= cap)
        return false;
    (void)snprintf(out, cap, "%s", name);
    return true;
}

/* This box's own box key. False on a box with no enrolled key. */
static bool bm_own_box(uint8_t own[FLEET_ENROL_PUBKEY_BYTES], bool readonly)
{
    uint8_t seed[FLEET_ENROL_SEED_BYTES];
    const char *why = NULL;
    bool present = false;
    if (!(readonly ? fleet_enrol_key_read_existing(seed, own, &present, &why) :
                     fleet_enrol_key_load(seed, own, false, &present, &why)))
        present = false;
    memset(seed, 0, sizeof(seed));
    return present;
}

/* Only verified remote box labels; reference-directed and local mail are
 * intentionally outside this roster-only snapshot. */
static bool bm_directory_add(struct json_value *names, const char *name, bool *truncated)
{
    for (size_t i = 0; i < json_size(names); ++i)
        if (!strcmp(json_get_str(json_at(names, i)), name)) return true;
    if (json_size(names) >= 32u) { *truncated = true; return true; }
    struct json_value v; json_init(&v); json_set_str(&v, name);
    bool ok = v.type == JSON_STR && json_push_back(names, &v);
    json_free(&v); return ok;
}

static bool bm_directory_self(const struct bm_roster *r,
                               const uint8_t own[FLEET_ENROL_PUBKEY_BYTES],
                               bool unique, const char **self)
{
    *self = NULL;
    for (size_t i = 0; i < r->n; ++i) {
        if (memcmp(r->p[i].box, own, FLEET_ENROL_PUBKEY_BYTES)) continue;
        /* No canonical rename rule exists. Legacy inventory keeps last-row
         * behavior; identity-bearing snapshots require a unique name. */
        if (unique && *self && strcmp(*self, r->p[i].name)) return false;
        *self = r->p[i].name;
    }
    return *self && (*self)[0];
}

static bool bm_directory_names(const struct bm_roster *r, const char *self,
                                struct json_value *names, bool *truncated)
{
    for (size_t i = 0; i < r->n; ++i)
        if (strcmp(r->p[i].name, self) &&
            !bm_directory_add(names, r->p[i].name, truncated)) return false;
    return true;
}

bool zcl_devagent_boardmail_directory_with_self(struct json_value *names,
                                                bool *truncated,
                                                char *self_label, size_t cap)
{
    if (self_label && cap) self_label[0] = '\0';
    if ((self_label != NULL) != (cap != 0)) return false;
    if (!names || !truncated) return false;
    json_set_array(names); *truncated = false;
    struct bm_roster *r = zcl_calloc(1, sizeof(*r), "boardmail.directory");
    uint8_t own[FLEET_ENROL_PUBKEY_BYTES]; const char *self = NULL;
    bool ok = r && bm_roster_load_checked(r, true) && bm_own_box(own, true) &&
        bm_directory_self(r, own, self_label != NULL, &self);
    if (ok) ok = bm_directory_names(r, self, names, truncated);
    if (ok && self_label) {
        ok = strlen(self) < cap;
        if (ok) (void)snprintf(self_label, cap, "%s", self);
    }
    free(r);
    if (!ok) { json_free(names); json_set_array(names); *truncated = false; }
    return ok;
}

bool zcl_devagent_boardmail_directory(struct json_value *names, bool *truncated)
{
    return zcl_devagent_boardmail_directory_with_self(names, truncated, NULL, 0);
}

/* Is `to` another enrolled box, not this one? This box is the roster entry
 * whose box key is this box's own fleet key. */
bool zcl_devagent_boardmail_remote(const char *to)
{
    struct bm_roster *r;
    const struct bm_peer *p;
    uint8_t own[FLEET_ENROL_PUBKEY_BYTES];
    bool present, remote;
    if (!to || !to[0] || strcmp(to, "*") == 0)
        return false;
    r = zcl_calloc(1, sizeof(*r), "boardmail.roster");
    if (!r) {
        LOG_WARN(BM_LOG, "cannot allocate the roster view");
        return false;
    }
    bm_roster_load(r);
    p = bm_by_name(r, to);
    present = bm_own_box(own, false);
    remote = p && !(present && memcmp(p->box, own, sizeof(own)) == 0);
    free(r);
    return remote;
}

/* ── the refs ledger: what went out to whom, what came in from whom ───── */

struct bm_ref {
    uint32_t hash;
    char dir; /* 'o' out, 'i' in */
    char ref[65];
    char peer[FLEET_ENROL_NAME_MAX + 1];
};

struct bm_refs {
    struct bm_ref r[BM_REFS_MAX];
    size_t n, start, disk_rows;
    char path[BM_PATH_CAP];
};

static uint32_t bm_ref_hash(char dir, const char *ref, const char *peer)
{
    uint32_t h = 2166136261u ^ (uint32_t)(unsigned char)dir;
    h *= 16777619u;
    for (const unsigned char *p = (const unsigned char *)ref; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    h ^= 0xffu;
    h *= 16777619u;
    for (const unsigned char *p = (const unsigned char *)peer; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    return h;
}

static bool bm_refs_has(const struct bm_refs *s, char dir, const char *ref,
                        const char *peer)
{
    size_t i;
    for (i = 0; ref && ref[0] && i < s->n; i++) {
        const struct bm_ref *e = &s->r[(s->start + i) % BM_REFS_MAX];
        if (e->dir == dir && strcmp(e->ref, ref) == 0 &&
            (!peer || strcmp(e->peer, peer) == 0))
            return true;
    }
    return false;
}

/* The newest id wins a full ledger: the oldest entry is dropped.
 * Identical (dir, ref, peer) triples refresh in place at the tail so
 * repeated rows never consume extra slots. */
static void bm_refs_put(struct bm_refs *s, char dir, const char *ref,
                        const char *peer)
{
    uint32_t h = bm_ref_hash(dir, ref, peer);
    for (size_t i = 0; i < s->n; i++) {
        size_t idx = (s->start + i) % BM_REFS_MAX;
        const struct bm_ref *cur = &s->r[idx];
        if (cur->hash == h && cur->dir == dir &&
            strcmp(cur->ref, ref) == 0 && strcmp(cur->peer, peer) == 0) {
            if (i + 1 == s->n)
                return;
            struct bm_ref saved = *cur;
            size_t dst = idx;
            for (size_t k = i + 1; k < s->n; k++) {
                size_t src = (s->start + k) % BM_REFS_MAX;
                s->r[dst] = s->r[src];
                dst = src;
            }
            s->r[dst] = saved;
            return;
        }
    }
    size_t slot;
    if (s->n == BM_REFS_MAX) {
        slot = s->start;
        s->start = (s->start + 1) % BM_REFS_MAX;
    } else {
        slot = (s->start + s->n) % BM_REFS_MAX;
        s->n++;
    }
    struct bm_ref *e = &s->r[slot];
    e->hash = h;
    e->dir = dir;
    (void)snprintf(e->ref, sizeof(e->ref), "%s", ref);
    (void)snprintf(e->peer, sizeof(e->peer), "%s", peer);
}

/* A torn final peer name may itself name a different enrolled box. Only
 * complete records can establish routes, both here and in observations. */
static bool bm_refs_line(struct bm_refs *s, const char *line)
{
    char dir[5], ref[80], peer[40], extra;
    size_t n = strlen(line);
    if (!n || line[n - 1] != '\n' ||
        sscanf(line, "%4s %79s %39s %c", dir, ref, peer, &extra) != 3)
        return false;
    if ((strcmp(dir, "out") != 0 && strcmp(dir, "in") != 0) ||
        !zcl_devagent_name_ok(ref) || !fleet_enrol_name_valid(peer))
        return false;
    bm_refs_put(s, dir[0] == 'o' ? 'o' : 'i', ref, peer);
    s->disk_rows++;
    return true;
}

static bool bm_refs_load(struct bm_refs *s, const char *recvdir)
{
    char line[256];
    FILE *f;
    s->n = 0;
    s->start = 0;
    s->disk_rows = 0;
    int n = snprintf(s->path, sizeof(s->path), "%s/%s", recvdir, BM_REFS_FILE);
    if (n <= 0 || (size_t)n >= sizeof(s->path)) return false;
    f = fopen(s->path, "rb");
    if (!f)
        return errno == ENOENT;
    bool ok = true;
    while (ok && fgets(line, sizeof(line), f))
        ok = bm_refs_line(s, line);
    if (ferror(f)) ok = false;
    if (fclose(f) != 0) ok = false;
    if (!ok) { s->n = 0; s->start = 0; s->disk_rows = 0; }
    return ok;
}

static bool bm_ref_store(struct bm_refs *refs, char dir, const char *ref,
                         const char *peer);

/* ── carriage state ────────────────────────────────────────────────────── */

static void bm_state_path(const char *recvdir, char *out, size_t cap)
{
    (void)snprintf(out, cap, "%s/%s", recvdir, BM_STATE_FILE);
}

static void bm_state_line(const char *line, struct zcl_boardmail_checkpoint *st)
{
    if (strncmp(line, "export_offset=", 14) == 0)
        st->export_offset = strtoll(line + 14, NULL, 10);
    else if (strncmp(line, "import_after=", 13) == 0)
        st->import_after = strtoll(line + 13, NULL, 10);
    else if (strncmp(line, "import_epoch=", 13) == 0)
        (void)snprintf(st->import_epoch, sizeof(st->import_epoch), "%.32s",
                       line + 13);
}

/* `absent`, when not NULL, reports that no cursor file exists on this state
 * root. That loads as offset 0, which is also a cursor nobody has advanced:
 * an observer that must tell the two apart asks. */
static bool bm_state_load(const char *recvdir, struct zcl_boardmail_checkpoint *st, bool *absent)
{
    char path[BM_PATH_CAP], line[128];
    FILE *f;
    memset(st, 0, sizeof(*st));
    if (absent)
        *absent = false;
    bm_state_path(recvdir, path, sizeof(path));
    f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT && absent)
            *absent = true;
        return errno == ENOENT;
    }
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';
        bm_state_line(line, st);
    }
    bool ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    if (!ok) return false;
    if (st->export_offset < 0)
        st->export_offset = 0;
    if (st->import_after < 0)
        st->import_after = 0;
    return true;
}

static int bm_io_fault(const char *path, int phase);

/* Publish flushed cursor bytes and their parent-directory barrier together. */
static bool bm_state_save(const char *recvdir, const struct zcl_boardmail_checkpoint *st)
{
    char path[BM_PATH_CAP], resolved[BM_PATH_CAP], parent[BM_PATH_CAP];
    char leaf[96], text[256];
    struct platform_private_staging staging;
    uint64_t nonce = 0;
    bool ok = false;
    int n = snprintf(text, sizeof(text),
                     "export_offset=%lld\nimport_epoch=%s\nimport_after=%lld\n",
                     st->export_offset, st->import_epoch, st->import_after);
    bm_state_path(recvdir, path, sizeof(path));
    platform_private_staging_init(&staging);
    if (n > 0 && (size_t)n < sizeof(text) &&
        rng_fill((uint8_t *)&nonce, sizeof(nonce)) &&
        platform_private_destination_resolve(path, resolved, sizeof(resolved),
                                             parent, sizeof(parent))) {
        (void)snprintf(leaf, sizeof(leaf), ".boardmail-state-%016llx.tmp",
                       (unsigned long long)nonce);
        if (platform_private_staging_create(&staging, parent, leaf)) {
            ok = platform_private_file_write_at(&staging.file, text,
                                                (size_t)n, 0) &&
                 platform_private_staging_replace(&staging, BM_STATE_FILE);
        }
    }
    if (!ok) {
        (void)platform_private_staging_retire(&staging);
        LOG_WARN(BM_LOG, "cannot record the board mail cursors in %s", path);
    }
    platform_private_staging_close(&staging);
    return ok && bm_io_fault(path, 3) == 0;
}

/* Only an unchanged page on a cursor this drive already flushed may omit
 * publication. A failed directory barrier can leave visible new bytes, so
 * always forget the old success before attempting another replacement. */
static bool bm_published(const struct zcl_boardmail_ctx *c, const struct zcl_boardmail_checkpoint *s)
{
    const struct zcl_boardmail_checkpoint *p = c->published;
    return p && p->import_epoch[0] && p->export_offset == s->export_offset &&
           p->import_after == s->import_after && !strcmp(p->import_epoch, s->import_epoch);
}

static bool bm_publish(const struct zcl_boardmail_ctx *c, const struct zcl_boardmail_checkpoint *s)
{
    if (c->published) c->published->import_epoch[0] = '\0';
    if (!bm_state_save(c->recvdir, s)) return false;
    if (c->published) *c->published = *s;
    return true;
}

/* ── the node's fleet_board RPC ────────────────────────────────────────── */

enum bm_rpc { BM_RPC_OK, BM_RPC_REFUSED, BM_RPC_DOWN };

/* One `fleet_board` call in the board CLI's own envelope. DOWN when no node
 * answered at all (the client returns an error stub with no "ok"). */
static enum bm_rpc bm_call(const struct json_value *in, struct json_value *out)
{
    size_t n = json_write(in, NULL, 0);
    char *params = zcl_malloc(n + 3, "boardmail.params");
    char *raw;
    if (!params) {
        LOG_WARN(BM_LOG, "cannot allocate one board RPC request");
        return BM_RPC_DOWN;
    }
    params[0] = '[';
    (void)json_write(in, params + 1, n + 1);
    params[1 + n] = ']';
    params[2 + n] = '\0';
    zcl_native_bridge_ensure_rpc();
    raw = node_rpc_call("fleet_board", params);
    free(params);
    if (!raw || !json_read(out, raw, strlen(raw)) || out->type != JSON_OBJ ||
        !json_get(out, "ok")) {
        free(raw);
        return BM_RPC_DOWN;
    }
    free(raw);
    return json_get_bool(json_get(out, "ok")) ? BM_RPC_OK : BM_RPC_REFUSED;
}

/* ── export ────────────────────────────────────────────────────────────── */

enum bm_post { BM_POST_DONE, BM_POST_SKIP, BM_POST_RETRY };

#define BM_PRESENCE_ROLE_CAP 128u
#define BM_EXPORT_PRESENCE_POSTS 16u

struct bm_presence_role {
    long long latest_beat;
    long long seen_beat;
    char role[33];
    bool has_rec;
};

struct bm_export_budget {
    struct zcl_boardmail_retry *retry;
    unsigned posts;
    unsigned presence_accepted;
    unsigned expired_presence;
    unsigned coalesced_presence;
    char receiver_role[33];
    long long latest_beat;
    char heartbeat[BM_TEXT_MAX + 1];
    long long heartbeat_offset;
    struct bm_presence_role presence_roles[BM_PRESENCE_ROLE_CAP];
    unsigned presence_role_n;
    long long outbox_size;
    bool quota_pressure;
};

/* Only a repeated refusal of identical bytes at the held offset can
 * suppress a post. Replacement mail gets an immediate first attempt. */
static bool bm_retry_waiting(struct zcl_boardmail_retry *retry,
                             const char *line, long long offset)
{
    if (!retry || !retry->delay_ms)
        return false;
    unsigned char digest[32];
    zcl_sha3_256((const unsigned char *)line, strlen(line), digest);
    if (retry->offset != offset || memcmp(digest, retry->digest, sizeof(digest))) {
        retry->delay_ms = 0;
        retry->quota_reason[0] = '\0';
        return false;
    }
    return platform_time_monotonic_ms() < retry->next_ms;
}

static unsigned bm_retry_next_delay(unsigned current, bool has_quota)
{
    if (has_quota) {
        if (current < 5000u)
            return 5000u;
        return current >= 30000u ? 60000u : current * 2u;
    }
    if (!current)
        return 1000u;
    return current >= 8000u ? 16000u : current * 2u;
}

static void bm_retry_after_post(struct zcl_boardmail_retry *retry,
                                const char *line, long long offset,
                                enum bm_post verdict, enum bm_rpc rc,
                                const char *code, const char *quota_reason)
{
    if (!retry)
        return;
    if (verdict != BM_POST_RETRY || rc != BM_RPC_REFUSED || strcmp(code, "BOARD_REFUSED")) {
        retry->delay_ms = 0;
        retry->quota_reason[0] = '\0';
        return;
    }
    bool has_quota = quota_reason && quota_reason[0];
    if (!retry->delay_ms) {
        retry->offset = offset;
        zcl_sha3_256((const unsigned char *)line, strlen(line), retry->digest);
    }
    retry->delay_ms = bm_retry_next_delay(retry->delay_ms, has_quota);
    if (has_quota)
        (void)snprintf(retry->quota_reason, sizeof(retry->quota_reason), "%s",
                       quota_reason);
    else
        retry->quota_reason[0] = '\0';
    retry->next_ms = platform_time_monotonic_ms() + retry->delay_ms;
}

static struct bm_presence_role *bm_presence_role_get(struct bm_export_budget *budget,
                                                     const char *role,
                                                     struct bm_presence_role *fallback)
{
    if (!role || !role[0] || strlen(role) >= sizeof(budget->presence_roles[0].role))
        return NULL;
    for (unsigned i = 0; i < budget->presence_role_n; i++) {
        if (strcmp(budget->presence_roles[i].role, role) == 0)
            return &budget->presence_roles[i];
    }
    struct bm_presence_role *slot = fallback;
    if (budget->presence_role_n < BM_PRESENCE_ROLE_CAP)
        slot = &budget->presence_roles[budget->presence_role_n++];
    memset(slot, 0, sizeof(*slot));
    (void)snprintf(slot->role, sizeof(slot->role), "%s", role);
    struct zcl_presence_rec rec;
    if (zcl_presence_name_ok(role) && zcl_presence_rec_load(role, &rec)) {
        slot->has_rec = true;
        slot->latest_beat = rec.beat;
    }
    return slot;
}

static bool bm_presence_role_superseded(struct bm_export_budget *budget,
                                        const char *role, long long created,
                                        long long now, bool completed)
{
    struct bm_presence_role fallback;
    struct bm_presence_role *entry = bm_presence_role_get(budget, role, &fallback);
    if (!entry)
        return false;
    if (entry->has_rec && entry->latest_beat > 0 && entry->latest_beat <= now &&
        created < entry->latest_beat)
        return true;
    if (entry->seen_beat >= created && !(completed && entry->seen_beat == created))
        return true;
    entry->seen_beat = created;
    return false;
}

/* Skip superseded, stale-under-backlog, or quota-pressured presence rows
 * before they consume board RPCs. Terminal phase=completed notices survive
 * stale-while-backlog and quota short-circuit so completion is still carried. */
static bool bm_skip_superseded_presence(const struct bm_row *r,
                                        struct bm_export_budget *budget,
                                        const char *line,
                                        long long export_offset)
{
    long long created = bm_ts_unix(r->ts);
    long long now = (long long)platform_time_wall_time_t();
    if (created <= 0 || created > now || created + BM_PRESENCE_TTL_S <= now)
        return false;
    bool completed = strstr(r->body, "phase=completed") != NULL;
    if (bm_presence_role_superseded(budget, r->ref + 9, created, now, completed)) {
        budget->coalesced_presence++;
        return true;
    }
    long long next_offset = export_offset + (long long)strlen(line) + 1;
    if (!completed && budget->outbox_size > next_offset &&
        now - created >= ZCL_PRESENCE_WINDOW_S) {
        budget->coalesced_presence++;
        return true;
    }
    if ((budget->quota_pressure ||
         budget->presence_accepted >= BM_EXPORT_PRESENCE_POSTS) &&
        !completed) {
        budget->coalesced_presence++;
        return true;
    }
    return false;
}

static void bm_receiver_beat(const struct zcl_boardmail_ctx *c,
                             struct bm_export_budget *budget, long long now)
{
    struct zcl_presence_rec rec;
    if (zcl_presence_receiver_role(c->receiver, budget->receiver_role,
                                   sizeof(budget->receiver_role)) &&
        zcl_presence_rec_load(budget->receiver_role, &rec) &&
        !strcmp(rec.owner, budget->receiver_role) && !strcmp(rec.phase, "active") &&
        rec.beat <= now)
        budget->latest_beat = rec.beat;
}

/* The receiver records its beat only after appending the row. On recovery
 * reserve board capacity for mail by carrying just its newest heartbeat.
 * A missing, future or unrelated record leaves normal TTL handling intact. */
static bool bm_hold_heartbeat(const struct zcl_boardmail_ctx *c,
                              const struct bm_row *r, struct bm_export_budget *budget,
                              const char *line, long long offset)
{
    if (!strstr(r->body, "; task=dev.agent.receive; phase=active; source=native-receiver;"))
        return false;
    long long created = bm_ts_unix(r->ts);
    long long now = (long long)platform_time_wall_time_t();
    if (created <= 0 || created > now || created + BM_PRESENCE_TTL_S <= now)
        return false;
    if (!budget->receiver_role[0])
        bm_receiver_beat(c, budget, now);
    if (created > budget->latest_beat ||
        strcmp(r->ref + sizeof("presence-") - 1, budget->receiver_role))
        return false;
    if (created < budget->latest_beat)
        return true;
    /* Keep one current native beat until the walk ends. A successful
     * export of queued work takes priority over this ephemeral sample.
     * The buffered line itself comes back here once for normal posting. */
    size_t size = strlen(line) + 1;
    if (size > sizeof budget->heartbeat)
        return false;
    if (budget->heartbeat[0])
        return true;
    memcpy(budget->heartbeat, line, size);
    budget->heartbeat_offset = offset;
    return true;
}

static void bm_log_post_retry(const struct bm_row *r, enum bm_rpc rc,
                              enum bm_post verdict, const char *code,
                              const char *message, const char *quota_reason,
                              unsigned next_retry_ms, long long export_offset)
{
    const char *action = verdict == BM_POST_SKIP ? "refused" : "deferred";
    if (rc == BM_RPC_DOWN) {
        int port = node_rpc_client_port();
        LOG_WARN(BM_LOG, "board post ref=%s seq=%lld deferred: board "
                 "response unverified; stage=export/post export_offset=%lld "
                 "cursor held rpcport=%d; read-only next: fleet board "
                 "status on this receiver's selected datadir, rpcport=%d",
                 r->ref, r->seq, export_offset, port, port);
    } else if (quota_reason && quota_reason[0]) {
        LOG_WARN(BM_LOG, "board post for ref=%s seq=%lld %s: %s "
                 "quota_reason=%s next_retry_ms=%u%s%s", r->ref, r->seq,
                 action, code, quota_reason, next_retry_ms,
                 (message && message[0]) ? " " : "",
                 (message && message[0]) ? message : "");
    } else if (message && message[0]) {
        LOG_WARN(BM_LOG, "board post for ref=%s seq=%lld %s: %s (%s)", r->ref,
                 r->seq, action, code, message);
    } else {
        LOG_WARN(BM_LOG, "board post for ref=%s seq=%lld %s: %s", r->ref,
                 r->seq, action, code);
    }
}

/* Refusals that cannot clear by waiting: the post is malformed or would be
 * expired. Everything else (busy, over quota, store full, clock skew, no
 * node) is retried with the cursor held. */
static bool bm_refusal_final(const char *code)
{
    static const char *const finals[] = {
        "BAD_KIND", "MISSING_TEXT", "TEXT_TOO_LONG", "BAD_SCOPE", "BAD_ROOM",
        "BAD_TTL", "CREATED_AT_EXPIRED",
    };
    size_t i;
    for (i = 0; i < sizeof(finals) / sizeof(finals[0]); i++) {
        if (strcmp(code, finals[i]) == 0)
            return true;
    }
    return false;
}

static bool bm_post_input(struct json_value *in, const char *line,
                          const struct bm_row *r, long long created,
                          long long ttl, const char *push_to)
{
    (void)bm_io_fault("post", 5);
    const char *agent = strlen(r->from) <= BM_AGENT_MAX ? r->from : "";
    return json_push_kv_str(in, "op", "post") &&
           json_push_kv_str(in, "kind", "note") &&
           json_push_kv_str(in, "scope", "fleet") &&
           json_push_kv_str(in, "text", line) &&
           json_push_kv_str(in, "agent", agent) &&
           json_push_kv_str(in, "receipt", BM_RECEIPT) &&
           json_push_kv_int(in, "created_at", created) &&
           json_push_kv_int(in, "ttl", ttl) &&
           (!push_to || json_push_kv_str(in, "push_to", push_to));
}

static enum bm_post bm_post_finish(const char *line, const struct bm_row *r,
                                   bool presence, long long export_offset,
                                   struct bm_export_budget *budget,
                                   enum bm_rpc rc, const struct json_value *out)
{
    const char *code = bm_str(out, "code");
    const char *quota_reason = bm_str(out, "quota_reason");
    if (rc == BM_RPC_REFUSED && strcmp(code, "BOARD_REFUSED") == 0 &&
        quota_reason[0])
        budget->quota_pressure = true;
    /* Ephemeral presence heartbeats drop on board quota/policy refusal so they
     * never head-of-line block real directives/results behind export_offset;
     * BM_RPC_DOWN still retries, and non-presence mail still retries non-final
     * refusals. */
    enum bm_post verdict = rc == BM_RPC_OK ? BM_POST_DONE
        : rc == BM_RPC_REFUSED && (presence || bm_refusal_final(code))
            ? BM_POST_SKIP
            : BM_POST_RETRY;
    bm_retry_after_post(budget->retry, line, export_offset, verdict, rc,
                        code, quota_reason);
    if (verdict != BM_POST_DONE)
        bm_log_post_retry(r, rc, verdict, code, bm_str(out, "message"),
                          quota_reason,
                          budget->retry ? budget->retry->delay_ms : 0u,
                          export_offset);
    return verdict;
}

/* `push_to`, when not NULL, is the board key (64 lowercase hex) of the one
 * box the row is carried for: a delivery hint the node uses only to choose
 * which eligible peer it pushes the stored post to. It is not part of the
 * signed post, so it changes neither the post id nor who may read it. */
static enum bm_post bm_post_row(const char *line, const struct bm_row *r,
                                long long now, const char *push_to,
                                bool presence, long long export_offset,
                                struct bm_export_budget *budget)
{
    struct json_value in, out;
    long long created = bm_ts_unix(r->ts);
    long long ttl = presence ? BM_PRESENCE_TTL_S : BM_TTL_S;
    enum bm_rpc rc;
    enum bm_post verdict;
    if (created <= 0 || created + ttl <= now) {
        if (presence && created > 0) {
            budget->expired_presence++;
            return BM_POST_SKIP;
        }
        LOG_WARN(BM_LOG, "row ref=%s seq=%lld is past its board ttl; "
                 "not carried late", r->ref, r->seq);
        return BM_POST_SKIP;
    }
    if (strlen(line) > BM_TEXT_MAX) {
        LOG_WARN(BM_LOG, "row ref=%s seq=%lld is over the %u-byte board "
                 "note; not carried", r->ref, r->seq, BM_TEXT_MAX);
        return BM_POST_SKIP;
    }
    if (bm_retry_waiting(budget->retry, line, export_offset))
        return BM_POST_RETRY;
    json_init(&in);
    json_init(&out);
    json_set_object(&in);
    if (!bm_post_input(&in, line, r, created, ttl, push_to)) {
        json_free(&in);
        LOG_WARN(BM_LOG, "cannot construct board mail post; cursor held. Inspect available memory");
        return BM_POST_RETRY;
    }
    budget->posts++;
    rc = bm_call(&in, &out);
    verdict = bm_post_finish(line, r, presence, export_offset, budget, rc, &out);
    if (presence && verdict == BM_POST_DONE)
        budget->presence_accepted++;
    json_free(&in);
    json_free(&out);
    return verdict;
}

/* The box an imported directive under `ref` came from, or NULL. */
static const char *bm_ref_peer(const struct bm_refs *refs, const char *ref)
{
    size_t i;
    for (i = 0; ref[0] && i < refs->n; i++) {
        const struct bm_ref *entry = &refs->r[(refs->start + i) % BM_REFS_MAX];
        if (entry->dir == 'i' && strcmp(entry->ref, ref) == 0)
            return entry->peer;
    }
    return NULL;
}

/* Which box a row is carried for: `to` when it is another enrolled box,
 * the box a directive came from when the row answers it under that ref,
 * else NULL (local mail, never carried). *out_dir says whether to record
 * the row as sent to that box. */
static const char *bm_export_peer(const struct zcl_boardmail_ctx *c,
                                  const struct bm_roster *ro,
                                  const struct bm_refs *refs,
                                  const struct bm_row *r, bool *record)
{
    const struct bm_peer *p;
    *record = false;
    if (strcmp(r->to, c->receiver) == 0)
        return NULL;
    p = bm_by_name(ro, r->to);
    if (p && strcmp(p->name, c->receiver) != 0) {
        *record = true;
        return p->name;
    }
    return bm_ref_peer(refs, r->ref);
}

/* ── where a posted row will go, read back for the poster ───────────────── */

#define BM_KNOWN_SHOWN 8u
#define BM_KNOWN_CAP 512u

struct bm_route {
    struct bm_roster ro;
    struct bm_refs refs;
    char self[FLEET_ENROL_NAME_MAX + 1];
};

/* Load the roster, this box's own roster name and the refs ledger under
 * <state>/receive, the same paths the receive beat exports from. */
static void bm_route_load(struct bm_route *v)
{
    uint8_t own[FLEET_ENROL_PUBKEY_BYTES];
    char root[4096], dir[4200];
    size_t i;
    bm_roster_load(&v->ro);
    if (bm_own_box(own, false)) {
        for (i = 0; i < v->ro.n; i++) {
            if (memcmp(v->ro.p[i].box, own, sizeof(own)) == 0) {
                (void)snprintf(v->self, sizeof(v->self), "%s",
                               v->ro.p[i].name);
                break;
            }
        }
    }
    if (platform_state_root(root, sizeof(root)) &&
        snprintf(dir, sizeof(dir), "%s/receive", root) > 0)
        (void)bm_refs_load(&v->refs, dir);
}

/* Bound the snapshot: valid append-only ledgers up to BM_REFS_OBSERVE_MAX rows
 * retain the newest BM_REFS_MAX unique entries; corrupt or runaway ledgers fail
 * closed so an incomplete ledger cannot establish a local route. */
#define BM_OBSERVE_BYTES (2u * 1024u * 1024u)
static bool bm_refs_observe(struct bm_refs *refs, const char *dir)
{
    refs->n = 0;
    refs->start = 0;
    refs->disk_rows = 0;
    int n = snprintf(refs->path, sizeof(refs->path), "%s/%s", dir, BM_REFS_FILE);
    if (n <= 0 || (size_t)n >= sizeof(refs->path)) return false;
    FILE *f = fopen(refs->path, "rb");
    if (!f) return errno == ENOENT;
    struct stat st; char line[256]; size_t rows = 0;
    bool ok = fstat(fileno(f), &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= 0 && (uint64_t)st.st_size <= BM_OBSERVE_BYTES;
    while (ok && fgets(line, sizeof(line), f)) {
        if (++rows > BM_REFS_OBSERVE_MAX || !bm_refs_line(refs, line)) ok = false;
    }
    if (ferror(f)) ok = false;
    if (fclose(f) != 0) ok = false;
    if (!ok) { refs->n = 0; refs->start = 0; refs->disk_rows = 0; }
    return ok;
}

/* Comma list of the other roster box names, capped at BM_KNOWN_SHOWN. */
static void bm_known_names(const struct bm_roster *r, const char *self,
                           char *out, size_t cap)
{
    size_t i, shown = 0, len = 0;
    int n;
    out[0] = '\0';
    for (i = 0; i < r->n; i++) {
        if (strcmp(r->p[i].name, self) == 0)
            continue;
        if (shown == BM_KNOWN_SHOWN) {
            (void)snprintf(out + len, cap - len, ", ...");
            return;
        }
        n = snprintf(out + len, cap - len, "%s%s", shown ? ", " : "",
                     r->p[i].name);
        if (n < 0 || (size_t)n >= cap - len)
            return;
        len += (size_t)n;
        shown++;
    }
    if (shown == 0)
        (void)snprintf(out, cap, "none");
}

static void bm_no_route_hint(const struct bm_roster *r, const char *self,
                             const char *to, char *out, size_t cap)
{
    if (bm_is_signerless(r, to)) {
        (void)snprintf(out, cap,
                       "roster box %s has no node signing key; start its node "
                       "and run fleet join there again before sending cross-host mail",
                       to);
        return;
    }
    char known[BM_KNOWN_CAP];
    bm_known_names(r, self, known, sizeof(known));
    (void)snprintf(out, cap,
                   "Local mailbox selected on this broker (no roster box named %s). "
                   "Check fleet.steer.mailbox for a reply using your sender label (to) "
                   "and the mail ref prefix (ref). "
                   "For a new cross-host directive, address a roster box (known: %s).",
                   to, known);
}

/* Where a row posted to `to` under `ref` will go. The same predicates as
 * bm_export_peer, in the same order, so the answer cannot drift from the
 * exporter. `out.label` is "export_eligible" when the row is eligible for
 * export, else "local"; neither label is receiver delivery evidence.
 * `out.hint` explains local mail with no usable named route (not "*", not
 * this box). */
void zcl_devagent_boardmail_delivery(const char *to, const char *ref,
                                     struct zcl_boardmail_delivery *out)
{
    struct bm_route *v;
    const struct bm_peer *p;
    memset(out, 0, sizeof(*out));
    (void)snprintf(out->label, sizeof(out->label), "local");
    if (!to || !to[0])
        return;
    v = zcl_calloc(1, sizeof(*v), "boardmail.route");
    if (!v)
        return;
    bm_route_load(v);
    p = bm_by_name(&v->ro, to);
    if (strcmp(to, v->self) == 0 || strcmp(to, "*") == 0) {
        /* This box, or broadcast to this box only: never carried. */
    } else if ((p && strcmp(p->name, v->self) != 0) ||
               bm_ref_peer(&v->refs, ref ? ref : "")) {
        (void)snprintf(out->label, sizeof(out->label), "export_eligible");
    } else if (!p) {
        bm_no_route_hint(&v->ro, v->self, to, out->hint, sizeof(out->hint));
    }
    free(v);
}

/* Direct box mail (self or another verified roster box) and rows without a ref
 * never consult the reply ledger. Require its bounded snapshot for all other
 * destinations. */
static bool bm_route_observe_load(struct bm_route *v, const char *to,
                                  const char *ref)
{
    uint8_t own[FLEET_ENROL_PUBKEY_BYTES]; char root[4096], dir[4200];
    if (!bm_roster_load_checked(&v->ro, false) || !bm_own_box(own, false)) return false;
    for (size_t i = 0; i < v->ro.n; ++i)
        if (!memcmp(v->ro.p[i].box, own, sizeof(own)))
            (void)snprintf(v->self, sizeof(v->self), "%s", v->ro.p[i].name);
    if (!v->self[0]) return false;
    if (!strcmp(to, v->self) || bm_by_name(&v->ro, to) || !ref || !ref[0]) return true;
    if (!platform_state_root(root, sizeof(root))) return false;
    int n = snprintf(dir, sizeof(dir), "%s/receive", root);
    return n > 0 && (size_t)n < sizeof(dir) && bm_refs_observe(&v->refs, dir);
}
static void bm_observe_hint(const struct bm_route *v, const char *to,
                            const char *peer, struct zcl_boardmail_delivery *out)
{
    if (peer || !strcmp(to, "*") || !strcmp(to, v->self) || bm_by_name(&v->ro, to)) return;
    bm_no_route_hint(&v->ro, v->self, to, out->hint, sizeof(out->hint));
}
/* Snapshot the export predicate without changing mail or the receiver. */
void zcl_devagent_boardmail_observe(const char *to, const char *ref,
                                    struct zcl_boardmail_delivery *out)
{
    memset(out, 0, sizeof(*out));
    (void)snprintf(out->label, sizeof(out->label), "unknown");
    if (!to || !to[0]) return;
    struct bm_route *v = zcl_calloc(1, sizeof(*v), "boardmail.observation");
    if (!v) return;
    if (bm_route_observe_load(v, to, ref)) {
        struct zcl_boardmail_ctx ctx = {.receiver = v->self};
        struct bm_row row = {.to = to, .ref = ref ? ref : ""}; bool record = false;
        const char *peer = bm_export_peer(&ctx, &v->ro, &v->refs, &row, &record);
        (void)snprintf(out->label, sizeof(out->label), "%s", peer ? "export_eligible" : "local");
        bm_observe_hint(v, to, peer, out);
    }
    free(v);
}

/* The board key of roster box `peer` as the push hint, in `hex`: the key its
 * node signs board posts with, which is the key the node's push matches a
 * paired peer by (its delegation's online key). NULL when the box is no
 * longer on the verified roster: the row is still exported, and the pull
 * carries it. */
static const char *bm_push_to(const struct bm_roster *ro, const char *peer,
                              char hex[BM_HEX + 1])
{
    const struct bm_peer *p = bm_by_name(ro, peer);
    if (!p)
        return NULL;
    zcl_hex_encode(p->signer, sizeof(p->signer), hex);
    return hex;
}

/* A malformed row is skippable. A local allocation failure says nothing
 * about the row, and skipping it would permanently advance the cursor. */
static bool bm_read_mail(struct json_value *v, const char *raw, size_t len,
                         const char *stage)
{
    (void)bm_io_fault(stage, 4);
    return json_read(v, raw, len);
}

static bool bm_skip_bad_row(uint64_t before, const char *stage,
                            struct rcv_beat_stats *defer)
{
    if (zcl_alloc_failure_count() == before) return true;
    if (defer) defer->board_deferred++;
    LOG_WARN(BM_LOG, "cannot decode %s mail row; receiver holds its cursor. "
             "Inspect available memory; retry on the next beat", stage);
    return false;
}

static bool bm_outref_store(struct bm_refs *refs, bool record, const char *ref,
                            const char *peer)
{
    return !record || !zcl_devagent_name_ok(ref) || bm_ref_store(refs, 'o', ref, peer);
}

static bool bm_skip_or_hold_presence(const struct zcl_boardmail_ctx *c,
                                     const struct bm_row *r,
                                     struct bm_export_budget *budget,
                                     const char *line, long long export_offset)
{
    if (line == budget->heartbeat)
        return false;
    return bm_skip_superseded_presence(r, budget, line, export_offset) ||
           bm_hold_heartbeat(c, r, budget, line, export_offset);
}

/* One complete outbox line. False when the cursor must stay before it. */
static bool bm_export_line(const struct zcl_boardmail_ctx *c,
                           const struct bm_roster *ro, struct bm_refs *refs,
                           const char *line, struct rcv_beat_stats *st,
                           long long export_offset, struct bm_export_budget *budget)
{
    struct json_value v;
    struct bm_row r;
    const char *peer = NULL;
    char push_to[BM_HEX + 1];
    bool record = false, advance = true, presence;
    json_init(&v);
    uint64_t before = zcl_alloc_failure_count();
    if (!bm_read_mail(&v, line, strlen(line), "outbox") || !bm_row_from(&v, &r)) {
        json_free(&v);
        return bm_skip_bad_row(before, "outbox", st);
    }
    presence = bm_presence_row(&r);
    if (presence && bm_skip_or_hold_presence(c, &r, budget, line, export_offset)) {
        json_free(&v);
        return true;
    }
    if (!presence)
        peer = bm_export_peer(c, ro, refs, &r, &record);
    if (!presence && !peer) {
        json_free(&v);
        return true;
    }
    switch (bm_post_row(line, &r, (long long)platform_time_wall_time_t(),
                        presence ? NULL : bm_push_to(ro, peer, push_to),
                        presence, export_offset, budget)) {
    case BM_POST_DONE:
        st->board_out++;
        if (!presence)
            budget->heartbeat[0] = '\0';
        if (!bm_outref_store(refs, record, r.ref, peer)) {
            st->board_deferred++;
            advance = false;
        }
        break;
    case BM_POST_SKIP:
        break;
    case BM_POST_RETRY:
        st->board_deferred++;
        advance = false;
        break;
    }
    json_free(&v);
    return advance;
}

/* Open the outbox at the cursor. A cursor past the end or not on a line
 * boundary means the file was replaced: start over, which re-signs the
 * same post ids and stores nothing twice. */
static FILE *bm_outbox_open(const char *maildir, long long *off)
{
    char path[BM_PATH_CAP];
    struct stat sb;
    FILE *f;
    (void)snprintf(path, sizeof(path), "%s/outbox.jsonl", maildir);
    f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fstat(fileno(f), &sb) != 0 || *off > (long long)sb.st_size ||
        (*off > 0 && (fseek(f, (long)(*off - 1), SEEK_SET) != 0 ||
                      fgetc(f) != '\n')))
        *off = 0;
    if (fseek(f, (long)*off, SEEK_SET) != 0) {
        (void)fclose(f);
        return NULL;
    }
    return f;
}

static const char *bm_export_row_observation(struct json_value *backlog,
                                              const char *line, size_t len)
{
    struct bm_row r;
    struct json_value row, value;
    long long stamp;
    json_init(&value);
    bool parsed = json_read(&value, line, len) && bm_row_from(&value, &r);
    if (!parsed) {
        json_free(&value);
        return "malformed-row";
    }
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_int(&row, "seq", r.seq);
    (void)json_push_kv_str(&row, "ts", r.ts);
    (void)json_push_kv_str(&row, "to", r.to);
    (void)json_push_kv_str(&row, "kind", r.kind);
    (void)json_push_kv_str(&row, "ref", r.ref);
    (void)json_push_kv(backlog, "first_row", &row);
    json_free(&row);
    stamp = bm_ts_unix(r.ts);
    if (stamp >= 0) {
        long long age = (long long)platform_time_wall_time_t() - stamp;
        (void)json_push_kv_int(backlog, "oldest_age_s", age > 0 ? age : 0);
    }
    json_free(&value);
    return "pending";
}

/* How far past the first row an observation counts. A backlog is what
 * grows while an export is stalled, and both callers have a budget: the
 * brief reads this on every run. A mail row is about a kilobyte, so this
 * is some thousands of rows, read in milliseconds while cached and in
 * under a tenth of a second even from cold slow storage. Past it the count
 * is a lower bound, and the observation says so rather than guessing. */
#define BM_OBSERVE_ROWS_BYTES (8LL << 20)

static long long g_bm_rows_bytes = BM_OBSERVE_ROWS_BYTES;

#ifdef ZCL_TESTING
void zcl_devagent_boardmail_test_rows_bytes(long long bytes)
{
    g_bm_rows_bytes = bytes > 0 ? bytes : BM_OBSERVE_ROWS_BYTES;
}
#endif

/* Whole rows behind the cursor: `base` rows already read whole, and one
 * for every newline byte from here on. A row still being written has none
 * yet and is not a row. A read error leaves the count unknown (-1), never
 * a number. The count stops at BM_OBSERVE_ROWS_BYTES: `*capped` is then
 * true and the answer is the least the count can be. */
static long long bm_export_rows_rest(FILE *f, char *buf, size_t cap,
                                     long long base, bool *capped)
{
    long long rows = 0, left = g_bm_rows_bytes;
    const char *p, *end;
    size_t n;
    int c;
    *capped = false;
    if (!f || !buf || cap == 0)
        return -1;
    while (left > 0 && (n = fread(buf, 1, left < (long long)cap ?
                                  (size_t)left : cap, f)) > 0) {
        left -= (long long)n;
        for (p = buf, end = buf + n;
             (p = memchr(p, '\n', (size_t)(end - p))) != NULL; p++)
            rows++;
    }
    /* Past the window one byte is read to tell whether more follow. A
     * read error there, as in the window, leaves the count unknown. */
    c = left > 0 ? EOF : fgetc(f);
    if (ferror(f))
        return -1;
    *capped = c != EOF;
    return base + rows;
}

/* `f` sits at the cursor and bytes follow: the backlog is classified by
 * its first row. Returns the state; `*rows` is the whole rows behind the
 * cursor, or -1 when that is not known; `*capped` says the count stopped
 * at BM_OBSERVE_ROWS_BYTES and is the least it can be. */
static const char *bm_export_classify(FILE *f, struct json_value *backlog,
                                      long long *rows, bool *capped)
{
    const char *state;
    char *line = zcl_malloc(BM_LINE_CAP, "boardmail.export_observation");
    size_t len;
    *rows = -1;
    *capped = false;
    if (!line)
        return "unobserved";
    if (!fgets(line, BM_LINE_CAP, f)) {
        free(line);
        return "mail-unreadable";
    }
    len = strlen(line);
    if (len == 0 || line[len - 1] != '\n') {
        state = feof(f) ? "incomplete-row" : "overlong-row";
    } else {
        line[len - 1] = '\0';
        state = bm_export_row_observation(backlog, line, len - 1);
        /* The first row is whole, so the rows after it are counted by
         * their ends, whether or not the first one parsed. */
        *rows = bm_export_rows_rest(f, line, BM_LINE_CAP, 1, capped);
    }
    free(line);
    return state;
}

void zcl_devagent_boardmail_observe_export(const char *recvdir,
                                           const char *maildir,
                                           struct json_value *out)
{
    struct zcl_boardmail_checkpoint s;
    struct json_value backlog;
    struct stat sb;
    const char *state = "pending", *cursor = "present";
    FILE *f = NULL;
    long long pending = 0, rows = -1, stored = 0;
    bool absent = false, capped = false;
    json_init(&backlog);
    json_set_object(&backlog);
    if (!bm_state_load(recvdir, &s, &absent)) {
        state = "cursor-unreadable";
        cursor = "unreadable";
        goto done;
    }
    if (absent)
        cursor = "absent";
    /* The cursor as the receiver last saved it. bm_outbox_open may move
     * export_offset below (a cursor past the end or not at a row end
     * starts the walk over); what was stored is still what was stored. */
    stored = s.export_offset;
    f = bm_outbox_open(maildir, &s.export_offset);
    if (!f) {
        state = errno == ENOENT ? "mail-absent" : "mail-unreadable";
        goto done;
    }
    if (fstat(fileno(f), &sb) != 0) {
        state = "mail-unreadable";
        goto done;
    }
    pending = (long long)sb.st_size - s.export_offset;
    if (pending < 0) {
        s.export_offset = 0;
        pending = (long long)sb.st_size;
        if (fseek(f, 0, SEEK_SET) != 0) {
            state = "mail-unreadable";
            goto done;
        }
    }
    if (pending == 0) {
        state = "clear";
        rows = 0;
        goto done;
    }
    state = bm_export_classify(f, &backlog, &rows, &capped);

done:
    if (f) (void)fclose(f);
    (void)json_push_kv_str(&backlog, "state", state);
    (void)json_push_kv_str(&backlog, "route_eligibility", "unevaluated");
    (void)json_push_kv_str(&backlog, "cursor", cursor);
    (void)json_push_kv_int(&backlog, "export_offset", s.export_offset);
    if (strcmp(cursor, "present") == 0)
        (void)json_push_kv_int(&backlog, "cursor_offset", stored);
    (void)json_push_kv_int(&backlog, "pending_bytes", pending);
    if (rows >= 0) {
        (void)json_push_kv_int(&backlog, "pending_rows", rows);
        (void)json_push_kv_bool(&backlog, "pending_rows_capped", capped);
    }
    (void)json_push_kv(out, "export_backlog", &backlog);
    json_free(&backlog);
}

static bool bm_export_more(const struct bm_export_budget *budget, unsigned rows,
                           long long bytes)
{
    return rows < BM_EXPORT_SCAN_ROWS && budget->posts < BM_EXPORT_POSTS &&
           bytes < BM_EXPORT_SCAN_BYTES;
}

static bool bm_heartbeat_due(FILE *f, const struct bm_export_budget *budget)
{
    return feof(f) && !ferror(f) && budget->heartbeat[0] &&
           !budget->quota_pressure &&
           budget->presence_accepted < BM_EXPORT_PRESENCE_POSTS;
}

static long long bm_outbox_size(FILE *f)
{
    struct stat sb;
    return (f && fstat(fileno(f), &sb) == 0) ? (long long)sb.st_size : 0;
}

static void bm_export_log_skips(const struct bm_export_budget *budget)
{
    if (budget->expired_presence)
        LOG_INFO(BM_LOG, "skipped %u expired presence rows in one export pass",
                 budget->expired_presence);
    if (budget->coalesced_presence)
        LOG_INFO(BM_LOG,
                 "coalesced %u superseded/stale presence rows in one export pass",
                 budget->coalesced_presence);
}

static void bm_export_walk(const struct zcl_boardmail_ctx *c,
                           const struct bm_roster *ro, struct bm_refs *refs,
                           struct zcl_boardmail_checkpoint *s, struct rcv_beat_stats *st)
{
    char *line = zcl_malloc(BM_LINE_CAP, "boardmail.line");
    FILE *f = line ? bm_outbox_open(c->maildir, &s->export_offset) : NULL;
    struct bm_export_budget budget = {
        .retry = c->retry,
        .outbox_size = bm_outbox_size(f),
    };
    long long start = s->export_offset;
    unsigned rows = 0;
    while (f && bm_export_more(&budget, rows++, s->export_offset - start)) {
        if (!fgets(line, BM_LINE_CAP, f)) {
            /* An outage on the heartbeat alone still holds its exact row.
             * Never rewind over a successful durable send. */
            if (bm_heartbeat_due(f, &budget) &&
                !bm_export_line(c, ro, refs, budget.heartbeat, st,
                                budget.heartbeat_offset, &budget))
                s->export_offset = budget.heartbeat_offset;
            break;
        }
        size_t len = strlen(line);
        /* A line still being written, or one longer than any row, stops
         * the walk / is stepped over whole. */
        if (len == 0 || line[len - 1] != '\n') {
            if (feof(f))
                break;
            while (fgets(line, BM_LINE_CAP, f) &&
                   line[strlen(line) - 1] != '\n')
                ;
            s->export_offset = (long long)ftell(f);
            continue;
        }
        line[len - 1] = '\0';
        if (!bm_export_line(c, ro, refs, line, st, s->export_offset, &budget))
            break;
        s->export_offset += (long long)len;
    }
    bm_export_log_skips(&budget);
    if (f)
        (void)fclose(f);
    free(line);
}

/* ── import ────────────────────────────────────────────────────────────── */

#ifdef ZCL_TESTING
static int (*g_bm_test_io)(const char *, int);
void zcl_devagent_boardmail_test_io(int (*hook)(const char *, int))
{
    g_bm_test_io = hook;
}
#endif

/* Test phases: 0 = partial append, 1 = file sync, 2 = parent sync,
 * 3 = late barrier failure after the replacement cursor is visible,
 * 4 = before parsing a mail row (stage name only, never row bytes),
 * 5 = before constructing the post request. */
static int bm_io_fault(const char *path, int phase)
{
    (void)path;
    (void)phase;
#ifdef ZCL_TESTING
    if (g_bm_test_io)
        return g_bm_test_io(path, phase);
#endif
    return 0;
}

static bool bm_inbox_match(const char *line, size_t len, const char *text, size_t tlen)
{
    struct json_value v;
    bool match;
    if (tlen < 2 || len < tlen ||
        (line[tlen - 1] != ',' && line[tlen - 1] != '}') ||
        memcmp(line, text, tlen - 1) != 0)
        return false;
    json_init(&v);
    match = bm_read_mail(&v, line, len, "dedupe") && v.type == JSON_OBJ &&
            bm_hex64(bm_str(&v, "board_post")) &&
            bm_hex64(bm_str(&v, "board_signer"));
    json_free(&v);
    return match;
}

struct bm_inbox_scan {
    char line[BM_LINE_CAP];
    size_t used, tlen;
    const char *text;
    bool skip, found, complete;
};

/* Whole rows borrow the read buffer. Only a split row needs assembly.
 * Once over the line limit ignore everything through its newline. */
static bool bm_inbox_part(struct bm_inbox_scan *s, const char *buf,
                          size_t part, bool ends)
{
    if (s->skip || part > BM_LINE_CAP - s->used) {
        s->skip = true;
        return false;
    }
    if (ends && !s->used)
        return bm_inbox_match(buf, part, s->text, s->tlen);
    if (part) memcpy(s->line + s->used, buf, part);
    s->used += part;
    return ends && bm_inbox_match(s->line, s->used, s->text, s->tlen);
}

static void bm_inbox_scan_chunk(struct bm_inbox_scan *s, const char *buf, size_t n)
{
    while (n && !s->found) {
        const char *newline = memchr(buf, '\n', n);
        size_t part = newline ? (size_t)(newline - buf) : n;
        s->complete = newline != NULL;
        s->found = bm_inbox_part(s, buf, part, s->complete);
        if (!newline) return;
        s->used = 0;
        s->skip = false;
        buf = newline + 1;
        n -= part + 1;
    }
}

static bool bm_inbox_scan_locked(struct platform_private_file *file,
                                 uint64_t size, const char *text,
                                 bool *found, bool *complete)
{
    struct bm_inbox_scan s = {.text = text, .tlen = strlen(text), .complete = true};
    char buf[BM_LINE_CAP];
    uint64_t off = 0;
    if (size > 0) {
        char last;
        if (!platform_private_file_read_at(file, &last, 1, size - 1))
            return false;
        if (last != '\n') {
            *found = false;
            *complete = false;
            return true;
        }
    }
    while (off < size && !s.found) {
        size_t n = size - off > sizeof(buf) ? sizeof(buf) : (size_t)(size - off);
        if (!platform_private_file_read_at(file, buf, n, off))
            return false;
        bm_inbox_scan_chunk(&s, buf, n);
        off += n;
    }
    *found = s.found;
    *complete = s.complete;
    return true;
}

static bool bm_inbox_write(struct platform_private_file *file, const char *line,
                           size_t n, uint64_t off, const char *path)
{
    (void)path;
#ifdef ZCL_TESTING
    if (bm_io_fault(path, 0) != 0) {
        size_t partial = n / 2;
        if (partial > 0)
            (void)platform_private_file_write_at(file, line, partial, off);
        return false;
    }
#endif
    return platform_private_file_write_at(file, line, n, off);
}

static bool bm_inbox_flush(struct platform_private_file *file,
                           const char *parent, const char *path, const char **stage)
{
    *stage = "file_sync";
    if (bm_io_fault(path, 1) != 0 || !platform_private_file_flush(file)) return false;
    *stage = "parent_sync";
    return bm_io_fault(path, 2) == 0 && platform_private_parent_flush(parent);
}

enum bm_inbox_result {
    BM_INBOX_ERROR,
    BM_INBOX_PRESENT,
    BM_INBOX_APPENDED
};

static enum bm_inbox_result bm_inbox_commit(struct platform_private_file *file,
                                            const char *parent, const char *path,
                                            const char *line, size_t n,
                                            uint64_t size, bool found,
                                            const char **stage)
{
    if (found)
        return bm_inbox_flush(file, parent, path, stage) ? BM_INBOX_PRESENT
                                                         : BM_INBOX_ERROR;
    *stage = "append";
    if (!bm_inbox_write(file, line, n, size, path)) {
        if (!platform_private_file_truncate(file, size) ||
            !platform_private_file_flush(file))
            LOG_WARN(BM_LOG, "cannot roll back a partial append to %s", path);
        return BM_INBOX_ERROR;
    }
    return bm_inbox_flush(file, parent, path, stage) ? BM_INBOX_APPENDED
                                              : BM_INBOX_ERROR;
}

/* Atomically rewrite boardmail.refs with only the retained BM_REFS_MAX entries
 * when append-only growth exceeds BM_REFS_MAX rows. */
static bool bm_refs_compact(struct bm_refs *refs, const char *parent)
{
    struct platform_private_staging staging;
    char leaf[96], buf[4096];
    uint64_t nonce = 0, off = 0;
    size_t used = 0;
    bool ok = false;
    platform_private_staging_init(&staging);
    if (!rng_fill((uint8_t *)&nonce, sizeof(nonce)))
        goto done;
    (void)snprintf(leaf, sizeof(leaf), ".boardmail-refs-%016llx.tmp",
                   (unsigned long long)nonce);
    if (!platform_private_staging_create(&staging, parent, leaf))
        goto done;
    ok = true;
    for (size_t i = 0; ok && i < refs->n; i++) {
        const struct bm_ref *e = &refs->r[(refs->start + i) % BM_REFS_MAX];
        char line[160];
        int n = snprintf(line, sizeof(line), "%s %s %s\n",
                         e->dir == 'o' ? "out" : "in", e->ref, e->peer);
        if (n <= 0 || (size_t)n >= sizeof(line)) {
            ok = false;
            break;
        }
        if (used + (size_t)n > sizeof(buf)) {
            ok = platform_private_file_write_at(&staging.file, buf, used, off);
            off += used;
            used = 0;
        }
        if (ok) {
            memcpy(buf + used, line, (size_t)n);
            used += (size_t)n;
        }
    }
    if (ok && used > 0)
        ok = platform_private_file_write_at(&staging.file, buf, used, off);
    if (ok)
        ok = platform_private_staging_replace(&staging, BM_REFS_FILE);
done:
    if (ok) {
        refs->disk_rows = refs->n;
    } else {
        (void)platform_private_staging_retire(&staging);
        LOG_WARN(BM_LOG, "cannot compact board mail refs ledger %s; retaining appended file",
                 refs->path);
    }
    platform_private_staging_close(&staging);
    return ok;
}

static bool bm_ref_open_ready(const char *resolved,
                              struct platform_private_file *file,
                              uint64_t *size, const char **stage)
{
    char last;
    *stage = "open_lock";
    if (!platform_private_file_open_locked_create(resolved, file))
        return false;
    *stage = "size";
    if (!platform_private_file_size(file, size))
        return false;
    *stage = "verify_tail";
    if (*size && (!platform_private_file_read_at(file, &last, 1, *size - 1) || last != '\n'))
        return false;
    return true;
}

/* The receive drive serializes refs writers. Reflush a loaded match on retry:
 * a previous append may have reached the file but failed its sync. */
static bool bm_ref_store(struct bm_refs *refs, char dir, const char *ref,
                         const char *peer)
{
    struct platform_private_file file;
    char resolved[BM_PATH_CAP], parent[BM_PATH_CAP], line[160];
    const char *stage = "resolve";
    uint64_t size = 0;
    bool found = bm_refs_has(refs, dir, ref, peer), ok = false;
    const char *direction = dir == 'o' ? "out" : "in";
    int n = snprintf(line, sizeof(line), "%s %s %s\n", direction, ref, peer);
    platform_private_file_init(&file);
    if (!zcl_devagent_name_ok(ref) || !fleet_enrol_name_valid(peer) ||
        n <= 0 || (size_t)n >= sizeof(line) ||
        !platform_private_destination_resolve(refs->path, resolved, sizeof(resolved),
                                              parent, sizeof(parent)))
        goto done;
    if (!bm_ref_open_ready(resolved, &file, &size, &stage))
        goto done;
    ok = bm_inbox_commit(&file, parent, refs->path, line, (size_t)n,
                         size, found, &stage) != BM_INBOX_ERROR;
    if (ok && !found) {
        bm_refs_put(refs, dir, ref, peer);
        refs->disk_rows++;
    }
done:
    platform_private_file_close(&file);
    if (ok && refs->disk_rows > BM_REFS_MAX)
        (void)bm_refs_compact(refs, parent);
    if (!ok)
        LOG_WARN(BM_LOG, "cannot durably record %s ref %s at stage %s; receiver holds its cursor. Inspect receive/boardmail.refs read-only; retry after storage repair",
                 direction, ref, stage);
    return ok;
}

struct bm_inbox_access {
    struct platform_private_file file;
    char resolved[BM_PATH_CAP], parent[BM_PATH_CAP];
    uint64_t size;
    bool found;
};

static bool bm_inbox_ready(struct bm_inbox_access *a, const char *path,
                           const char *text, const char **stage)
{
    bool complete = false;
    *stage = "resolve";
    if (!platform_private_destination_resolve(path, a->resolved, sizeof(a->resolved),
                                              a->parent, sizeof(a->parent))) return false;
    *stage = "open_lock";
    if (!platform_private_file_open_locked_create(a->resolved, &a->file)) return false;
    *stage = "size";
    if (!platform_private_file_size(&a->file, &a->size)) return false;
    *stage = "scan";
    uint64_t before = zcl_alloc_failure_count();
    if (!bm_inbox_scan_locked(&a->file, a->size, text, &a->found, &complete)) return false;
    if (before != zcl_alloc_failure_count()) {
        *stage = "allocation";
        return false;
    }
    *stage = "incomplete_tail";
    return complete;
}

static void bm_inbox_warn(const char *id, const char *stage, const char *match)
{
    const char *inspect = "inspect inbox access and node storage";
    if (!strcmp(stage, "allocation"))
        inspect = "inspect available memory; receiver retries on a later beat";
    else if (!strcmp(stage, "incomplete_tail"))
        inspect = "inspect the unfinished inbox row and its writer";
    else if (!strcmp(stage, "file_sync") || !strcmp(stage, "parent_sync"))
        inspect = "inspect node storage";
    else if (!strcmp(stage, "open_lock"))
        inspect = "inspect inbox access and the active writer";
    LOG_WARN(BM_LOG, "post=%s inbox stage=%s match=%s; receiver holds its cursor; %s",
             id, stage, match, inspect);
}

/* Lock dedupe and append together; only a complete, valid carried row dedupes. */
static enum bm_inbox_result bm_inbox_store(const char *path, const char *text,
                                           const char *id, const char *host)
{
    size_t tlen = strlen(text), cap = tlen + 200u;
    struct bm_inbox_access a = {0};
    enum bm_inbox_result result = BM_INBOX_ERROR;
    const char *stage = "format", *match = "unknown";
    char *line;
    int w;
    if (tlen < 2 || text[tlen - 1] != '}') {
        bm_inbox_warn(id, stage, match);
        return BM_INBOX_ERROR;
    }
    line = zcl_malloc(cap, "boardmail.inbox_append");
    if (!line) {
        bm_inbox_warn(id, "allocation", match);
        return BM_INBOX_ERROR;
    }
    w = snprintf(line, cap, "%.*s,\"board_post\":\"%s\",\"board_signer\":"
                 "\"%s\"}\n", (int)(tlen - 1), text, id, host);
    platform_private_file_init(&a.file);
    if (w > 0 && (size_t)w < cap && bm_inbox_ready(&a, path, text, &stage)) {
        match = a.found ? "present" : "absent";
        result = bm_inbox_commit(&a.file, a.parent, path, line, (size_t)w,
                                 a.size, a.found, &stage);
    }
    platform_private_file_close(&a.file);
    if (result == BM_INBOX_ERROR)
        bm_inbox_warn(id, stage, match);
    free(line);
    return result;
}

static const struct bm_peer *bm_import_peer(const struct bm_roster *ro,
                                            const struct json_value *post)
{
    if (strcmp(bm_str(post, "scope"), "fleet") != 0 ||
        strcmp(bm_str(post, "kind"), "note") != 0 ||
        strcmp(bm_str(post, "receipt"), BM_RECEIPT) != 0)
        return NULL;
    return bm_by_signer_hex(ro, bm_str(post, "host"));
}

static bool bm_mail_post_verify(const struct json_value *post,
                                    const char *text)
{
    struct fleet_board_post p;
    long long created = bm_int(post, "created_at", -1);
    long long ttl = bm_int(post, "ttl", -1);
    size_t text_len = strlen(text);
    memset(&p, 0, sizeof(p));
    if (created < 0 || ttl < 0 || (unsigned long long)ttl > UINT32_MAX ||
        text_len > FLEET_BOARD_TEXT_MAX ||
        strlen(bm_str(post, "agent")) > FLEET_BOARD_AGENT_MAX ||
        strlen(bm_str(post, "receipt")) > FLEET_BOARD_RECEIPT_MAX ||
        !zcl_hex_decode_lower(bm_str(post, "id"), p.id, sizeof(p.id)) ||
        !zcl_hex_decode_lower(bm_str(post, "ref"), p.ref, sizeof(p.ref)) ||
        !zcl_hex_decode_lower(bm_str(post, "host"), p.host_pubkey,
                              sizeof(p.host_pubkey)) ||
        !zcl_hex_decode_lower(bm_str(post, "signature"), p.signature,
                              sizeof(p.signature)))
        return false;
    p.kind = FLEET_BOARD_KIND_NOTE;
    p.scope = FLEET_BOARD_SCOPE_FLEET;
    p.created_at = (uint64_t)created;
    p.ttl = (uint32_t)ttl;
    p.text_len = (uint32_t)text_len;
    memcpy(p.text, text, text_len + 1);
    (void)snprintf(p.agent, sizeof(p.agent), "%s", bm_str(post, "agent"));
    (void)snprintf(p.receipt, sizeof(p.receipt), "%s", bm_str(post, "receipt"));
    return fleet_board_post_verify(&p) == FLEET_BOARD_OK;
}

/* A post can succeed just before its outgoing ref write fails. Import runs
 * before export retries, so an immediate reply could otherwise be skipped.
 * Recover only the verified local post at the exact pending outbox row.
 * Never import our own mail or revive historical refs on epoch replay. */
static bool bm_recover_outref(const struct zcl_boardmail_ctx *c,
                              const struct bm_roster *ro, struct bm_refs *refs,
                              const struct bm_row *r, const char *text, long long offset)
{
    bool record;
    const char *peer = bm_export_peer(c, ro, refs, r, &record);
    if (!record || !zcl_devagent_name_ok(r->ref) || bm_presence_row(r))
        return true;
    char line[BM_TEXT_MAX + 1];
    size_t n = strlen(text);
    if (n >= sizeof(line)) return true;
    long long pos = offset;
    FILE *f = bm_outbox_open(c->maildir, &pos);
    if (!f) return errno == ENOENT;
    bool match = pos == offset && fread(line, 1, n + 1, f) == n + 1 &&
                 line[n] == '\n' && !memcmp(line, text, n);
    bool ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    return ok && (!match || bm_ref_store(refs, 'o', r->ref, peer));
}

static bool bm_import_post(const struct zcl_boardmail_ctx *c,
                           const struct bm_roster *ro, struct bm_refs *refs,
                           const struct json_value *post, long long offset,
                           struct rcv_beat_stats *st)
{
    const char *text = bm_str(post, "text"), *id = bm_str(post, "id");
    const struct bm_peer *p;
    if (!bm_mail_post_verify(post, text))
        return true;
    p = bm_import_peer(ro, post);
    char path[BM_PATH_CAP];
    struct json_value v;
    struct bm_row r;
    enum bm_inbox_result stored = BM_INBOX_PRESENT;
    bool mine, presence;
    if (!p || !bm_hex64(id))
        return true;
    json_init(&v);
    uint64_t before = zcl_alloc_failure_count();
    if (!bm_read_mail(&v, text, strlen(text), "incoming") || !bm_row_from(&v, &r)) {
        json_free(&v);
        /* The import loop counts a failed page once. */
        return bm_skip_bad_row(before, "incoming", NULL);
    }
    if (!strcmp(p->name, c->receiver)) {
        bool ok = bm_recover_outref(c, ro, refs, &r, text, offset);
        json_free(&v);
        return ok;
    }
    mine = strcmp(r.to, c->receiver) == 0;
    presence = bm_presence_row(&r);
    if (mine || presence || bm_refs_has(refs, 'o', r.ref, p->name)) {
        (void)snprintf(path, sizeof(path), "%s/inbox.%s.jsonl", c->maildir,
                       p->name);
        if (mine && zcl_devagent_name_ok(r.ref) &&
            !bm_ref_store(refs, 'i', r.ref, p->name))
            stored = BM_INBOX_ERROR;
        else
            stored = bm_inbox_store(path, text, id, bm_str(post, "host"));
        if (stored == BM_INBOX_APPENDED)
            st->board_in++;
    }
    json_free(&v);
    return stored != BM_INBOX_ERROR;
}

/* Adopt the answering node process's epoch. True when the cursor was in
 * another process's numbering and had to go back to 0 — a new process may
 * reuse the arrival number of a reclaimed row, so the page just read may
 * have started past rows this box never saw. */
static bool bm_import_epoch_moved(struct zcl_boardmail_checkpoint *s, const char *epoch)
{
    bool moved;
    if (strcmp(epoch, s->import_epoch) == 0)
        return false;
    (void)snprintf(s->import_epoch, sizeof(s->import_epoch), "%s", epoch);
    moved = s->import_after != 0;
    s->import_after = 0;
    return moved;
}

static const char *bm_page_shape_problem(const struct json_value *out,
                                         const struct json_value *posts)
{
    if (!posts || posts->type != JSON_ARR) return "posts";
    const struct json_value *returned = json_get(out, "returned");
    if (returned && (returned->type != JSON_INT || json_get_int(returned) < 0 ||
        (unsigned long long)json_get_int(returned) != json_size(posts))) return "returned";
    return NULL;
}

/* Refuse incomplete metadata before adopting an epoch or advancing a cursor. */
static const char *bm_page_problem(const struct json_value *out, long long after,
                                   const char *prior_epoch)
{
    const struct json_value *posts = json_get(out, "posts");
    const char *problem = bm_page_shape_problem(out, posts);
    if (problem) return problem;
    const struct json_value *epoch_value = json_get(out, "epoch");
    const struct json_value *scanned_value = json_get(out, "scanned");
    const char *epoch = epoch_value && epoch_value->type == JSON_STR
        ? json_get_str(epoch_value) : NULL;
    uint8_t decoded[16];
    if (!epoch || !zcl_hex_decode_lower(epoch, decoded, sizeof(decoded))) return "epoch";
    if (!scanned_value || scanned_value->type != JSON_INT) return "scanned";
    long long scanned = json_get_int(scanned_value);
    if (scanned < 0) return "scanned";
    if (strcmp(epoch, prior_epoch) != 0 && after != 0) return NULL;
    if (scanned < after || (json_size(posts) > 0 && scanned == after))
        return "scanned";
    return NULL;
}

static bool bm_page_input(struct json_value *in, long long after, int limit)
{
    return json_push_kv_str(in, "op", "fleet_page") &&
           json_push_kv_int(in, "after", after) &&
           json_push_kv_int(in, "limit", limit);
}

void zcl_devagent_boardmail_observe_transport(struct json_value *out)
{
    struct json_value in, page;
    struct zcl_boardmail_checkpoint s;
    const char *state = "unavailable";
    const char *detail = "node_rpc_client_call";
    json_init(&in);
    json_init(&page);
    json_set_object(&in);
    memset(&s, 0, sizeof(s));
    enum bm_rpc rc = bm_page_input(&in, 0, 1) ? bm_call(&in, &page) : BM_RPC_DOWN;
    json_free(&in);
    if (rc == BM_RPC_OK) {
        const char *problem = bm_page_problem(&page, s.import_after, s.import_epoch);
        if (problem) {
            state = "invalid-response";
            detail = problem;
        } else {
            state = "ready";
            detail = "";
            (void)json_push_kv_str(out, "board_epoch", bm_str(&page, "epoch"));
            (void)json_push_kv_int(out, "board_scanned",
                                   bm_int(&page, "scanned", 0));
            (void)json_push_kv_int(out, "board_returned",
                                   (long long)json_size(json_get(&page, "posts")));
        }
    } else if (rc == BM_RPC_REFUSED) {
        const char *code = bm_str(&page, "code");
        state = "refused";
        if (code && code[0]) detail = code;
        else detail = "fleet_page";
    }
    (void)json_push_kv_str(out, "board_state", state);
    (void)json_push_kv_str(out, "board_detail", detail);
    /* The port the call was aimed at, so a DOWN names its own target: in a
     * dev build the lane default's port and the release port differ. */
    (void)json_push_kv_int(out, "board_rpc_port", node_rpc_client_port());
    json_free(&page);
}

/* One fleet page after the cursor. False when no page could be read. */
static bool bm_import_page(const struct zcl_boardmail_ctx *c,
                           const struct bm_roster *ro, struct bm_refs *refs,
                           struct zcl_boardmail_checkpoint *s, bool *more,
                           bool *storage_failed, struct rcv_beat_stats *st)
{
    struct json_value in, out;
    const struct json_value *posts;
    size_t i, n;
    bool ok;
    json_init(&in);
    json_init(&out);
    json_set_object(&in);
    ok = bm_page_input(&in, s->import_after, BM_PAGE_LIMIT) &&
         bm_call(&in, &out) == BM_RPC_OK;
    json_free(&in);
    if (ok) {
        const char *problem = bm_page_problem(&out, s->import_after, s->import_epoch);
        if (problem) {
            LOG_WARN(BM_LOG, "fleet page field=%s is invalid; receiver holds its cursor; "
                     "inspect the local fleet_board fleet_page response", problem);
            ok = false;
        }
    }
    if (ok && bm_import_epoch_moved(s, bm_str(&out, "epoch"))) {
        /* A page after a number the new process never handed out: ask
         * again from the start. */
        *more = true;
        json_free(&out);
        return true;
    }
    posts = ok ? json_get(&out, "posts") : NULL;
    n = (posts && posts->type == JSON_ARR) ? json_size(posts) : 0u;
    for (i = 0; i < n; i++) {
        if (!bm_import_post(c, ro, refs, json_at(posts, i), s->export_offset, st)) {
            *storage_failed = true;
            json_free(&out);
            return false;
        }
    }
    if (ok) {
        s->import_after = bm_int(&out, "scanned", s->import_after);
        *more = n >= (size_t)BM_PAGE_LIMIT;
    }
    json_free(&out);
    return ok;
}

/* ── the two beat steps ────────────────────────────────────────────────── */

struct bm_beat {
    struct bm_roster ro;
    struct bm_refs refs;
    struct zcl_boardmail_checkpoint s;
};

#ifdef ZCL_TESTING
static _Thread_local unsigned g_bm_beat_opens;
unsigned zcl_devagent_boardmail_test_opens(void)
{
    return g_bm_beat_opens;
}
#endif

/* Load what one step needs. NULL when this box has no enrolled peer, which
 * makes both steps no-ops: nothing to carry to, nothing to trust. */
static struct bm_beat *bm_beat_open(const struct zcl_boardmail_ctx *c, bool *state_failed)
{
    struct bm_beat *b;
    *state_failed = false;
    if (!c || c->dry || !c->receiver || !c->recvdir || !c->maildir)
        return NULL;
#ifdef ZCL_TESTING
    g_bm_beat_opens++;
#endif
    b = zcl_calloc(1, sizeof(*b), "boardmail.beat");
    if (!b) {
        /* A previous failed sync can leave visible inbox bytes. This is
         * an unavailable import step, not evidence of an empty roster. */
        *state_failed = true;
        LOG_WARN(BM_LOG, "cannot allocate board mail step; inspect available memory before retry");
        return NULL;
    }
    uint64_t before = zcl_alloc_failure_count();
    bm_roster_load(&b->ro);
    *state_failed = zcl_alloc_failure_count() != before;
    if (*state_failed || b->ro.n == 0) {
        free(b);
        return NULL;
    }
    if (!bm_refs_load(&b->refs, c->recvdir)) {
        LOG_WARN(BM_LOG, "boardmail references unreadable; carriage held; inspect receive/boardmail.refs read-only");
        *state_failed = true;
        free(b);
        return NULL;
    }
    if (!bm_state_load(c->recvdir, &b->s, NULL)) {
        LOG_WARN(BM_LOG, "boardmail checkpoint unreadable; carriage held; inspect receive/boardmail.state read-only");
        *state_failed = true;
        free(b);
        return NULL;
    }
    return b;
}

static enum zcl_boardmail_wait bm_wait_reply(
    const struct json_value *out, const struct zcl_boardmail_wait_position *cursor)
{
    if (out->type != JSON_OBJ || !json_get_bool(json_get(out, "ok")) ||
        json_get_bool(json_get(out, "wait_busy")) ||
        bm_page_problem(out, cursor->after, cursor->epoch))
        return ZCL_BOARDMAIL_BLOCKED;
    if (strcmp(bm_str(out, "epoch"), cursor->epoch) != 0)
        return ZCL_BOARDMAIL_BEAT;
    if (json_size(json_get(out, "posts")) > 0)
        return ZCL_BOARDMAIL_ARRIVAL;
    return json_get_bool(json_get(out, "timed_out"))
        ? ZCL_BOARDMAIL_QUIET : ZCL_BOARDMAIL_BLOCKED;
}

/* The receiver alone advances its cursor, and only outside this wait.
 * A page or epoch change wakes a fresh beat that checks authority again. */
enum zcl_boardmail_wait zcl_devagent_boardmail_wait(
    const struct zcl_boardmail_ctx *c, struct zcl_boardmail_wait_position *cursor,
    unsigned slice_ms)
{
    if (!cursor->ready) {
        bool state_failed;
        struct bm_beat *b = bm_beat_open(c, &state_failed);
        if (!b)
            return state_failed ? ZCL_BOARDMAIL_BLOCKED : ZCL_BOARDMAIL_NO_PEER;
        cursor->after = b->s.import_after;
        _Static_assert(sizeof(cursor->epoch) == sizeof(b->s.import_epoch),
                       "wait cursor must fit the stored epoch");
        memcpy(cursor->epoch, b->s.import_epoch, sizeof(cursor->epoch));
        cursor->ready = true;
        free(b);
    }
    struct json_value in, out;
    json_init(&in);
    json_init(&out);
    json_set_object(&in);
    bool built = bm_page_input(&in, cursor->after, BM_PAGE_LIMIT);
    built &= json_push_kv_int(&in, "wait_ms", slice_ms);
    built &= json_push_kv_str(&in, "waiter", c->receiver);
    size_t n = built ? json_write(&in, NULL, 0) : 0;
    char *params = built ? zcl_malloc(n + 3, "boardmail.wait.params") : NULL;
    char *raw = NULL;
    if (params) {
        params[0] = '[';
        (void)json_write(&in, params + 1, n + 1);
        params[n + 1] = ']';
        params[n + 2] = '\0';
        zcl_native_bridge_ensure_rpc();
        raw = node_rpc_call_deadline("fleet_board", params, slice_ms + 100,
                                     slice_ms + 100);
    } else {
        LOG_WARN(BM_LOG, "cannot construct bounded board page wait");
    }
    enum zcl_boardmail_wait answer = ZCL_BOARDMAIL_BLOCKED;
    if (raw && json_read(&out, raw, strlen(raw)))
        answer = bm_wait_reply(&out, cursor);
    free(raw);
    free(params);
    json_free(&out);
    json_free(&in);
    return answer;
}

bool zcl_devagent_boardmail_import(const struct zcl_boardmail_ctx *c,
                                   struct rcv_beat_stats *st)
{
    bool state_failed;
    struct bm_beat *b = bm_beat_open(c, &state_failed);
    unsigned pages = 0;
    bool more = true, storage_failed = false;
    if (!b) {
        if (state_failed) st->board_deferred++;
        return !state_failed;
    }
    while (more && pages++ < BM_IMPORT_PAGES) {
        bool published = bm_published(c, &b->s);
        more = false;
        if (!bm_import_page(c, &b->ro, &b->refs, &b->s, &more,
                            &storage_failed, st)) {
            st->board_deferred++;
            break;
        }
        if (published && bm_published(c, &b->s)) continue;
        if (!bm_publish(c, &b->s)) {
            storage_failed = true;
            st->board_deferred++;
            break;
        }
    }
    free(b);
    return !storage_failed;
}

void zcl_devagent_boardmail_export(const struct zcl_boardmail_ctx *c,
                                   struct rcv_beat_stats *st)
{
    bool state_failed;
    struct bm_beat *b = bm_beat_open(c, &state_failed);
    long long before;
    if (!b) {
        if (state_failed) st->board_deferred++;
        return;
    }
    before = b->s.export_offset;
    bm_export_walk(c, &b->ro, &b->refs, &b->s, st);
    if (b->s.export_offset != before && !bm_publish(c, &b->s))
        st->board_deferred++;
    free(b);
}

/* ── admission ─────────────────────────────────────────────────────────── */

static void bm_decide(struct zcl_boardmail_decision *d,
                      enum zcl_boardmail_verdict v, const char *code,
                      const char *detail)
{
    d->verdict = v;
    d->code = code;
    (void)snprintf(d->detail, sizeof(d->detail), "%s", detail ? detail : "");
}

/* Does the post's text say exactly what the inbox row says? */
static bool bm_text_is_row(const char *text,
                           const struct zcl_boardmail_row *row)
{
    struct json_value v;
    struct bm_row r;
    bool same;
    json_init(&v);
    same = bm_read_mail(&v, text, strlen(text), "admission") && bm_row_from(&v, &r) &&
           r.seq == row->seq && strcmp(r.ts, row->ts) == 0 &&
           strcmp(r.from, row->from) == 0 && strcmp(r.to, row->to) == 0 &&
           strcmp(r.kind, row->kind) == 0 &&
           strcmp(r.body, row->body) == 0 && strcmp(r.ref, row->ref) == 0 &&
           strcmp(r.sender_binding, row->sender_binding) == 0;
    json_free(&v);
    return same;
}

static void bm_admit_post(const struct json_value *post,
                          const struct zcl_boardmail_row *row,
                          struct zcl_boardmail_decision *d)
{
    long long expires = bm_int(post, "expires_at", 0);
    uint64_t before = zcl_alloc_failure_count();
    if (expires <= (long long)platform_time_wall_time_t()) {
        bm_decide(d, ZCL_BOARDMAIL_REFUSE, "RECEIVE_PEER_POST_GONE",
                  "post-expired");
        return;
    }
    if (strcmp(bm_str(post, "scope"), "fleet") != 0 ||
        strcmp(bm_str(post, "kind"), "note") != 0 ||
        strcmp(bm_str(post, "receipt"), BM_RECEIPT) != 0 ||
        strcmp(bm_str(post, "host"), row->board_signer) != 0 ||
        !bm_text_is_row(bm_str(post, "text"), row)) {
        if (before != zcl_alloc_failure_count()) {
            bm_decide(d, ZCL_BOARDMAIL_DEFER, "RECEIVE_PEER_POST_MISSING",
                      "post-decode-unallocated");
            return;
        }
        bm_decide(d, ZCL_BOARDMAIL_REFUSE, "RECEIVE_PEER_POST_MISMATCH",
                  "post-does-not-carry-this-row");
        return;
    }
    bm_decide(d, ZCL_BOARDMAIL_ADMIT, NULL, NULL);
}

/* Steps 2 and 3: this box's own node vouches for the exact post. */
static void bm_admit_show(const struct zcl_boardmail_row *row,
                          struct zcl_boardmail_decision *d)
{
    struct json_value in, out;
    enum bm_rpc rc;
    json_init(&in);
    json_init(&out);
    json_set_object(&in);
    bool built = json_push_kv_str(&in, "op", "show") &&
                 json_push_kv_str(&in, "id", row->board_post);
    rc = built ? bm_call(&in, &out) : BM_RPC_DOWN;
    if (rc == BM_RPC_OK)
        bm_admit_post(&out, row, d);
    else if (rc == BM_RPC_REFUSED &&
             strcmp(bm_str(&out, "code"), "NOT_FOUND") == 0)
        bm_decide(d, ZCL_BOARDMAIL_REFUSE, "RECEIVE_PEER_POST_GONE",
                  "post-not-held-here");
    else
        bm_decide(d, ZCL_BOARDMAIL_DEFER, "RECEIVE_PEER_POST_MISSING",
                  rc == BM_RPC_DOWN ? "no-node-answered"
                                    : bm_str(&out, "code"));
    json_free(&in);
    json_free(&out);
}

/* Steps 4 and 5: an enrolled box other than this one signed it, and the
 * owner granted this label to that box. */
static void bm_admit_peer(const struct zcl_boardmail_row *row,
                          const char *receiver,
                          struct zcl_boardmail_decision *d)
{
    struct bm_roster *ro = zcl_calloc(1, sizeof(*ro), "boardmail.admit");
    const struct bm_peer *p;
    const char *why;
    if (!ro) {
        bm_decide(d, ZCL_BOARDMAIL_DEFER, "RECEIVE_PEER_POST_MISSING",
                  "roster-view-unallocated");
        return;
    }
    bm_roster_load(ro);
    p = bm_by_signer_hex(ro, row->board_signer);
    if (!p || strcmp(p->name, receiver) == 0) {
        bm_decide(d, ZCL_BOARDMAIL_REFUSE, "RECEIVE_PEER_UNENROLLED",
                  "signer-is-no-enrolled-peer");
    } else {
        why = zcl_fleet_steer_grant_peer_live(row->from, p->name, "send");
        if (why)
            bm_decide(d, ZCL_BOARDMAIL_REFUSE, "RECEIVE_PEER_UNGRANTED", why);
        else
            bm_decide(d, ZCL_BOARDMAIL_ADMIT, NULL, p->name);
    }
    free(ro);
}

void zcl_devagent_boardmail_admit(const struct zcl_boardmail_row *row,
                                  const char *receiver,
                                  struct zcl_boardmail_decision *d)
{
    memset(d, 0, sizeof(*d));
    if (!row || !receiver || !bm_hex64(row->board_post) ||
        !bm_hex64(row->board_signer)) {
        bm_decide(d, ZCL_BOARDMAIL_REFUSE, "RECEIVE_PEER_UNSIGNED",
                  "board-fields-partial-or-malformed");
        return;
    }
    bm_admit_show(row, d);
    if (d->verdict != ZCL_BOARDMAIL_ADMIT)
        return;
    bm_admit_peer(row, receiver, d);
}
