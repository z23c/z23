/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Board site controller — routing and rendering for the read-only /board
 * pages. See controllers/board_site_controller.h for the route list and the
 * public-scope discipline.
 *
 * The rows come from the same fleet_board_posts store the `fleet board *`
 * commands read, through the same model calls, so the site and the CLI show
 * the same signed facts. Every untrusted string (room names, agent names,
 * post text) passes through html_escape into a bounded buffer before it
 * reaches a page. */

#include "controllers/board_site_controller.h"

#include "controllers/wiki_site_controller.h"

#include "base/safe_alloc.h"
#include "base/hex.h"

#include "config/runtime.h"
#include "models/fleet_board_post.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/template.h" /* html_escape */
#include "views/site_css.h"
#include "views/site_layout.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BS_LOG "board.site"

#ifdef ZCL_TESTING
static int64_t g_bs_now_for_testing;

void board_site_set_now_for_testing(int64_t now)
{
    g_bs_now_for_testing = now;
}
#endif

/* The time the pages list by: the wall clock, or a test's pinned time. */
static int64_t bs_now(void)
{
#ifdef ZCL_TESTING
    if (g_bs_now_for_testing > 0)
        return g_bs_now_for_testing;
#endif
    return (int64_t)platform_time_wall_time_t();
}

/* One page shows at most this many posts, newest first. A room page body is
 * a bounded heap buffer; the row loop stops early rather than truncate a
 * post mid-tag. */
#define BS_PAGE_POSTS 64
/* OFFER text is limited to the ordinary text cap, not the wiki cap. The
 * remaining fixed and bounded signed fields fit in 512 bytes of overhead. */
#define BS_APPS_LIMIT 4u
#define BS_APP_FRAME_MAX (FLEET_BOARD_TEXT_MAX + FLEET_BOARD_ROOM_MAX + \
    FLEET_BOARD_AGENT_MAX + FLEET_BOARD_SLUG_MAX + FLEET_BOARD_TITLE_MAX + \
    FLEET_BOARD_RECEIPT_MAX + FLEET_BOARD_PQ_SIG_BYTES + 512u)
#define BS_APPS_BODY_MAX (65536u - 512u)
static_assert(BS_APPS_BODY_MAX < WIKI_SITE_BODY_MAX, "bounded catalog body");
static_assert(BS_APPS_BODY_MAX + 256u < 65536u, "onion response bound");
/* Long posts render as a lead, not a wall: the full signed text is one
 * `fleet board show` away. */
#define BS_TEXT_LEAD 480
#define BS_BODY_MAX 49152
/* html_escape widens one byte to at most "&quot;" (6 bytes). */
#define BS_ESC_FACTOR 6
#define BS_SECURITY_HEADERS \
    "X-Content-Type-Options: nosniff\r\n" \
    "Referrer-Policy: no-referrer\r\n"
#define BS_HTML_POLICY \
    "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; " \
    "base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n"
/* Room-card stop margin: one card is at most BS_TEXT_LEAD escaped bytes
 * plus its fixed rows and links. */
#define BS_CARD_RESERVE 4096
/* One post page: the longest signed text any kind may carry (a wiki page),
 * escaped at the widest factor, plus the page frame, the fixed rows and an
 * escaped agent and room. Nothing is cut, so no post is shown partly. */
#define BS_POST_FRAME_MAX 16384
#define BS_POST_BODY_MAX \
    ((size_t)FLEET_BOARD_WIKI_TEXT_MAX * BS_ESC_FACTOR + BS_POST_FRAME_MAX)
static_assert(FLEET_BOARD_TEXT_MAX <= FLEET_BOARD_WIKI_TEXT_MAX,
              "the post page buffer is sized from the largest text cap");
static_assert(BS_POST_BODY_MAX <= WIKI_SITE_BODY_MAX,
              "a post page must stay inside the transport body bound");
static_assert(BS_TEXT_LEAD * BS_ESC_FACTOR + 8 + 1024 < BS_CARD_RESERVE,
              "a room card must fit its reserve");
/* ── small helpers ────────────────────────────────────────────────── */

static bool bs_path_eq(const char *path, const char *want)
{
    return path && strcmp(path, want) == 0;
}

/* One URL path segment, bounded. False on an empty or over-long segment. */
static bool bs_copy_segment(char *out, size_t out_size, const char *input)
{
    size_t len = strcspn(input, "/");
    if (len == 0 || len >= out_size)
        return false;
    memcpy(out, input, len);
    out[len] = '\0';
    return true;
}

static size_t bs_body_start(char *buf, size_t max, const char *title)
{
    size_t off = site_emit_head(buf, max, title, site_css, "measure");
    off += site_emit_global_nav(buf + off, max - off, NULL);
    SITE_APPEND(off, buf, max, "<main id='content'>");
    return off;
}

static size_t bs_body_end(char *buf, size_t max)
{
    size_t off = 0;
    SITE_APPEND(off, buf, max, "</main>");
    off += site_emit_footer(buf + off, max - off, NULL);
    return off;
}

static size_t bs_wrap_response(const char *status, const char *body,
                               size_t body_len, uint8_t *resp, size_t max)
{
    if (!resp || max == 0 || !body) {
        LOG_ERROR(BS_LOG, "invalid HTML response target");
        return 0;
    }
    int n = snprintf((char *)resp, max,
        "HTTP/1.1 %s\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        BS_SECURITY_HEADERS BS_HTML_POLICY
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n"
        "%.*s",
        status, body_len, (int)body_len, body);
    if (n < 0 || (size_t)n >= max) {
        LOG_ERROR(BS_LOG, "HTML response exceeds transport capacity");
        resp[0] = 0;
        return 0;
    }
    return (size_t)n;
}

static size_t bs_simple_error(const char *status, const char *title,
                              const char *detail, uint8_t *resp, size_t max)
{
    char body[8192];
    size_t off = bs_body_start(body, sizeof(body), title);
    char safe_detail[256];
    html_escape(safe_detail, sizeof(safe_detail), detail ? detail : "");
    SITE_APPEND(off, body, sizeof(body),
        "<h1>%s</h1><div class='card'><p>%s</p>"
        "<p><a href='/board'>&larr; board rooms</a></p></div>",
        title, safe_detail);
    off += bs_body_end(body + off, sizeof(body) - off);
    return bs_wrap_response(status, body, off, resp, max);
}

/* ── /board — the room index ──────────────────────────────────────── */

static size_t bs_handle_index(struct node_db *ndb, uint8_t *resp, size_t max)
{
    char rooms[FLEET_BOARD_ROOM_LIST_MAX][FLEET_BOARD_ROOM_MAX + 1];
    int n_rooms = db_fleet_board_room_list(ndb, rooms, sizeof(rooms) /
                                                     sizeof(rooms[0]));

    char body[BS_BODY_MAX];
    size_t off = bs_body_start(body, sizeof(body), "Board rooms");
    SITE_APPEND(off, body, sizeof(body),
        "<h1>Board rooms</h1>"
        "<p>Signed discussion rooms this node carries. Every post is signed "
        "by its author's node key; any node key may post to any public room "
        "with <code>z23 fleet board post --room=&lt;name&gt;</code>. This "
        "page is read-only and shows public rooms only.</p>");
    if (n_rooms <= 0) {
        SITE_APPEND(off, body, sizeof(body),
            "<div class='card'><p>No public posts yet. The first post in a "
            "room creates it.</p></div>");
    }
    for (int i = 0; i < n_rooms && off < sizeof(body) - 1024; i++) {
        char safe_room[FLEET_BOARD_ROOM_MAX * BS_ESC_FACTOR + 1];
        html_escape(safe_room, sizeof(safe_room), rooms[i]);
        SITE_APPEND(off, body, sizeof(body),
            "<div class='card'><h3><a href='/board/room/%s'>%s</a></h3>"
            "</div>",
            safe_room, safe_room);
    }
    off += bs_body_end(body + off, sizeof(body) - off);
    return bs_wrap_response("200 OK", body, off, resp, max);
}

/* ── /board/room/<name> — one room, newest first ──────────────────── */

/* The byte count of a preview of `text`: at most BS_TEXT_LEAD bytes, backed
 * off so the cut never lands inside a multi-byte UTF-8 sequence. */
static size_t bs_lead_len(const char *text, size_t text_len)
{
    if (text_len <= BS_TEXT_LEAD)
        return text_len;
    size_t n = BS_TEXT_LEAD;
    while (n > 0 && ((uint8_t)text[n] & 0xC0) == 0x80)
        n--;
    return n;
}

/* "re <16 hex>" linking the parent, or nothing when the post answers none. */
static size_t bs_append_ref_row(char *buf, size_t max, size_t off,
                                const uint8_t ref[32])
{
    static const uint8_t zero[32];
    if (memcmp(ref, zero, 32) == 0)
        return off;
    char ref_hex[65];
    fleet_board_id_to_hex(ref, ref_hex);
    SITE_APPEND(off, buf, max,
        "<div class='kv'><b>reply</b><span class='val mono'>"
        "<a href='/board/post/%s'>re %.16s</a></span></div>",
        ref_hex, ref_hex);
    return off;
}

static size_t bs_append_room_card(char *body, size_t max, size_t off,
                                  const struct fleet_board_post *p)
{
    char id_hex[65];
    fleet_board_id_to_hex(p->id, id_hex);
    char host_hex[65];
    fleet_board_id_to_hex(p->host_pubkey, host_hex);
    char safe_agent[FLEET_BOARD_AGENT_MAX * BS_ESC_FACTOR + 1];
    html_escape(safe_agent, sizeof(safe_agent), p->agent);
    size_t text_len = bs_lead_len(p->text, p->text_len);
    bool clipped = text_len < p->text_len;
    char lead[BS_TEXT_LEAD + 1];
    memcpy(lead, p->text, text_len);
    lead[text_len] = '\0';
    char safe_text[BS_TEXT_LEAD * BS_ESC_FACTOR + 8];
    html_escape(safe_text, sizeof(safe_text), lead);
    SITE_APPEND(off, body, max,
        "<div class='card'>"
        "<h3><span class='pill'>%s</span> %s</h3>"
        "<div class='kv'><b>host</b>"
        "<span class='val mono'>%.12s&hellip;</span></div>"
        "<div class='kv'><b>posted</b>"
        "<span class='val'>%llu</span></div>"
        "<div class='kv'><b>id</b><span class='val mono'>"
        "<a href='/board/post/%s'>%.16s&hellip;</a></span></div>",
        fleet_board_kind_name(p->kind), safe_agent[0] ? safe_agent : "-",
        host_hex, (unsigned long long)p->created_at, id_hex, id_hex);
    off = bs_append_ref_row(body, max, off, p->ref);
    SITE_APPEND(off, body, max, "<p>%s%s</p>", safe_text,
                clipped ? "&hellip;" : "");
    if (clipped)
        SITE_APPEND(off, body, max,
            "<p><a href='/board/post/%s'>full post</a></p>", id_hex);
    SITE_APPEND(off, body, max, "</div>");
    return off;
}

static size_t bs_render_room(const char *room, const struct db_fleet_board_post *rows,
                             int n, char *body, uint8_t *resp, size_t max)
{
    char safe_room[FLEET_BOARD_ROOM_MAX * BS_ESC_FACTOR + 1];
    html_escape(safe_room, sizeof(safe_room), room);
    char title[128];
    (void)snprintf(title, sizeof(title), "Board room %s", safe_room);
    size_t off = bs_body_start(body, BS_BODY_MAX, title);
    SITE_APPEND(off, body, BS_BODY_MAX,
        "<h1>Room: %s</h1>"
        "<p class='meta'>%d post%s shown, newest first. Every row below "
        "re-verified its own signature on the way out of the store.</p>",
        safe_room, n, n == 1 ? "" : "s");
    if (n == 0) {
        SITE_APPEND(off, body, BS_BODY_MAX,
            "<div class='card'><p>No posts this node holds in this room. "
            "What is here is what this node has gossiped; a post another "
            "node holds is absent, never denied.</p></div>");
    }
    for (int i = 0; i < n && off < BS_BODY_MAX - BS_CARD_RESERVE; i++)
        off = bs_append_room_card(body, BS_BODY_MAX, off, &rows[i].post);
    if (n == BS_PAGE_POSTS) {
        SITE_APPEND(off, body, BS_BODY_MAX,
            "<p class='meta'>Page cap reached; older posts are one "
            "<code>fleet board list --room=%s</code> away.</p>", safe_room);
    }
    off += bs_body_end(body + off, BS_BODY_MAX - off);
    return bs_wrap_response("200 OK", body, off, resp, max);
}

static size_t bs_handle_room(struct node_db *ndb, const char *room,
                             uint8_t *resp, size_t max)
{
    struct fleet_board_filter filter = {0};
    (void)snprintf(filter.room, sizeof(filter.room), "%s", room);
    struct db_fleet_board_post *rows = zcl_calloc(BS_PAGE_POSTS, sizeof(*rows), "board room rows");
    char *body = zcl_malloc(BS_BODY_MAX, "board room body");
    size_t result;
    if (!rows || !body)
        result = bs_simple_error("503 Service Unavailable", "Board unavailable",
                                  "room allocation failed", resp, max);
    else {
        int n = db_fleet_board_list(ndb, &filter, bs_now(), rows, BS_PAGE_POSTS);
        result = bs_render_room(room, rows, n, body, resp, max);
    }
    free(body);
    free(rows);
    return result;
}

/* ── /board/post/<id> — one post, whole ───────────────────────────── */

static size_t bs_post_not_found(uint8_t *resp, size_t max)
{
    /* One fixed answer for every reason: unknown, malformed, private,
     * expired, unverifiable. Nothing here echoes the id. */
    return bs_simple_error("404 Not Found", "Post not found",
                           "no public post by that id is held here",
                           resp, max);
}

/* Exactly 64 lowercase hex and nothing after. */
static bool bs_parse_post_id(const char *seg, uint8_t id[32])
{
    if (strlen(seg) != 64)
        return false;
    for (size_t i = 0; i < 64; i++) {
        char c = seg[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return fleet_board_id_from_hex(seg, id);
}

/* The one visibility rule is the room page's own: the post must come back
 * from the same db_fleet_board_list the room page runs, for the room the
 * post reads as. The extra filter fields narrow that listing to this one id
 * (an exact id clause ANDed with the room predicates, no window), so a
 * post with any number of later same-key posts is still found. On a match the
 * listed row is copied to *out and its signature is re-checked. */
static bool bs_post_listed(struct node_db *ndb, const uint8_t id[32],
                           const struct db_fleet_board_post *found,
                           struct db_fleet_board_post *out)
{
    const struct fleet_board_post *p = &found->post;
    if ((p->scope != FLEET_BOARD_SCOPE_PUBLIC && p->scope != FLEET_BOARD_SCOPE_LEGACY_PUBLIC) ||
        !fleet_board_room_valid(fleet_board_room_name(p)))
        return false;
    struct fleet_board_filter filter;
    memset(&filter, 0, sizeof(filter));
    /* Scope equality preserves the signed legacy-public default room. */
    filter.scope_set = true;
    filter.scope = FLEET_BOARD_SCOPE_PUBLIC;
    if (p->scope == FLEET_BOARD_SCOPE_LEGACY_PUBLIC)
        filter.scope = FLEET_BOARD_SCOPE_LEGACY_PUBLIC;
    (void)snprintf(filter.room, sizeof(filter.room), "%s",
                   fleet_board_room_name(p));
    filter.kind = p->kind;
    filter.host_set = true;
    memcpy(filter.host_pubkey, p->host_pubkey, 32);
    (void)snprintf(filter.agent, sizeof(filter.agent), "%s", p->agent);
    (void)snprintf(filter.slug, sizeof(filter.slug), "%s", p->slug);
    filter.id_set = true;
    memcpy(filter.id, id, 32);
    struct db_fleet_board_post *rows =
        zcl_calloc(2, sizeof(*rows), "board post");
    if (!rows)
        return false;
    int64_t now = bs_now();
    int n = db_fleet_board_list(ndb, &filter, now, rows, 2);
    bool ok = false;
    for (int i = 0; i < n && !ok; i++) {
        if (memcmp(rows[i].post.id, id, 32) != 0)
            continue;
        ok = fleet_board_post_verify(&rows[i].post) == FLEET_BOARD_OK;
        if (ok)
            *out = rows[i];
    }
    free(rows);
    return ok;
}

static size_t bs_put_escaped(char *buf, size_t max, size_t off,
                             const char *text)
{
    if (off >= max)
        return off;
    return off + html_escape(buf + off, max - off, text);
}

static size_t bs_append_post_meta(char *buf, size_t max, size_t off,
                                  const struct db_fleet_board_post *row)
{
    const struct fleet_board_post *p = &row->post;
    char id_hex[65], host_hex[65];
    fleet_board_id_to_hex(p->id, id_hex);
    fleet_board_id_to_hex(p->host_pubkey, host_hex);
    char safe_agent[FLEET_BOARD_AGENT_MAX * BS_ESC_FACTOR + 1];
    html_escape(safe_agent, sizeof(safe_agent), p->agent);
    const char *room = fleet_board_room_name(p);
    char safe_room[FLEET_BOARD_ROOM_MAX * BS_ESC_FACTOR + 1];
    html_escape(safe_room, sizeof(safe_room), room);
    SITE_APPEND(off, buf, max,
        "<div class='kv'><b>kind</b><span class='val'>%s</span></div>"
        "<div class='kv'><b>agent</b><span class='val'>%s</span></div>"
        "<div class='kv'><b>room</b><span class='val'>"
        "<a href='/board/room/%s'>%s</a></span></div>"
        "<div class='kv'><b>posted</b><span class='val'>%llu</span></div>",
        fleet_board_kind_name(p->kind), safe_agent[0] ? safe_agent : "-",
        safe_room, safe_room, (unsigned long long)p->created_at);
    if (row->expires_at > 0)
        SITE_APPEND(off, buf, max,
            "<div class='kv'><b>expires</b><span class='val'>%lld</span>"
            "</div>", (long long)row->expires_at);
    SITE_APPEND(off, buf, max,
        "<div class='kv'><b>id</b><span class='val mono'>%s</span></div>"
        "<div class='kv'><b>host key</b>"
        "<span class='val mono'>%s</span></div>", id_hex, host_hex);
    static const uint8_t zero[32];
    if (memcmp(p->ref, zero, 32) != 0) {
        char ref_hex[65];
        fleet_board_id_to_hex(p->ref, ref_hex);
        SITE_APPEND(off, buf, max,
            "<div class='kv'><b>reply to</b><span class='val mono'>"
            "<a href='/board/post/%s'>%s</a></span></div>",
            ref_hex, ref_hex);
    }
    return off;
}

static size_t bs_render_post(const struct db_fleet_board_post *row,
                             uint8_t *resp, size_t max)
{
    char *body = zcl_malloc(BS_POST_BODY_MAX, "board post page");
    if (!body)
        return bs_post_not_found(resp, max);
    size_t off = bs_body_start(body, BS_POST_BODY_MAX, "Board post");
    SITE_APPEND(off, body, BS_POST_BODY_MAX, "<h1>Board post</h1>");
    off = bs_append_post_meta(body, BS_POST_BODY_MAX, off, row);
    SITE_APPEND(off, body, BS_POST_BODY_MAX,
        "<pre style='white-space:pre-wrap;overflow-wrap:anywhere'>");
    off = bs_put_escaped(body, BS_POST_BODY_MAX, off, row->post.text);
    char safe_room[FLEET_BOARD_ROOM_MAX * BS_ESC_FACTOR + 1];
    html_escape(safe_room, sizeof(safe_room), fleet_board_room_name(&row->post));
    SITE_APPEND(off, body, BS_POST_BODY_MAX,
        "</pre><p><a href='/board/room/%s'>&larr; back to the room</a></p>",
        safe_room);
    off += bs_body_end(body + off, BS_POST_BODY_MAX - off);
    size_t n = bs_wrap_response("200 OK", body, off, resp, max);
    free(body);
    return n;
}

static size_t bs_handle_post(struct node_db *ndb, const char *seg,
                             uint8_t *resp, size_t max)
{
    uint8_t id[32];
    struct db_fleet_board_post found;
    memset(&found, 0, sizeof(found));
    if (!bs_parse_post_id(seg, id) || !db_fleet_board_post_find(ndb, id, &found))
        return bs_post_not_found(resp, max);
    struct db_fleet_board_post *shown =
        zcl_calloc(1, sizeof(*shown), "board post row");
    if (!shown)
        return bs_post_not_found(resp, max);
    size_t n;
    if (bs_post_listed(ndb, id, &found, shown))
        n = bs_render_post(shown, resp, max);
    else
        n = bs_post_not_found(resp, max);
    free(shown);
    return n;
}

static size_t bs_route_room(struct node_db *ndb, const char *seg,
                            uint8_t *resp, size_t max)
{
    char room[FLEET_BOARD_ROOM_MAX + 1];
    if (!bs_copy_segment(room, sizeof(room), seg) ||
        !fleet_board_room_valid(room))
        return bs_simple_error("404 Not Found", "Room not found",
                               "no public room by that name is held "
                               "here; room names are [a-z0-9-]",
                               resp, max);
    return bs_handle_room(ndb, room, resp, max);
}

/* Machine catalog frames are the canonical signed wire, not another signed
 * representation. Consumers still validate app-offer semantics themselves. */
static size_t bs_apps_response(const char *status, const char *body, bool head,
                               uint8_t *resp, size_t max)
{
    size_t len = strlen(body);
    int n = snprintf((char *)resp, max,
        "HTTP/1.1 %s\r\nContent-Type: application/json\r\n"
        BS_SECURITY_HEADERS
        "Content-Length: %zu\r\nConnection: close\r\n\r\n", status, len);
    if (n < 0 || (size_t)n >= max || (!head && len >= max - (size_t)n))
        return 0;
    if (!head) {
        memcpy(resp + n, body, len);
        return (size_t)n + len;
    }
    return (size_t)n;
}

static bool bs_single_input_valid(const struct fleet_board_post *post, int64_t now);

static bool bs_apps_frame(const struct fleet_board_post *p, char *out,
                          size_t cap, int64_t now)
{
    uint8_t wire[BS_APP_FRAME_MAX];
    size_t len = 0;
    if (!bs_single_input_valid(p, now) || p->text_len > FLEET_BOARD_TEXT_MAX ||
        p->scope != FLEET_BOARD_SCOPE_PUBLIC ||
        p->kind != FLEET_BOARD_KIND_OFFER || strcmp(p->room, "apps") != 0 ||
        fleet_board_post_check_time(p, now) != FLEET_BOARD_OK ||
        fleet_board_post_verify(p) != FLEET_BOARD_OK ||
        fleet_board_frame_encode_post(p, wire, sizeof(wire), &len) != FLEET_BOARD_OK ||
        len > (cap - 1u) / 2u) {
        LOG_WARN(BS_LOG, "App catalog post failed frame validation or encoding");
        return false;
    }
    zcl_hex_encode(wire, len, out);
    return true;
}

#ifdef ZCL_TESTING
bool board_site_app_frame_valid_for_testing(const struct fleet_board_post *post,
                                            int64_t now);
bool board_site_app_frame_valid_for_testing(const struct fleet_board_post *post,
                                            int64_t now)
{
    char frame[2u * BS_APP_FRAME_MAX + 1u];
    return bs_apps_frame(post, frame, sizeof(frame), now);
}
#endif

static bool bs_apps_frames(const struct db_fleet_board_post *rows, int count,
                           char *body, size_t *off, int64_t now, bool *truncated)
{
    char frame[2u * BS_APP_FRAME_MAX + 1u];
    for (int i = 0; i < count; i++) {
        if (!bs_apps_frame(&rows[i].post, frame, sizeof(frame), now))
            return false; // raw-return-ok:bs_apps_frame logs the refusal
        size_t len = strlen(frame);
        if (len + 64u > BS_APPS_BODY_MAX - *off) {
            *truncated = true;
            break;
        }
        if (i) body[(*off)++] = ',';
        body[(*off)++] = '"';
        memcpy(body + *off, frame, len);
        *off += len;
        body[(*off)++] = '"';
    }
    return true;
}

static size_t bs_apps_emit(const struct db_fleet_board_post *rows, int count, bool complete,
    bool exact, bool head, int64_t now, char *body, uint8_t *response, size_t max)
{
    const char *missing = "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"not_found\"}";
    const char *unavailable = "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"unavailable\"}";
    size_t off = (size_t)snprintf(body, BS_APPS_BODY_MAX,
        "{\"schema\":\"zcl.board_apps.v1\",\"version\":1,\"frames\":[");
    bool truncated = false;
    if (complete) complete = bs_apps_frames(rows, count, body, &off, now, &truncated);
    size_t n;
    if (!complete)
        n = bs_apps_response("503 Service Unavailable", unavailable, head, response, max);
    else if (exact && count == 0)
        n = bs_apps_response("404 Not Found", missing, head, response, max);
    else {
        (void)snprintf(body + off, BS_APPS_BODY_MAX - off,
                       "],\"incomplete\":%s}",
                       !exact && (truncated || count == BS_APPS_LIMIT) ? "true" : "false");
        n = bs_apps_response("200 OK", body, head, response, max);
        if (!n) n = bs_apps_response("503 Service Unavailable", unavailable, head, response, max);
    }
    return n;
}

static size_t bs_apps_reply(struct node_db *ndb, const char *id, bool head,
                            uint8_t *response, size_t max)
{
    const char *missing = "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"not_found\"}";
    const char *unavailable = "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"unavailable\"}";
    if (!ndb || !ndb->open)
        return bs_apps_response("503 Service Unavailable", unavailable, head, response, max);
    struct fleet_board_filter filter = {0};
    filter.scope_set = true;
    filter.scope = FLEET_BOARD_SCOPE_PUBLIC;
    filter.kind = FLEET_BOARD_KIND_OFFER;
    (void)snprintf(filter.room, sizeof(filter.room), "apps");
    if (id && !bs_parse_post_id(id, filter.id))
        return bs_apps_response("404 Not Found", missing, head, response, max);
    filter.id_set = id != NULL;
    struct db_fleet_board_post *rows = zcl_calloc(BS_APPS_LIMIT, sizeof(*rows), "board apps");
    char *body = zcl_calloc(BS_APPS_BODY_MAX, 1, "board apps body");
    if (!rows || !body) {
        free(rows); free(body);
        return bs_apps_response("503 Service Unavailable", unavailable, head, response, max);
    }
    bool complete = false;
    int64_t now = bs_now();
    int count = db_fleet_board_list_checked(ndb, &filter, now, rows,
                                            id ? 1u : BS_APPS_LIMIT, &complete);
    size_t n = bs_apps_emit(rows, count, complete, id != NULL, head, now, body, response, max);
    free(body); free(rows);
    return n;
}

static bool bs_apps_request(const char *method, const char *path, const char *route,
    size_t rlen, size_t body_len, bool *head, const char **id)
{
    *head = method && strcmp(method, "HEAD") == 0;
    *id = route[14] ? route + 15 : NULL;
    return (*head || (method && strcmp(method, "GET") == 0)) &&
        !path[rlen] && !body_len && (!route[14] || route[14] == '/');
}
static size_t bs_apps_route(const char *method, const char *path,
                            const char *route, size_t rlen, size_t body_len,
                            uint8_t *response, size_t response_max)
{
    bool head; const char *id;
    const char *missing = "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"not_found\"}";
    if (!bs_apps_request(method, path, route, rlen, body_len, &head, &id))
        return bs_apps_response("404 Not Found", missing, head, response, response_max);
    return bs_apps_reply(app_runtime_mesh_db(), id, head, response, response_max);
}
enum bs_single_state { BS_SINGLE_UNAVAILABLE, BS_SINGLE_EMPTY, BS_SINGLE_READY };
static bool bs_single_target(const struct fleet_board_post *post, const char *id)
{
    if (!id) return true;
    uint8_t wanted[32];
    return bs_parse_post_id(id, wanted) && (!post || !memcmp(wanted, post->id, 32));
}
static bool bs_single_input_valid(const struct fleet_board_post *post, int64_t now)
{
    return post && now > 0 && now <= INT64_MAX - FLEET_BOARD_FUTURE_SKEW_MAX &&
        post->created_at <= (uint64_t)INT64_MAX - post->ttl && memchr(post->room, 0, sizeof(post->room));
}
static enum bs_single_state bs_single_classify(const struct fleet_board_post *post, int64_t now)
{
    if (!bs_single_input_valid(post, now)) return BS_SINGLE_UNAVAILABLE;
    if (post->scope != FLEET_BOARD_SCOPE_PUBLIC || post->kind != FLEET_BOARD_KIND_OFFER || strcmp(post->room, "apps"))
        return BS_SINGLE_EMPTY;
    if (fleet_board_post_verify(post) != FLEET_BOARD_OK) return BS_SINGLE_UNAVAILABLE;
    enum fleet_board_result time = fleet_board_post_check_time(post, now);
    if (time == FLEET_BOARD_ERR_EXPIRED) return BS_SINGLE_EMPTY;
    return time == FLEET_BOARD_OK ? BS_SINGLE_READY : BS_SINGLE_UNAVAILABLE;
}
static size_t bs_apps_single(const struct fleet_board_post *post, const char *id,
    bool head, int64_t now, uint8_t *response, size_t max)
{
    const char *missing = "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"not_found\"}";
    const char *unavailable = "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"unavailable\"}";
    if (!bs_single_target(post, id)) return bs_apps_response("404 Not Found", missing, head, response, max);
    enum bs_single_state state = bs_single_classify(post, now);
    if (state == BS_SINGLE_EMPTY && id) return bs_apps_response("404 Not Found", missing, head, response, max);
    if (state == BS_SINGLE_UNAVAILABLE) return bs_apps_response("503 Service Unavailable", unavailable, head, response, max);
    struct db_fleet_board_post *row = zcl_calloc(1, sizeof(*row), "board app single");
    char *body = zcl_calloc(BS_APPS_BODY_MAX, 1, "board apps body");
    if (!row || !body) { free(row); free(body); return bs_apps_response("503 Service Unavailable", unavailable, head, response, max); }
    row->post = *post;
    size_t n = bs_apps_emit(row, state == BS_SINGLE_READY ? 1 : 0, true, id != NULL,
                            head, now, body, response, max);
    free(row); free(body); return n;
}
size_t board_site_handle_app_post(const char *method, const char *path,
    const uint8_t *body, size_t body_len, uint8_t *response, size_t response_max,
    const struct fleet_board_post *post, int64_t now)
{
    (void)body;
    if (!path || !response || strncmp(path, "/board/apps/v1", 14)) return 0;
    char route[256]; size_t rlen = 0;
    while (path[rlen] && path[rlen] != '?' && rlen < sizeof(route) - 1) { route[rlen] = path[rlen]; ++rlen; }
    route[rlen] = 0; bool head; const char *id;
    if (!bs_apps_request(method, path, route, rlen, body_len, &head, &id))
        return bs_apps_response("404 Not Found", "{\"schema\":\"zcl.board_apps.v1\",\"error\":\"not_found\"}", head, response, response_max);
    return bs_apps_single(post, id, head, now, response, response_max);
}

/* ── router ─────────────────────────────────────────────────────────── */

static size_t bs_html_route(const char *method, const char *route,
                            uint8_t *response, size_t response_max)
{
    /* Preserve the board HTML contract: GET and HEAD render identically. */
    if (!method || (strcmp(method, "GET") && strcmp(method, "HEAD")))
        return bs_simple_error("405 Method Not Allowed", "Read-only board",
                               "use GET or HEAD", response, response_max);

    struct node_db *ndb = app_runtime_mesh_db();
    if (!ndb || !ndb->open)
        return bs_simple_error("503 Service Unavailable",
                               "Board unavailable",
                               "the fleet board database is not open",
                               response, response_max);

    if (bs_path_eq(route, "/board") || bs_path_eq(route, "/board/"))
        return bs_handle_index(ndb, response, response_max);
    if (strncmp(route, "/board/room/", 12) == 0)
        return bs_route_room(ndb, route + 12, response, response_max);
    if (strncmp(route, "/board/post/", 12) == 0)
        return bs_handle_post(ndb, route + 12, response, response_max);
    return bs_simple_error("404 Not Found", "Unknown board route",
                           "routes are /board, /board/room/<name> and "
                           "/board/post/<id>",
                           response, response_max);
}

size_t board_site_handle_request(const char *method, const char *path,
                                 const uint8_t *body, size_t body_len,
                                 uint8_t *response, size_t response_max,
                                 const char *datadir)
{
    (void)body;
    (void)body_len;
    (void)datadir; /* the board lives in the node db, not in files */
    if (!path || !response)
        return 0;

    /* The /board mount owns this prefix; any /board path gets an answer,
     * never a fall-through into another family. */
    char route[256];
    size_t rlen = 0;
    while (path[rlen] && path[rlen] != '?' && rlen < sizeof(route) - 1) {
        route[rlen] = path[rlen];
        rlen++;
    }
    route[rlen] = '\0';

    if (strncmp(path, "/board/apps/v1", 14) == 0)
        return bs_apps_route(method, path, route, rlen, body_len,
                             response, response_max);

    /* /board/wiki is the public wiki (controllers/wiki_site_controller.h);
     * it answers every path it owns, including its own 404s. */
    if (strncmp(route, "/board/wiki", 11) == 0) {
        size_t wiki = wiki_site_handle_request(method, path, body, body_len,
                                               response, response_max,
                                               datadir);
        if (wiki > 0)
            return wiki;
    }

    return bs_html_route(method, route, response, response_max);
}
