/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.propose validates a volunteer offer or problem
 *          in memory and returns zcl.contrib_proposal.v1 JSON. It writes
 *          nothing. */
#include "native_contrib_cli_priv.h"
#include "native_contrib_propose.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <stdint.h>
#include <string.h>

enum {
    CP_CAT_MAX = 1024,
    CP_JSON_MAX = 4096,
    CP_TOKENS_DEF = 2500,
    CP_TOKENS_MAX = 500000,
    CP_SUMMARY_MAX = 240
};
struct cp_q {
    const char *kind;
    const char *area;
    const char *paths;
    const char *difficulty;
    const char *verify_group;
    const char *proposer_pubkey;
    const char *proposal_id;
    const char *title;
    const char *summary;
    int has_tokens;
    int64_t est_tokens;
    int has_created;
    int64_t created_at;
};
static int cp_msg(char *why, size_t cap, const char *text)
{
    size_t n;
    if (!why || cap == 0) return 1;
    n = strlen(text);
    if (n >= cap) n = cap - 1;
    memcpy(why, text, n);
    why[n] = '\0';
    return 1;
}
static int cp_opt(const struct json_value *input, const char *key,
                  const char **out)
{
    return ccl_opt_str(input, key, out) ? 0 : 1;
}
static int cp_num(const struct json_value *input, const char *key, int *has,
                  int64_t *out)
{
    const struct json_value *v;
    *has = 0;
    *out = 0;
    if (!input) return 0;
    if (input->type != JSON_OBJ) return 1;
    v = json_get(input, key);
    if (!v) return 0;
    if (v->type != JSON_INT) return 1;
    *out = json_get_int(v);
    *has = 1;
    return 0;
}
static int cp_take(const struct json_value *input, struct cp_q *q)
{
    memset(q, 0, sizeof *q);
    if (cp_opt(input, "kind", &q->kind)) return 1;
    if (cp_opt(input, "area", &q->area)) return 1;
    if (cp_opt(input, "paths", &q->paths)) return 1;
    if (cp_opt(input, "difficulty", &q->difficulty)) return 1;
    if (cp_opt(input, "verify_group", &q->verify_group)) return 1;
    if (cp_opt(input, "proposer_pubkey", &q->proposer_pubkey)) return 1;
    if (cp_opt(input, "proposal_id", &q->proposal_id)) return 1;
    if (cp_opt(input, "title", &q->title)) return 1;
    if (cp_opt(input, "summary", &q->summary)) return 1;
    if (cp_num(input, "est_tokens", &q->has_tokens, &q->est_tokens)) return 1;
    if (cp_num(input, "created_at", &q->has_created, &q->created_at)) return 1;
    return 0;
}
static size_t cp_need(char *buf, size_t cap, size_t n, int *any,
                      const char *val, const char *name)
{
    size_t k;
    if (val) return n;
    k = strlen(name);
    if (*any) {
        if (n + 2 < cap) {
            memcpy(buf + n, ", ", 2);
            n += 2;
        }
    } else if (n + 10 < cap) {
        memcpy(buf + n, "required: ", 10);
        n += 10;
    }
    if (n + k < cap) {
        memcpy(buf + n, name, k);
        n += k;
    }
    buf[n] = '\0';
    *any = 1;
    return n;
}
static int cp_required(const struct cp_q *q, char *why, size_t cap)
{
    char buf[160];
    size_t n = 0;
    int any = 0;
    buf[0] = '\0';
    n = cp_need(buf, sizeof buf, n, &any, q->title, "title");
    n = cp_need(buf, sizeof buf, n, &any, q->paths, "paths");
    n = cp_need(buf, sizeof buf, n, &any, q->area, "area");
    n = cp_need(buf, sizeof buf, n, &any, q->verify_group, "verify_group");
    n = cp_need(buf, sizeof buf, n, &any, q->proposer_pubkey, "proposer_pubkey");
    if (!q->has_created)
        n = cp_need(buf, sizeof buf, n, &any, NULL, "created_at");
    if (!any) return 0;
    return cp_msg(why, cap, buf);
}
static int cp_summary_ok(const char *s)
{
    size_t n, i;
    if (!s) return 0;
    n = strlen(s);
    if (n < 1 || n > CP_SUMMARY_MAX) return 1;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return 1;
    }
    return 0;
}
static int cp_tokens(const struct cp_q *q, int64_t *out)
{
    if (!q->has_tokens) {
        *out = CP_TOKENS_DEF;
        return 0;
    }
    if (q->est_tokens < 1 || q->est_tokens > CP_TOKENS_MAX) return 1;
    *out = q->est_tokens;
    return 0;
}
static int cp_kind(const char *text, enum zcl_contrib_proposal_kind *k)
{
    if (!text || strcmp(text, "problem") == 0) {
        *k = ZCL_CPROP_PROBLEM;
        return 0;
    }
    if (strcmp(text, "offer") == 0) {
        *k = ZCL_CPROP_OFFER;
        return 0;
    }
    return 1;
}

static int cp_diff(const char *text, char *dst, size_t cap)
{
    const char *d = text ? text : "S";
    if (cap < 2) return 1;
    if (strcmp(d, "S") != 0 && strcmp(d, "M") != 0 && strcmp(d, "L") != 0)
        return 1;
    dst[0] = d[0];
    dst[1] = '\0';
    return 0;
}

static int cp_copy(char *dst, size_t cap, const char *src, size_t max_n)
{
    size_t n;
    if (!src) return 1;
    n = strlen(src);
    if (n < 1 || n > max_n || n >= cap) return 1;
    memcpy(dst, src, n + 1);
    return 0;
}

static int cp_split(const char *paths, struct zcl_contrib_proposal *p)
{
    const char *s = paths;
    size_t n = 0;
    if (!s || s[0] == '\0') return 1;
    while (s[0] != '\0') {
        const char *comma = strchr(s, ',');
        size_t len = comma ? (size_t)(comma - s) : strlen(s);
        if (n >= ZCL_CPROP_MAX_PATHS || len == 0 ||
            len >= sizeof p->owned_paths[0])
            return 1;
        memcpy(p->owned_paths[n], s, len);
        p->owned_paths[n][len] = '\0';
        n++;
        if (!comma) break;
        s = comma + 1;
    }
    p->owned_path_count = n;
    return n == 0;
}

static int cp_append(char *dst, size_t cap, size_t used, const char *s,
                     size_t *out)
{
    size_t n = s ? strlen(s) : 0;
    if (used >= cap || n > cap - used - 1) return 1;
    if (n) memcpy(dst + used, s, n);
    dst[used + n] = '\0';
    *out = used + n;
    return 0;
}

static int cp_id(const struct cp_q *q, char *dst, size_t cap)
{
    char cat[CP_CAT_MAX];
    uint8_t dig[32];
    char hex[13];
    size_t n = 0;
    if (q->proposal_id) return cp_copy(dst, cap, q->proposal_id, 64);
    memset(cat, 0, sizeof cat);
    memset(dig, 0, sizeof dig);
    if (cp_append(cat, sizeof cat, 0, q->area, &n)) return 1;
    if (cp_append(cat, sizeof cat, n, q->title, &n)) return 1;
    if (cp_append(cat, sizeof cat, n, q->paths, &n)) return 1;
    zcl_sha3_256((const unsigned char *)cat, n, dig);
    zcl_hex_encode(dig, 6, hex);
    if (cap < 18) return 1;
    memcpy(dst, "prop-", 5);
    memcpy(dst + 5, hex, 13);
    return 0;
}

static int cp_clock(const struct cp_q *q, int64_t *out)
{
    if (!q->has_created || q->created_at <= 0) return 1;
    *out = q->created_at;
    return 0;
}

static int cp_build(const struct cp_q *q, struct zcl_contrib_proposal *p,
                    char *why, size_t cap)
{
    memset(p, 0, sizeof *p);
    if (cp_kind(q->kind, &p->kind))
        return cp_msg(why, cap, "kind must be offer or problem");
    if (cp_diff(q->difficulty, p->difficulty, sizeof p->difficulty))
        return cp_msg(why, cap, "difficulty must be S, M, or L");
    if (cp_copy(p->area, sizeof p->area, q->area, 23))
        return cp_msg(why, cap, "area must be one canonical volunteer area");
    if (cp_copy(p->proposer_pubkey, sizeof p->proposer_pubkey,
                q->proposer_pubkey, 64))
        return cp_msg(why, cap, "proposer_pubkey must be 64 lowercase hex");
    if (cp_copy(p->verify_group, sizeof p->verify_group, q->verify_group, 63))
        return cp_msg(why, cap, "verify_group must be 1..63 of [a-z0-9_]");
    if (cp_copy(p->title, sizeof p->title, q->title, 255))
        return cp_msg(why, cap, "title must be printable ASCII, 1..255");
    if (cp_split(q->paths, p))
        return cp_msg(why, cap,
                      "paths must be 1..4 repo-relative paths");
    if (cp_id(q, p->proposal_id, sizeof p->proposal_id))
        return cp_msg(why, cap, "proposal_id must be 1..64 of [a-z0-9._-]");
    if (cp_clock(q, &p->created_at))
        return cp_msg(why, cap, "created_at must be a positive unix second");
    return 0;
}

static const char *cp_why(const char *tok)
{
    static const struct {
        const char *t;
        const char *m;
    } rows[] = {
        { "bad_kind", "kind must be offer or problem" },
        { "bad_proposal_id", "proposal_id must be 1..64 of [a-z0-9._-]" },
        { "bad_proposer", "proposer_pubkey must be 64 lowercase hex" },
        { "bad_area", "area must be one canonical volunteer area" },
        { "bad_difficulty", "difficulty must be S, M, or L" },
        { "bad_path",
          "paths refused: no .., core/, contexts/wallet/, or Makefile" },
        { "bad_verify_group", "verify_group must be 1..63 of [a-z0-9_]" },
        { "bad_title", "title must be printable ASCII, 1..255" },
        { "bad_created_at", "created_at must be a positive unix second" }
    };
    size_t i;
    if (!tok) return "proposal fields were refused";
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (strcmp(rows[i].t, tok) == 0) return rows[i].m;
    return "proposal fields were refused";
}

static int cp_emit(struct zcl_command_reply *reply,
                   const struct zcl_contrib_proposal *p, const char *json,
                   int64_t tokens, const char *summary)
{
    const char *kind = p->kind == ZCL_CPROP_OFFER ? "offer" : "problem";
    struct json_value *d = &reply->data;
    if (!json_push_kv_str(d, "schema", "zcl.contrib_propose_cmd.v1")) return 1;
    if (!json_push_kv_str(d, "proposal_id", p->proposal_id)) return 1;
    if (!json_push_kv_str(d, "kind", kind)) return 1;
    if (!json_push_kv_str(d, "area", p->area)) return 1;
    if (!json_push_kv_bool(d, "valid", true)) return 1;
    if (!json_push_kv_int(d, "est_tokens", tokens)) return 1;
    if (summary && !json_push_kv_str(d, "summary", summary)) return 1;
    if (!json_push_kv_str(d, "proposal_json", json)) return 1;
    return 0;
}

static int cp_run(struct zcl_command_reply *reply,
                  const struct json_value *input, char *why, size_t cap)
{
    struct cp_q q;
    struct zcl_contrib_proposal p;
    char text[CP_JSON_MAX];
    char verr[64];
    int64_t tokens = 0;
    size_t n;
    why[0] = '\0';
    memset(&q, 0, sizeof q);
    memset(&p, 0, sizeof p);
    if (cp_take(input, &q))
        return cp_msg(why, cap, "string fields must be non-empty text");
    if (cp_required(&q, why, cap)) return 1;
    if (cp_summary_ok(q.summary))
        return cp_msg(why, cap, "summary must be printable ASCII, 1..240");
    if (cp_tokens(&q, &tokens))
        return cp_msg(why, cap, "est_tokens must be 1..500000");
    if (cp_build(&q, &p, why, cap)) return 1;
    verr[0] = '\0';
    if (!zcl_contrib_proposal_validate(&p, verr, sizeof verr))
        return cp_msg(why, cap, cp_why(verr));
    n = zcl_contrib_proposal_format(&p, text, sizeof text);
    if (n == 0 || text[0] == '\0')
        return cp_msg(why, cap, "could not format the proposal");
    if (cp_emit(reply, &p, text, tokens, q.summary))
        return cp_msg(why, cap, "could not format the proposal");
    return 0;
}

void zcl_native_handle_fleet_contrib_propose(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    char why[192];
    if (!request || !reply) return;
    reply->data_schema = "zcl.contrib_propose_cmd.v1";
    if (cp_run(reply, request->input, why, sizeof why))
        ccl_fail(reply, "INVALID_INPUT", why);
}
