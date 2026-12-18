/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * remote_command_request — the pure half of the remote command channel
 * (design: docs/work/REMOTE_COMMAND_CHANNEL.md): a request parser and a
 * leaf classifier. Nothing here opens a socket, reads a clock, allocates,
 * stores a capability or runs a leaf. A serve-side "RCX" branch would call
 * these two and then the EXISTING leaf with all of its local checks intact;
 * until that increment no transport reaches this file.
 *
 * It lives in engine/controllers and not in core/ on purpose: core/ is sealed
 * consensus truth and a remote command parser is not consensus. */
#ifndef ZCL_CONTROLLERS_REMOTE_COMMAND_REQUEST_H
#define ZCL_CONTROLLERS_REMOTE_COMMAND_REQUEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ── The wire shape ───────────────────────────────────────────────────
 *
 * One FS_REQUEST body, in the shape of the fs_parse_* family in
 * core/modules/net/src/file_service*.c: exact length, little-endian
 * integers, the strictest reading. "The wire shape" in the design names the
 * fields. Its list has no version byte; this parser requires one, so a frame
 * from an incompatible later format is refused by name instead of misread.
 * The widths are this parser's choice where the design leaves them open.
 *
 *   offset  size  field
 *   0       3     tag, exactly "RCX"
 *   3       1     wire version, exactly RCX_WIRE_VERSION
 *   4       32    capability id: RCX_CAPABILITY_ID_HEX_LEN bytes, hex by
 *                 convention (not checked here)
 *   36      2     leaf length N, u16 LE
 *   38      N     leaf name, a canonical dotted name
 *   38+N    4     input length M, u32 LE
 *   42+N    M     input JSON bytes, verbatim
 *
 * 42 + N + M must fit one frame (RCX_REQUEST_MAX_SIZE). Integers take the
 * widths the family already uses for their range: u16 for a short count, u32
 * for a body size. The whole request is refused, never truncated, and one
 * defect is named: the first check that fails, in the order of enum
 * rcx_parse_result. The parser does not read the input as JSON (M = 0 is a
 * well-formed frame; the registry's own "input must be one JSON object"
 * refusal handles it at dispatch) and does not check that the capability id
 * is hex: an id this node does not hold is absent whatever its bytes. */
#define RCX_WIRE_TAG "RCX"
#define RCX_WIRE_VERSION 1
#define RCX_CAPABILITY_ID_HEX_LEN 32u
#define RCX_NODE_ID_SIZE 32u
/* A leaf is shorter than this many characters, as the typed registry's own
 * path rule requires (ZCL_COMMAND_MAX_PATH in kernel/command_registry.h). */
#define RCX_LEAF_MAX 128u
/* One file-service frame: FS_MAX_PAYLOAD in net/file_service.h. */
#define RCX_REQUEST_MAX_SIZE 65496u
/* tag(3) + version(1) + capability id(32) + leaf length(2). */
#define RCX_REQUEST_PREFIX_SIZE 38u

struct rcx_request {
    /* The 32 wire bytes, NUL-terminated. A NUL inside them truncates the
     * string, and a truncated id matches no stored id. */
    char capability_id[RCX_CAPABILITY_ID_HEX_LEN + 1];
    /* NUL-terminated; rcx_leaf_name_valid() held for it. */
    char leaf[RCX_LEAF_MAX];
    /* Points into the caller's payload and is valid exactly as long as it
     * is: nothing is copied, nothing is allocated. */
    const uint8_t *input;
    uint32_t input_len;
};

enum rcx_parse_result {
    RCX_PARSE_OK = 0,
    /* NULL payload or NULL out: a caller defect, not a wire defect. */
    RCX_PARSE_BAD_ARG,
    /* Fewer bytes than the fixed prefix, or than the lengths declare. */
    RCX_PARSE_TOO_SHORT,
    RCX_PARSE_BAD_TAG,
    RCX_PARSE_BAD_VERSION,
    /* The leaf length prefix is at or over RCX_LEAF_MAX. */
    RCX_PARSE_LEAF_TOO_LONG,
    /* Not a canonical dotted name (rcx_leaf_name_valid()), or empty. */
    RCX_PARSE_LEAF_INVALID,
    /* plen, or the declared input length, is over RCX_REQUEST_MAX_SIZE. */
    RCX_PARSE_INPUT_TOO_LARGE,
    /* Bytes after the declared input. */
    RCX_PARSE_TRAILING_BYTES,
};

/* Pure: no allocation, no I/O, no clock. Zeroes *out before the first
 * check and fills it only on RCX_PARSE_OK: a refused request hands back
 * nothing, neither stale fields nor the bytes the parser managed to read. */
enum rcx_parse_result rcx_parse_request(const uint8_t *payload, uint32_t plen,
                                        struct rcx_request *out);

/* A stable lowercase token per result, for logs and refusals. */
const char *rcx_parse_result_name(enum rcx_parse_result result);

/* The typed registry's canonical path rule on a length-delimited name:
 * 1..RCX_LEAF_MAX-1 bytes, each dot-separated token starting with [a-z] and
 * continuing with [a-z0-9_-]; no empty token, so no leading, trailing or
 * doubled dot. Mirrors command_registry_path_valid() exactly — by copy,
 * because that rule is declared only in the kernel module's internal header
 * and takes a NUL-terminated string, where this one must judge every byte
 * of a length (an embedded NUL is a defect here, invisible there). Both
 * dispatch surfaces the class table covers name their leaves inside this
 * rule. */
bool rcx_leaf_name_valid(const char *leaf, size_t len);

/* ── The capability ───────────────────────────────────────────────────
 *
 * The plain shape of "The capability" in the design: the sibling record of
 * db_agent_session with a leaves scope and a mandatory expiry. This header
 * defines the shape and nothing else — no table, no mint, no list, no
 * revoke, no storage. A later increment owns persistence; the classifier
 * only reads what it is handed. */
#define RCX_CAPABILITY_LEAVES_MAX 16u

struct rcx_capability {
    /* 32 hex chars, NUL-terminated: what the request presents. */
    char id[RCX_CAPABILITY_ID_HEX_LEN + 1];
    /* The one node this capability may be presented to, compared byte for
     * byte with the node's own id. Which of the node's identities that is,
     * is the storage increment's decision. */
    uint8_t node_id[RCX_NODE_ID_SIZE];
    /* UTC seconds. No zero-means-never: a command capability must expire,
     * so 0 and any past value are expired. */
    int64_t expires_at;
    bool revoked;
    /* The exact leaf names this capability grants: never a glob, never "*".
     * The first leaf_count rows are the list. */
    char leaves[RCX_CAPABILITY_LEAVES_MAX][RCX_LEAF_MAX];
    uint8_t leaf_count;
};

/* ── The class table ──────────────────────────────────────────────────
 *
 * One compiled copy of engine/composition/remote_command_classes.def, the
 * permit table that tools/lint/lintc/gate_remote_command_classes.c keeps
 * complete. A leaf with no row is REMOTE_CLASS_NEVER. Rows keep the .def's
 * own order (READ_ONLY, then OWNER_CAPABILITY): a lookup is a linear scan of
 * a const table, so there is no runtime sort and no mutable static and the
 * classifier stays pure. */
enum rcx_class {
    REMOTE_CLASS_NEVER = 0,
    REMOTE_CLASS_READ_ONLY = 1,
    REMOTE_CLASS_OWNER_CAPABILITY = 2,
};

struct rcx_class_row {
    const char *leaf;
    enum rcx_class cls;
    const char *reason;
};

/* The table and its row count (count may be NULL). */
const struct rcx_class_row *rcx_class_table(size_t *count);

/* The one row naming `leaf` exactly, or NULL when the leaf has no row —
 * and a leaf with no row is REMOTE_CLASS_NEVER. */
const struct rcx_class_row *rcx_class_find(const char *leaf, size_t len);

/* ── The classifier ───────────────────────────────────────────────────
 *
 * Point two and point three of the design's default DENY, decided before
 * the leaf is looked up or run. The channel (point one) and the lookup that
 * turns a presented id into a struct rcx_capability belong to the caller;
 * a capability the node does not hold reaches this function as NULL. */

enum rcx_verdict {
    RCX_ALLOW = 0,
    RCX_REFUSE_ABSENT,   /* reason: remote_capability_absent  */
    RCX_REFUSE_INVALID,  /* reason: remote_capability_invalid */
    RCX_REFUSE_LEAF,     /* reason: remote_leaf_refused       */
};

/* Which check refused. The leaf refusals are two codes on purpose: an
 * owner_capability leaf the capability does not name tells its holder the
 * leaf's class, as the design's table says it may; an unknown leaf and a
 * never_remote leaf are ONE code with ONE detail so no caller can tell
 * "does not exist here" from "exists and you may not have it". */
enum rcx_refusal {
    RCX_REFUSAL_NONE = 0,
    RCX_REFUSAL_NO_CAPABILITY,      /* absent: no live capability presented */
    RCX_REFUSAL_EXPIRED,            /* invalid: expires_at has passed */
    RCX_REFUSAL_REVOKED,            /* invalid: revoked is set */
    RCX_REFUSAL_WRONG_NODE,         /* invalid: bound to another node */
    RCX_REFUSAL_LEAF_NOT_REMOTABLE, /* leaf: no row, or REMOTE_CLASS_NEVER */
    RCX_REFUSAL_LEAF_NOT_NAMED,     /* leaf: owner_capability, not in leaves */
};

/* Pure: no allocation, no I/O, no clock (now_utc is an argument).
 *
 * Order, each step refusing before the next is read:
 *   1. cap == NULL                      → RCX_REFUSE_ABSENT
 *   2. expires_at <= now_utc, then revoked, then node_id ≠ cap->node_id
 *                                       → RCX_REFUSE_INVALID (first one wins,
 *                                         in the design table's order)
 *   3. the leaf's class:
 *        no row or REMOTE_CLASS_NEVER   → RCX_REFUSE_LEAF
 *        REMOTE_CLASS_OWNER_CAPABILITY  → allowed only when cap->leaves
 *                                        names it exactly
 *        REMOTE_CLASS_READ_ONLY         → allowed
 *
 * *why (may be NULL) receives the typed refusal, *detail (may be NULL) a
 * static string naming the check that refused — never a capability's
 * contents. On RCX_ALLOW they are RCX_REFUSAL_NONE and NULL. The class only
 * ever subtracts: an ALLOW means the leaf MAY now run with every local check
 * it already performs. */
enum rcx_verdict rcx_classify_leaf(const char *leaf, size_t len,
                                   const struct rcx_capability *cap,
                                   const uint8_t node_id[RCX_NODE_ID_SIZE],
                                   int64_t now_utc,
                                   enum rcx_refusal *why,
                                   const char **detail);

/* The design's refusal-table reason for a verdict, byte for byte:
 * "remote_capability_absent", "remote_capability_invalid",
 * "remote_leaf_refused"; NULL for RCX_ALLOW. */
const char *rcx_refusal_reason(enum rcx_verdict verdict);

/* A stable lowercase token per refusal code, for logs. */
const char *rcx_refusal_name(enum rcx_refusal why);

#endif /* ZCL_CONTROLLERS_REMOTE_COMMAND_REQUEST_H */
