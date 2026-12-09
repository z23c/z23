/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Deterministic overlay IPv4/IPv6 addressing and the in-memory
 * peer alias table for the encrypted Mesh VPN (PCN Pillar 1).
 *
 * WHAT THIS SURFACE IS
 * --------------------
 * Every paired machine already owns one 32-byte Noise static public key.
 * From that key alone this module derives the machine's two overlay
 * addresses, with no negotiation, no central allocator and no file: both
 * sides of a pair compute the same answer from the same key, so the
 * address a peer announces is the address this node expects.
 *
 *   IPv4   100.64.0.2 .. 100.127.255.254   (RFC 6598 CGNAT /10 space)
 *   IPv6   fd7a:0023::/32                  (ULA, "fd7a" = "fd" ULA + 7a23)
 *
 * Neither prefix is routable on the public internet, which is the point:
 * the overlay can only be reached through the encrypted mesh itself.
 *
 * PURITY
 * ------
 * This module is CAP_NONE: no filesystem, no network, no clock, no heap,
 * no globals, no locks. Callers own the <datadir>/mesh_names file; the
 * alias codec below parses and formats its exact text format in memory.
 * Everything it needs arrives by argument, so it builds and runs
 * identically on Linux, macOS and Windows.
 *
 * FAIL-CLOSED
 * -----------
 * Derivation refuses a NULL or all-zero key. The table refuses duplicate
 * pairing ids, duplicate keys, address collisions and duplicate or
 * invalid aliases. The alias codec refuses every malformed line rather
 * than silently dropping it. Nothing widens on a truncated buffer.
 */

#ifndef ZCL_SERVICES_MESH_OVERLAY_ADDR_H
#define ZCL_SERVICES_MESH_OVERLAY_ADDR_H

#include "base/result.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* One peer's two overlay addresses, derived together from one key. */
struct mesh_overlay_ip {
    uint8_t ipv4[4];
    uint8_t ipv6[16];
};

/* Stable numeric codes for every zcl_result this module returns, so a
 * caller can branch without string matching. Zero is never an error. */
enum mesh_overlay_error {
    MESH_OVERLAY_ERR_BAD_ARGUMENT = 1,
    MESH_OVERLAY_ERR_TABLE_FULL = 2,
    MESH_OVERLAY_ERR_PAIRING_ID_TAKEN = 3,
    MESH_OVERLAY_ERR_PUBKEY_TAKEN = 4,
    MESH_OVERLAY_ERR_IPV4_COLLISION = 5,
    MESH_OVERLAY_ERR_IPV6_COLLISION = 6,
    MESH_OVERLAY_ERR_ALIAS_INVALID = 7,
    MESH_OVERLAY_ERR_ALIAS_TAKEN = 8,
    MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED = 9,
    MESH_OVERLAY_ERR_BUFFER = 10,
};

/* Alias and table bounds. An alias is a lowercase DNS label: 1..31
 * characters from [a-z0-9-], starting and ending with [a-z0-9]. The table
 * is a fixed, caller-owned array; adding past MESH_OVERLAY_TABLE_MAX
 * refuses with MESH_OVERLAY_ERR_TABLE_FULL. */
enum { MESH_OVERLAY_ALIAS_MAX = 32, MESH_OVERLAY_TABLE_MAX = 64 };

/* One paired machine in the overlay table. `pairing_id` is the local
 * pairing row's 32-byte id, `noise_pubkey` its Noise static public key,
 * `ip` the two derived addresses, `alias` the optional operator name
 * (empty string when unnamed). */
struct mesh_overlay_entry {
    uint8_t pairing_id[32];
    uint8_t noise_pubkey[32];
    struct mesh_overlay_ip ip;
    char alias[MESH_OVERLAY_ALIAS_MAX];
};

struct mesh_overlay_table {
    struct mesh_overlay_entry entries[MESH_OVERLAY_TABLE_MAX];
    size_t count;
};

/* Derive both overlay addresses from one Noise static public key:
 * digest = SHA3-256("z23.mesh.overlay.ip.v1" || noise_pubkey).
 *
 * IPv4 mapping (total, documented, collision-checked at table build):
 *   octet1 = 64 + (digest[0] & 63)          -> 64..127, the /10 host half
 *   octet2 = digest[1]
 *   octet3 = (digest[2] % 254) + 1          -> 1..254, never 0 or 255
 *   ipv4   = {100, octet1, octet2, octet3}
 *   and if the result is exactly 100.64.0.1 the last octet becomes 2:
 *   100.64.0.1 is reserved for the local overlay gateway.
 * The 22 address bits are a fold of 22 digest bits; the last octet folds
 * 256 inputs onto 254 values, so the map is total but not injective, and
 * a collision (about 2^-8 per pair) is refused by mesh_overlay_table_add
 * rather than silently shared.
 *
 * IPv6: fd7a:0023::/32 prefix plus digest[4..16] verbatim, 96 bits of
 * collision-resistant SHA3-256 entropy.
 *
 * Returns false and zero-fills *out for a NULL or all-zero key. */
bool mesh_overlay_derive_ip(const uint8_t noise_pubkey[32],
                            struct mesh_overlay_ip *out);

/* Strict dotted-quad decimal parser: exactly four groups 0..255, digits
 * only, no leading zeros ("01" is refused), no leading/trailing junk.
 * Returns false and zeroes out[4] on any refusal. */
bool mesh_overlay_parse_ipv4(const char *text, uint8_t out[4]);

/* Format "100.87.14.201". cap must be at least 16; a short buffer
 * returns false and empties the buffer. */
bool mesh_overlay_format_ipv4(const uint8_t ipv4[4], char *out, size_t cap);

/* Strict IPv6 parser: 1..4 hex digits per group (either case), full
 * 8-group form and "::" compression (one "::" standing for one or more
 * zero groups). An embedded dotted quad ("::ffff:1.2.3.4") is refused:
 * overlay addresses never use one. Returns false and zeroes out[16] on
 * any refusal. */
bool mesh_overlay_parse_ipv6(const char *text, uint8_t out[16]);

/* Format canonical RFC 5952 text: lowercase, longest zero run (at least
 * two groups, leftmost on ties) compressed to "::", single zero groups
 * spelled "0". cap must be at least 40; a short buffer returns false and
 * empties the buffer. */
bool mesh_overlay_format_ipv6(const uint8_t ipv6[16], char *out, size_t cap);

/* True when ipv4 lies inside 100.64.0.0/10 (both octets checked, not
 * string prefixes). */
bool mesh_overlay_is_cgnat(const uint8_t ipv4[4]);

/* True when ipv6 lies inside fd7a:0023::/32. */
bool mesh_overlay_is_ula_z23(const uint8_t ipv6[16]);

/* True when alias is a lowercase DNS label: 1..31 chars from [a-z0-9-],
 * starting and ending with [a-z0-9]. Uppercase is invalid here; callers
 * normalize with the table verbs below, which lowercase for you. */
bool mesh_overlay_alias_valid(const char *alias);

/* Empty the table. */
void mesh_overlay_table_init(struct mesh_overlay_table *t);

/* Add one paired machine. Derives its addresses, then refuses, in order:
 * a NULL argument, a NULL, all-zero or duplicated pairing id, a
 * duplicated Noise pubkey, an IPv4 or IPv6 collision with an entry
 * already in the table (fail-closed: two peers never share an address),
 * and an invalid or already-taken alias. A NULL or empty alias_opt adds
 * the machine unnamed. A non-empty alias is normalized to lowercase
 * before validation. The entry is committed only on success. */
struct zcl_result mesh_overlay_table_add(struct mesh_overlay_table *t,
                                         const uint8_t pairing_id[32],
                                         const uint8_t noise_pubkey[32],
                                         const char *alias_opt);

/* Find by exact overlay IPv4 / IPv6. NULL when no entry carries the
 * address. */
const struct mesh_overlay_entry *mesh_overlay_find_by_ipv4(
    const struct mesh_overlay_table *t, const uint8_t ipv4[4]);
const struct mesh_overlay_entry *mesh_overlay_find_by_ipv6(
    const struct mesh_overlay_table *t, const uint8_t ipv6[16]);

/* Resolve one operator query to a table entry. Accepted forms, tried in
 * order:
 *   "alpha" | "alpha.mesh" | "alpha.z23"   alias (case-insensitive)
 *   <64 lowercase hex>                      exact pairing id
 *   <8..63 lowercase hex>                   pairing id prefix, unique
 *   "fd7a:23::..."                         overlay IPv6
 *   "100.64.x.y"                           overlay IPv4
 * Returns the entry, or NULL when nothing matches. A hex prefix that
 * matches more than one entry sets *ambiguous_out (when non-NULL) to
 * true and returns NULL: the caller must disambiguate, never guess. */
const struct mesh_overlay_entry *mesh_overlay_resolve(
    const struct mesh_overlay_table *t, const char *query,
    bool *ambiguous_out);

/* The <datadir>/mesh_names text format, one alias per line:
 *
 *   # comment lines start with '#'
 *   <64-hex pairing id> <alias>\n
 *
 * The codec is pure memory: callers read and write the file. Parsing
 * applies each line's alias to the table entry with that pairing id;
 * a line whose pairing id is not in the table is ignored (stale rows
 * from removed peers), while a malformed line, an invalid alias, an
 * alias another entry already carries, or a second line for an entry
 * that is already named is an error: the file is refused, not partly
 * applied. The first error is returned; lines before it were applied.
 * Pairing ids are canonical lowercase hex (the exact form format
 * writes), CRLF and LF line endings both accepted. */
struct zcl_result mesh_overlay_aliases_parse(const char *text, size_t len,
                                             struct mesh_overlay_table *t);

/* Write the table's named entries back out in the same format, entries
 * in table order. Returns the byte count (excluding the terminating
 * NUL) through out_len when non-NULL. cap must cover the whole text
 * plus the NUL: a short buffer is MESH_OVERLAY_ERR_BUFFER, never a
 * truncation. A table with no named aliases writes the empty string. */
struct zcl_result mesh_overlay_aliases_format(const struct mesh_overlay_table *t,
                                              char *out, size_t cap,
                                              size_t *out_len);

#endif /* ZCL_SERVICES_MESH_OVERLAY_ADDR_H */
