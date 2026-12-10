/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * native_app_offer: public app catalog entries (zcl.app_offer.v1 and v2).
 * `z23 app publish COPY` posts to board room `apps` and `z23 app get` reads
 * back. Each entry names a signed app version, its carrier root, exact file
 * digest and size, and a v1 onion or an explicit v2 Tor or Noise/TCP route.
 *
 * A post is untrusted data. The catalog keeps only posts whose board
 * signature verifies here (the id re-derived from the bytes, then the host
 * key's Ed25519 signature), in room `apps`, kind offer, whose text parses
 * strictly under its schema. Anything else is dropped. Nothing on the board
 * is a verdict: `app get` still checks fetched bytes against the entry, and
 * app.receive-copy still asks the owner.
 *
 * The transport (board list, board post, bundle offer and fetch) runs
 * through one call seam so a registered test can stand in for the node. */

#ifndef ZCL_TOOLS_NATIVE_APP_OFFER_H
#define ZCL_TOOLS_NATIVE_APP_OFFER_H

#include "command/native_command.h"
#include "json/json.h"
#include "vcs/app_offer.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_APP_OFFER_ROOM "apps"
#define ZCL_APP_OFFER_KIND "offer"
#define ZCL_APP_OFFER_ROWS_MAX 256u
/* The board path every inner call names, and the node method a catalog
 * read uses directly (the leaf's reply budget would page it). */
#define ZCL_APP_OFFER_BOARD_LIST "fleet.board.list.raw"
#define ZCL_APP_OFFER_BOARD_SHOW "fleet.board.show"
#define ZCL_APP_OFFER_BOARD_POST "fleet.board.post"
#define ZCL_APP_OFFER_BOARD_STATUS "fleet.board.status"
#define ZCL_APP_OFFER_BUNDLE_OFFER "fleet.bundle.offer"
#define ZCL_APP_OFFER_BUNDLE_FETCH "fleet.bundle.fetch"
#define ZCL_APP_HOST_ENABLE "app.host.enable"

/* Read-only local onion publication status and its one installed P2P port. */
bool zcl_app_offer_local_endpoint(char host[static 63],
                                  char endpoint[static ZCL_APP_OFFER_ONION_MAX + 1u],
                                  bool *status_read);
/* Read-only local Noise identity fingerprint (64 lowercase hex) via ops.mesh.identity. */
bool zcl_app_offer_local_noise_identity(char peer_identity[static 65]);

/* One catalog row: a verified entry and the post that carried it. */
struct zcl_app_offer_row {
    struct zcl_app_offer offer;
    struct zcl_app_offer_v2 offer_v2;
    bool has_v2;
    char post_id[65];
    char host[65];
    int64_t created_at;
};

bool zcl_app_offer_parse_row(struct zcl_app_offer_row *row,
                             const char *text, size_t len);

/* A host-signed observation, not a proof of independent execution. */
struct zcl_app_rebuild {
    char publisher[67], release_root[65], package_root[65], version[65];
    char image[65], closure[65], environment[65], dependency[65], record[65];
    char target[96];
};

bool zcl_app_rebuild_format(const struct zcl_app_rebuild *observation,
                            char *out, size_t cap);
bool zcl_app_rebuild_count(const struct zcl_app_rebuild *local, size_t *count,
                           struct zcl_command_reply *why);
bool zcl_app_rebuild_count_independent(const struct zcl_app_rebuild *local,
    const char *exclude_host, size_t *count, struct zcl_command_reply *why);

/* Every field well formed (the same rules parse applies). */
bool zcl_app_offer_valid(const struct zcl_app_offer *o);

/* The entry as the exact text a post carries; false when a field is
 * malformed or it does not fit `cap` (at most ZCL_APP_OFFER_TEXT_MAX). */
bool zcl_app_offer_format(const struct zcl_app_offer *o, char *out,
                          size_t cap);

/* Strict parse of a post's text; false (and `o` zeroed) for anything that
 * is not exactly one well-formed entry. */
bool zcl_app_offer_parse(const char *text, size_t len,
                         struct zcl_app_offer *o);

/* ── the z23://app/offer?offer=... QR URI codec ─────────────────────────── */

/* One app offer as one scannable URI: the exact prefix, then the canonical
 * offer text as strict unpadded RFC 4648 §5 base64url. No query parameters,
 * fragments, '=' padding or whitespace ever appear. */
#define ZCL_APP_OFFER_URI_PREFIX "z23://app/offer?offer="
/* Prefix + base64url of ZCL_APP_OFFER_TEXT_MAX bytes + the NUL. */
#define ZCL_APP_OFFER_URI_MAX \
    ((sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u) + \
     ((ZCL_APP_OFFER_TEXT_MAX * 4u + 2u) / 3u) + 1u)

/* Wrap one canonical offer text (it parses strictly and zcl_app_offer_format
 * reproduces it byte for byte) as one URI; `out` may overlap `offer_text`.
 * False (and out[0]='\0' when writable) for NULL, an empty, invalid or
 * non-canonical offer, or an insufficient out_cap. */
bool zcl_app_offer_uri_format(const char *offer_text, char *out,
                              size_t out_cap);

/* Strict unwrap: `input` must be exactly the prefix plus strict unpadded
 * base64url (canonical trailing bits; no '=', '&', '#', whitespace or any
 * other delimiter) whose bytes are one NUL-free valid offer text, written
 * to `out` with its NUL. False (and out[0]='\0' when writable) otherwise. */
bool zcl_app_offer_uri_unwrap(const char *input, char *out, size_t out_cap);

/* Parse either raw canonical offer text or one exact
 * z23://app/offer?offer=... URI into the same struct zcl_app_offer_parse
 * fills, so a scanned QR code needs no extra plumbing at any caller.
 * False (and `o` zeroed) for anything else, including an embedded NUL. */
bool zcl_app_offer_parse_text_or_uri(const char *text, size_t len,
                                     struct zcl_app_offer *o);

/* One post object as fleet.board.list renders it: true only when its
 * signature verifies here, it is a public kind=offer post in room `apps`
 * and its text is a well-formed entry. */
bool zcl_app_offer_from_post(const struct json_value *post,
                             struct zcl_app_offer_row *row);

/* Verified host-signed advertisements, with identical host offers coalesced,
 * newest first. False with `why` failed for malformed, saturated, unreadable
 * or capacity-limited results. A short response is not proof of a globally
 * complete board; the node may not have received every post. */
bool zcl_app_offer_catalog(struct zcl_app_offer_row *rows, size_t cap,
                           size_t *count, struct zcl_command_reply *why);

struct zcl_app_offer_position { int64_t created_at; char id[65]; };
struct zcl_app_offer_page {
    size_t count;
    bool has_more;
    struct zcl_app_offer_position next;
};
bool zcl_app_offer_catalog_page(struct zcl_app_offer_row *rows, size_t cap,
    const struct zcl_app_offer_position *before, struct zcl_app_offer_page *page,
    struct zcl_command_reply *why);

/* Read and verify one exact current signed offer without a catalog scan. */
bool zcl_app_offer_exact(const char *id, struct zcl_app_offer_row *row,
                         struct zcl_command_reply *why);

/* Format one offer row's fleet.bundle.fetch peer selector ("noise:<64hex>" for
 * v2 TCP, or the v3 .onion endpoint for v1 / v2 Tor). */
const char *zcl_app_offer_peer_selector(const struct zcl_app_offer_row *row,
                                        char buf[72]);

/* Append up to 7 additional deduplicated peer selectors from `rows[0..count)`
 * advertising the exact same carrier (carrier, sha256, size) as `primary` into
 * `in["peers"]` so fleet.bundle.fetch swarms CAS chunks across all matching
 * seeders in parallel. */
bool zcl_app_offer_push_swarm_peers(const struct zcl_app_offer_row *primary,
                                    const struct zcl_app_offer_row *rows,
                                    size_t count, struct json_value *in);

/* "12s", "5m", "3h" or "2d" since `created_at`. */
void zcl_app_offer_age(int64_t created_at, int64_t now, char *out,
                       size_t cap);

/* The transport seam. A call names one of the ZCL_APP_OFFER_* paths and
 * gets that leaf's reply in `out` (always initialized). The default runs
 * the registered leaf; ZCL_APP_OFFER_BOARD_LIST asks the node's board for
 * {"posts":[...]} directly. A test passes its own; NULL restores. */
typedef bool (*zcl_app_offer_call_fn)(const char *path,
                                      const struct json_value *input,
                                      struct zcl_command_reply *out);
void zcl_app_offer_set_call(zcl_app_offer_call_fn fn);
bool zcl_app_offer_call(const char *path, const struct json_value *input,
                        struct zcl_command_reply *out);

#endif /* ZCL_TOOLS_NATIVE_APP_OFFER_H */
