/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE RFC 1035 MagicDNS wire codec for the Mesh VPN
 * overlay. Resolves <alias>.z23, <alias>.mesh, self.z23, and local.z23
 * strictly against the local paired overlay table into A (100.64.0.0/10)
 * and AAAA (fd7a:0023::/32) answers with zero recursion and zero upstream
 * forwarding.
 */

#ifndef ZCL_SERVICES_MESH_DNS_PROTO_H
#define ZCL_SERVICES_MESH_DNS_PROTO_H

#include "services/mesh_overlay_addr.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_DNS_UDP_MAX 512u
#define MESH_DNS_HEADER_LEN 12u
#define MESH_DNS_TTL_SEC 30u

#define MESH_DNS_TYPE_A 1u
#define MESH_DNS_TYPE_AAAA 28u
#define MESH_DNS_TYPE_ANY 255u

#define MESH_DNS_CLASS_IN 1u
#define MESH_DNS_CLASS_ANY 255u

#define MESH_DNS_RCODE_NOERROR 0u
#define MESH_DNS_RCODE_FORMERR 1u
#define MESH_DNS_RCODE_SERVFAIL 2u
#define MESH_DNS_RCODE_NXDOMAIN 3u
#define MESH_DNS_RCODE_NOTIMP 4u
#define MESH_DNS_RCODE_REFUSED 5u

enum mesh_dns_outcome {
    MESH_DNS_OUTCOME_DROP = 0,     /* malformed / response packet: send nothing */
    MESH_DNS_OUTCOME_ANSWERED = 1, /* NOERROR with >= 1 A/AAAA RR */
    MESH_DNS_OUTCOME_NODATA = 2,   /* known peer, unsupported RR type -> NOERROR 0 RRs */
    MESH_DNS_OUTCOME_NXDOMAIN = 3, /* unknown peer or non-overlay zone */
    MESH_DNS_OUTCOME_FORMERR = 4,  /* malformed question or bad QDCOUNT */
    MESH_DNS_OUTCOME_NOTIMP = 5,   /* non-QUERY opcode */
    MESH_DNS_OUTCOME_REFUSED = 6,  /* unsupported QCLASS */
    MESH_DNS_OUTCOME_SERVFAIL = 7, /* unavailable overlay snapshot */
};

/* Handle one RFC 1035 UDP DNS query packet against `table` and optional
 * A NULL table indicates an unavailable snapshot. A supplied local address
 * can still resolve self/local independently.
 * `local_ip` (for self.z23 / local.z23). Writes the encoded response into
 * `resp` (cap >= MESH_DNS_UDP_MAX recommended) and returns the response
 * length in bytes, or 0 when the packet must be silently dropped. */
size_t mesh_dns_handle_query(const uint8_t *req, size_t req_len,
                             const struct mesh_overlay_table *table,
                             const struct mesh_overlay_ip *local_ip,
                             uint8_t *resp, size_t resp_cap,
                             enum mesh_dns_outcome *outcome_out);

#endif /* ZCL_SERVICES_MESH_DNS_PROTO_H */
