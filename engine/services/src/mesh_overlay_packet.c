/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE L3 overlay packet validator/router and RFC 1928
 * SOCKS5 wire codec.
 */

// one-result-type-ok:closed-security-verdict

#include "services/mesh_overlay_packet.h"

#include <string.h>

const char *mesh_overlay_packet_verdict_string(
    enum mesh_overlay_packet_verdict v)
{
    const char *const k_verdict_names[] = {
        "ok", "pkt_empty", "pkt_too_large", "pkt_bad_version",
        "pkt_truncated", "pkt_non_overlay_src", "pkt_non_overlay_dst",
        "pkt_src_spoofed", "pkt_dst_mismatch", "pkt_peer_unpaired",
        "pkt_bad_header",
    };
    size_t idx = (size_t)v;
    if (idx < sizeof(k_verdict_names) / sizeof(k_verdict_names[0]))
        return k_verdict_names[idx];
    return "pkt_unknown";
}

/* Keep prefix membership separate from the peer allocation rules. */
static bool peer_ipv4(const uint8_t ip[4])
{
    return mesh_overlay_is_cgnat(ip) && ip[3] != 0 && ip[3] != 255 &&
           !(ip[1] == 64 && ip[2] == 0 && ip[3] == 1);
}

static bool ipv4_padding_only(const uint8_t *pkt, size_t header_len)
{
    size_t i = 20;
    while (i < header_len && pkt[i] == 1) /* NOP */
        i++;
    while (i < header_len && pkt[i] == 0) /* EOL and zero padding */
        i++;
    return i == header_len;
}

static enum mesh_overlay_packet_verdict parse_ipv4(
    const uint8_t *pkt, size_t len, struct mesh_overlay_packet_meta *out)
{
    if (len < 20u)
        return MESH_OVERLAY_PKT_ERR_TRUNCATED;
    uint8_t ihl = (uint8_t)(pkt[0] & 0x0fu);
    if (ihl < 5u)
        return MESH_OVERLAY_PKT_ERR_TRUNCATED;
    size_t header_len = (size_t)ihl * 4u;
    uint16_t total_len =
        (uint16_t)(((uint16_t)pkt[2] << 8) | (uint16_t)pkt[3]);
    if (total_len < header_len || (size_t)total_len > len)
        return MESH_OVERLAY_PKT_ERR_TRUNCATED;
    /* Only DF may be set. No reserved flag, MF or fragment offset. */
    if (total_len != len || (pkt[6] & 0xbfu) || pkt[7] ||
        !ipv4_padding_only(pkt, header_len))
        return MESH_OVERLAY_PKT_ERR_BAD_HEADER;
    out->version = MESH_OVERLAY_IP_V4;
    out->header_len = (uint8_t)header_len;
    out->total_len = total_len;
    out->protocol = pkt[9];
    memcpy(out->src_v4, pkt + 12, 4);
    memcpy(out->dst_v4, pkt + 16, 4);
    return MESH_OVERLAY_PKT_OK;
}

static bool ipv6_direct_protocol(uint8_t next, uint16_t payload_len)
{
    switch (next) {
    case 0: case 43: case 44: /* hop-by-hop, routing, fragment */
    case 50: case 51: case 60: /* ESP, AH, destination options */
    case 135: case 139: case 140: /* mobility, HIP, Shim6 */
    case 253: case 254: /* experimental extension headers */
        return false;
    case 59:
        return payload_len == 0;
    default:
        return payload_len != 0;
    }
}

static enum mesh_overlay_packet_verdict parse_ipv6(
    const uint8_t *pkt, size_t len, struct mesh_overlay_packet_meta *out)
{
    if (len < 40u)
        return MESH_OVERLAY_PKT_ERR_TRUNCATED;
    uint16_t payload_len =
        (uint16_t)(((uint16_t)pkt[4] << 8) | (uint16_t)pkt[5]);
    size_t total = 40u + (size_t)payload_len;
    if (total > len)
        return MESH_OVERLAY_PKT_ERR_TRUNCATED;
    if (total != len || !ipv6_direct_protocol(pkt[6], payload_len))
        return MESH_OVERLAY_PKT_ERR_BAD_HEADER;
    out->version = MESH_OVERLAY_IP_V6;
    out->header_len = 40u;
    out->total_len = (uint16_t)total;
    out->protocol = pkt[6];
    memcpy(out->src_v6, pkt + 8, 16);
    memcpy(out->dst_v6, pkt + 24, 16);
    return MESH_OVERLAY_PKT_OK;
}

enum mesh_overlay_packet_verdict mesh_overlay_packet_parse(
    const uint8_t *pkt, size_t len, struct mesh_overlay_packet_meta *out)
{
    if (!out)
        return MESH_OVERLAY_PKT_ERR_EMPTY;
    memset(out, 0, sizeof(*out));
    if (!pkt || len == 0)
        return MESH_OVERLAY_PKT_ERR_EMPTY;
    if (len > MESH_OVERLAY_MTU)
        return MESH_OVERLAY_PKT_ERR_TOO_LARGE;
    uint8_t ver = (uint8_t)(pkt[0] >> 4);
    if (ver == 4u)
        return parse_ipv4(pkt, len, out);
    if (ver == 6u)
        return parse_ipv6(pkt, len, out);
    return MESH_OVERLAY_PKT_ERR_BAD_VERSION;
}

static enum mesh_overlay_packet_verdict check_addr_matches(
    enum mesh_overlay_ip_version ver, const uint8_t v4[4],
    const uint8_t v6[16], const struct mesh_overlay_ip *expected,
    enum mesh_overlay_packet_verdict err_non_overlay,
    enum mesh_overlay_packet_verdict err_mismatch)
{
    if (ver == MESH_OVERLAY_IP_V4) {
        if (!peer_ipv4(v4))
            return err_non_overlay;
        return memcmp(v4, expected->ipv4, 4) == 0 ? MESH_OVERLAY_PKT_OK
                                                  : err_mismatch;
    }
    if (!mesh_overlay_is_ula_z23(v6))
        return err_non_overlay;
    return memcmp(v6, expected->ipv6, 16) == 0 ? MESH_OVERLAY_PKT_OK
                                               : err_mismatch;
}

enum mesh_overlay_packet_verdict mesh_overlay_packet_validate_inbound(
    const uint8_t *pkt, size_t len,
    const struct mesh_overlay_ip *expected_sender,
    const struct mesh_overlay_ip *local_ip,
    struct mesh_overlay_packet_meta *meta_out)
{
    struct mesh_overlay_packet_meta meta;
    if (!expected_sender || !local_ip)
        return MESH_OVERLAY_PKT_ERR_EMPTY;
    enum mesh_overlay_packet_verdict v =
        mesh_overlay_packet_parse(pkt, len, &meta);
    if (v != MESH_OVERLAY_PKT_OK)
        return v;
    v = check_addr_matches(meta.version, meta.src_v4, meta.src_v6,
                           expected_sender,
                           MESH_OVERLAY_PKT_ERR_NON_OVERLAY_SRC,
                           MESH_OVERLAY_PKT_ERR_SRC_SPOOFED);
    if (v != MESH_OVERLAY_PKT_OK)
        return v;
    v = check_addr_matches(meta.version, meta.dst_v4, meta.dst_v6, local_ip,
                           MESH_OVERLAY_PKT_ERR_NON_OVERLAY_DST,
                           MESH_OVERLAY_PKT_ERR_DST_MISMATCH);
    if (v != MESH_OVERLAY_PKT_OK)
        return v;
    if (meta_out)
        *meta_out = meta;
    return MESH_OVERLAY_PKT_OK;
}

enum mesh_overlay_packet_verdict mesh_overlay_packet_route_outbound(
    const uint8_t *pkt, size_t len, const struct mesh_overlay_ip *local_ip,
    const struct mesh_overlay_table *table,
    const struct mesh_overlay_entry **peer_out,
    struct mesh_overlay_packet_meta *meta_out)
{
    if (peer_out)
        *peer_out = NULL;
    if (!local_ip || !table || !peer_out)
        return MESH_OVERLAY_PKT_ERR_EMPTY;
    struct mesh_overlay_packet_meta meta;
    enum mesh_overlay_packet_verdict v =
        mesh_overlay_packet_parse(pkt, len, &meta);
    if (v != MESH_OVERLAY_PKT_OK)
        return v;
    v = check_addr_matches(meta.version, meta.src_v4, meta.src_v6, local_ip,
                           MESH_OVERLAY_PKT_ERR_NON_OVERLAY_SRC,
                           MESH_OVERLAY_PKT_ERR_SRC_SPOOFED);
    if (v != MESH_OVERLAY_PKT_OK)
        return v;
    const struct mesh_overlay_entry *peer = NULL;
    if (meta.version == MESH_OVERLAY_IP_V4) {
        if (!peer_ipv4(meta.dst_v4))
            return MESH_OVERLAY_PKT_ERR_NON_OVERLAY_DST;
        peer = mesh_overlay_find_by_ipv4(table, meta.dst_v4);
    } else {
        if (!mesh_overlay_is_ula_z23(meta.dst_v6))
            return MESH_OVERLAY_PKT_ERR_NON_OVERLAY_DST;
        peer = mesh_overlay_find_by_ipv6(table, meta.dst_v6);
    }
    if (!peer)
        return MESH_OVERLAY_PKT_ERR_PEER_UNPAIRED;
    *peer_out = peer;
    if (meta_out)
        *meta_out = meta;
    return MESH_OVERLAY_PKT_OK;
}

/* ---- RFC 1928 SOCKS5 wire codec ------------------------------------ */

enum mesh_socks5_parse_status mesh_socks5_parse_greeting(
    const uint8_t *buf, size_t len, size_t *consumed_out)
{
    if (consumed_out)
        *consumed_out = 0;
    if (!buf || len < 2u)
        return MESH_SOCKS5_PARSE_INCOMPLETE;
    if (buf[0] != MESH_SOCKS5_VERSION)
        return MESH_SOCKS5_PARSE_BAD_VERSION;
    size_t nmethods = buf[1];
    if (nmethods == 0)
        return MESH_SOCKS5_PARSE_MALFORMED;
    if (len < 2u + nmethods)
        return MESH_SOCKS5_PARSE_INCOMPLETE;
    if (len != 2u + nmethods)
        return MESH_SOCKS5_PARSE_MALFORMED;
    if (!memchr(buf + 2, MESH_SOCKS5_AUTH_NONE, nmethods))
        return MESH_SOCKS5_PARSE_NO_ACCEPTABLE_AUTH;
    if (consumed_out)
        *consumed_out = 2u + nmethods;
    return MESH_SOCKS5_PARSE_OK;
}

size_t mesh_socks5_encode_method_reply(uint8_t method, uint8_t out[2])
{
    if (!out)
        return 0;
    out[0] = MESH_SOCKS5_VERSION;
    out[1] = method;
    return 2u;
}

static bool socks5_domain_is_overlay(const uint8_t *raw, size_t dlen,
                                     char out[256])
{
    if (dlen < 5u || dlen > MESH_OVERLAY_ALIAS_MAX - 1u + 5u)
        return false;
    for (size_t i = 0; i < dlen; i++) {
        uint8_t c = raw[i];
        if (c >= 'A' && c <= 'Z')
            c = (uint8_t)(c + ('a' - 'A'));
        if (c < 0x21u || c > 0x7eu)
            return false;
        out[i] = (char)c;
    }
    out[dlen] = '\0';
    size_t suffix_len = 0;
    if (dlen > 4u && strcmp(out + dlen - 4u, ".z23") == 0)
        suffix_len = 4u;
    else if (dlen > 5u && strcmp(out + dlen - 5u, ".mesh") == 0)
        suffix_len = 5u;
    else
        return false;
    size_t label_len = dlen - suffix_len;
    if (label_len == 0 || label_len >= MESH_OVERLAY_ALIAS_MAX)
        return false;
    char label[MESH_OVERLAY_ALIAS_MAX];
    memcpy(label, out, label_len);
    label[label_len] = '\0';
    return mesh_overlay_alias_valid(label);
}

static enum mesh_socks5_parse_status parse_socks5_ip(
    const uint8_t *buf, size_t len, bool is_v6,
    struct mesh_socks5_connect_req *out)
{
    size_t addr_len = is_v6 ? 16u : 4u;
    size_t need = 4u + addr_len + 2u;
    if (len < need)
        return MESH_SOCKS5_PARSE_INCOMPLETE;
    if (len != need)
        return MESH_SOCKS5_PARSE_MALFORMED;
    if (is_v6)
        memcpy(out->ipv6, buf + 4, 16);
    else
        memcpy(out->ipv4, buf + 4, 4);
    out->port = (uint16_t)(((uint16_t)buf[4u + addr_len] << 8) |
                           (uint16_t)buf[5u + addr_len]);
    out->consumed = need;
    if (out->port == 0)
        return MESH_SOCKS5_PARSE_MALFORMED;
    bool in_overlay = is_v6 ? mesh_overlay_is_ula_z23(out->ipv6)
                            : peer_ipv4(out->ipv4);
    return in_overlay ? MESH_SOCKS5_PARSE_OK
                      : MESH_SOCKS5_PARSE_NON_OVERLAY_TARGET;
}

static enum mesh_socks5_parse_status parse_socks5_domain(
    const uint8_t *buf, size_t len, struct mesh_socks5_connect_req *out)
{
    if (len < 5u)
        return MESH_SOCKS5_PARSE_INCOMPLETE;
    size_t dlen = buf[4];
    if (dlen == 0)
        return MESH_SOCKS5_PARSE_MALFORMED;
    if (len < 5u + dlen + 2u)
        return MESH_SOCKS5_PARSE_INCOMPLETE;
    if (len != 7u + dlen)
        return MESH_SOCKS5_PARSE_MALFORMED;
    out->port = (uint16_t)(((uint16_t)buf[5u + dlen] << 8) |
                           (uint16_t)buf[6u + dlen]);
    out->consumed = 5u + dlen + 2u;
    if (out->port == 0)
        return MESH_SOCKS5_PARSE_MALFORMED;
    if (!socks5_domain_is_overlay(buf + 5u, dlen, out->domain))
        return MESH_SOCKS5_PARSE_NON_OVERLAY_TARGET;
    return MESH_SOCKS5_PARSE_OK;
}

enum mesh_socks5_parse_status mesh_socks5_parse_connect_req(
    const uint8_t *buf, size_t len, struct mesh_socks5_connect_req *out)
{
    if (!out)
        return MESH_SOCKS5_PARSE_MALFORMED;
    memset(out, 0, sizeof(*out));
    if (!buf || len < 4u)
        return MESH_SOCKS5_PARSE_INCOMPLETE;
    if (buf[0] != MESH_SOCKS5_VERSION)
        return MESH_SOCKS5_PARSE_BAD_VERSION;
    if (buf[2] != 0x00u)
        return MESH_SOCKS5_PARSE_MALFORMED;
    if (buf[1] != MESH_SOCKS5_CMD_CONNECT)
        return MESH_SOCKS5_PARSE_UNSUPPORTED_CMD;
    enum mesh_socks5_parse_status status;
    if (buf[3] == MESH_SOCKS5_ATYP_DOMAIN)
        status = parse_socks5_domain(buf, len, out);
    else if (buf[3] == MESH_SOCKS5_ATYP_IPV4 || buf[3] == MESH_SOCKS5_ATYP_IPV6)
        status = parse_socks5_ip(buf, len, buf[3] == MESH_SOCKS5_ATYP_IPV6, out);
    else
        return MESH_SOCKS5_PARSE_UNSUPPORTED_ATYP;
    if (status == MESH_SOCKS5_PARSE_OK)
        out->atyp = buf[3];
    else
        memset(out, 0, sizeof(*out));
    return status;
}

size_t mesh_socks5_encode_reply(uint8_t rep, uint8_t atyp,
                                const uint8_t *bnd_addr, uint16_t bnd_port,
                                uint8_t *out, size_t cap)
{
    size_t addr_len = 0;
    if (atyp == MESH_SOCKS5_ATYP_IPV4)
        addr_len = 4u;
    else if (atyp == MESH_SOCKS5_ATYP_IPV6)
        addr_len = 16u;
    else
        return 0;
    size_t total = 4u + addr_len + 2u;
    if (!out || cap < total)
        return 0;
    out[0] = MESH_SOCKS5_VERSION;
    out[1] = rep;
    out[2] = 0x00u;
    out[3] = atyp;
    if (bnd_addr)
        memcpy(out + 4, bnd_addr, addr_len);
    else
        memset(out + 4, 0, addr_len);
    out[4u + addr_len] = (uint8_t)(bnd_port >> 8);
    out[4u + addr_len + 1u] = (uint8_t)(bnd_port & 0xffu);
    return total;
}

const struct mesh_overlay_entry *mesh_socks5_resolve_target(
    const struct mesh_overlay_table *table,
    const struct mesh_socks5_connect_req *req)
{
    if (!table || !req || !req->port)
        return NULL;
    if (req->atyp == MESH_SOCKS5_ATYP_IPV4 && peer_ipv4(req->ipv4))
        return mesh_overlay_find_by_ipv4(table, req->ipv4);
    if (req->atyp == MESH_SOCKS5_ATYP_IPV6 && mesh_overlay_is_ula_z23(req->ipv6))
        return mesh_overlay_find_by_ipv6(table, req->ipv6);
    if (req->atyp == MESH_SOCKS5_ATYP_DOMAIN) {
        /* Never pass a bare pairing-id prefix to the general resolver. */
        const char *end = memchr(req->domain, 0, sizeof(req->domain));
        char normalized[256];
        if (!end || !socks5_domain_is_overlay((const uint8_t *)req->domain,
                                               (size_t)(end - req->domain),
                                               normalized))
            return NULL;
        return mesh_overlay_resolve(table, normalized, NULL);
    }
    return NULL;
}
