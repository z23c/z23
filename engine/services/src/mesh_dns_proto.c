// one-result-type-ok:pure-codec-verdicts: mesh_dns_handle_query is a pure
// CAP_NONE wire packet codec whose response length (size_t) and RFC 1035
// outcome enum (enum mesh_dns_outcome) carry every structured wire verdict.
/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE RFC 1035 MagicDNS wire codec for Mesh VPN overlay
 * A/AAAA name resolution (<alias>.z23, <alias>.mesh, self.z23, local.z23).
 */

#include "services/mesh_dns_proto.h"

#include "base/serialize_le.h"

#include <string.h>

static size_t dns_write_header(uint8_t *resp, size_t resp_cap,
                               const uint8_t *req, uint8_t rcode,
                               bool authoritative, uint16_t qdcount,
                               uint16_t ancount)
{
    if (!resp || resp_cap < MESH_DNS_HEADER_LEN)
        return 0;
    uint16_t req_flags = (uint16_t)(((uint16_t)req[2] << 8) | req[3]);
    uint16_t opcode = (uint16_t)(req_flags & 0x7800u);
    uint16_t rd = (uint16_t)(req_flags & 0x0100u);
    uint16_t flags = (uint16_t)(0x8000u | opcode | rd |
                                (authoritative ? 0x0400u : 0u) |
                                ((uint16_t)rcode & 0x000fu));
    resp[0] = req[0];
    resp[1] = req[1];
    resp[2] = (uint8_t)(flags >> 8);
    resp[3] = (uint8_t)(flags & 0xffu);
    resp[4] = (uint8_t)(qdcount >> 8);
    resp[5] = (uint8_t)(qdcount & 0xffu);
    resp[6] = (uint8_t)(ancount >> 8);
    resp[7] = (uint8_t)(ancount & 0xffu);
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    return MESH_DNS_HEADER_LEN;
}

static bool dns_parse_question(const uint8_t *req, size_t req_len,
                               char qname[256], uint16_t *qtype_out,
                               uint16_t *qclass_out, size_t *qend_out)
{
    size_t off = MESH_DNS_HEADER_LEN;
    size_t out_len = 0;
    while (off < req_len) {
        uint8_t llen = req[off++];
        if (llen == 0) {
            if (off + 4u > req_len)
                return false;
            qname[out_len] = '\0';
            *qtype_out = (uint16_t)(((uint16_t)req[off] << 8) | req[off + 1u]);
            *qclass_out =
                (uint16_t)(((uint16_t)req[off + 2u] << 8) | req[off + 3u]);
            *qend_out = off + 4u;
            return out_len > 0;
        }
        if ((llen & 0xc0u) != 0 || llen > 63u || off + llen > req_len)
            return false;
        if (out_len > 0) {
            if (out_len + 1u >= 256u)
                return false;
            qname[out_len++] = '.';
        }
        if (out_len + llen >= 256u)
            return false;
        for (uint8_t i = 0; i < llen; i++) {
            uint8_t c = req[off++];
            if (c >= 'A' && c <= 'Z')
                c = (uint8_t)(c + ('a' - 'A'));
            qname[out_len++] = (char)c;
        }
    }
    return false;
}

static bool dns_strip_overlay_zone(const char *qname,
                                   char label[MESH_OVERLAY_ALIAS_MAX])
{
    size_t len = strlen(qname);
    size_t slen = 0;
    if (len > 4u && strcmp(qname + len - 4u, ".z23") == 0)
        slen = 4u;
    else if (len > 5u && strcmp(qname + len - 5u, ".mesh") == 0)
        slen = 5u;
    else
        return false;
    size_t base = len - slen;
    if (base == 0 || base >= MESH_OVERLAY_ALIAS_MAX)
        return false;
    memcpy(label, qname, base);
    label[base] = '\0';
    return mesh_overlay_alias_valid(label);
}

static bool dns_resolve_overlay(const char *qname,
                                const struct mesh_overlay_table *table,
                                const struct mesh_overlay_ip *local_ip,
                                struct mesh_overlay_ip *target_out)
{
    char label[MESH_OVERLAY_ALIAS_MAX];
    if (!dns_strip_overlay_zone(qname, label))
        return false; // raw-return-ok: non-overlay query yields NXDOMAIN
    if (local_ip &&
        (strcmp(label, "self") == 0 || strcmp(label, "local") == 0)) {
        *target_out = *local_ip;
        return true;
    }
    if (!table)
        return false;
    bool ambiguous = false;
    const struct mesh_overlay_entry *peer =
        mesh_overlay_resolve(table, qname, &ambiguous);
    if (!peer || ambiguous)
        return false;
    *target_out = peer->ip;
    return true;
}

static size_t dns_append_rr(uint8_t *resp, size_t pos, size_t cap,
                            uint16_t rr_type, const uint8_t *rdata,
                            uint16_t rdlen)
{
    size_t need = 12u + (size_t)rdlen;
    if (pos + need > cap)
        return 0;
    resp[pos + 0] = 0xc0u; /* RFC 1035 compression pointer to QNAME at offset 12 */
    resp[pos + 1] = 0x0cu;
    resp[pos + 2] = (uint8_t)(rr_type >> 8);
    resp[pos + 3] = (uint8_t)(rr_type & 0xffu);
    resp[pos + 4] = 0;
    resp[pos + 5] = (uint8_t)MESH_DNS_CLASS_IN;
    zcl_write_u32_be(resp + pos + 6, MESH_DNS_TTL_SEC);
    resp[pos + 10] = (uint8_t)(rdlen >> 8);
    resp[pos + 11] = (uint8_t)(rdlen & 0xffu);
    memcpy(resp + pos + 12, rdata, rdlen);
    return pos + need;
}

static size_t dns_encode_answers(const uint8_t *req, size_t qend,
                                 uint16_t qtype,
                                 const struct mesh_overlay_ip *ip,
                                 uint8_t *resp, size_t resp_cap,
                                 enum mesh_dns_outcome *outcome_out)
{
    if (resp_cap < qend)
        return 0;
    memcpy(resp + MESH_DNS_HEADER_LEN, req + MESH_DNS_HEADER_LEN,
           qend - MESH_DNS_HEADER_LEN);
    size_t pos = qend;
    uint16_t ancount = 0;
    if (qtype == MESH_DNS_TYPE_A || qtype == MESH_DNS_TYPE_ANY) {
        size_t next = dns_append_rr(resp, pos, resp_cap, MESH_DNS_TYPE_A,
                                    ip->ipv4, 4u);
        if (next == 0)
            return 0;
        pos = next;
        ancount++;
    }
    if (qtype == MESH_DNS_TYPE_AAAA || qtype == MESH_DNS_TYPE_ANY) {
        size_t next = dns_append_rr(resp, pos, resp_cap, MESH_DNS_TYPE_AAAA,
                                    ip->ipv6, 16u);
        if (next == 0)
            return 0;
        pos = next;
        ancount++;
    }
    if (!dns_write_header(resp, resp_cap, req, MESH_DNS_RCODE_NOERROR, true, 1,
                          ancount))
        return 0;
    if (outcome_out)
        *outcome_out = ancount > 0 ? MESH_DNS_OUTCOME_ANSWERED
                                   : MESH_DNS_OUTCOME_NODATA;
    return pos;
}

static void dns_set_outcome(enum mesh_dns_outcome *out, enum mesh_dns_outcome v)
{
    if (out)
        *out = v;
}

static size_t dns_echo_error(const uint8_t *req, size_t qend, uint8_t rcode,
                             bool authoritative, uint8_t *resp,
                             size_t resp_cap, enum mesh_dns_outcome outcome,
                             enum mesh_dns_outcome *outcome_out)
{
    if (resp_cap < qend ||
        !dns_write_header(resp, resp_cap, req, rcode, authoritative, 1, 0))
        return 0;
    memcpy(resp + MESH_DNS_HEADER_LEN, req + MESH_DNS_HEADER_LEN,
           qend - MESH_DNS_HEADER_LEN);
    dns_set_outcome(outcome_out, outcome);
    return qend;
}

size_t mesh_dns_handle_query(const uint8_t *req, size_t req_len,
                             const struct mesh_overlay_table *table,
                             const struct mesh_overlay_ip *local_ip,
                             uint8_t *resp, size_t resp_cap,
                             enum mesh_dns_outcome *outcome_out)
{
    dns_set_outcome(outcome_out, MESH_DNS_OUTCOME_DROP);
    if (!req || !resp || req_len < MESH_DNS_HEADER_LEN ||
        req_len > MESH_DNS_UDP_MAX || resp_cap < MESH_DNS_HEADER_LEN)
        return 0;
    uint16_t flags = (uint16_t)(((uint16_t)req[2] << 8) | req[3]);
    if ((flags & 0x8000u) != 0)
        return 0; /* ignore responses; never amplify */
    if (((flags >> 11) & 0x0fu) != 0) {
        dns_set_outcome(outcome_out, MESH_DNS_OUTCOME_NOTIMP);
        return dns_write_header(resp, resp_cap, req, MESH_DNS_RCODE_NOTIMP,
                                false, 0, 0);
    }
    char qname[256];
    uint16_t qtype = 0, qclass = 0;
    size_t qend = 0;
    uint16_t qdcount = (uint16_t)(((uint16_t)req[4] << 8) | req[5]);
    if (qdcount != 1u ||
        !dns_parse_question(req, req_len, qname, &qtype, &qclass, &qend)) {
        dns_set_outcome(outcome_out, MESH_DNS_OUTCOME_FORMERR);
        return dns_write_header(resp, resp_cap, req, MESH_DNS_RCODE_FORMERR,
                                false, 0, 0);
    }
    if (qclass != MESH_DNS_CLASS_IN && qclass != MESH_DNS_CLASS_ANY) {
        return dns_echo_error(req, qend, MESH_DNS_RCODE_REFUSED, false, resp,
                              resp_cap, MESH_DNS_OUTCOME_REFUSED, outcome_out);
    }
    struct mesh_overlay_ip target;
    if (!dns_resolve_overlay(qname, table, local_ip, &target)) {
        return dns_echo_error(req, qend, MESH_DNS_RCODE_NXDOMAIN, true, resp,
                              resp_cap, MESH_DNS_OUTCOME_NXDOMAIN, outcome_out);
    }
    return dns_encode_answers(req, qend, qtype, &target, resp, resp_cap,
                              outcome_out);
}
