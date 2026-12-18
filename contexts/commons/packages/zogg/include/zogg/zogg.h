/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Caller-owned RFC 3533 page framing. Every struct below is a value type:
 * the caller owns the bytes, and the library never allocates. */
#ifndef ZOGG_H
#define ZOGG_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZOGG_OK = 0,
    ZOGG_NEED = 1,
    ZOGG_ERR_NULL = 2,
    ZOGG_ERR_ALIAS = 3,
    ZOGG_ERR_CAPTURE = 4,
    ZOGG_ERR_VERSION = 5,
    ZOGG_ERR_CRC = 6,
    ZOGG_ERR_TRUNC = 7,
    ZOGG_ERR_OVERFLOW = 8,
    ZOGG_ERR_SEQUENCE = 9,
    ZOGG_ERR_BOS = 10,
    ZOGG_ERR_EOS = 11,
    ZOGG_ERR_STATE = 12,
    ZOGG_ERR_RANGE = 13
};

enum {
    ZOGG_CONT = 0x01,
    ZOGG_BOS = 0x02,
    ZOGG_EOS = 0x04,
    ZOGG_MAX_SEGMENTS = 255,
    ZOGG_MAX_STREAMS = 4,
    ZOGG_MAX_PAGE = 27 + 255 + 255 * 255
};

typedef struct zogg_slice {
    const uint8_t *data;
    uint32_t len;
} zogg_slice;

typedef struct zogg_page {
    uint8_t version;
    uint8_t flags;
    uint8_t nseg;
    uint8_t lace[ZOGG_MAX_SEGMENTS];
    int64_t granule;
    uint32_t serial;
    uint32_t sequence;
    uint32_t crc;
    uint32_t body_len;
    uint32_t page_len;
    const uint8_t *body;
} zogg_page;

typedef struct zogg_packet {
    uint32_t serial;
    uint32_t len;
    int64_t granule;
    uint8_t bos;
    uint8_t eos;
    const uint8_t *data;
} zogg_packet;

typedef struct zogg_reasm {
    uint8_t *acc;
    const uint8_t *body;
    const uint8_t *lace;
    uint32_t acc_cap;
    uint32_t acc_len;
    uint32_t pkt_at;
    uint32_t body_len;
    uint32_t body_off;
    uint32_t serial;
    int64_t granule;
    uint8_t nseg;
    uint8_t seg_i;
    uint8_t flags;
    uint8_t open;
    uint8_t primed;
    uint8_t latched_bos;
} zogg_reasm;

typedef struct zogg_stream {
    zogg_reasm re;
    uint32_t serial;
    uint32_t next_seq;
    uint8_t ready;
    uint8_t bos;
    uint8_t eos;
    uint8_t saw_data;
} zogg_stream;

typedef struct zogg_demux {
    zogg_stream st[ZOGG_MAX_STREAMS];
    uint32_t n;
    uint8_t saw_non_bos;
} zogg_demux;

/* Unreflected CRC-32, polynomial 0x04C11DB7, init 0, no final xor. */
int zogg_crc32(const uint8_t *data, uint32_t len, uint32_t *out);

int zogg_page_decode(const uint8_t *src, uint32_t len, int final, zogg_page *out);

int zogg_page_encode(uint8_t *dst, uint32_t cap, uint32_t *out_len,
                     uint8_t flags, int64_t granule, uint32_t serial,
                     uint32_t sequence, const uint8_t *body, uint32_t body_len,
                     const uint8_t *lace, uint8_t nseg);

int zogg_pack_page(uint8_t *dst, uint32_t cap, uint32_t *out_len,
                   uint8_t flags, int64_t granule, uint32_t serial,
                   uint32_t sequence, const zogg_slice *pkts, uint32_t npkts);

/* One packet split so each page carries at most max_payload body bytes. */
int zogg_packet_pages(uint8_t *dst, uint32_t cap, uint32_t *out_len,
                      uint32_t *npages, uint8_t bos, uint8_t eos,
                      int64_t granule, uint32_t serial, uint32_t sequence,
                      const uint8_t *pkt, uint32_t pkt_len,
                      uint32_t max_payload);

int zogg_reasm_init(zogg_reasm *r, uint8_t *buf, uint32_t cap);
int zogg_reasm_begin(zogg_reasm *r, const zogg_page *page);
/* Packet bytes may be reused by the next call on this stream. */
int zogg_reasm_next(zogg_reasm *r, zogg_packet *pkt);

int zogg_demux_init(zogg_demux *d);
int zogg_demux_bind(zogg_demux *d, uint32_t index, uint8_t *buf, uint32_t cap);
/* Packets from one push share the buffer until the next push for that serial. */
int zogg_demux_push(zogg_demux *d, const uint8_t *src, uint32_t len, int final,
                    uint32_t *consumed, zogg_packet *out, uint32_t out_cap,
                    uint32_t *nout);
int zogg_demux_closed(const zogg_demux *d);

#ifdef __cplusplus
}
#endif

#endif /* ZOGG_H */
