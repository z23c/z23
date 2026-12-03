/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* zpem CLI: armor DER stdin as PEM, or unarmor one PEM block.
 *
 *   zpem encode LABEL   DER stdin  -> PEM stdout
 *   zpem decode         PEM stdin  -> DER stdout, label on stderr
 */
#include "zpem/zpem.h"

#include <errno.h>
#include <stdbool.h>
#include <stdckdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool grow_input(uint8_t **buf, size_t *cap)
{
    size_t next;
    if (*cap == 0 || ckd_mul(&next, *cap, 2)) {
        errno = EOVERFLOW;
        return false;
    }
    uint8_t *replacement = realloc(*buf, next);
    if (!replacement) return false;
    *buf = replacement;
    *cap = next;
    return true;
}

static uint8_t *finish_input(FILE *f, uint8_t *buf, size_t len, size_t *out_len)
{
    if (ferror(f)) {
        free(buf);
        errno = EIO;
        return NULL;
    }
    *out_len = len;
    return buf;
}

static uint8_t *read_all(FILE *f, size_t *out_len)
{
    size_t cap = 4096, len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) return NULL;
    size_t n;
    while ((n = fread(buf + len, 1, cap - len, f)) > 0) {
        len += n;
        if (len == cap) {
            if (!grow_input(&buf, &cap)) { free(buf); return NULL; }
        }
    }
    return finish_input(f, buf, len, out_len);
}

static int encode_input(const char *label, const uint8_t *data, size_t len, FILE *output)
{
    size_t cap = zpem_encoded_len(len, strlen(label));
    if (!cap) { fprintf(stderr, "zpem: %s\n", zpem_err_str(ZPEM_ERR_RANGE)); return 1; }
    char *out = malloc(cap);
    if (!out) return 1;
    size_t out_len = 0;
    zpem_err e = zpem_encode(label, strlen(label), data, len, out, cap, &out_len);
    int status = 0;
    if (e != ZPEM_OK) {
        fprintf(stderr, "zpem: %s\n", zpem_err_str(e));
        status = 1;
    } else if (fwrite(out, 1, out_len, output) != out_len) {
        perror("zpem: write output");
        status = 1;
    }
    free(out);
    return status;
}

static int decode_input(const uint8_t *data, size_t len, FILE *output)
{
    char *scratch = malloc(len ? len : 1);
    uint8_t *der = malloc(len ? len : 1);
    if (!scratch || !der) { free(scratch); free(der); return 1; }
    size_t der_len = 0;
    zpem_block blk;
    zpem_err e = zpem_read((const char *)data, len, scratch, len,
                           der, len, &der_len, &blk);
    if (e == ZPEM_OK && blk.consumed != len) e = ZPEM_ERR_FORMAT;
    int status = 0;
    if (e != ZPEM_OK) {
        fprintf(stderr, "zpem: %s\n", zpem_err_str(e));
        status = 1;
    } else {
        fprintf(stderr, "zpem: label %.*s, %zu bytes decoded\n",
                (int)blk.label_len, blk.label, der_len);
        if (fwrite(der, 1, der_len, output) != der_len) {
            perror("zpem: write output");
            status = 1;
        }
    }
    free(scratch);
    free(der);
    return status;
}

int main(int argc, char **argv)
{
    if (argc < 2 || (strcmp(argv[1], "encode") != 0 &&
                     strcmp(argv[1], "decode") != 0)) {
        fprintf(stderr, "usage: zpem <encode LABEL|decode>\n");
        return 2;
    }
    bool encode = strcmp(argv[1], "encode") == 0;
    if ((encode && argc != 3) || (!encode && argc != 2)) {
        fprintf(stderr, "usage: zpem <encode LABEL|decode>\n");
        return 2;
    }
    size_t len = 0;
    uint8_t *data = read_all(stdin, &len);
    if (!data) { perror("zpem: read input"); return 1; }
    int status = encode ? encode_input(argv[2], data, len, stdout) : decode_input(data, len, stdout);
    free(data);
    if (fflush(stdout) != 0) { perror("zpem: write output"); status = 1; }
    return status;
}
