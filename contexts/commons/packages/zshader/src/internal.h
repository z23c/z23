/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADER_INTERNAL_H
#define ZSHADER_INTERNAL_H
#include "zshader/zshader.h"
#include <string.h>

bool zs_utf8(const unsigned char *, size_t);
bool zs_entry_point(const unsigned char *, size_t, struct zshader_reflection *, bool);
void zs_sha3(const void *data, size_t size, unsigned char digest[32]);
bool zs_layout_valid(const struct zshader_layout *layout);
bool zs_insert(struct zshader_layout *, struct zshader_descriptor);
static inline uint64_t zs_read(const unsigned char *p, unsigned n)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < n; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}
static inline void zs_write(unsigned char *p, uint64_t value, unsigned n)
{
    for (unsigned i = 0; i < n; ++i)
        p[i] = (unsigned char)(value >> (8 * i));
}

enum { ID_LIMIT = 4096, MEMBER_LIMIT = 256 };
typedef const unsigned char *instruction;
static inline uint32_t arg(instruction p, unsigned i)
{
    return (uint32_t)zs_read(p+4*i, 4);
}
static inline unsigned opcode(instruction p)
{
    return p ? arg(p, 0) & 65535 : 0;
}
static inline unsigned words(instruction p)
{
    return arg(p, 0) >> 16;
}
struct symbol {
    instruction def;
    uint32_t set, binding, stride, label_owner;
    bool has_set, has_binding, block, buffer, referenced;
};
struct parser {
    struct zshader_module result;
    struct symbol ids[ID_LIMIT];
    instruction members[MEMBER_LIMIT];
    unsigned member_count, budget;
    unsigned function, parameters;
    bool memory, label, ended, terminated, merge;
};
bool zs_capability(instruction, size_t, uint32_t *);
bool zs_reference(struct parser *, uint32_t);
bool zs_declaration(struct parser *, instruction);
bool zs_begin(struct parser *, instruction);
bool zs_body(struct parser *, instruction);
bool zs_flow_symbol(const struct parser *, const struct symbol *);
bool zs_resources(struct parser *);
#endif
