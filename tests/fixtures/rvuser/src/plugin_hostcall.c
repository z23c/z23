/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: interface-3 hostcall fixture using the bounded pseudo-file ABI. */
#include "sys.h"

#define HC_PATH "/.z23/hostcall"

static void put_be32(unsigned char *p, u64 v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static u64 get_be32(const unsigned char *p)
{
    return ((u64)p[0] << 24) | ((u64)p[1] << 16) |
           ((u64)p[2] << 8) | (u64)p[3];
}

static void show(const char *label, u64 value)
{
    puts_fd1(label);
    put_num(1, value);
}

static i64 open_hostcall(void)
{
    int err = 0;
    i64 fd = sys3(SYS_open, (i64)HC_PATH, O_RDWR, 0, &err);
    return err ? -fd : fd;
}

static i64 write_frame(i64 fd, const unsigned char *frame, u64 len)
{
    int err = 0;
    i64 got = sys4(SYS_pwrite, fd, (i64)frame, (i64)len, 0, &err);
    return err ? -got : got;
}

static i64 read_frame(i64 fd, unsigned char *frame, u64 len)
{
    int err = 0;
    i64 got = sys4(SYS_pread, fd, (i64)frame, (i64)len, 0, &err);
    return err ? -got : got;
}

static u64 hostcall(i64 fd, u64 id, u64 method, u64 height,
                    unsigned char *reply, u64 *reply_len)
{
    unsigned char request[16];
    u64 payload_len = method == 2 ? 4 : 0;
    for (u64 i = 0; i < sizeof request; i++)
        request[i] = 0;
    put_be32(request, 8 + payload_len);
    request[4] = 1;
    request[5] = 1;
    put_be32(request + 6, id);
    request[10] = (unsigned char)(method >> 8);
    request[11] = (unsigned char)method;
    if (payload_len)
        put_be32(request + 12, height);
    *reply_len = 0;
    i64 wrote = write_frame(fd, request, 12 + payload_len);
    if (wrote < 0)
        return 1000 + (u64)-wrote;
    i64 got = read_frame(fd, reply, 256);
    if (got < 0)
        return 1000 + (u64)-got;
    if (got < 12)
        return 999;
    *reply_len = (u64)got;
    return ((u64)reply[10] << 8) | reply[11];
}

static void bad_pointer(i64 fd)
{
    int err = 0;
    i64 rc = sys4(SYS_pwrite, fd, 1, 12, 0, &err);
    show("badptr=", err ? (u64)rc : 0);
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    unsigned char reply[256];
    u64 reply_len = 0;
    i64 fd = open_hostcall();
    if (fd < 0) {
        show("open=", (u64)-fd);
        return 0;
    }
    u64 tip = hostcall(fd, 1, 1, 0, reply, &reply_len);
    show("tip=", tip);
    show("height=", tip == 0 && reply_len >= 52 ? get_be32(reply + 12) : 0);
    u64 header = hostcall(fd, 2, 2, 2, reply, &reply_len);
    show("header=", header);
    show("header_bytes=", header == 0 && reply_len >= 12 ? reply_len - 12 : 0);
    show("wallet=", hostcall(fd, 3, 7, 0, reply, &reply_len));
    bad_pointer(fd);
    (void)sys3(SYS_close, fd, 0, 0, &(int){0});
    return 0;
}
