/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmedia/zmedia.h"
#include <stdio.h>
#include <string.h>

static int fail(const char *stage)
{
    fprintf(stderr, "zmedia demo failed during %s\n", stage);
    return 1;
}

static bool verify_creator(char *label, size_t capacity)
{
    const zidentity_profile creator = {42, "Studio"};
    const uint8_t demo_key[16] = {1, 2, 3};
    zidentity_grant grant;
    return zidentity_display(&creator, label, capacity) &&
           zidentity_issue(&grant, &creator, 1, ZIDENTITY_PUBLISH, 10, 60, demo_key) &&
           zidentity_verify(&grant, &creator, 1, ZIDENTITY_PUBLISH, 11, demo_key);
}

int main(void)
{
    char label[80];
    if (!verify_creator(label, sizeof label))
        return fail("profile or grant verification");

    zcompute_node nodes[] = {{4, 0, 0, 1, 0, 10, true, true}, {2, 4, 8, 2, 1, 15, true, false}};
    zcompute_shard shards[ZCOMPUTE_MAX];
    size_t jobs = zcompute_plan(64, nodes, 2, shards);
    if (!jobs)
        return fail("compute planning");
    uint8_t frame[16 * 16 * 4] = {0}, decoded[sizeof frame] = {0}, delta[1100], packet[48],
                            received[1100];
    frame[0] = 255;
    size_t size = zmedia_encode(frame, NULL, 16, 16, delta, sizeof delta);
    size_t count = zmedia_packets(size, sizeof packet);
    zmedia_rx rx = {0};
    for (size_t i = 0; i < count; i++) {
        size_t n = zmedia_packet(delta, size, (zmedia_time){1, 1}, i, packet, sizeof packet);
        if (zmedia_receive(&rx, packet, n, received, sizeof received) !=
            (i + 1 == count ? ZMEDIA_COMPLETE : ZMEDIA_MORE))
            return fail("fragment reassembly");
    }
    zdelivery_tree tree;
    zdelivery_proof proof;
    zdelivery_resume resume;
    if (!count || !zdelivery_build(&tree, delta, size) || !zdelivery_prove(&tree, 0, &proof) ||
        !zdelivery_start(&resume, &tree.nodes[1], size) ||
        !zdelivery_accept(&resume, 0, received, size, &proof, NULL) || resume.missing ||
        !zmedia_decode(decoded, 16, 16, received, size) || memcmp(frame, decoded, sizeof frame))
        return fail("delivery or frame verification");
    printf("%s published %zu verified bytes in %zu packets, %zu compute shards\n", label, size,
           count, jobs);
    return 0;
}
