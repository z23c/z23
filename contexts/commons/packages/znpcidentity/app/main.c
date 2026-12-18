/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcidentity/znpcidentity.h"

#include <inttypes.h>
#include <stdio.h>

#define CAPACITY 128u
#define INDEX_CAPACITY 256u
#define IMAGE_CAPACITY 65536u

static zni_slot slots[CAPACITY];
static zni_index_entry index_entries[INDEX_CAPACITY];
static uint8_t image[IMAGE_CAPACITY];

static uint64_t checksum(const uint8_t *bytes)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= (uint64_t)bytes[24 + i] << (8 * i);
    return value;
}

int main(void)
{
    zni_registry registry;
    zcontract_handle handle;
    if (zni_registry_init(&registry, UINT64_C(0x5a17c17e), slots, CAPACITY,
                          index_entries, INDEX_CAPACITY) != ZNI_OK)
        return 1;
    for (uint64_t id = 0; id < CAPACITY; ++id)
        if (zni_arrive(&registry, id, &handle) != ZNI_OK)
            return 2;
    size_t size = 0, household_size = 0;
    zcontract_handle household[CAPACITY];
    if (zni_query(&registry, ZNI_FILTER_HOUSEHOLD, 1, household, CAPACITY,
                  &household_size) != ZNI_OK ||
        zni_encode(&registry, image, sizeof image, &size) != ZNI_OK)
        return 3;
    zni_resident first;
    if (zni_find(&registry, 0, &first) != ZNI_OK)
        return 4;
    printf("residents=%zu households=%u first=%s snapshot=%zu fnv=%016" PRIx64 "\n",
           registry.count, ZNI_HOUSEHOLD_COUNT, first.display_name, size,
           checksum(image));
    return household_size == 4 ? 0 : 5;
}
