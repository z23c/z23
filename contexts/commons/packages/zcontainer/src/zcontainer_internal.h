/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCONTAINER_INTERNAL_H
#define ZCONTAINER_INTERNAL_H

#include "zcontainer/zcontainer.h"

/* How a kind moves; NULL for a value outside enum zctr_kind. */
const struct zctr_kinematics *zctr_profile(enum zctr_kind kind);
/* The catalog entry of item_id, or NULL when the type is not installed. */
const zctr_item_type *zctr_type(const zctr_registry *reg, uint32_t item_id);
/* INVALID_ARG unless reg is an initialised registry. */
enum zcontract_err zctr_gate(const zctr_registry *reg);
/* Reset every field of a container except its handle: the vacant state that
 * a save writes for a free slot. */
void zctr_vacate(zctr_container *c);

bool zctr_finite(double x);   /* neither NaN nor infinite */
bool zctr_unit(double x);     /* finite and within [0, 1] */

/* Find the live container a handle names in this registry. */
enum zcontract_err zctr_view(const zctr_registry *reg, zcontract_handle handle,
                             const zctr_container **out);
enum zcontract_err zctr_resolve(zctr_registry *reg, zcontract_handle handle,
                                zctr_container **out);
enum zcontract_err zctr_gate_holder(const zctr_container *c, uint32_t actor);

/* Mass and volume of a bag's contents valued through the catalog. An item
 * type that is no longer installed counts as zero. */
double zctr_bag_mass(const zctr_registry *reg, const zinv_bag *bag);
double zctr_bag_volume(const zctr_registry *reg, const zinv_bag *bag);

/* Canonical little-endian byte packing and IEEE 754 bit patterns. */
void zctr_put_u32(uint8_t *out, uint32_t value);
void zctr_put_u64(uint8_t *out, uint64_t value);
uint32_t zctr_get_u32(const uint8_t *in);
uint64_t zctr_get_u64(const uint8_t *in);
uint64_t zctr_bits(double x);
double zctr_unbits(uint64_t bits);
/* Fold a value into a digest as eight little-endian bytes. */
void zctr_digest_u64(struct zcontract_digest *digest, uint64_t value);

#endif
