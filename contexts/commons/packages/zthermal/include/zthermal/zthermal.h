#ifndef ZTHERMAL_H
#define ZTHERMAL_H

#include <stddef.h>

enum { ZTHERMAL_MAX_NODES = 64, ZTHERMAL_MAX_LINKS = 192 };

typedef struct {
    double kelvin, capacity_j_k, source_w;
    bool fixed;
} zthermal_node;

typedef struct {
    size_t a, b;
    double coefficient; /* W/K for linear links, W/K^4 for radiation */
    bool radiation;
} zthermal_link;

/* Initialize with {}. Treat counts and links as read-only after insertion. */
typedef struct {
    size_t nodes, links;
    zthermal_node node[ZTHERMAL_MAX_NODES];
    zthermal_link link[ZTHERMAL_MAX_LINKS];
} zthermal;

/* Returns a zero-based index or -1. Fixed nodes may have zero capacity. */
int zthermal_add_node(zthermal *net, double kelvin, double capacity_j_k,
                      double source_w, bool fixed);
bool zthermal_conduction(zthermal *net, size_t a, size_t b,
                         double k_w_m_k, double area_m2, double length_m);
bool zthermal_convection(zthermal *net, size_t a, size_t b,
                         double h_w_m2_k, double area_m2);
bool zthermal_radiation(zthermal *net, size_t a, size_t b,
                        double emissivity, double area_m2);

/* Failure leaves the network and query outputs unchanged. */
bool zthermal_step(zthermal *net, double seconds);
/* Maximum absolute net power over free nodes. */
bool zthermal_residual(const zthermal *net, double *watts);
/* Sum of capacity times absolute temperature over free nodes. */
bool zthermal_energy(const zthermal *net, double *joules);

#endif
