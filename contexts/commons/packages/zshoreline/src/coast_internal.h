/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSH_COAST_INTERNAL_H
#define ZSH_COAST_INTERNAL_H

#include "zshoreline/zshoreline.h"

typedef struct {
    double elevation;
    zsh_xz rise; /* Height differences per grid interval. */
} zsh_bed;

zsh_bed zsh_bed_at(const zsh_terrain *terrain, zsh_xz grid);
zsh_cell zsh_distance_at(const zsh_coast *coast, zsh_xz grid,
                         zsh_bed bed, double bound);

#endif
