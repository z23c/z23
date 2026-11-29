# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
APP := tasks-desktop
tasks_dir := contexts/commons/packages/ztasks
APP_SRCS := apps/tasks/desktop/main.c $(tasks_dir)/src/ztasks.c
APP_CPPFLAGS := -I$(tasks_dir)/include
include platform/modules/gui/desktop.mk
