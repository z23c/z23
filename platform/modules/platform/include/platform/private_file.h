/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: exclusive-create, lock, and durable-retire operations on a
 * single private file, portable across POSIX and Windows. */
#ifndef ZCL_PLATFORM_PRIVATE_FILE_H
#define ZCL_PLATFORM_PRIVATE_FILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct platform_private_file {
  uintptr_t native;
  bool locked;
};

struct platform_private_file_identity {
  uint64_t volume;
  uint64_t file;
};

/* A sibling staging file with its parent retained until close. POSIX namespace
 * operations use this directory descriptor, never a concatenated pathname.
 * Windows retains the checked file-handle replacement/retirement semantics.
 * Initialize before create; close after either replace or retire. A failed
 * replace may already have renamed if the final directory flush failed. */
struct platform_private_staging {
  struct platform_private_file file;
  uintptr_t parent;
  char *parent_path; /* Windows only; owned by this object. */
  char leaf[256];
};
void platform_private_staging_init(struct platform_private_staging *staging);
bool platform_private_staging_create(struct platform_private_staging *staging,
                                     const char *parent, const char *leaf);
bool platform_private_staging_replace(struct platform_private_staging *staging,
                                      const char *destination_leaf);
bool platform_private_staging_retire(struct platform_private_staging *staging);
void platform_private_staging_close(struct platform_private_staging *staging);

void platform_private_file_init(struct platform_private_file *file);
bool platform_private_file_create(const char *path,
                                  struct platform_private_file *file);
/* Exclusive-create and immediately lock that same descriptor. Caller supplies
 * an initialized closed output. Never opens an existing path; lock failure
 * closes the created handle and leaves its file for owner reconciliation. */
bool platform_private_file_create_locked(const char *path,
                                         struct platform_private_file *file);
bool platform_private_file_open_locked(const char *path,
                                       struct platform_private_file *file);
bool platform_private_file_open_locked_create(
    const char *path, struct platform_private_file *file);
/* Waiting variants of the two calls above: block until the exclusive
 * whole-file lock is granted instead of failing when it is already held. A
 * path locked through these must never also be locked through the
 * nonblocking pair — on Windows the two use incompatible share modes, so the
 * second opener would be refused before it could wait. */
bool platform_private_file_open_locked_wait(const char *path,
                                            struct platform_private_file *file);
bool platform_private_file_open_locked_create_wait(
    const char *path, struct platform_private_file *file);
/* Existing regular file, read access only, immediate shared scan lock.
 * Interoperates with waiting exclusive writers; never creates or retries. */
/* BUSY denotes only a confirmed nonblocking lock conflict. */
enum platform_observation_result { PLATFORM_OBSERVATION_OK, PLATFORM_OBSERVATION_BUSY, PLATFORM_OBSERVATION_ERROR };
enum platform_observation_result platform_private_file_observe(
    const char *path, struct platform_private_file *file);
bool platform_private_file_open_observation(const char *path,
                                           struct platform_private_file *file);
/* Validate this retained regular file, without reopening a pathname or changing
 * permissions: POSIX current owner and exactly mode0600; Windows current owner
 * and protected owner+SYSTEM-only ACL, with no inherited/extra ACEs or reparse.
 * This is a snapshot, not an ACL lock or a guarantee against later changes.
 * Failure never repairs the file. Existing open/observation calls alone do not
 * promise this privacy validation. */
bool platform_private_file_validate_owner_private(
    const struct platform_private_file *file);
void platform_private_file_close(struct platform_private_file *file);
bool platform_private_file_size(struct platform_private_file *file,
                                uint64_t *size);
bool platform_private_file_truncate(struct platform_private_file *file,
                                    uint64_t size);
bool platform_private_file_read_at(struct platform_private_file *file,
                                   void *data, size_t size, uint64_t offset);
bool platform_private_file_write_at(struct platform_private_file *file,
                                    const void *data, size_t size,
                                    uint64_t offset);
bool platform_private_file_flush(struct platform_private_file *file);
/* Strong persistence barrier for custody/canonical authority.  This is
 * F_FULLFSYNC on Darwin, FlushFileBuffers on Windows, and fsync elsewhere.
 * Keep rebuildable or content-addressed writes on the ordinary flush above. */
bool platform_private_file_authority_flush(
    struct platform_private_file *file);
/* Make a staged binary owner-executable on POSIX. Windows executability is
 * determined by the PE image and extension, so this is a validated no-op. */
bool platform_private_file_mark_executable(struct platform_private_file *file);
bool platform_private_file_replace(struct platform_private_file *file,
                                   const char *staging_path,
                                   const char *destination_path);
/* Move a flushed staged regular file into an absent destination atomically.
 * An existing destination is reported through already_exists and is never
 * replaced. The move leaves no second link after a crash. */
bool platform_private_file_publish_no_clobber(
    struct platform_private_file *file, const char *staging_path,
    const char *destination_path, bool *already_exists);
/* Windows legacy retirement can close file and return false while the name
 * remains delete-pending until the last reader closes. */
bool platform_private_file_retire(struct platform_private_file *file,
                                  const char *path);
/* Delete exactly the regular file held by `file`, refusing if its identity no
 * longer matches the object previously inspected. Path substitution must
 * never cause deletion of the replacement object. */
bool platform_private_file_retire_if_identity(
    struct platform_private_file *file, const char *path,
    const struct platform_private_file_identity *expected);
bool platform_private_file_identity(struct platform_private_file *file,
                                    struct platform_private_file_identity *id);

/* Resolve an existing absolute parent and append the original leaf. */
bool platform_private_path_resolve(const char *path, char *resolved,
                                   size_t resolved_size, char *parent,
                                   size_t parent_size);
/* Resolve a destination whose existing real parent may be relative to the
 * current working directory. The parent is first canonicalized to an
 * absolute, non-link directory, then the strict resolver above validates and
 * appends the original leaf. */
bool platform_private_destination_resolve(
    const char *path, char *resolved, size_t resolved_size, char *parent,
    size_t parent_size);
bool platform_private_path_absent(const char *path);
bool platform_private_file_link_no_clobber(
    const char *source, const char *destination,
    const struct platform_private_file_identity *source_identity,
    bool *already_same);
bool platform_private_file_unlink_missing_ok(const char *path);
bool platform_private_parent_flush(const char *parent);
unsigned long platform_private_flush_events(void);

#endif
