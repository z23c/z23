# Trusted desktop task storage

The ordinary desktop Makefile builds a transient application and does not
link the task store or SQLite. The optional durable variant is a trusted host
process: the GUI and adapter run together in-process, and the adapter owns
access to the selected private directory. This is not the resident worker's
isolation boundary and does not grant storage to an untrusted worker.

From the repository root, using the native development scheduler:

```
devbuild --wait --project z23 make -f apps/tasks/desktop/Makefile.durable APP_OUT=/absolute/build/directory
/absolute/build/directory/tasks-desktop-durable --data-dir /absolute/private/tasks-data
```

The directory must be private and its parent must exist. The existing private
directory and resident-store checks govern creation and access. Starting the
durable binary without `--data-dir` still uses a transient session. The
separate variant links SQLite, the task document and resident store, model
query/commit/event support, project logging, clock and directory helpers, and
the same GUI archive as the transient application. On native Linux the build
uses the checkout's SQLite header and archive when both exist; otherwise it uses
system SQLite. Override `TASKS_SQLITE_CPPFLAGS` and `TASKS_SQLITE_LIBS` to select
another matching installation. See `Makefile.durable` for the exact source list. A save conflict reloads the document and asks the user
to review and retry; it does not replay the action. Undo is stored durably.

For tests only, build a separate binary with `CPPFLAGS=-DTASKS_DESKTOP_TEST`
and a distinct `APP_OUT`, then run `--worker-self-test`. The test creates its
own fresh private temporary directory and uses separate child processes to
check commit, conflict refresh, reopen, durable undo and refusal. The test
command is absent from the normal binary.

The adapter runs one bounded pending storage operation on a registered,
window-owned worker. It polls completion without blocking the GUI; close joins
any pending operation. Typed text is retained while a save is pending; actions
are refused with a message until completion. This host variant targets POSIX;
Windows builds fail explicitly until an appropriate store is available.
