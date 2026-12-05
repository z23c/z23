/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native entry points the pages session calls that the RGFW
 * implementation unit defines. Include only after RGFW.h. */

#ifndef ZCL_PRESENTATION_PAGES_NATIVE_H
#define ZCL_PRESENTATION_PAGES_NATIVE_H

#if defined(__linux__)
/* XDL pointers defined by the implementation unit. Including XDL.h here
 * would emit a second set of those file-scope pointers. */
extern Atom (*XInternAtomSrc)(Display *, const char *, Bool);
extern int (*XChangePropertySrc)(Display *, Window, Atom, Atom, int, int,
                                 const unsigned char *, int);
extern int (*XFlushSrc)(Display *);
extern int (*XConvertSelectionSrc)(Display *, Atom, Atom, Atom, Window, Time);
extern int (*XPendingSrc)(Display *);
extern int (*XNextEventSrc)(Display *, XEvent *);
extern Window (*XGetSelectionOwnerSrc)(Display *, Atom);
extern Display *(*XOpenDisplaySrc)(const char *);
extern Window (*XCreateWindowSrc)(Display *, Window, int, int, unsigned int,
                                  unsigned int, unsigned int, int, unsigned int,
                                  Visual *, unsigned long, XSetWindowAttributes *);
extern int (*XGetWindowPropertySrc)(Display *, Window, Atom, long, long, Bool,
                                    Atom, Atom *, int *, unsigned long *,
                                    unsigned long *, unsigned char **);
extern int (*XFreeSrc)(void *);
extern int (*XDestroyWindowSrc)(Display *, Window);
extern int (*XCloseDisplaySrc)(Display *);
#define XInternAtom XInternAtomSrc
#define XChangeProperty XChangePropertySrc
#define XFlush XFlushSrc
#define XConvertSelection XConvertSelectionSrc
#define XPending XPendingSrc
#define XNextEvent XNextEventSrc
#define XGetSelectionOwner XGetSelectionOwnerSrc
#define XOpenDisplay XOpenDisplaySrc
#define XCreateWindow XCreateWindowSrc
#define XGetWindowProperty XGetWindowPropertySrc
#define XFree XFreeSrc
#define XDestroyWindow XDestroyWindowSrc
#define XCloseDisplay XCloseDisplaySrc
#endif

#if defined(__APPLE__)
#include <objc/runtime.h>
typedef const char *NSPasteboardType;
#define NSPasteboardTypeString "public.utf8-plain-text"
const char *NSPasteboard_stringForType(id pasteboard, NSPasteboardType dataType,
                                       size_t *len);
id NSPasteboard_generalPasteboard(void);
#endif

#endif /* ZCL_PRESENTATION_PAGES_NATIVE_H */
